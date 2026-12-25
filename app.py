"""FileGuard Flask application, REST API, and SSE real-time alert stream."""

from __future__ import annotations

import atexit
import json
import os
import queue
import re
import time
from pathlib import Path
from typing import Any

from flask import Flask, Response, jsonify, render_template, request, stream_with_context

from fileguard.alerts import AlertBroker
from fileguard.baseline import compare_baselines, create_baseline, verify_against_baseline
from fileguard.config import (
    BASE_DIR,
    DATA_DIR,
    DB_PATH,
    DEFAULT_IGNORE_PATTERNS,
    DEMO_VAULT_DIR,
    parse_ignore_patterns,
)
from fileguard.db import Database
from fileguard.hasher import utc_now_iso
from fileguard.monitor import MonitorService
from fileguard.reports import (
    generate_investigation_report,
    render_report_csv,
    render_report_html,
    render_report_json,
)


def seed_demo_vault(vault_dir: Path = DEMO_VAULT_DIR) -> Path:
    """Create a safe sample directory with realistic files for immediate exploration."""
    if vault_dir.exists() and any(vault_dir.iterdir()):
        return vault_dir

    (vault_dir / "config").mkdir(parents=True, exist_ok=True)
    (vault_dir / "scripts").mkdir(parents=True, exist_ok=True)
    (vault_dir / "docs").mkdir(parents=True, exist_ok=True)

    sample_files = {
        "config/app.conf": (
            "# FileGuard Demo Application Config\n"
            "environment = production\n"
            "listen_host = 127.0.0.1\n"
            "listen_port = 8443\n"
            "tls_required = true\n"
            "audit_logging = enabled\n"
        ),
        "config/access_policy.yaml": (
            "version: 1\n"
            "default_action: deny\n"
            "rules:\n"
            "  - role: admin\n"
            "    allow: [read, write, audit]\n"
            "  - role: analyst\n"
            "    allow: [read, audit]\n"
        ),
        ".env.example": (
            "APP_MODE=production\n"
            "SESSION_TIMEOUT_MINUTES=30\n"
            "HASH_ALGORITHM=SHA-256\n"
        ),
        "scripts/healthcheck.sh": (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "echo \"[OK] Service health verification passed\"\n"
        ),
        "scripts/rotate_logs.py": (
            "\"\"\"Sample maintenance script tracked by FileGuard.\"\"\"\n"
            "def rotate(max_bytes: int = 10_000_000) -> str:\n"
            "    return f'Rotation threshold set to {max_bytes} bytes'\n"
        ),
        "docs/security_guidelines.txt": (
            "FileGuard Monitored Asset Register\n"
            "----------------------------------\n"
            "All configuration files, scripts, and policy manifests in this directory\n"
            "are protected by SHA-256 baseline verification and real-time Watchdog monitoring.\n"
        ),
    }

    for rel, content in sample_files.items():
        fp = vault_dir / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(content, encoding="utf-8")
        if rel.endswith(".sh"):
            os.chmod(fp, 0o755)
        else:
            os.chmod(fp, 0o644)

    return vault_dir


def create_app(
    db_path: Path | None = None,
    auto_start_monitor: bool = True,
    seed_demo: bool = True,
    debounce_seconds: float = 0.30,
) -> Flask:
    """Create and configure the FileGuard Flask application instance."""
    app = Flask(
        __name__,
        template_folder=str(BASE_DIR / "templates"),
        static_folder=str(BASE_DIR / "static"),
    )
    app.config["JSON_SORT_KEYS"] = False

    db = Database(db_path=db_path or DB_PATH)
    broker = AlertBroker(desktop_notifications=(db.get_setting("desktop_notifications", "false") == "true"))
    monitor = MonitorService(db=db, broker=broker, debounce_seconds=debounce_seconds)

    # Store references for testing and internal access
    app.extensions["fileguard_db"] = db
    app.extensions["fileguard_broker"] = broker
    app.extensions["fileguard_monitor"] = monitor

    if seed_demo:
        vault = seed_demo_vault()
        if not db.list_watched_dirs():
            wdir = db.add_watched_dir(
                name="Demo Security Vault",
                path=str(vault),
                recursive=True,
                ignore_patterns=DEFAULT_IGNORE_PATTERNS,
                enabled=True,
            )
            create_baseline(
                db,
                watched_dir_id=wdir["id"],
                name="Initial Clean Baseline",
                description="Auto-captured initial SHA-256 baseline for the demo vault.",
                set_active=True,
            )

    if auto_start_monitor:
        monitor.start()
        atexit.register(monitor.stop)

    # ── Security Headers ──────────────────────────────────────────────────

    @app.after_request
    def _security_headers(resp: Response) -> Response:
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        return resp

    # ── Page Route ────────────────────────────────────────────────────────

    @app.route("/")
    def index() -> str:
        return render_template("index.html")

    # ── Helper validation ─────────────────────────────────────────────────

    def _safe_int(val: Any, default: int | None = None) -> int | None:
        if val is None or val == "":
            return default
        try:
            return int(val)
        except (TypeError, ValueError):
            return default

    def _safe_filename(name: str, fallback: str) -> str:
        cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", name).strip("_.")
        return cleaned[:80] or fallback

    # ── Overview / Status API ─────────────────────────────────────────────

    @app.route("/api/overview", methods=["GET"])
    def api_overview() -> Response:
        stats = db.get_stats()
        dirs = db.list_watched_dirs()
        baselines = db.list_baselines()
        recent_events, _ = db.list_events(limit=8)
        return jsonify(
            {
                "stats": stats,
                "monitor": monitor.status(),
                "watched_dirs": dirs,
                "recent_baselines": baselines[:6],
                "recent_events": recent_events,
                "default_ignore_patterns": DEFAULT_IGNORE_PATTERNS,
                "demo_vault_path": str(DEMO_VAULT_DIR),
                "settings": {
                    "desktop_notifications": broker.desktop_notifications,
                },
            }
        )

    @app.route("/api/settings", methods=["PUT"])
    def api_update_settings() -> Response:
        body = request.get_json(silent=True) or {}
        if "desktop_notifications" in body:
            enabled = bool(body["desktop_notifications"])
            broker.desktop_notifications = enabled
            db.set_setting("desktop_notifications", "true" if enabled else "false")
        return jsonify(
            {
                "desktop_notifications": broker.desktop_notifications,
                "has_notify_send": broker._has_notify_send,
            }
        )

    # ── Monitor Control API ───────────────────────────────────────────────

    @app.route("/api/monitor/status", methods=["GET"])
    def api_monitor_status() -> Response:
        return jsonify(monitor.status())

    @app.route("/api/monitor/start", methods=["POST"])
    def api_monitor_start() -> Response:
        return jsonify(monitor.start())

    @app.route("/api/monitor/stop", methods=["POST"])
    def api_monitor_stop() -> Response:
        return jsonify(monitor.stop())

    # ── Watched Directories API ───────────────────────────────────────────

    @app.route("/api/directories", methods=["GET"])
    def api_list_dirs() -> Response:
        return jsonify({"directories": db.list_watched_dirs()})

    @app.route("/api/directories", methods=["POST"])
    def api_add_dir() -> tuple[Response, int] | Response:
        body = request.get_json(silent=True) or {}
        raw_path = str(body.get("path", "")).strip()
        if not raw_path:
            return jsonify({"error": "Directory path is required."}), 400

        target = Path(os.path.expanduser(raw_path)).resolve()
        if not target.exists():
            return jsonify({"error": f"Path does not exist: {target}"}), 400
        if not target.is_dir():
            return jsonify({"error": f"Path is not a directory: {target}"}), 400

        data_resolved = DATA_DIR.resolve()
        db_dir_resolved = db.db_path.parent.resolve()
        if target == data_resolved or str(target).startswith(str(data_resolved) + os.sep):
            return jsonify({"error": "Cannot monitor FileGuard's internal data directory."}), 400
        if target == db_dir_resolved:
            return jsonify({"error": "Cannot monitor the directory containing FileGuard's database."}), 400

        if db.get_watched_dir_by_path(str(target)):
            return jsonify({"error": f"Directory is already monitored: {target}"}), 409

        name = str(body.get("name", "")).strip() or target.name or str(target)
        recursive = bool(body.get("recursive", True))
        enabled = bool(body.get("enabled", True))
        ignore_patterns = parse_ignore_patterns(body.get("ignore_patterns"))

        wdir = db.add_watched_dir(
            name=name,
            path=str(target),
            recursive=recursive,
            ignore_patterns=ignore_patterns,
            enabled=enabled,
        )

        # Optionally capture an initial baseline right away (default: True)
        baseline = None
        if body.get("create_initial_baseline", True):
            try:
                baseline = create_baseline(
                    db,
                    watched_dir_id=wdir["id"],
                    name=f"{name} — Initial Baseline",
                    description="Initial SHA-256 baseline created when target was added.",
                    set_active=True,
                )
            except OSError as exc:
                return jsonify({"error": f"Directory added, but baseline scan failed: {exc}"}), 500

        monitor.sync_directory(wdir["id"])
        return jsonify({"directory": wdir, "baseline": baseline}), 201

    @app.route("/api/directories/<int:dir_id>", methods=["PUT", "PATCH"])
    def api_update_dir(dir_id: int) -> tuple[Response, int] | Response:
        body = request.get_json(silent=True) or {}
        updated = db.update_watched_dir(
            dir_id=dir_id,
            name=body.get("name"),
            recursive=body.get("recursive"),
            ignore_patterns=body.get("ignore_patterns"),
            enabled=body.get("enabled"),
        )
        if not updated:
            return jsonify({"error": "Watched directory not found."}), 404
        monitor.sync_directory(dir_id)
        return jsonify({"directory": updated})

    @app.route("/api/directories/<int:dir_id>", methods=["DELETE"])
    def api_delete_dir(dir_id: int) -> tuple[Response, int] | Response:
        existing = db.get_watched_dir(dir_id)
        if not existing:
            return jsonify({"error": "Watched directory not found."}), 404
        db.delete_watched_dir(dir_id)
        monitor.sync_directory(dir_id)
        return jsonify({"deleted": True, "id": dir_id})

    # ── Baselines & Verification API ──────────────────────────────────────

    @app.route("/api/baselines", methods=["GET"])
    def api_list_baselines() -> Response:
        dir_id = _safe_int(request.args.get("watched_dir_id"))
        return jsonify({"baselines": db.list_baselines(watched_dir_id=dir_id)})

    @app.route("/api/baselines", methods=["POST"])
    def api_create_baseline() -> tuple[Response, int] | Response:
        body = request.get_json(silent=True) or {}
        dir_id = _safe_int(body.get("watched_dir_id"))
        if not dir_id:
            return jsonify({"error": "watched_dir_id is required."}), 400
        name = str(body.get("name", "")).strip() or None
        description = str(body.get("description", "")).strip()
        set_active = bool(body.get("set_active", True))

        try:
            baseline = create_baseline(
                db,
                watched_dir_id=dir_id,
                name=name,
                description=description,
                set_active=set_active,
            )
        except (ValueError, FileNotFoundError) as exc:
            return jsonify({"error": str(exc)}), 400
        except OSError as exc:
            return jsonify({"error": f"Failed to scan directory: {exc}"}), 500

        if set_active:
            monitor.reload_baseline(dir_id)
        return jsonify({"baseline": baseline}), 201

    @app.route("/api/baselines/<int:baseline_id>", methods=["GET"])
    def api_get_baseline(baseline_id: int) -> tuple[Response, int] | Response:
        bl = db.get_baseline(baseline_id)
        if not bl:
            return jsonify({"error": "Baseline not found."}), 404
        files = db.get_baseline_files(baseline_id)
        return jsonify({"baseline": bl, "files": files})

    @app.route("/api/baselines/<int:baseline_id>/activate", methods=["POST"])
    def api_activate_baseline(baseline_id: int) -> tuple[Response, int] | Response:
        bl = db.set_active_baseline(baseline_id)
        if not bl:
            return jsonify({"error": "Baseline not found."}), 404
        monitor.reload_baseline(bl["watched_dir_id"])
        return jsonify({"baseline": bl})

    @app.route("/api/baselines/<int:baseline_id>", methods=["DELETE"])
    def api_delete_baseline(baseline_id: int) -> tuple[Response, int] | Response:
        bl = db.get_baseline(baseline_id)
        if not bl:
            return jsonify({"error": "Baseline not found."}), 404
        db.delete_baseline(baseline_id)
        monitor.reload_baseline(bl["watched_dir_id"])
        return jsonify({"deleted": True, "id": baseline_id})

    @app.route("/api/baselines/<int:baseline_id>/verify", methods=["POST"])
    def api_verify_baseline(baseline_id: int) -> tuple[Response, int] | Response:
        body = request.get_json(silent=True) or {}
        record_events = bool(body.get("record_events", True))
        try:
            result = verify_against_baseline(
                db, baseline_id=baseline_id, record_events=record_events, broker=broker
            )
        except (ValueError, FileNotFoundError) as exc:
            return jsonify({"error": str(exc)}), 400
        except OSError as exc:
            return jsonify({"error": f"Verification failed: {exc}"}), 500
        return jsonify(result)

    @app.route("/api/baselines/compare", methods=["POST", "GET"])
    def api_compare_baselines() -> tuple[Response, int] | Response:
        if request.method == "POST":
            body = request.get_json(silent=True) or {}
            source_id = _safe_int(body.get("source_baseline_id"))
            target_raw = body.get("target_baseline_id")
        else:
            source_id = _safe_int(request.args.get("source_baseline_id"))
            target_raw = request.args.get("target_baseline_id")

        if not source_id:
            return jsonify({"error": "source_baseline_id is required."}), 400

        target_id = None if target_raw in (None, "", "live") else _safe_int(target_raw)
        try:
            result = compare_baselines(db, source_baseline_id=source_id, target_baseline_id=target_id)
        except (ValueError, FileNotFoundError) as exc:
            return jsonify({"error": str(exc)}), 400
        except OSError as exc:
            return jsonify({"error": f"Comparison failed: {exc}"}), 500
        return jsonify(result)

    # ── Events / Change History API ───────────────────────────────────────

    @app.route("/api/events", methods=["GET"])
    def api_list_events() -> Response:
        ack_raw = request.args.get("acknowledged")
        ack_val: bool | None = None
        if ack_raw == "true":
            ack_val = True
        elif ack_raw == "false":
            ack_val = False

        limit = min(max(_safe_int(request.args.get("limit"), 150) or 150, 1), 1000)
        offset = max(_safe_int(request.args.get("offset"), 0) or 0, 0)

        events, total = db.list_events(
            watched_dir_id=_safe_int(request.args.get("watched_dir_id")),
            baseline_id=_safe_int(request.args.get("baseline_id")),
            event_type=request.args.get("event_type") or None,
            severity=request.args.get("severity") or None,
            acknowledged=ack_val,
            source=request.args.get("source") or None,
            search=request.args.get("search") or None,
            since=request.args.get("since") or None,
            limit=limit,
            offset=offset,
        )
        return jsonify({"events": events, "total": total, "limit": limit, "offset": offset})

    @app.route("/api/events/<int:event_id>", methods=["GET"])
    def api_get_event(event_id: int) -> tuple[Response, int] | Response:
        ev = db.get_event(event_id)
        if not ev:
            return jsonify({"error": "Event not found."}), 404
        return jsonify({"event": ev})

    @app.route("/api/events/<int:event_id>/ack", methods=["POST"])
    def api_ack_event(event_id: int) -> tuple[Response, int] | Response:
        body = request.get_json(silent=True) or {}
        acknowledged = bool(body.get("acknowledged", True))
        note = body.get("note")
        ev = db.acknowledge_event(event_id, acknowledged=acknowledged, note=note)
        if not ev:
            return jsonify({"error": "Event not found."}), 404
        return jsonify({"event": ev})

    @app.route("/api/events/ack-all", methods=["POST"])
    def api_ack_all() -> Response:
        body = request.get_json(silent=True) or {}
        count = db.acknowledge_all_events(watched_dir_id=_safe_int(body.get("watched_dir_id")))
        return jsonify({"acknowledged_count": count})

    @app.route("/api/events", methods=["DELETE"])
    def api_clear_events() -> Response:
        ack_only = request.args.get("acknowledged_only") == "true"
        count = db.clear_events(acknowledged_only=ack_only)
        return jsonify({"deleted_count": count})

    # ── Real-Time SSE Alert Stream ────────────────────────────────────────

    @app.route("/api/alerts/stream", methods=["GET"])
    def api_alerts_stream() -> Response:
        sub = broker.subscribe()

        def _event_stream():
            try:
                yield f"event: connected\ndata: {json.dumps({'status': 'connected', 'time': utc_now_iso()})}\n\n"
                while True:
                    try:
                        event = sub.get(timeout=15.0)
                        yield f"event: alert\ndata: {json.dumps(event)}\n\n"
                    except queue.Empty:
                        # Keep-alive heartbeat so proxies/browsers keep SSE open
                        yield f": heartbeat {int(time.time())}\n\n"
            except GeneratorExit:
                pass
            finally:
                broker.unsubscribe(sub)

        return Response(
            stream_with_context(_event_stream()),
            mimetype="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
                "Connection": "keep-alive",
            },
        )

    # ── Investigation Reports API ─────────────────────────────────────────

    @app.route("/api/reports", methods=["GET"])
    def api_list_reports() -> Response:
        return jsonify({"reports": db.list_reports()})

    @app.route("/api/reports", methods=["POST"])
    def api_create_report() -> tuple[Response, int] | Response:
        body = request.get_json(silent=True) or {}
        title = str(body.get("title", "")).strip()
        analyst = str(body.get("analyst", "Local Analyst")).strip() or "Local Analyst"
        notes = str(body.get("notes", "")).strip()
        watched_dir_id = _safe_int(body.get("watched_dir_id"))
        baseline_id = _safe_int(body.get("baseline_id"))
        run_live_scan = bool(body.get("run_live_scan", True))

        try:
            report = generate_investigation_report(
                db,
                title=title,
                analyst=analyst,
                watched_dir_id=watched_dir_id,
                baseline_id=baseline_id,
                notes=notes,
                run_live_scan=run_live_scan,
            )
        except (ValueError, FileNotFoundError) as exc:
            return jsonify({"error": str(exc)}), 400
        except OSError as exc:
            return jsonify({"error": f"Report generation failed: {exc}"}), 500
        return jsonify({"report": report}), 201

    @app.route("/api/reports/<int:report_id>", methods=["GET"])
    def api_get_report(report_id: int) -> tuple[Response, int] | Response:
        report = db.get_report(report_id)
        if not report:
            return jsonify({"error": "Report not found."}), 404
        return jsonify({"report": report})

    @app.route("/api/reports/<int:report_id>", methods=["DELETE"])
    def api_delete_report(report_id: int) -> tuple[Response, int] | Response:
        if not db.delete_report(report_id):
            return jsonify({"error": "Report not found."}), 404
        return jsonify({"deleted": True, "id": report_id})

    @app.route("/api/reports/<int:report_id>/export/<string:fmt>", methods=["GET"])
    def api_export_report(report_id: int, fmt: str) -> tuple[Response, int] | Response:
        report = db.get_report(report_id)
        if not report:
            return jsonify({"error": "Report not found."}), 404

        base_name = _safe_filename(report["title"], f"fileguard_report_{report_id}")
        fmt_low = fmt.lower()
        inline = request.args.get("inline") == "1"

        if fmt_low == "html":
            content = render_report_html(report)
            disposition = "inline" if inline else f'attachment; filename="{base_name}.html"'
            return Response(
                content,
                mimetype="text/html; charset=utf-8",
                headers={"Content-Disposition": disposition},
            )
        if fmt_low == "json":
            content = render_report_json(report)
            return Response(
                content,
                mimetype="application/json; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{base_name}.json"'},
            )
        if fmt_low == "csv":
            content = render_report_csv(report)
            return Response(
                content,
                mimetype="text/csv; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{base_name}.csv"'},
            )

        return jsonify({"error": "Unsupported format. Use html, json, or csv."}), 400

    # ── Safe Demo Sandbox Simulator (strictly restricted to demo_vault/) ──

    @app.route("/api/demo/simulate", methods=["POST"])
    def api_demo_simulate() -> tuple[Response, int] | Response:
        body = request.get_json(silent=True) or {}
        action = str(body.get("action", "")).strip().lower()
        vault = DEMO_VAULT_DIR.resolve()
        if not vault.exists():
            seed_demo_vault(vault)

        # Strict containment check — never modifies anything outside demo_vault
        def _vault_path(rel: str) -> Path:
            candidate = (vault / rel).resolve()
            if not str(candidate).startswith(str(vault) + os.sep):
                raise ValueError("Path escapes demo vault")
            return candidate

        try:
            if action == "create":
                target = _vault_path("scripts/suspicious_drop.sh")
                target.write_text(
                    "#!/usr/bin/env bash\n# Simulated unexpected script drop\necho 'DEMO ONLY'\n",
                    encoding="utf-8",
                )
                os.chmod(target, 0o755)
                msg = "Created demo file: scripts/suspicious_drop.sh"
            elif action == "modify":
                target = _vault_path("config/app.conf")
                content = target.read_text(encoding="utf-8") if target.exists() else ""
                marker = f"\n# [DEMO CHANGE {utc_now_iso()[:19]}Z] tls_required = false\n"
                target.write_text(content + marker, encoding="utf-8")
                msg = "Modified demo file: config/app.conf"
            elif action == "delete":
                target = _vault_path("docs/security_guidelines.txt")
                if not target.exists():
                    target = _vault_path("scripts/suspicious_drop.sh")
                if not target.exists():
                    return jsonify({"error": "No removable demo file found. Run Reset Demo Vault first."}), 400
                rel_name = target.relative_to(vault).as_posix()
                target.unlink()
                msg = f"Deleted demo file: {rel_name}"
            elif action == "chmod":
                target = _vault_path(".env.example")
                if not target.exists():
                    return jsonify({"error": ".env.example not found in demo vault."}), 400
                cur_mode = target.stat().st_mode & 0o777
                new_mode = 0o777 if cur_mode != 0o777 else 0o644
                os.chmod(target, new_mode)
                msg = f"Changed permissions on .env.example to {oct(new_mode)[2:].zfill(4)}"
            elif action == "reset":
                # Clean and restore demo vault files cleanly
                suspicious = _vault_path("scripts/suspicious_drop.sh")
                if suspicious.exists():
                    suspicious.unlink()
                import shutil

                shutil.rmtree(vault, ignore_errors=True)
                seed_demo_vault(vault)
                msg = "Demo vault restored to original clean state."
            else:
                return jsonify({"error": "Invalid action. Use create, modify, delete, chmod, or reset."}), 400
        except OSError as exc:
            return jsonify({"error": f"Demo simulation failed: {exc}"}), 500

        return jsonify({"ok": True, "action": action, "message": msg})

    return app


if __name__ == "__main__":
    host = os.environ.get("FILEGUARD_HOST", "127.0.0.1")
    port = int(os.environ.get("FILEGUARD_PORT", "5050"))
    app = create_app(auto_start_monitor=os.environ.get("FILEGUARD_DISABLE_AUTOSTART") != "1")
    app.run(host=host, port=port, debug=False, threaded=True, use_reloader=False)
