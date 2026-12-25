"""Comprehensive automated test suite for FileGuard."""

from __future__ import annotations

import hashlib
import os
import sys
import time
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app import create_app
from fileguard.alerts import AlertBroker
from fileguard.baseline import compare_baselines, create_baseline, verify_against_baseline
from fileguard.config import classify_severity, is_ignored_path
from fileguard.db import Database
from fileguard.hasher import compute_sha256, snapshot_file, walk_directory
from fileguard.monitor import MonitorService
from fileguard.reports import (
    generate_investigation_report,
    render_report_csv,
    render_report_html,
    render_report_json,
)


def _wait_for(predicate, timeout: float = 4.0, interval: float = 0.05) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False


# ── Hashing, Ignore Rules & Severity ──────────────────────────────────────

def test_sha256_and_snapshot(tmp_path: Path):
    f = tmp_path / "sample.conf"
    data = b"secure_mode=true\n" * 5000  # larger than 64 KiB chunk test
    f.write_bytes(data)
    os.chmod(f, 0o640)

    expected = hashlib.sha256(data).hexdigest()
    assert compute_sha256(f) == expected

    snap = snapshot_file(tmp_path, f)
    assert snap is not None
    assert snap.sha256 == expected
    assert snap.size_bytes == len(data)
    assert snap.mode_octal == "0640"
    assert snap.rel_path == "sample.conf"
    assert snap.is_symlink is False


def test_symlink_snapshot_no_loop(tmp_path: Path):
    sub = tmp_path / "sub"
    sub.mkdir()
    target = sub / "hello.txt"
    target.write_text("hi", encoding="utf-8")
    link = tmp_path / "link_to_sub"
    link.symlink_to(tmp_path)  # intentional cyclic directory symlink

    snaps = list(walk_directory(tmp_path, ignore_patterns=[], recursive=True))
    rels = {s.rel_path for s in snaps}
    assert "sub/hello.txt" in rels


def test_ignore_patterns():
    patterns = ["*.pyc", "__pycache__/*", ".git/*", "*.swp"]
    assert is_ignored_path("app.pyc", patterns) is True
    assert is_ignored_path("__pycache__/foo.cpython-312.pyc", patterns) is True
    assert is_ignored_path(".git/HEAD", patterns) is True
    assert is_ignored_path("./.git/config", patterns) is True
    assert is_ignored_path(".env", patterns) is False
    assert is_ignored_path("config/app.conf", patterns) is False


def test_severity_classification():
    sev, _ = classify_severity("MODIFIED", "config/.env")
    assert sev == "CRITICAL"

    sev, _ = classify_severity("CREATED", "keys/server.pem")
    assert sev == "CRITICAL"

    sev, _ = classify_severity("MODIFIED", "scripts/deploy.sh")
    assert sev == "HIGH"

    sev, _ = classify_severity("PERMISSION_CHANGED", "docs/readme.txt", "0644", "0755")
    assert sev == "HIGH"

    sev, _ = classify_severity("PERMISSION_CHANGED", "docs/readme.txt", "0644", "0640")
    assert sev == "LOW"

    sev, _ = classify_severity("MODIFIED", "docs/notes.txt")
    assert sev == "MEDIUM"


# ── Baseline, Verification & Comparison ───────────────────────────────────

def test_baseline_verify_and_compare(tmp_path: Path):
    watch_dir = tmp_path / "vault"
    watch_dir.mkdir()
    (watch_dir / "keep.txt").write_text("unchanged", encoding="utf-8")
    (watch_dir / "edit.conf").write_text("port=8080", encoding="utf-8")
    (watch_dir / "remove.txt").write_text("bye", encoding="utf-8")
    mode_file = watch_dir / "mode.txt"
    mode_file.write_text("same-content", encoding="utf-8")
    os.chmod(mode_file, 0o644)

    db = Database(db_path=tmp_path / "test.db")
    wdir = db.add_watched_dir("Vault", str(watch_dir), recursive=True, ignore_patterns=[])

    bl1 = create_baseline(db, wdir["id"], name="B1")
    assert bl1["file_count"] == 4
    assert bl1["is_active"] is True

    # Clean verification
    clean = verify_against_baseline(db, bl1["id"], record_events=False)
    assert clean["is_clean"] is True
    assert clean["integrity_score"] == 100.0
    assert clean["unchanged"] == 4

    # Introduce all 4 types of drift
    (watch_dir / "new.sh").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    (watch_dir / "edit.conf").write_text("port=9999", encoding="utf-8")
    (watch_dir / "remove.txt").unlink()
    os.chmod(mode_file, 0o600)

    drift = verify_against_baseline(db, bl1["id"], record_events=True)
    assert drift["is_clean"] is False
    assert drift["unchanged"] == 1
    assert drift["created"] == 1
    assert drift["modified"] == 1
    assert drift["deleted"] == 1
    assert drift["permission_changed"] == 1
    assert drift["recorded_event_count"] == 4

    # Capture second baseline & compare B1 vs B2
    bl2 = create_baseline(db, wdir["id"], name="B2", set_active=True)
    cmp_bb = compare_baselines(db, bl1["id"], bl2["id"])
    assert cmp_bb["mode"] == "baseline_vs_baseline"
    assert cmp_bb["manifest_match"] is False
    assert cmp_bb["changed_total"] == 4

    # Compare B2 vs live (should be completely clean!)
    cmp_live = compare_baselines(db, bl2["id"], None)
    assert cmp_live["mode"] == "baseline_vs_live"
    assert cmp_live["is_clean"] is True
    assert cmp_live["manifest_match"] is True


# ── Real-time Watchdog Monitoring & Alerts ────────────────────────────────

def test_realtime_watchdog_detection(tmp_path: Path):
    watch_dir = tmp_path / "monitored"
    watch_dir.mkdir()
    existing = watch_dir / "app.conf"
    existing.write_text("debug=false\n", encoding="utf-8")
    os.chmod(existing, 0o644)

    db = Database(db_path=tmp_path / "rt.db")
    broker = AlertBroker(log_path=tmp_path / "alerts.log")
    sub = broker.subscribe()

    wdir = db.add_watched_dir("RT Dir", str(watch_dir), recursive=True, ignore_patterns=["*.swp"])
    create_baseline(db, wdir["id"], name="Initial")

    monitor = MonitorService(db, broker, debounce_seconds=0.12)
    monitor.start()
    try:
        # 1. Created
        created_file = watch_dir / "drop.py"
        created_file.write_text("print('hi')\n", encoding="utf-8")
        assert _wait_for(
            lambda: any(e["event_type"] == "CREATED" and e["rel_path"] == "drop.py" for e in db.list_events()[0])
        ), "Expected CREATED event for drop.py"

        # 2. Modified
        existing.write_text("debug=true\n", encoding="utf-8")
        assert _wait_for(
            lambda: any(e["event_type"] == "MODIFIED" and e["rel_path"] == "app.conf" for e in db.list_events()[0])
        ), "Expected MODIFIED event for app.conf"

        # 3. False-positive suppression (touch without changing content or mode)
        count_before_touch = db.list_events()[1]
        os.utime(existing, None)
        time.sleep(0.35)
        assert db.list_events()[1] == count_before_touch, "Spurious touch should not emit alert"

        # 4. Permission changed
        os.chmod(existing, 0o777)
        assert _wait_for(
            lambda: any(
                e["event_type"] == "PERMISSION_CHANGED" and e["rel_path"] == "app.conf"
                for e in db.list_events()[0]
            )
        ), "Expected PERMISSION_CHANGED event for app.conf"

        # 5. Renamed / moved
        moved_file = watch_dir / "drop_renamed.py"
        created_file.rename(moved_file)
        assert _wait_for(
            lambda: any(
                e["event_type"] == "MOVED"
                and e["old_path"] == "drop.py"
                and e["rel_path"] == "drop_renamed.py"
                for e in db.list_events()[0]
            )
        ), "Expected MOVED event for drop.py -> drop_renamed.py"

        # 6. Deleted
        moved_file.unlink()
        assert _wait_for(
            lambda: any(
                e["event_type"] == "DELETED" and e["rel_path"] == "drop_renamed.py"
                for e in db.list_events()[0]
            )
        ), "Expected DELETED event for drop_renamed.py"

        # Verify SSE subscriber received published alerts
        assert not sub.empty()
        assert (tmp_path / "alerts.log").exists()
    finally:
        broker.unsubscribe(sub)
        monitor.stop()


# ── Reports & XSS Safety ──────────────────────────────────────────────────

def test_reports_generation_and_exports(tmp_path: Path):
    watch_dir = tmp_path / "rep_vault"
    watch_dir.mkdir()
    (watch_dir / "safe.txt").write_text("alpha", encoding="utf-8")

    db = Database(db_path=tmp_path / "rep.db")
    wdir = db.add_watched_dir("Rep Vault", str(watch_dir))
    bl = create_baseline(db, wdir["id"], name="Baseline <script>alert(1)</script>")

    (watch_dir / "safe.txt").write_text("beta", encoding="utf-8")
    verify_against_baseline(db, bl["id"], record_events=True)

    rep = generate_investigation_report(
        db,
        title="Incident <b>#42</b>",
        analyst="Alice",
        watched_dir_id=wdir["id"],
        baseline_id=bl["id"],
        notes="Checked <img src=x onerror=alert(1)>",
        run_live_scan=True,
    )

    html_out = render_report_html(rep)
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
    assert "&lt;img src=x onerror=alert(1)&gt;" in html_out
    assert "safe.txt" in html_out

    csv_out = render_report_csv(rep)
    assert "LIVE_SCAN_FINDING" in csv_out
    assert "EVENT_HISTORY" in csv_out
    assert "safe.txt" in csv_out

    json_out = render_report_json(rep)
    assert '"analyst": "Alice"' in json_out


# ── Flask API End-to-End ──────────────────────────────────────────────────

def test_flask_api_end_to_end(tmp_path: Path):
    app = create_app(
        db_path=tmp_path / "api.db",
        auto_start_monitor=False,
        seed_demo=False,
        debounce_seconds=0.1,
    )
    client = app.test_client()

    # Home renders cleanly
    home = client.get("/")
    assert home.status_code == 200
    assert b"FileGuard" in home.data

    # Refuse monitoring internal DB directory
    bad = client.post("/api/directories", json={"name": "Internal", "path": str(tmp_path)})
    assert bad.status_code == 400

    # Add real target dir
    target = tmp_path / "target"
    target.mkdir()
    (target / "config.yaml").write_text("env: prod\n", encoding="utf-8")

    res = client.post(
        "/api/directories",
        json={"name": "API Target", "path": str(target), "create_initial_baseline": True},
    )
    assert res.status_code == 201
    dir_id = res.get_json()["directory"]["id"]
    bl_id = res.get_json()["baseline"]["id"]

    # Duplicate path rejected with 409
    dup = client.post("/api/directories", json={"name": "Dup", "path": str(target)})
    assert dup.status_code == 409

    # Manifest endpoint
    man = client.get(f"/api/baselines/{bl_id}")
    assert man.status_code == 200
    assert len(man.get_json()["files"]) == 1

    # Tamper & verify
    (target / "config.yaml").write_text("env: hacked\n", encoding="utf-8")
    ver = client.post(f"/api/baselines/{bl_id}/verify", json={"record_events": True})
    assert ver.status_code == 200
    assert ver.get_json()["modified"] == 1

    # Events list & ack
    ev_list = client.get("/api/events?severity=HIGH").get_json()
    assert ev_list["total"] == 1
    ev_id = ev_list["events"][0]["id"]

    ack = client.post(f"/api/events/{ev_id}/ack", json={"acknowledged": True, "note": "Verified deploy"})
    assert ack.status_code == 200
    assert ack.get_json()["event"]["acknowledged"] is True
    assert ack.get_json()["event"]["ack_note"] == "Verified deploy"

    # Compare endpoint (baseline vs live)
    cmp_res = client.post("/api/baselines/compare", json={"source_baseline_id": bl_id})
    assert cmp_res.status_code == 200
    assert cmp_res.get_json()["modified"] == 1

    # Generate & export report
    rep_res = client.post(
        "/api/reports",
        json={"title": "API Test Report", "analyst": "QA", "watched_dir_id": dir_id, "baseline_id": bl_id},
    )
    assert rep_res.status_code == 201
    rep_id = rep_res.get_json()["report"]["id"]

    assert client.get(f"/api/reports/{rep_id}/export/html").status_code == 200
    assert client.get(f"/api/reports/{rep_id}/export/json").status_code == 200
    assert client.get(f"/api/reports/{rep_id}/export/csv").status_code == 200
    assert client.get(f"/api/reports/{rep_id}/export/xml").status_code == 400
    assert client.delete(f"/api/reports/{rep_id}").status_code == 200

    # Delete target
    assert client.delete(f"/api/directories/{dir_id}").status_code == 200
