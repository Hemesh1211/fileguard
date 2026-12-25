"""Baseline creation, SHA-256 verification, and baseline-to-baseline / live comparison."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from .alerts import AlertBroker
from .config import DATA_DIR, SEVERITY_ORDER, classify_severity
from .db import Database
from .hasher import FileSnapshot, utc_now_iso, walk_directory


def compute_manifest_sha256(snapshots: list[FileSnapshot]) -> str:
    """Compute a deterministic SHA-256 digest over an entire sorted baseline manifest."""
    h = hashlib.sha256()
    for s in sorted(snapshots, key=lambda x: x.rel_path):
        line = f"{s.rel_path}|{s.sha256}|{s.size_bytes}|{s.mode_octal}|{s.uid}|{s.gid}\n"
        h.update(line.encode("utf-8"))
    return h.hexdigest()


def _excluded_runtime_dirs(db: Database) -> set[str]:
    dirs = {str(DATA_DIR.resolve())}
    if db.db_path.parent.name == "data":
        dirs.add(str(db.db_path.parent.resolve()))
    return dirs


def _filter_db_artifacts(db: Database, snapshots: list[FileSnapshot]) -> list[FileSnapshot]:
    db_real = str(db.db_path.resolve())
    db_files = {db_real, f"{db_real}-wal", f"{db_real}-shm", f"{db_real}-journal"}
    return [s for s in snapshots if str(Path(s.abs_path).resolve()) not in db_files]


def create_baseline(
    db: Database,
    watched_dir_id: int,
    name: str | None = None,
    description: str = "",
    set_active: bool = True,
) -> dict[str, Any]:
    """Scan a watched directory and store a cryptographic SHA-256 baseline."""
    wdir = db.get_watched_dir(watched_dir_id)
    if not wdir:
        raise ValueError(f"Watched directory ID {watched_dir_id} not found")

    snapshots = _filter_db_artifacts(
        db,
        list(
            walk_directory(
                wdir["path"],
                ignore_patterns=wdir["ignore_patterns"],
                recursive=wdir["recursive"],
                excluded_abs_dirs=_excluded_runtime_dirs(db),
            )
        ),
    )
    manifest_hash = compute_manifest_sha256(snapshots)
    default_name = name.strip() if name and name.strip() else f"{wdir['name']} Baseline ({utc_now_iso()[:19].replace('T', ' ')} UTC)"
    baseline = db.create_baseline_record(
        watched_dir_id=watched_dir_id,
        name=default_name,
        description=description,
        snapshots=snapshots,
        manifest_sha256=manifest_hash,
        set_active=set_active,
    )
    return baseline


def _diff_manifests(
    old_map: dict[str, dict[str, Any]],
    new_map: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Compute detailed integrity diff between two file snapshot mappings."""
    all_paths = sorted(set(old_map.keys()) | set(new_map.keys()))
    changes: list[dict[str, Any]] = []
    unchanged_count = 0
    counts = {
        "CREATED": 0,
        "MODIFIED": 0,
        "DELETED": 0,
        "PERMISSION_CHANGED": 0,
    }

    for rel_path in all_paths:
        old = old_map.get(rel_path)
        new = new_map.get(rel_path)

        if old is None and new is not None:
            sev, reason = classify_severity("CREATED", rel_path, None, new["mode_octal"])
            counts["CREATED"] += 1
            changes.append(
                {
                    "rel_path": rel_path,
                    "abs_path": new["abs_path"],
                    "status": "CREATED",
                    "severity": sev,
                    "reason": reason,
                    "old_hash": None,
                    "new_hash": new["sha256"],
                    "old_size": None,
                    "new_size": new["size_bytes"],
                    "old_mode": None,
                    "new_mode": new["mode_octal"],
                    "old_mtime": None,
                    "new_mtime": new["mtime_iso"],
                    "size_delta": new["size_bytes"],
                }
            )
        elif old is not None and new is None:
            sev, reason = classify_severity("DELETED", rel_path, old["mode_octal"], None)
            counts["DELETED"] += 1
            changes.append(
                {
                    "rel_path": rel_path,
                    "abs_path": old["abs_path"],
                    "status": "DELETED",
                    "severity": sev,
                    "reason": reason,
                    "old_hash": old["sha256"],
                    "new_hash": None,
                    "old_size": old["size_bytes"],
                    "new_size": None,
                    "old_mode": old["mode_octal"],
                    "new_mode": None,
                    "old_mtime": old["mtime_iso"],
                    "new_mtime": None,
                    "size_delta": -old["size_bytes"],
                }
            )
        elif old is not None and new is not None:
            hash_changed = old["sha256"] != new["sha256"]
            mode_changed = old["mode_octal"] != new["mode_octal"]
            owner_changed = (old["uid"] != new["uid"]) or (old["gid"] != new["gid"])

            if hash_changed:
                sev, reason = classify_severity(
                    "MODIFIED", rel_path, old["mode_octal"], new["mode_octal"]
                )
                counts["MODIFIED"] += 1
                changes.append(
                    {
                        "rel_path": rel_path,
                        "abs_path": new["abs_path"],
                        "status": "MODIFIED",
                        "severity": sev,
                        "reason": reason,
                        "old_hash": old["sha256"],
                        "new_hash": new["sha256"],
                        "old_size": old["size_bytes"],
                        "new_size": new["size_bytes"],
                        "old_mode": old["mode_octal"],
                        "new_mode": new["mode_octal"],
                        "old_mtime": old["mtime_iso"],
                        "new_mtime": new["mtime_iso"],
                        "size_delta": new["size_bytes"] - old["size_bytes"],
                    }
                )
            elif mode_changed or owner_changed:
                sev, reason = classify_severity(
                    "PERMISSION_CHANGED", rel_path, old["mode_octal"], new["mode_octal"]
                )
                if owner_changed and not mode_changed:
                    reason = f"Ownership changed ({old['uid']}:{old['gid']} -> {new['uid']}:{new['gid']})"
                counts["PERMISSION_CHANGED"] += 1
                changes.append(
                    {
                        "rel_path": rel_path,
                        "abs_path": new["abs_path"],
                        "status": "PERMISSION_CHANGED",
                        "severity": sev,
                        "reason": reason,
                        "old_hash": old["sha256"],
                        "new_hash": new["sha256"],
                        "old_size": old["size_bytes"],
                        "new_size": new["size_bytes"],
                        "old_mode": old["mode_octal"],
                        "new_mode": new["mode_octal"],
                        "old_mtime": old["mtime_iso"],
                        "new_mtime": new["mtime_iso"],
                        "size_delta": 0,
                    }
                )
            else:
                unchanged_count += 1

    # Sort highest severity first, then path
    changes.sort(key=lambda c: (-SEVERITY_ORDER.get(c["severity"], 0), c["rel_path"]))

    baseline_total = len(old_map)
    intact_ratio = 100.0
    if baseline_total > 0:
        compromised_from_baseline = counts["MODIFIED"] + counts["DELETED"] + counts["PERMISSION_CHANGED"]
        intact_ratio = round(max(0.0, (baseline_total - compromised_from_baseline) / baseline_total) * 100.0, 2)
    elif counts["CREATED"] > 0:
        intact_ratio = 0.0

    return {
        "total_old": len(old_map),
        "total_new": len(new_map),
        "unchanged": unchanged_count,
        "changed_total": len(changes),
        "created": counts["CREATED"],
        "modified": counts["MODIFIED"],
        "deleted": counts["DELETED"],
        "permission_changed": counts["PERMISSION_CHANGED"],
        "integrity_score": intact_ratio,
        "is_clean": len(changes) == 0,
        "changes": changes,
    }


def verify_against_baseline(
    db: Database,
    baseline_id: int,
    record_events: bool = True,
    broker: AlertBroker | None = None,
) -> dict[str, Any]:
    """Perform a full SHA-256 integrity scan of the live directory against a baseline."""
    baseline = db.get_baseline(baseline_id)
    if not baseline:
        raise ValueError(f"Baseline ID {baseline_id} not found")

    wdir = db.get_watched_dir(baseline["watched_dir_id"])
    if not wdir:
        raise ValueError("Associated watched directory not found")

    old_map = db.get_baseline_files_map(baseline_id)
    live_snaps = _filter_db_artifacts(
        db,
        list(
            walk_directory(
                wdir["path"],
                ignore_patterns=wdir["ignore_patterns"],
                recursive=wdir["recursive"],
                excluded_abs_dirs=_excluded_runtime_dirs(db),
            )
        ),
    )
    new_map = {s.rel_path: s.to_dict() for s in live_snaps}
    live_manifest_sha256 = compute_manifest_sha256(live_snaps)

    diff = _diff_manifests(old_map, new_map)
    recorded_events: list[dict[str, Any]] = []

    if record_events and diff["changes"]:
        now = utc_now_iso()
        for item in diff["changes"]:
            ev = db.record_event(
                watched_dir_id=wdir["id"],
                baseline_id=baseline_id,
                event_type=item["status"],
                severity=item["severity"],
                reason=item["reason"],
                rel_path=item["rel_path"],
                abs_path=item["abs_path"],
                old_hash=item["old_hash"],
                new_hash=item["new_hash"],
                old_size=item["old_size"],
                new_size=item["new_size"],
                old_mode=item["old_mode"],
                new_mode=item["new_mode"],
                source="scan",
                detected_at=now,
            )
            recorded_events.append(ev)
            if broker:
                broker.publish(ev)

    return {
        "scanned_at": utc_now_iso(),
        "watched_dir": wdir,
        "baseline": baseline,
        "live_manifest_sha256": live_manifest_sha256,
        "recorded_event_count": len(recorded_events),
        **diff,
    }


def compare_baselines(
    db: Database,
    source_baseline_id: int,
    target_baseline_id: int | None = None,
) -> dict[str, Any]:
    """Compare a baseline against another baseline, or against live filesystem if target is None."""
    source_bl = db.get_baseline(source_baseline_id)
    if not source_bl:
        raise ValueError(f"Source baseline ID {source_baseline_id} not found")

    source_map = db.get_baseline_files_map(source_baseline_id)

    if target_baseline_id is not None:
        target_bl = db.get_baseline(target_baseline_id)
        if not target_bl:
            raise ValueError(f"Target baseline ID {target_baseline_id} not found")
        target_map = db.get_baseline_files_map(target_baseline_id)
        diff = _diff_manifests(source_map, target_map)
        return {
            "mode": "baseline_vs_baseline",
            "compared_at": utc_now_iso(),
            "source_baseline": source_bl,
            "target_baseline": target_bl,
            "manifest_match": source_bl["manifest_sha256"] == target_bl["manifest_sha256"],
            **diff,
        }

    # Compare against live filesystem
    wdir = db.get_watched_dir(source_bl["watched_dir_id"])
    if not wdir:
        raise ValueError("Associated watched directory not found")
    live_snaps = _filter_db_artifacts(
        db,
        list(
            walk_directory(
                wdir["path"],
                ignore_patterns=wdir["ignore_patterns"],
                recursive=wdir["recursive"],
                excluded_abs_dirs=_excluded_runtime_dirs(db),
            )
        ),
    )
    target_map = {s.rel_path: s.to_dict() for s in live_snaps}
    live_manifest = compute_manifest_sha256(live_snaps)
    diff = _diff_manifests(source_map, target_map)
    return {
        "mode": "baseline_vs_live",
        "compared_at": utc_now_iso(),
        "source_baseline": source_bl,
        "target_baseline": None,
        "target_live_manifest_sha256": live_manifest,
        "manifest_match": source_bl["manifest_sha256"] == live_manifest,
        **diff,
    }
