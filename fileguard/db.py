"""Thread-safe SQLite repository layer for FileGuard."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .config import DB_PATH, DEFAULT_IGNORE_PATTERNS, ensure_data_dir, parse_ignore_patterns
from .hasher import FileSnapshot, utc_now_iso

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS watched_dirs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    path TEXT NOT NULL UNIQUE,
    recursive INTEGER NOT NULL DEFAULT 1,
    ignore_patterns TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS baselines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    watched_dir_id INTEGER NOT NULL,
    file_count INTEGER NOT NULL DEFAULT 0,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    manifest_sha256 TEXT NOT NULL DEFAULT '',
    is_active INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (watched_dir_id) REFERENCES watched_dirs(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS baseline_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    baseline_id INTEGER NOT NULL,
    rel_path TEXT NOT NULL,
    abs_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    mode_octal TEXT NOT NULL,
    uid INTEGER NOT NULL,
    gid INTEGER NOT NULL,
    inode INTEGER NOT NULL,
    mtime_iso TEXT NOT NULL,
    is_symlink INTEGER NOT NULL DEFAULT 0,
    symlink_target TEXT,
    UNIQUE (baseline_id, rel_path),
    FOREIGN KEY (baseline_id) REFERENCES baselines(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    watched_dir_id INTEGER,
    baseline_id INTEGER,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    rel_path TEXT NOT NULL,
    abs_path TEXT NOT NULL,
    old_path TEXT,
    old_hash TEXT,
    new_hash TEXT,
    old_size INTEGER,
    new_size INTEGER,
    old_mode TEXT,
    new_mode TEXT,
    source TEXT NOT NULL DEFAULT 'realtime',
    detected_at TEXT NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0,
    ack_note TEXT NOT NULL DEFAULT '',
    acknowledged_at TEXT,
    FOREIGN KEY (watched_dir_id) REFERENCES watched_dirs(id) ON DELETE SET NULL,
    FOREIGN KEY (baseline_id) REFERENCES baselines(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    analyst TEXT NOT NULL DEFAULT 'Local Analyst',
    report_type TEXT NOT NULL DEFAULT 'investigation',
    watched_dir_id INTEGER,
    baseline_id INTEGER,
    summary_json TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (watched_dir_id) REFERENCES watched_dirs(id) ON DELETE SET NULL,
    FOREIGN KEY (baseline_id) REFERENCES baselines(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_baseline_files_bid ON baseline_files(baseline_id);
CREATE INDEX IF NOT EXISTS idx_baseline_files_path ON baseline_files(baseline_id, rel_path);
CREATE INDEX IF NOT EXISTS idx_events_detected_at ON events(detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_dir ON events(watched_dir_id);
CREATE INDEX IF NOT EXISTS idx_events_sev ON events(severity);
CREATE INDEX IF NOT EXISTS idx_events_ack ON events(acknowledged);
CREATE INDEX IF NOT EXISTS idx_baselines_dir ON baselines(watched_dir_id);
"""


def _row_to_dir(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "name": row["name"],
        "path": row["path"],
        "recursive": bool(row["recursive"]),
        "ignore_patterns": json.loads(row["ignore_patterns"] or "[]"),
        "enabled": bool(row["enabled"]),
        "created_at": row["created_at"],
    }


def _row_to_baseline(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    d["is_active"] = bool(d.get("is_active"))
    return d


def _row_to_event(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    d["acknowledged"] = bool(d.get("acknowledged"))
    return d


def _row_to_report(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    d["summary"] = json.loads(d.pop("summary_json") or "{}")
    return d


class Database:
    """SQLite database manager with WAL journaling and serialized writes."""

    def __init__(self, db_path: Path = DB_PATH) -> None:
        self.db_path = Path(db_path).resolve()
        self._write_lock = threading.Lock()
        ensure_data_dir()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    @contextmanager
    def _read_conn(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def _write_conn(self) -> Iterator[sqlite3.Connection]:
        with self._write_lock:
            conn = self._connect()
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def _init_schema(self) -> None:
        with self._write_conn() as conn:
            conn.executescript(SCHEMA_SQL)

    # ── Settings ──────────────────────────────────────────────────────────

    def get_setting(self, key: str, default: str = "") -> str:
        with self._read_conn() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
            return row["value"] if row else default

    def set_setting(self, key: str, value: str) -> None:
        with self._write_conn() as conn:
            conn.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, str(value)),
            )

    # ── Watched Directories ───────────────────────────────────────────────

    def add_watched_dir(
        self,
        name: str,
        path: str,
        recursive: bool = True,
        ignore_patterns: list[str] | str | None = None,
        enabled: bool = True,
    ) -> dict[str, Any]:
        resolved = str(Path(path).resolve())
        patterns = parse_ignore_patterns(
            DEFAULT_IGNORE_PATTERNS if ignore_patterns is None else ignore_patterns
        )
        now = utc_now_iso()
        with self._write_conn() as conn:
            cur = conn.execute(
                "INSERT INTO watched_dirs (name, path, recursive, ignore_patterns, enabled, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (name.strip(), resolved, int(recursive), json.dumps(patterns), int(enabled), now),
            )
            row = conn.execute("SELECT * FROM watched_dirs WHERE id = ?", (cur.lastrowid,)).fetchone()
            return _row_to_dir(row)

    def update_watched_dir(
        self,
        dir_id: int,
        name: str | None = None,
        recursive: bool | None = None,
        ignore_patterns: list[str] | str | None = None,
        enabled: bool | None = None,
    ) -> dict[str, Any] | None:
        with self._write_conn() as conn:
            row = conn.execute("SELECT * FROM watched_dirs WHERE id = ?", (dir_id,)).fetchone()
            if not row:
                return None
            new_name = name.strip() if name is not None else row["name"]
            new_rec = int(recursive) if recursive is not None else row["recursive"]
            new_pat = (
                json.dumps(parse_ignore_patterns(ignore_patterns))
                if ignore_patterns is not None
                else row["ignore_patterns"]
            )
            new_en = int(enabled) if enabled is not None else row["enabled"]
            conn.execute(
                "UPDATE watched_dirs SET name = ?, recursive = ?, ignore_patterns = ?, enabled = ? "
                "WHERE id = ?",
                (new_name, new_rec, new_pat, new_en, dir_id),
            )
            updated = conn.execute("SELECT * FROM watched_dirs WHERE id = ?", (dir_id,)).fetchone()
            return _row_to_dir(updated)

    def list_watched_dirs(self) -> list[dict[str, Any]]:
        with self._read_conn() as conn:
            rows = conn.execute("SELECT * FROM watched_dirs ORDER BY id ASC").fetchall()
            result = []
            for row in rows:
                d = _row_to_dir(row)
                active_bl = conn.execute(
                    "SELECT id, name, file_count, total_bytes, created_at, manifest_sha256 "
                    "FROM baselines WHERE watched_dir_id = ? AND is_active = 1 "
                    "ORDER BY id DESC LIMIT 1",
                    (d["id"],),
                ).fetchone()
                bl_count = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM baselines WHERE watched_dir_id = ?",
                    (d["id"],),
                ).fetchone()["cnt"]
                unack = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM events WHERE watched_dir_id = ? AND acknowledged = 0",
                    (d["id"],),
                ).fetchone()["cnt"]
                d["active_baseline"] = dict(active_bl) if active_bl else None
                d["baseline_count"] = bl_count
                d["unacknowledged_events"] = unack
                result.append(d)
            return result

    def get_watched_dir(self, dir_id: int) -> dict[str, Any] | None:
        with self._read_conn() as conn:
            row = conn.execute("SELECT * FROM watched_dirs WHERE id = ?", (dir_id,)).fetchone()
            return _row_to_dir(row) if row else None

    def get_watched_dir_by_path(self, path: str) -> dict[str, Any] | None:
        resolved = str(Path(path).resolve())
        with self._read_conn() as conn:
            row = conn.execute("SELECT * FROM watched_dirs WHERE path = ?", (resolved,)).fetchone()
            return _row_to_dir(row) if row else None

    def delete_watched_dir(self, dir_id: int) -> bool:
        with self._write_conn() as conn:
            cur = conn.execute("DELETE FROM watched_dirs WHERE id = ?", (dir_id,))
            return cur.rowcount > 0

    # ── Baselines ─────────────────────────────────────────────────────────

    def create_baseline_record(
        self,
        watched_dir_id: int,
        name: str,
        description: str,
        snapshots: list[FileSnapshot],
        manifest_sha256: str,
        set_active: bool = True,
    ) -> dict[str, Any]:
        total_bytes = sum(s.size_bytes for s in snapshots)
        now = utc_now_iso()
        with self._write_conn() as conn:
            if set_active:
                conn.execute(
                    "UPDATE baselines SET is_active = 0 WHERE watched_dir_id = ?",
                    (watched_dir_id,),
                )
            cur = conn.execute(
                "INSERT INTO baselines "
                "(name, description, watched_dir_id, file_count, total_bytes, manifest_sha256, is_active, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    name.strip(),
                    description.strip(),
                    watched_dir_id,
                    len(snapshots),
                    total_bytes,
                    manifest_sha256,
                    int(set_active),
                    now,
                ),
            )
            baseline_id = cur.lastrowid
            conn.executemany(
                "INSERT INTO baseline_files "
                "(baseline_id, rel_path, abs_path, sha256, size_bytes, mode_octal, uid, gid, inode, mtime_iso, is_symlink, symlink_target) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        baseline_id,
                        s.rel_path,
                        s.abs_path,
                        s.sha256,
                        s.size_bytes,
                        s.mode_octal,
                        s.uid,
                        s.gid,
                        s.inode,
                        s.mtime_iso,
                        int(s.is_symlink),
                        s.symlink_target,
                    )
                    for s in snapshots
                ],
            )
            row = conn.execute(
                "SELECT b.*, w.name AS watched_dir_name, w.path AS watched_dir_path "
                "FROM baselines b JOIN watched_dirs w ON b.watched_dir_id = w.id "
                "WHERE b.id = ?",
                (baseline_id,),
            ).fetchone()
            return _row_to_baseline(row)

    def list_baselines(self, watched_dir_id: int | None = None) -> list[dict[str, Any]]:
        with self._read_conn() as conn:
            if watched_dir_id is not None:
                rows = conn.execute(
                    "SELECT b.*, w.name AS watched_dir_name, w.path AS watched_dir_path "
                    "FROM baselines b JOIN watched_dirs w ON b.watched_dir_id = w.id "
                    "WHERE b.watched_dir_id = ? ORDER BY b.id DESC",
                    (watched_dir_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT b.*, w.name AS watched_dir_name, w.path AS watched_dir_path "
                    "FROM baselines b JOIN watched_dirs w ON b.watched_dir_id = w.id "
                    "ORDER BY b.id DESC"
                ).fetchall()
            return [_row_to_baseline(r) for r in rows]

    def get_baseline(self, baseline_id: int) -> dict[str, Any] | None:
        with self._read_conn() as conn:
            row = conn.execute(
                "SELECT b.*, w.name AS watched_dir_name, w.path AS watched_dir_path "
                "FROM baselines b JOIN watched_dirs w ON b.watched_dir_id = w.id "
                "WHERE b.id = ?",
                (baseline_id,),
            ).fetchone()
            return _row_to_baseline(row) if row else None

    def get_active_baseline(self, watched_dir_id: int) -> dict[str, Any] | None:
        with self._read_conn() as conn:
            row = conn.execute(
                "SELECT b.*, w.name AS watched_dir_name, w.path AS watched_dir_path "
                "FROM baselines b JOIN watched_dirs w ON b.watched_dir_id = w.id "
                "WHERE b.watched_dir_id = ? AND b.is_active = 1 "
                "ORDER BY b.id DESC LIMIT 1",
                (watched_dir_id,),
            ).fetchone()
            return _row_to_baseline(row) if row else None

    def set_active_baseline(self, baseline_id: int) -> dict[str, Any] | None:
        with self._write_conn() as conn:
            row = conn.execute(
                "SELECT watched_dir_id FROM baselines WHERE id = ?", (baseline_id,)
            ).fetchone()
            if not row:
                return None
            conn.execute(
                "UPDATE baselines SET is_active = 0 WHERE watched_dir_id = ?",
                (row["watched_dir_id"],),
            )
            conn.execute("UPDATE baselines SET is_active = 1 WHERE id = ?", (baseline_id,))
            updated = conn.execute(
                "SELECT b.*, w.name AS watched_dir_name, w.path AS watched_dir_path "
                "FROM baselines b JOIN watched_dirs w ON b.watched_dir_id = w.id "
                "WHERE b.id = ?",
                (baseline_id,),
            ).fetchone()
            return _row_to_baseline(updated)

    def delete_baseline(self, baseline_id: int) -> bool:
        with self._write_conn() as conn:
            row = conn.execute(
                "SELECT watched_dir_id, is_active FROM baselines WHERE id = ?", (baseline_id,)
            ).fetchone()
            if not row:
                return False
            cur = conn.execute("DELETE FROM baselines WHERE id = ?", (baseline_id,))
            if row["is_active"]:
                # Promote the most recent remaining baseline if one exists
                newest = conn.execute(
                    "SELECT id FROM baselines WHERE watched_dir_id = ? ORDER BY id DESC LIMIT 1",
                    (row["watched_dir_id"],),
                ).fetchone()
                if newest:
                    conn.execute("UPDATE baselines SET is_active = 1 WHERE id = ?", (newest["id"],))
            return cur.rowcount > 0

    def get_baseline_files(self, baseline_id: int) -> list[dict[str, Any]]:
        with self._read_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM baseline_files WHERE baseline_id = ? ORDER BY rel_path ASC",
                (baseline_id,),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["is_symlink"] = bool(d["is_symlink"])
                out.append(d)
            return out

    def get_baseline_files_map(self, baseline_id: int) -> dict[str, dict[str, Any]]:
        return {f["rel_path"]: f for f in self.get_baseline_files(baseline_id)}

    # ── Events / Change History ───────────────────────────────────────────

    def record_event(
        self,
        *,
        watched_dir_id: int | None,
        baseline_id: int | None,
        event_type: str,
        severity: str,
        reason: str,
        rel_path: str,
        abs_path: str,
        old_path: str | None = None,
        old_hash: str | None = None,
        new_hash: str | None = None,
        old_size: int | None = None,
        new_size: int | None = None,
        old_mode: str | None = None,
        new_mode: str | None = None,
        source: str = "realtime",
        detected_at: str | None = None,
    ) -> dict[str, Any]:
        ts = detected_at or utc_now_iso()
        with self._write_conn() as conn:
            cur = conn.execute(
                "INSERT INTO events "
                "(watched_dir_id, baseline_id, event_type, severity, reason, rel_path, abs_path, "
                "old_path, old_hash, new_hash, old_size, new_size, old_mode, new_mode, source, detected_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    watched_dir_id,
                    baseline_id,
                    event_type,
                    severity,
                    reason,
                    rel_path,
                    abs_path,
                    old_path,
                    old_hash,
                    new_hash,
                    old_size,
                    new_size,
                    old_mode,
                    new_mode,
                    source,
                    ts,
                ),
            )
            row = conn.execute(
                "SELECT e.*, w.name AS watched_dir_name "
                "FROM events e LEFT JOIN watched_dirs w ON e.watched_dir_id = w.id "
                "WHERE e.id = ?",
                (cur.lastrowid,),
            ).fetchone()
            return _row_to_event(row)

    def list_events(
        self,
        *,
        watched_dir_id: int | None = None,
        baseline_id: int | None = None,
        event_type: str | None = None,
        severity: str | None = None,
        acknowledged: bool | None = None,
        source: str | None = None,
        search: str | None = None,
        since: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        clauses: list[str] = []
        params: list[Any] = []

        if watched_dir_id is not None:
            clauses.append("e.watched_dir_id = ?")
            params.append(watched_dir_id)
        if baseline_id is not None:
            clauses.append("e.baseline_id = ?")
            params.append(baseline_id)
        if event_type:
            clauses.append("e.event_type = ?")
            params.append(event_type.upper())
        if severity:
            clauses.append("e.severity = ?")
            params.append(severity.upper())
        if acknowledged is not None:
            clauses.append("e.acknowledged = ?")
            params.append(int(acknowledged))
        if source:
            clauses.append("e.source = ?")
            params.append(source)
        if since:
            clauses.append("e.detected_at >= ?")
            params.append(since)
        if search:
            like = f"%{search.strip()}%"
            clauses.append(
                "(e.rel_path LIKE ? OR e.reason LIKE ? OR COALESCE(e.old_hash, '') LIKE ? "
                "OR COALESCE(e.new_hash, '') LIKE ? OR COALESCE(e.ack_note, '') LIKE ?)"
            )
            params.extend([like, like, like, like, like])

        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""

        with self._read_conn() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM events e {where}", params
            ).fetchone()["cnt"]
            rows = conn.execute(
                f"SELECT e.*, w.name AS watched_dir_name "
                f"FROM events e LEFT JOIN watched_dirs w ON e.watched_dir_id = w.id "
                f"{where} ORDER BY e.id DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
            return [_row_to_event(r) for r in rows], total

    def get_event(self, event_id: int) -> dict[str, Any] | None:
        with self._read_conn() as conn:
            row = conn.execute(
                "SELECT e.*, w.name AS watched_dir_name "
                "FROM events e LEFT JOIN watched_dirs w ON e.watched_dir_id = w.id "
                "WHERE e.id = ?",
                (event_id,),
            ).fetchone()
            return _row_to_event(row) if row else None

    def acknowledge_event(
        self, event_id: int, acknowledged: bool = True, note: str | None = None
    ) -> dict[str, Any] | None:
        with self._write_conn() as conn:
            row = conn.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
            if not row:
                return None
            new_note = note if note is not None else row["ack_note"]
            ack_at = utc_now_iso() if acknowledged else None
            conn.execute(
                "UPDATE events SET acknowledged = ?, ack_note = ?, acknowledged_at = ? WHERE id = ?",
                (int(acknowledged), new_note, ack_at, event_id),
            )
            updated = conn.execute(
                "SELECT e.*, w.name AS watched_dir_name "
                "FROM events e LEFT JOIN watched_dirs w ON e.watched_dir_id = w.id "
                "WHERE e.id = ?",
                (event_id,),
            ).fetchone()
            return _row_to_event(updated)

    def acknowledge_all_events(self, watched_dir_id: int | None = None) -> int:
        now = utc_now_iso()
        with self._write_conn() as conn:
            if watched_dir_id is not None:
                cur = conn.execute(
                    "UPDATE events SET acknowledged = 1, acknowledged_at = ? "
                    "WHERE acknowledged = 0 AND watched_dir_id = ?",
                    (now, watched_dir_id),
                )
            else:
                cur = conn.execute(
                    "UPDATE events SET acknowledged = 1, acknowledged_at = ? WHERE acknowledged = 0",
                    (now,),
                )
            return cur.rowcount

    def clear_events(self, acknowledged_only: bool = False) -> int:
        with self._write_conn() as conn:
            if acknowledged_only:
                cur = conn.execute("DELETE FROM events WHERE acknowledged = 1")
            else:
                cur = conn.execute("DELETE FROM events")
            return cur.rowcount

    # ── Reports ───────────────────────────────────────────────────────────

    def save_report(
        self,
        *,
        title: str,
        analyst: str,
        report_type: str,
        watched_dir_id: int | None,
        baseline_id: int | None,
        summary: dict[str, Any],
        notes: str = "",
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self._write_conn() as conn:
            cur = conn.execute(
                "INSERT INTO reports "
                "(title, analyst, report_type, watched_dir_id, baseline_id, summary_json, notes, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    title.strip(),
                    analyst.strip() or "Local Analyst",
                    report_type,
                    watched_dir_id,
                    baseline_id,
                    json.dumps(summary),
                    notes.strip(),
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM reports WHERE id = ?", (cur.lastrowid,)).fetchone()
            return _row_to_report(row)

    def list_reports(self) -> list[dict[str, Any]]:
        with self._read_conn() as conn:
            rows = conn.execute("SELECT * FROM reports ORDER BY id DESC").fetchall()
            return [_row_to_report(r) for r in rows]

    def get_report(self, report_id: int) -> dict[str, Any] | None:
        with self._read_conn() as conn:
            row = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
            return _row_to_report(row) if row else None

    def delete_report(self, report_id: int) -> bool:
        with self._write_conn() as conn:
            cur = conn.execute("DELETE FROM reports WHERE id = ?", (report_id,))
            return cur.rowcount > 0

    # ── Dashboard Statistics ──────────────────────────────────────────────

    def get_stats(self) -> dict[str, Any]:
        with self._read_conn() as conn:
            watched_total = conn.execute("SELECT COUNT(*) AS cnt FROM watched_dirs").fetchone()["cnt"]
            watched_enabled = conn.execute(
                "SELECT COUNT(*) AS cnt FROM watched_dirs WHERE enabled = 1"
            ).fetchone()["cnt"]
            baselines_total = conn.execute("SELECT COUNT(*) AS cnt FROM baselines").fetchone()["cnt"]
            tracked_files = conn.execute(
                "SELECT COALESCE(SUM(file_count), 0) AS total FROM baselines WHERE is_active = 1"
            ).fetchone()["total"]
            tracked_bytes = conn.execute(
                "SELECT COALESCE(SUM(total_bytes), 0) AS total FROM baselines WHERE is_active = 1"
            ).fetchone()["total"]
            events_total = conn.execute("SELECT COUNT(*) AS cnt FROM events").fetchone()["cnt"]
            unack_events = conn.execute(
                "SELECT COUNT(*) AS cnt FROM events WHERE acknowledged = 0"
            ).fetchone()["cnt"]
            reports_total = conn.execute("SELECT COUNT(*) AS cnt FROM reports").fetchone()["cnt"]

            sev_rows = conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM events WHERE acknowledged = 0 GROUP BY severity"
            ).fetchall()
            severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
            for r in sev_rows:
                severity_counts[r["severity"]] = r["cnt"]

            type_rows = conn.execute(
                "SELECT event_type, COUNT(*) AS cnt FROM events GROUP BY event_type"
            ).fetchall()
            event_type_counts = {r["event_type"]: r["cnt"] for r in type_rows}

            return {
                "watched_dirs_total": watched_total,
                "watched_dirs_enabled": watched_enabled,
                "baselines_total": baselines_total,
                "tracked_files": tracked_files,
                "tracked_bytes": tracked_bytes,
                "events_total": events_total,
                "unacknowledged_events": unack_events,
                "reports_total": reports_total,
                "severity_counts": severity_counts,
                "event_type_counts": event_type_counts,
            }
