"""Real-time Watchdog filesystem monitor with event debouncing and SHA-256 verification."""

from __future__ import annotations

import logging
import os
import threading
from pathlib import Path
from typing import Any

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from .alerts import AlertBroker
from .config import DATA_DIR, DEBOUNCE_SECONDS, classify_severity, is_ignored_path
from .db import Database
from .hasher import FileSnapshot, snapshot_file, utc_now_iso

logger = logging.getLogger("fileguard.monitor")


class _DirectoryFIMHandler(FileSystemEventHandler):
    """Watchdog event handler that maintains an in-memory state map synced to active baseline."""

    def __init__(
        self,
        db: Database,
        broker: AlertBroker,
        watched_dir: dict[str, Any],
        debounce_seconds: float = DEBOUNCE_SECONDS,
    ) -> None:
        super().__init__()
        self.db = db
        self.broker = broker
        self.dir_id = watched_dir["id"]
        self.dir_name = watched_dir["name"]
        self.root = Path(watched_dir["path"]).resolve()
        self.recursive = bool(watched_dir["recursive"])
        self.ignore_patterns = list(watched_dir["ignore_patterns"])
        self.debounce_seconds = debounce_seconds
        self.excluded_dirs = {os.path.realpath(str(DATA_DIR))}
        if self.db.db_path.parent.name == "data":
            self.excluded_dirs.add(os.path.realpath(str(self.db.db_path.parent)))
        db_real = os.path.realpath(str(self.db.db_path))
        self.excluded_files = {
            db_real,
            f"{db_real}-wal",
            f"{db_real}-shm",
            f"{db_real}-journal",
            os.path.realpath(str(self.broker._log_path)),
        }

        self._lock = threading.Lock()
        self._timers: dict[str, threading.Timer] = {}
        self._pending_kind: dict[str, str] = {}
        self._state: dict[str, dict[str, Any]] = {}
        self._active_baseline_id: int | None = None
        self.reload_state()

    def reload_state(self) -> None:
        """Load the latest active baseline into memory for fast real-time comparison."""
        bl = self.db.get_active_baseline(self.dir_id)
        with self._lock:
            if bl:
                self._active_baseline_id = bl["id"]
                self._state = self.db.get_baseline_files_map(bl["id"])
            else:
                self._active_baseline_id = None
                self._state = {}

    def stop_timers(self) -> None:
        with self._lock:
            for timer in self._timers.values():
                timer.cancel()
            self._timers.clear()
            self._pending_kind.clear()

    def _to_rel(self, abs_path: str) -> str | None:
        if not abs_path:
            return None
        real_p = os.path.realpath(abs_path)
        if real_p in self.excluded_files:
            return None
        for ex in self.excluded_dirs:
            if real_p == ex or real_p.startswith(ex + os.sep):
                return None
        try:
            rel = Path(os.path.abspath(abs_path)).relative_to(self.root).as_posix()
        except ValueError:
            try:
                rel = Path(real_p).relative_to(self.root).as_posix()
            except ValueError:
                return None
        if not rel or rel == ".":
            return None
        if not self.recursive and "/" in rel:
            return None
        if is_ignored_path(rel, self.ignore_patterns):
            return None
        return rel

    def _schedule(self, abs_path: str, kind: str) -> None:
        rel = self._to_rel(abs_path)
        if not rel:
            return
        with self._lock:
            existing = self._timers.get(rel)
            if existing is not None:
                existing.cancel()
            # Preserve 'deleted' only if no subsequent create/modify arrives;
            # a 'created' followed quickly by 'modified' stays 'created'.
            prev = self._pending_kind.get(rel)
            if prev == "created" and kind == "modified":
                effective = "created"
            else:
                effective = kind
            self._pending_kind[rel] = effective

            t = threading.Timer(self.debounce_seconds, self._process_path, args=(abs_path, rel))
            t.daemon = True
            self._timers[rel] = t
            t.start()

    def _emit_event(
        self,
        *,
        event_type: str,
        rel_path: str,
        abs_path: str,
        old_path: str | None = None,
        old_state: dict[str, Any] | None = None,
        new_snap: FileSnapshot | None = None,
        reason_override: str | None = None,
    ) -> None:
        old_hash = old_state["sha256"] if old_state else None
        old_size = old_state["size_bytes"] if old_state else None
        old_mode = old_state["mode_octal"] if old_state else None

        new_hash = new_snap.sha256 if new_snap else None
        new_size = new_snap.size_bytes if new_snap else None
        new_mode = new_snap.mode_octal if new_snap else None

        sev, reason = classify_severity(event_type, rel_path, old_mode, new_mode)
        if reason_override:
            reason = reason_override

        event = self.db.record_event(
            watched_dir_id=self.dir_id,
            baseline_id=self._active_baseline_id,
            event_type=event_type,
            severity=sev,
            reason=reason,
            rel_path=rel_path,
            abs_path=abs_path,
            old_path=old_path,
            old_hash=old_hash,
            new_hash=new_hash,
            old_size=old_size,
            new_size=new_size,
            old_mode=old_mode,
            new_mode=new_mode,
            source="realtime",
            detected_at=utc_now_iso(),
        )
        self.broker.publish(event)

    def _process_path(self, abs_path: str, rel_path: str) -> None:
        with self._lock:
            self._timers.pop(rel_path, None)
            kind = self._pending_kind.pop(rel_path, "modified")
            old_state = self._state.get(rel_path)

        exists = os.path.lexists(abs_path)

        if not exists:
            if old_state is not None:
                with self._lock:
                    self._state.pop(rel_path, None)
                self._emit_event(
                    event_type="DELETED",
                    rel_path=rel_path,
                    abs_path=abs_path,
                    old_state=old_state,
                    new_snap=None,
                )
            elif kind == "deleted":
                # Transient file created and deleted inside debounce window — ignore noise
                pass
            return

        if os.path.isdir(abs_path) and not os.path.islink(abs_path):
            return

        snap = snapshot_file(self.root, abs_path)
        if snap is None:
            return

        if old_state is None:
            with self._lock:
                self._state[rel_path] = snap.to_dict()
            self._emit_event(
                event_type="CREATED",
                rel_path=rel_path,
                abs_path=snap.abs_path,
                old_state=None,
                new_snap=snap,
            )
            return

        hash_changed = old_state["sha256"] != snap.sha256
        mode_changed = old_state["mode_octal"] != snap.mode_octal
        owner_changed = (old_state["uid"] != snap.uid) or (old_state["gid"] != snap.gid)

        if hash_changed:
            with self._lock:
                self._state[rel_path] = snap.to_dict()
            self._emit_event(
                event_type="MODIFIED",
                rel_path=rel_path,
                abs_path=snap.abs_path,
                old_state=old_state,
                new_snap=snap,
            )
        elif mode_changed or owner_changed:
            reason_override = None
            if owner_changed and not mode_changed:
                reason_override = (
                    f"Ownership changed ({old_state['uid']}:{old_state['gid']} -> "
                    f"{snap.uid}:{snap.gid})"
                )
            with self._lock:
                self._state[rel_path] = snap.to_dict()
            self._emit_event(
                event_type="PERMISSION_CHANGED",
                rel_path=rel_path,
                abs_path=snap.abs_path,
                old_state=old_state,
                new_snap=snap,
                reason_override=reason_override,
            )
        # Else: spurious OS event with identical SHA-256 and metadata — suppress false positive!

    # ── Watchdog callbacks ────────────────────────────────────────────────

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._schedule(os.fsdecode(event.src_path), "created")

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._schedule(os.fsdecode(event.src_path), "modified")

    def on_any_event(self, event: FileSystemEvent) -> None:
        # Watchdog 7.x emits 'attrib' (IN_ATTRIB) for chmod/chown/utime instead of 'modified'
        if not event.is_directory and getattr(event, "event_type", "") == "attrib":
            self._schedule(os.fsdecode(event.src_path), "modified")

    def on_deleted(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._schedule(os.fsdecode(event.src_path), "deleted")

    def on_moved(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        src = os.fsdecode(event.src_path)
        dest = os.fsdecode(event.dest_path)
        src_rel = self._to_rel(src)
        dest_rel = self._to_rel(dest)

        # Case 1: Both source and destination inside this monitored dir
        if src_rel and dest_rel:
            with self._lock:
                old_src_state = self._state.pop(src_rel, None)
                existing_dest_state = self._state.get(dest_rel)
                # Cancel any stale pending timers for src/dest
                for k in (src_rel, dest_rel):
                    t = self._timers.pop(k, None)
                    if t:
                        t.cancel()
                    self._pending_kind.pop(k, None)

            snap = snapshot_file(self.root, dest)
            if snap is None:
                return

            with self._lock:
                self._state[dest_rel] = snap.to_dict()

            if existing_dest_state and old_src_state is None:
                # Classic atomic editor save: temp -> target
                if existing_dest_state["sha256"] != snap.sha256:
                    self._emit_event(
                        event_type="MODIFIED",
                        rel_path=dest_rel,
                        abs_path=snap.abs_path,
                        old_state=existing_dest_state,
                        new_snap=snap,
                    )
                elif existing_dest_state["mode_octal"] != snap.mode_octal:
                    self._emit_event(
                        event_type="PERMISSION_CHANGED",
                        rel_path=dest_rel,
                        abs_path=snap.abs_path,
                        old_state=existing_dest_state,
                        new_snap=snap,
                    )
            else:
                reason = f"File moved/renamed from '{src_rel}' to '{dest_rel}'"
                if old_src_state and old_src_state["sha256"] != snap.sha256:
                    reason += " (SHA-256 content also changed)"
                self._emit_event(
                    event_type="MOVED",
                    rel_path=dest_rel,
                    abs_path=snap.abs_path,
                    old_path=src_rel,
                    old_state=old_src_state,
                    new_snap=snap,
                    reason_override=reason,
                )
        # Case 2: Temp/external file moved INTO monitored dir (e.g., atomic save or drop-in)
        elif dest_rel and not src_rel:
            self._schedule(dest, "modified")
        # Case 3: Tracked file moved OUT of monitored dir
        elif src_rel and not dest_rel:
            self._schedule(src, "deleted")


class MonitorService:
    """Manages Watchdog Observer lifecycle across all configured watched directories."""

    def __init__(
        self,
        db: Database,
        broker: AlertBroker,
        debounce_seconds: float = DEBOUNCE_SECONDS,
    ) -> None:
        self.db = db
        self.broker = broker
        self.debounce_seconds = debounce_seconds
        self._lock = threading.Lock()
        self._observer: Observer | None = None
        self._handlers: dict[int, _DirectoryFIMHandler] = {}
        self._watches: dict[int, Any] = {}
        self._running = False
        self._started_at: str | None = None
        self._errors: dict[int, str] = {}

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._running and self._observer is not None and self._observer.is_alive()

    def status(self) -> dict[str, Any]:
        with self._lock:
            alive = self._running and self._observer is not None and self._observer.is_alive()
            return {
                "running": alive,
                "started_at": self._started_at if alive else None,
                "watched_count": len(self._watches) if alive else 0,
                "watched_dir_ids": sorted(self._watches.keys()) if alive else [],
                "sse_clients": self.broker.subscriber_count(),
                "errors": dict(self._errors),
            }

    def start(self) -> dict[str, Any]:
        with self._lock:
            if self._running and self._observer is not None and self._observer.is_alive():
                return self.status()

            observer = Observer()
            self._observer = observer
            self._handlers.clear()
            self._watches.clear()
            self._errors.clear()

            dirs = [d for d in self.db.list_watched_dirs() if d["enabled"]]
            for d in dirs:
                self._schedule_dir_locked(observer, d)

            observer.start()
            self._running = True
            self._started_at = utc_now_iso()
            logger.info("FileGuard Watchdog observer started for %d directories", len(self._watches))
        return self.status()

    def stop(self) -> dict[str, Any]:
        with self._lock:
            observer = self._observer
            for handler in self._handlers.values():
                handler.stop_timers()
            self._handlers.clear()
            self._watches.clear()
            self._observer = None
            self._running = False
            self._started_at = None

        if observer is not None:
            observer.stop()
            observer.join(timeout=5.0)
            logger.info("FileGuard Watchdog observer stopped")
        return self.status()

    def _schedule_dir_locked(self, observer: Observer, d: dict[str, Any]) -> None:
        path = Path(d["path"])
        if not path.exists() or not path.is_dir():
            self._errors[d["id"]] = f"Directory not found: {path}"
            return
        try:
            handler = _DirectoryFIMHandler(
                self.db, self.broker, d, debounce_seconds=self.debounce_seconds
            )
            watch = observer.schedule(handler, str(path), recursive=bool(d["recursive"]))
            self._handlers[d["id"]] = handler
            self._watches[d["id"]] = watch
            self._errors.pop(d["id"], None)
        except OSError as exc:
            self._errors[d["id"]] = str(exc)
            logger.warning("Failed to watch %s: %s", path, exc)

    def sync_directory(self, dir_id: int) -> None:
        """Refresh or attach/detach a single watched directory while running."""
        with self._lock:
            if not (self._running and self._observer is not None and self._observer.is_alive()):
                return
            # Tear down old watch if present
            old_watch = self._watches.pop(dir_id, None)
            old_handler = self._handlers.pop(dir_id, None)
            if old_handler:
                old_handler.stop_timers()
            if old_watch:
                try:
                    self._observer.unschedule(old_watch)
                except Exception:
                    pass
            self._errors.pop(dir_id, None)

            d = self.db.get_watched_dir(dir_id)
            if d and d["enabled"]:
                self._schedule_dir_locked(self._observer, d)

    def reload_baseline(self, dir_id: int) -> None:
        """Refresh in-memory baseline hashes for a directory after a new baseline is set active."""
        with self._lock:
            handler = self._handlers.get(dir_id)
        if handler:
            handler.reload_state()
