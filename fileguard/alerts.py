"""In-memory pub/sub alert broker for real-time local SSE alerts and alert log."""

from __future__ import annotations

import json
import queue
import shutil
import subprocess
import threading
from pathlib import Path
from typing import Any

from .config import ALERTS_LOG_PATH, ensure_data_dir


class AlertBroker:
    """Thread-safe fan-out broker pushing real-time integrity alerts to subscribers."""

    def __init__(self, log_path: Path = ALERTS_LOG_PATH, desktop_notifications: bool = False) -> None:
        self._lock = threading.Lock()
        self._subscribers: list[queue.Queue[dict[str, Any]]] = []
        self._log_path = log_path
        self.desktop_notifications = desktop_notifications
        self._has_notify_send = shutil.which("notify-send") is not None

    def subscribe(self, maxsize: int = 200) -> queue.Queue[dict[str, Any]]:
        q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=maxsize)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue[dict[str, Any]]) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subscribers)

    def publish(self, event: dict[str, Any]) -> None:
        """Broadcast an alert event to all active SSE clients and append JSONL log."""
        self._write_log(event)

        with self._lock:
            targets = list(self._subscribers)

        for q in targets:
            try:
                q.put_nowait(event)
            except queue.Full:
                # Drop oldest alert to keep real-time feed responsive
                try:
                    q.get_nowait()
                    q.put_nowait(event)
                except (queue.Empty, queue.Full):
                    pass

        if self.desktop_notifications and self._has_notify_send:
            self._send_desktop_notification(event)

    def _write_log(self, event: dict[str, Any]) -> None:
        try:
            ensure_data_dir()
            self._log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self._log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(event, sort_keys=True) + "\n")
        except OSError:
            pass

    def _send_desktop_notification(self, event: dict[str, Any]) -> None:
        severity = event.get("severity", "INFO")
        ev_type = event.get("event_type", "CHANGE")
        rel_path = event.get("rel_path", "")
        urgency = "critical" if severity in ("CRITICAL", "HIGH") else "normal"
        try:
            subprocess.Popen(
                [
                    "notify-send",
                    "-u",
                    urgency,
                    f"FileGuard [{severity}] {ev_type}",
                    str(rel_path),
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except OSError:
            pass
