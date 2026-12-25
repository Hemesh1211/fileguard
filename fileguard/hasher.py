"""Streaming SHA-256 hashing and OS metadata collection utilities."""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from .config import HASH_CHUNK_SIZE, is_ignored_path


@dataclass(frozen=True)
class FileSnapshot:
    """Cryptographic and OS-level metadata snapshot for a single file."""

    rel_path: str
    abs_path: str
    sha256: str
    size_bytes: int
    mode_octal: str
    uid: int
    gid: int
    inode: int
    mtime_iso: str
    is_symlink: bool = False
    symlink_target: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def compute_sha256(path: str | Path, chunk_size: int = HASH_CHUNK_SIZE) -> str:
    """Compute SHA-256 digest of a file using fixed-size streaming reads."""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def snapshot_file(root_dir: str | Path, file_path: str | Path) -> FileSnapshot | None:
    """Capture SHA-256 hash and OS metadata for a single file.

    Returns None if the file disappeared mid-read (TOCTOU race) or cannot be
    safely read as a regular file / symlink.
    """
    root = Path(root_dir).resolve()
    target = Path(file_path)

    try:
        lstat_info = os.lstat(target)
    except (FileNotFoundError, NotADirectoryError, PermissionError, OSError):
        return None

    try:
        rel_path = target.resolve(strict=False).relative_to(root).as_posix()
    except ValueError:
        # Fallback for symlinks pointing outside root: compute relative path lexically
        try:
            rel_path = os.path.relpath(os.path.abspath(target), str(root)).replace("\\", "/")
        except ValueError:
            return None

    mode_octal = oct(stat.S_IMODE(lstat_info.st_mode))[2:].zfill(4)
    mtime_iso = datetime.fromtimestamp(lstat_info.st_mtime, tz=timezone.utc).isoformat(
        timespec="milliseconds"
    )

    if stat.S_ISLNK(lstat_info.st_mode):
        try:
            link_target = os.readlink(target)
        except OSError:
            link_target = "<unreadable>"
        link_digest = hashlib.sha256(f"symlink:{link_target}".encode("utf-8", errors="replace")).hexdigest()
        return FileSnapshot(
            rel_path=rel_path,
            abs_path=os.path.abspath(target),
            sha256=link_digest,
            size_bytes=lstat_info.st_size,
            mode_octal=mode_octal,
            uid=lstat_info.st_uid,
            gid=lstat_info.st_gid,
            inode=lstat_info.st_ino,
            mtime_iso=mtime_iso,
            is_symlink=True,
            symlink_target=link_target,
        )

    if not stat.S_ISREG(lstat_info.st_mode):
        return None

    try:
        sha256 = compute_sha256(target)
        # Re-stat size if needed? lstat is already captured above.
    except (FileNotFoundError, PermissionError, IsADirectoryError, OSError):
        return None

    return FileSnapshot(
        rel_path=rel_path,
        abs_path=os.path.abspath(target),
        sha256=sha256,
        size_bytes=lstat_info.st_size,
        mode_octal=mode_octal,
        uid=lstat_info.st_uid,
        gid=lstat_info.st_gid,
        inode=lstat_info.st_ino,
        mtime_iso=mtime_iso,
        is_symlink=False,
        symlink_target=None,
    )


def walk_directory(
    root_dir: str | Path,
    ignore_patterns: list[str],
    recursive: bool = True,
    excluded_abs_dirs: set[str] | None = None,
) -> Iterator[FileSnapshot]:
    """Yield FileSnapshot objects for all eligible files inside root_dir."""
    root = Path(root_dir).resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Directory does not exist: {root}")

    excluded = {os.path.realpath(p) for p in (excluded_abs_dirs or set())}

    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        real_dirpath = os.path.realpath(dirpath)
        rel_dir = Path(real_dirpath).relative_to(root).as_posix() if real_dirpath != str(root) else ""

        # Prune ignored directories and excluded runtime paths in-place
        kept_dirs: list[str] = []
        if recursive:
            for d in sorted(dirnames):
                full_d = os.path.join(dirpath, d)
                real_d = os.path.realpath(full_d)
                rel_d = f"{rel_dir}/{d}" if rel_dir else d
                if real_d in excluded or any(real_d.startswith(ex + os.sep) for ex in excluded):
                    continue
                if is_ignored_path(rel_d, ignore_patterns) or is_ignored_path(rel_d + "/_", ignore_patterns):
                    continue
                kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            full_path = os.path.join(dirpath, fname)
            rel_path = f"{rel_dir}/{fname}" if rel_dir else fname
            if is_ignored_path(rel_path, ignore_patterns):
                continue
            snap = snapshot_file(root, full_path)
            if snap is not None:
                yield snap


def format_bytes(size: int | None) -> str:
    """Format byte size into a compact human-readable string."""
    if size is None:
        return "—"
    if size < 1024:
        return f"{size} B"
    val = float(size)
    for unit in ("KB", "MB", "GB", "TB"):
        val /= 1024.0
        if val < 1024.0:
            return f"{val:.1f} {unit}"
    return f"{val:.1f} PB"
