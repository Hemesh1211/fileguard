"""Configuration, defaults, ignore rules, and severity classification for FileGuard."""

from __future__ import annotations

import fnmatch
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("FILEGUARD_DATA_DIR", str(BASE_DIR / "data"))).resolve()
DB_PATH = Path(os.environ.get("FILEGUARD_DB_PATH", str(DATA_DIR / "fileguard.db"))).resolve()
ALERTS_LOG_PATH = Path(os.environ.get("FILEGUARD_ALERTS_LOG", str(DATA_DIR / "alerts.log"))).resolve()
DEMO_VAULT_DIR = (BASE_DIR / "demo_vault").resolve()

HASH_CHUNK_SIZE = 65536  # 64 KiB streaming chunks
DEBOUNCE_SECONDS = 0.30  # Coalesce rapid OS events per path

DEFAULT_IGNORE_PATTERNS = [
    "*.pyc",
    "*.pyo",
    "*.swp",
    "*.swo",
    "*~",
    ".DS_Store",
    "Thumbs.db",
    "__pycache__",
    "__pycache__/*",
    ".git",
    ".git/*",
    ".venv",
    ".venv/*",
    "node_modules",
    "node_modules/*",
    "*.tmp",
    "*.part",
    "*.crdownload",
]

# Filenames (case-insensitive) treated as security-critical
CRITICAL_FILENAMES = {
    ".env",
    "passwd",
    "shadow",
    "sudoers",
    "authorized_keys",
    "id_rsa",
    "id_ed25519",
    "sshd_config",
    "hosts",
    "crontab",
    "secrets.json",
    "secrets.yaml",
    "secrets.yml",
    "credentials.json",
}

CRITICAL_EXTENSIONS = {
    ".pem",
    ".key",
    ".pfx",
    ".p12",
    ".kdbx",
}

HIGH_RISK_EXTENSIONS = {
    ".sh",
    ".bash",
    ".zsh",
    ".py",
    ".pl",
    ".rb",
    ".php",
    ".js",
    ".ts",
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".bin",
    ".bat",
    ".ps1",
    ".conf",
    ".cfg",
    ".ini",
    ".yaml",
    ".yml",
    ".json",
    ".toml",
    ".xml",
    ".env",
    ".crt",
    ".cer",
    ".sql",
    ".htaccess",
}

SEVERITY_ORDER = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}


def ensure_data_dir() -> None:
    """Ensure the runtime data directory exists."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)


def parse_ignore_patterns(raw: str | list[str] | None) -> list[str]:
    """Normalize comma/newline-separated ignore patterns into a deduplicated list."""
    if raw is None:
        return list(DEFAULT_IGNORE_PATTERNS)
    if isinstance(raw, str):
        tokens = [t.strip() for line in raw.splitlines() for t in line.split(",")]
    else:
        tokens = [str(t).strip() for t in raw]
    result: list[str] = []
    seen: set[str] = set()
    for token in tokens:
        if token and token not in seen:
            seen.add(token)
            result.append(token)
    return result


def is_ignored_path(rel_path: str, patterns: list[str]) -> bool:
    """Return True if a relative POSIX-style path matches any ignore pattern."""
    norm = rel_path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.lstrip("/")
    if not norm:
        return True
    parts = norm.split("/")
    filename = parts[-1]
    for pattern in patterns:
        pat = pattern.replace("\\", "/").strip()
        if not pat:
            continue
        if fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(filename, pat):
            return True
        if any(fnmatch.fnmatch(part, pat) for part in parts):
            return True
        if pat.endswith("/*") and (norm == pat[:-2] or norm.startswith(pat[:-1])):
            return True
    return False


def classify_severity(
    event_type: str,
    rel_path: str,
    old_mode: str | None = None,
    new_mode: str | None = None,
) -> tuple[str, str]:
    """Classify an integrity event into (severity, reason)."""
    name = os.path.basename(rel_path).lower()
    _, ext = os.path.splitext(name)

    is_critical_file = name in CRITICAL_FILENAMES or ext in CRITICAL_EXTENSIONS or name.startswith(".env.")
    is_high_risk_file = ext in HIGH_RISK_EXTENSIONS

    # Check for dangerous permission changes (world-writable or newly executable)
    perm_escalated = False
    perm_reason = ""
    if old_mode and new_mode and old_mode != new_mode:
        try:
            old_int = int(old_mode, 8)
            new_int = int(new_mode, 8)
            added = new_int & ~old_int
            if added & 0o002:
                perm_escalated = True
                perm_reason = "world-writable bit added"
            elif added & 0o111:
                perm_escalated = True
                perm_reason = "executable permission bit added"
            elif added & 0o4000 or added & 0o2000:
                return "CRITICAL", "SUID/SGID privilege bit added"
        except ValueError:
            pass

    if event_type in ("DELETED", "MODIFIED", "MOVED") and is_critical_file:
        return "CRITICAL", f"Critical security asset ({name}) {event_type.lower()}"

    if event_type == "CREATED" and is_critical_file:
        return "CRITICAL", f"New sensitive credential or security file created ({name})"

    if event_type == "PERMISSION_CHANGED":
        if perm_escalated:
            return "HIGH", f"Permission escalation detected: {perm_reason}"
        if is_critical_file:
            return "HIGH", f"Permissions changed on sensitive file ({name})"
        return "LOW", "File metadata/permissions changed with intact SHA-256"

    if event_type in ("DELETED", "MODIFIED"):
        if perm_escalated:
            return "HIGH", f"Content modified and {perm_reason}"
        if is_high_risk_file:
            return "HIGH", f"Executable or configuration file ({ext}) {event_type.lower()}"
        return "MEDIUM", f"Tracked file {event_type.lower()}"

    if event_type == "CREATED":
        if is_high_risk_file:
            return "HIGH", f"Unexpected script, binary, or config file ({ext}) created"
        return "MEDIUM", "New untracked file created in monitored directory"

    if event_type == "MOVED":
        if is_high_risk_file:
            return "HIGH", f"Executable or configuration file ({ext}) moved or renamed"
        return "MEDIUM", "Tracked file moved or renamed"

    return "LOW", "Informational filesystem event"
