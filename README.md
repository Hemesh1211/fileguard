<div align="center">

# 🛡️ FileGuard

### **File Integrity Monitoring System**

*Real-time endpoint security, cryptographic SHA-256 verification, and forensic incident reporting — running locally with zero cloud dependencies.*

<p>
  <img src="https://img.shields.io/badge/Python-3.12+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.12+">
  <img src="https://img.shields.io/badge/Flask-3.1-0D9488?style=for-the-badge&logo=flask&logoColor=white" alt="Flask 3.1">
  <img src="https://img.shields.io/badge/Watchdog-7.1-F59E0B?style=for-the-badge&logo=linux&logoColor=white" alt="Watchdog 7.1">
  <img src="https://img.shields.io/badge/SQLite-WAL%20Mode-0284C7?style=for-the-badge&logo=sqlite&logoColor=white" alt="SQLite WAL">
</p>

<p>
  <img src="https://img.shields.io/badge/Hashing-SHA--256-10B981?style=flat-square&logo=lock&logoColor=white" alt="SHA-256">
  <img src="https://img.shields.io/badge/Alerts-Real--Time%20SSE-EC4899?style=flat-square" alt="Real-Time SSE Alerts">
  <img src="https://img.shields.io/badge/Reports-HTML%20%7C%20JSON%20%7C%20CSV-6366F1?style=flat-square" alt="Report Exports">
  <img src="https://img.shields.io/badge/Tests-8%2F8%20Passed-22C55E?style=flat-square&logo=pytest&logoColor=white" alt="Pytest 8/8 Passed">
  <img src="https://img.shields.io/badge/Mode-Local--First%20Security-0F172A?style=flat-square" alt="Local-First Security">
  <img src="https://img.shields.io/badge/License-MIT-3B82F6?style=flat-square" alt="MIT License">
</p>

<br>

<img src="docs/screenshots/overview-alerts.png" alt="FileGuard Security Console Overview" width="100%">

<sub><b>Live Overview Console</b> — Real-time Watchdog monitoring, active SSE alert stream, severity distribution, isolated <code>demo_vault/</code> simulator, and recent integrity events.</sub>

</div>

---

## ✨ Why FileGuard Stands Out

Built for **endpoint security**, **operating systems internals**, and **defensive monitoring**:

| Capability | Color Status | How FileGuard Does It |
| :--- | :---: | :--- |
| 📸 **Initial File Baseline** | ![Baseline](https://img.shields.io/badge/SHA--256-Manifest-14B8A6?style=flat-square) | Streaming 64 KiB chunked SHA-256 hashing + `os.lstat` metadata (`mode`, `UID:GID`, `inode`, `mtime`) + deterministic manifest digest |
| 🔐 **SHA-256 Integrity Verification** | ![Verify](https://img.shields.io/badge/Cryptographic-Verified-10B981?style=flat-square) | On-demand full scans compare live files against immutable SQLite baselines to score exact integrity posture |
| 🆕 **File Creation Detection** | ![Create](https://img.shields.io/badge/Event-CREATED-38BDF8?style=flat-square) | Flags unexpected scripts, configs, and binaries instantly via OS filesystem hooks (`inotify` on Linux) |
| ✏️ **Modification Detection** | ![Modify](https://img.shields.io/badge/Event-MODIFIED-F59E0B?style=flat-square) | Tracks byte size delta, `old → new` SHA-256 hashes, and atomic editor swap saves (`temp → target`) |
| 🗑️ **Deletion & Move Detection** | ![Delete](https://img.shields.io/badge/Event-DELETED%20%2F%20MOVED-F43F5E?style=flat-square) | Preserves last-known forensic hashes and tracks renames both inside and across monitored roots |
| 🛡️ **Permission Escalation (`chmod`)** | ![Mode](https://img.shields.io/badge/Event-MODE-2DD4BF?style=flat-square) | Captures Watchdog 7.x `attrib` (`IN_ATTRIB`) events to detect world-writable, executable, and SUID/SGID changes |
| 🔔 **Real-Time Local Alerts** | ![Alerts](https://img.shields.io/badge/Live-SSE%20Stream-EC4899?style=flat-square) | Instant browser toasts via Server-Sent Events, JSONL audit log (`data/alerts.log`), optional chime, and `notify-send` support |
| 🔇 **False-Positive Suppression** | ![Noise](https://img.shields.io/badge/Noise-Filtered-64748B?style=flat-square) | 300ms per-path event debouncer + hash/metadata diff check ignores harmless `touch` / `utime` bursts |
| 🔀 **Baseline Comparison** | ![Compare](https://img.shields.io/badge/Diff-Side--by--Side-FB923C?style=flat-square) | Compare any two saved baselines **or** diff a baseline directly against the live filesystem |
| 🧾 **Investigation Reports** | ![Reports](https://img.shields.io/badge/Export-HTML%20%7C%20JSON%20%7C%20CSV-6366F1?style=flat-square) | Generates printable/PDF-ready standalone forensic reports with XSS-safe escaping and analyst triage notes |

---

## 🖼️ Original App Screenshots

> Every screenshot below is captured directly from the live **FileGuard** console running locally with real Watchdog events inside the isolated `demo_vault/` sandbox.

### 1. 📊 Overview — Clean Posture vs. Active Alerts

<table>
  <tr>
    <th width="50%">✅ Clean Baseline State (0 Alerts)</th>
    <th width="50%">🚨 Active Monitoring &amp; Live Drift Alerts</th>
  </tr>
  <tr>
    <td><img src="docs/screenshots/overview-clean.png" alt="Overview Clean State" width="100%"></td>
    <td><img src="docs/screenshots/overview-alerts.png" alt="Overview Active Alerts" width="100%"></td>
  </tr>
  <tr>
    <td><sub>Both <b>Watching 1 dir</b> and <b>Live alert stream active</b> online with 6 tracked files matching the initial SHA-256 baseline.</sub></td>
    <td><sub>Real-time severity bars, unread sidebar badge, recent integrity events, and one-click <b>Safe Demo Sandbox</b> controls.</sub></td>
  </tr>
</table>

---

### 2. 🔐 SHA-256 Integrity Verification & Baseline Manifest

<table>
  <tr>
    <th width="50%">⚠️ Live Drift Verification Banner</th>
    <th width="50%">📜 Immutable SHA-256 Manifest Modal</th>
  </tr>
  <tr>
    <td><img src="docs/screenshots/integrity-verification.png" alt="Integrity Verification Banner" width="100%"></td>
    <td><img src="docs/screenshots/baseline-manifest.png" alt="Baseline SHA-256 Manifest Modal" width="100%"></td>
  </tr>
  <tr>
    <td><sub>Instant scan against the active baseline flagging <b>MODE</b> (<code>0644 → 0777</code>), <b>MODIFIED</b>, and <b>CREATED</b> findings with a <b>66.67%</b> integrity score and live toast.</sub></td>
    <td><sub>Searchable snapshot inventory listing relative path, copyable SHA-256 digest, byte size, octal permissions, <code>UID:GID</code>, and UTC timestamp.</sub></td>
  </tr>
</table>

---

### 3. 🔀 Baseline Comparison & Real-Time Change History

<table>
  <tr>
    <th width="50%">🔀 Baseline vs. Live Filesystem Diff</th>
    <th width="50%">🔔 Filterable Change History &amp; Triage</th>
  </tr>
  <tr>
    <td><img src="docs/screenshots/baseline-compare.png" alt="Baseline Comparison" width="100%"></td>
    <td><img src="docs/screenshots/change-history.png" alt="Change History" width="100%"></td>
  </tr>
  <tr>
    <td><sub>Side-by-side integrity score, unchanged vs. modified/created counts, before/after SHA-256 hashes, size delta, and permission escalation reasons.</sub></td>
    <td><sub>Persistent SQLite event history combining <code>realtime</code> and <code>scan</code> detections with search, severity/type filters, and <b>OPEN / ACK</b> status badges.</sub></td>
  </tr>
</table>

---

### 4. 🔍 Forensic Evidence Drawer & Investigation Reports

<table>
  <tr>
    <th width="50%">🔍 Forensic Event Detail Drawer</th>
    <th width="50%">🧾 Investigation Reports Console</th>
  </tr>
  <tr>
    <td><img src="docs/screenshots/forensic-drawer.png" alt="Forensic Detail Drawer" width="100%"></td>
    <td><img src="docs/screenshots/reports-dashboard.png" alt="Investigation Reports Dashboard" width="100%"></td>
  </tr>
  <tr>
    <td><sub>Full 64-character <b>Previous</b> &amp; <b>New SHA-256</b> digests with one-click Copy, OS metadata delta, absolute path, and analyst investigation notes.</sub></td>
    <td><sub>Compile scoped forensic reports with executive notes, optional live verification scan, and instant <b>HTML / JSON / CSV</b> exports.</sub></td>
  </tr>
</table>

<div align="center">

#### 📄 Print / PDF-Ready Standalone HTML Forensic Report Preview

<img src="docs/screenshots/report-preview.png" alt="Standalone HTML Investigation Report Preview" width="88%">

<sub>Standalone XSS-escaped HTML report rendered inline inside the preview modal — ready for Print / Save as PDF, auditor handoff, or SIEM archival.</sub>

</div>

---

## 🧠 Architecture

```mermaid
flowchart LR
    FS["📂 Monitored Directories\n(demo_vault & custom targets)"]
    WD["👀 Watchdog Observer\n(inotify / OS events + attrib)"]
    DBN["⏱️ Per-Path Debouncer\n(300ms burst coalescing)"]
    HASH["🔐 SHA-256 & lstat Engine\n(64 KiB streaming chunks)"]
    SEV["🚦 Severity Classifier\n(CRITICAL / HIGH / MEDIUM / LOW)"]
    SQL[("🗄️ SQLite (WAL Mode)\nBaselines · Events · Reports")]
    SSE["📡 AlertBroker\n(SSE Fan-out + alerts.log)"]
    API["⚡ Flask REST API\n& Report Exporter"]
    UI["🖥️ FileGuard Web Console\n(Live Toasts · Diff · Drawer)"]

    FS -->|"create / modify / delete / move / chmod"| WD
    WD --> DBN --> HASH
    HASH -->|"compare against active baseline"| SEV
    SEV --> SQL
    SEV --> SSE
    FS -.->|"on-demand scan / baseline"| HASH
    SQL <--> API
    SSE -->|"text/event-stream"| UI
    API <-->|"JSON / HTML / CSV"| UI
```

---

## 🚦 Severity Classification Matrix

| Badge | Level | Trigger Rules |
| :---: | :--- | :--- |
| ![CRITICAL](https://img.shields.io/badge/CRITICAL-E11D48?style=flat-square) | **Critical** | Changes to sensitive security assets (`.env`, `shadow`, `passwd`, `sudoers`, `authorized_keys`, `id_rsa`, `sshd_config`, `.pem`, `.key`, `.kdbx`) or **SUID/SGID** bit added |
| ![HIGH](https://img.shields.io/badge/HIGH-EA580C?style=flat-square) | **High** | Modifications/creations/deletions of scripts, binaries, or configs (`.sh`, `.py`, `.js`, `.exe`, `.conf`, `.yaml`, `.json`, `.toml`), or **world-writable / executable** permission escalation |
| ![MEDIUM](https://img.shields.io/badge/MEDIUM-D97706?style=flat-square) | **Medium** | New untracked files or content changes/deletions on standard documents |
| ![LOW](https://img.shields.io/badge/LOW-059669?style=flat-square) | **Low** | Minor metadata/permission adjustments where the file's **SHA-256 hash remains intact** |

---

## 🚀 Quick Start

```bash
# 1. Enter the project folder
cd fileguard

# 2. Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .venv\Scripts\Activate.ps1

# 3. Install dependencies
pip install -r requirements.txt

# 4. Launch FileGuard
python run.py
```

Open **`http://127.0.0.1:5050`** in your browser!

> **Instant Demo Ready:** On first launch, FileGuard automatically seeds `demo_vault/` with realistic configs, policies, and scripts, captures an **Initial Clean Baseline**, and starts real-time Watchdog monitoring. Use the **Safe Demo Sandbox** buttons on the Overview page to trigger live create, modify, `chmod`, delete, and reset events safely!

---

## 📂 Project Structure

```text
fileguard/
├── app.py                     # Flask app factory, REST API, SSE stream & safe demo simulator
├── run.py                     # One-command launcher
├── requirements.txt           # flask, watchdog, pytest
├── fileguard/
│   ├── config.py              # Defaults, dotfile-safe ignore rules & severity classifier
│   ├── hasher.py              # Streaming SHA-256 hasher & os.lstat snapshot collector
│   ├── db.py                  # Thread-safe SQLite repository (WAL mode, foreign keys)
│   ├── baseline.py            # Baseline capture, verification & comparison engine
│   ├── monitor.py             # Watchdog Observer manager, debouncer & attrib handler
│   ├── alerts.py              # Thread-safe SSE pub/sub broker & JSONL alert logger
│   └── reports.py             # Investigation report builder (HTML, JSON, CSV exports)
├── templates/index.html       # Semantic HTML5 console shell
├── static/css/styles.css      # Dark-slate security console theme
├── static/js/app.js           # Reactive controller & EventSource live-alert client
├── docs/screenshots/          # Original application screenshots used in this README
├── demo_vault/                # Isolated pre-seeded sandbox directory
├── data/                      # SQLite database (fileguard.db) & JSONL alerts.log
└── tests/test_fileguard.py    # Comprehensive automated pytest suite
```

---

## 🔌 REST API Highlights

| Method | Endpoint | Description |
| :---: | :--- | :--- |
| `GET` | `/api/overview` | Aggregated stats, monitor state, active directories & recent events |
| `POST` | `/api/monitor/start` · `/stop` | Pause or resume the real-time Watchdog observer |
| `GET/POST` | `/api/directories` | List or register monitored directories (with auto-initial baseline) |
| `GET/POST` | `/api/baselines` | List baselines or capture a new immutable SHA-256 baseline |
| `POST` | `/api/baselines/<id>/verify` | Run an on-demand SHA-256 integrity scan against a baseline |
| `POST` | `/api/baselines/compare` | Diff two baselines or compare a baseline against live disk |
| `GET` | `/api/events` | Searchable, filterable event history (`severity`, `event_type`, `acknowledged`) |
| `POST` | `/api/events/<id>/ack` | Acknowledge/reopen an alert and save analyst triage notes |
| `GET` | `/api/alerts/stream` | Real-time **Server-Sent Events** stream for instant local alerts |
| `POST` | `/api/reports` | Generate and save a formal investigation report |
| `GET` | `/api/reports/<id>/export/<fmt>` | Export report as `html`, `json`, or `csv` |

---

## ⚙️ Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `FILEGUARD_HOST` | `127.0.0.1` | Bind host for Flask server |
| `FILEGUARD_PORT` | `5050` | Listening port for Flask server |
| `FILEGUARD_DATA_DIR` | `./data` | Storage directory for SQLite DB & `alerts.log` |
| `FILEGUARD_DB_PATH` | `./data/fileguard.db` | Custom SQLite database path |

---

## 🧪 Running Automated Tests

```bash
cd fileguard
.venv/bin/pytest -v
```

Covers streaming SHA-256 (multi-chunk files), cyclic symlink safety, dotfile ignore rules (`.git`, `.env`), severity classification, baseline verification & comparison, live Watchdog detection (`CREATE`, `MODIFY`, `utime` false-positive suppression, `chmod`/`attrib`, `MOVED`, `DELETED`), XSS-escaped HTML/JSON/CSV report exports, and end-to-end Flask API flows.

---

## 🛡️ Security & Engineering Safeguards

- **Local-First Binding** — Listens on `127.0.0.1` by default; no external telemetry or cloud dependencies.
- **Injection & XSS Protection** — Parameterized SQLite queries everywhere; strict HTML escaping in both the live UI and exported HTML investigation reports.
- **Loop Prevention** — Refuses to monitor FileGuard's own `data/` directory and filters active SQLite DB/WAL/alert-log files to prevent self-triggering alert storms.
- **Safe Symlink & File Handling** — Uses `os.lstat` with `followlinks=False` to avoid recursive symlink loops; reads monitored files in fixed 64 KiB binary chunks and never executes them.
- **Watchdog 7.x `attrib` Support** — Explicitly handles `IN_ATTRIB` events for real-time `chmod`/`chown` escalation monitoring while filtering harmless timestamp-only touches.

---

## 📄 License

Distributed under the **MIT License**. See [LICENSE](LICENSE) for full details.

<div align="center">

<br>

<sub><b>FileGuard</b> · Defensive Endpoint Security · Python · Watchdog · SQLite · Flask</sub>

</div>
