"""Investigation report generation and HTML/JSON/CSV forensic exports."""

from __future__ import annotations

import csv
import html
import io
import json
from typing import Any

from .baseline import verify_against_baseline
from .db import Database
from .hasher import format_bytes, utc_now_iso


def generate_investigation_report(
    db: Database,
    *,
    title: str,
    analyst: str = "Local Analyst",
    watched_dir_id: int | None = None,
    baseline_id: int | None = None,
    notes: str = "",
    run_live_scan: bool = True,
) -> dict[str, Any]:
    """Compile a structured investigation report combining baseline scan and alert history."""
    generated_at = utc_now_iso()
    wdir = db.get_watched_dir(watched_dir_id) if watched_dir_id else None

    target_baseline = None
    if baseline_id:
        target_baseline = db.get_baseline(baseline_id)
        if target_baseline and not wdir:
            wdir = db.get_watched_dir(target_baseline["watched_dir_id"])
    elif wdir:
        target_baseline = db.get_active_baseline(wdir["id"])

    live_verification = None
    if run_live_scan and target_baseline:
        live_verification = verify_against_baseline(
            db, target_baseline["id"], record_events=False, broker=None
        )

    events, total_events = db.list_events(
        watched_dir_id=wdir["id"] if wdir else None,
        limit=500,
        offset=0,
    )

    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    type_counts: dict[str, int] = {}
    unack_count = 0
    for ev in events:
        sev_counts[ev["severity"]] = sev_counts.get(ev["severity"], 0) + 1
        type_counts[ev["event_type"]] = type_counts.get(ev["event_type"], 0) + 1
        if not ev["acknowledged"]:
            unack_count += 1

    integrity_score = (
        live_verification["integrity_score"]
        if live_verification is not None
        else (100.0 if sev_counts["CRITICAL"] == 0 and sev_counts["HIGH"] == 0 else 75.0)
    )

    summary: dict[str, Any] = {
        "generated_at": generated_at,
        "scope_directory": wdir["path"] if wdir else "All Monitored Directories",
        "scope_name": wdir["name"] if wdir else "Global Scope",
        "baseline": (
            {
                "id": target_baseline["id"],
                "name": target_baseline["name"],
                "file_count": target_baseline["file_count"],
                "total_bytes": target_baseline["total_bytes"],
                "manifest_sha256": target_baseline["manifest_sha256"],
                "created_at": target_baseline["created_at"],
            }
            if target_baseline
            else None
        ),
        "integrity_score": integrity_score,
        "total_events": total_events,
        "included_events": len(events),
        "unacknowledged_events": unack_count,
        "severity_counts": sev_counts,
        "event_type_counts": type_counts,
        "live_verification": (
            {
                "scanned_at": live_verification["scanned_at"],
                "live_manifest_sha256": live_verification["live_manifest_sha256"],
                "unchanged": live_verification["unchanged"],
                "created": live_verification["created"],
                "modified": live_verification["modified"],
                "deleted": live_verification["deleted"],
                "permission_changed": live_verification["permission_changed"],
                "is_clean": live_verification["is_clean"],
                "findings": live_verification["changes"],
            }
            if live_verification
            else None
        ),
        "events": events,
    }

    report = db.save_report(
        title=title.strip() or f"FileGuard Investigation Report — {generated_at[:10]}",
        analyst=analyst.strip() or "Local Analyst",
        report_type="investigation",
        watched_dir_id=wdir["id"] if wdir else None,
        baseline_id=target_baseline["id"] if target_baseline else None,
        summary=summary,
        notes=notes,
    )
    return report


def render_report_csv(report: dict[str, Any]) -> str:
    """Export investigation report findings and events to CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "Section",
            "Timestamp",
            "Severity",
            "Event Type",
            "Path",
            "Reason",
            "Old SHA-256",
            "New SHA-256",
            "Old Size (B)",
            "New Size (B)",
            "Old Mode",
            "New Mode",
            "Source",
            "Acknowledged",
            "Analyst Note",
        ]
    )

    summary = report.get("summary", {})
    lv = summary.get("live_verification")
    if lv:
        for f in lv.get("findings", []):
            writer.writerow(
                [
                    "LIVE_SCAN_FINDING",
                    lv.get("scanned_at", ""),
                    f.get("severity", ""),
                    f.get("status", ""),
                    f.get("rel_path", ""),
                    f.get("reason", ""),
                    f.get("old_hash") or "",
                    f.get("new_hash") or "",
                    "" if f.get("old_size") is None else f.get("old_size"),
                    "" if f.get("new_size") is None else f.get("new_size"),
                    f.get("old_mode") or "",
                    f.get("new_mode") or "",
                    "live_verification",
                    "",
                    "",
                ]
            )

    for ev in summary.get("events", []):
        writer.writerow(
            [
                "EVENT_HISTORY",
                ev.get("detected_at", ""),
                ev.get("severity", ""),
                ev.get("event_type", ""),
                ev.get("rel_path", ""),
                ev.get("reason", ""),
                ev.get("old_hash") or "",
                ev.get("new_hash") or "",
                "" if ev.get("old_size") is None else ev.get("old_size"),
                "" if ev.get("new_size") is None else ev.get("new_size"),
                ev.get("old_mode") or "",
                ev.get("new_mode") or "",
                ev.get("source", ""),
                "YES" if ev.get("acknowledged") else "NO",
                ev.get("ack_note", ""),
            ]
        )

    return buf.getvalue()


def render_report_json(report: dict[str, Any]) -> str:
    """Export investigation report as formatted JSON."""
    return json.dumps(report, indent=2, sort_keys=False)


def render_report_html(report: dict[str, Any]) -> str:
    """Render a standalone, print/PDF-ready HTML forensic investigation report."""
    esc = html.escape
    s = report.get("summary", {})
    sev = s.get("severity_counts", {})
    bl = s.get("baseline")
    lv = s.get("live_verification")
    events = s.get("events", [])
    score = s.get("integrity_score", 100.0)
    score_color = "#0d9488" if score >= 95 else ("#d97706" if score >= 70 else "#e11d48")

    def _short(val: str | None) -> str:
        if not val:
            return "—"
        return f"{val[:16]}…" if len(val) > 16 else val

    def _badge(level: str) -> str:
        colors = {
            "CRITICAL": ("#fee2e2", "#991b1b"),
            "HIGH": ("#ffedd5", "#9a3412"),
            "MEDIUM": ("#fef3c7", "#92400e"),
            "LOW": ("#d1fae5", "#065f46"),
        }
        bg, fg = colors.get(level, ("#e2e8f0", "#334155"))
        return (
            f'<span style="display:inline-block;padding:2px 8px;border-radius:4px;'
            f'font-size:11px;font-weight:600;background:{bg};color:{fg};">{esc(level)}</span>'
        )

    findings_html = ""
    if lv:
        findings = lv.get("findings", [])
        if findings:
            rows = []
            for f in findings:
                rows.append(
                    f"<tr>"
                    f"<td>{_badge(f.get('severity', 'LOW'))}</td>"
                    f"<td><strong>{esc(f.get('status', ''))}</strong></td>"
                    f"<td class='mono'>{esc(f.get('rel_path', ''))}</td>"
                    f"<td class='mono'>{esc(_short(f.get('old_hash')))}</td>"
                    f"<td class='mono'>{esc(_short(f.get('new_hash')))}</td>"
                    f"<td class='mono'>{esc(f.get('old_mode') or '—')} → {esc(f.get('new_mode') or '—')}</td>"
                    f"<td>{esc(f.get('reason', ''))}</td>"
                    f"</tr>"
                )
            findings_html = (
                "<section><h2>Live SHA-256 Verification Findings</h2>"
                f"<p class='meta'>Scanned at {esc(lv.get('scanned_at', ''))} · "
                f"Intact: {lv.get('unchanged', 0)} · Created: {lv.get('created', 0)} · "
                f"Modified: {lv.get('modified', 0)} · Deleted: {lv.get('deleted', 0)} · "
                f"Metadata: {lv.get('permission_changed', 0)}</p>"
                "<table><thead><tr><th>Severity</th><th>Status</th><th>Path</th>"
                "<th>Baseline SHA-256</th><th>Live SHA-256</th><th>Mode</th><th>Reason</th></tr></thead>"
                f"<tbody>{''.join(rows)}</tbody></table></section>"
            )
        else:
            findings_html = (
                "<section><h2>Live SHA-256 Verification Findings</h2>"
                f"<p class='clean-banner'>All {lv.get('unchanged', 0)} baseline files verified intact. "
                "Zero unauthorized changes detected.</p></section>"
            )

    event_rows = []
    for ev in events:
        event_rows.append(
            f"<tr>"
            f"<td class='mono nowrap'>{esc((ev.get('detected_at') or '')[:19].replace('T', ' '))}</td>"
            f"<td>{_badge(ev.get('severity', 'LOW'))}</td>"
            f"<td><strong>{esc(ev.get('event_type', ''))}</strong></td>"
            f"<td class='mono'>{esc(ev.get('rel_path', ''))}</td>"
            f"<td class='mono'>{esc(_short(ev.get('old_hash')))} → {esc(_short(ev.get('new_hash')))}</td>"
            f"<td>{esc(ev.get('source', ''))}</td>"
            f"<td>{'Yes' if ev.get('acknowledged') else 'Open'}</td>"
            f"<td>{esc(ev.get('ack_note') or ev.get('reason') or '')}</td>"
            f"</tr>"
        )
    events_table = (
        "<table><thead><tr><th>Detected (UTC)</th><th>Severity</th><th>Type</th>"
        "<th>Path</th><th>SHA-256 Delta</th><th>Source</th><th>Ack</th><th>Detail / Note</th></tr></thead>"
        f"<tbody>{''.join(event_rows)}</tbody></table>"
        if event_rows
        else "<p class='meta'>No recorded change events in scope.</p>"
    )

    baseline_block = (
        f"<div class='kv'><span>Baseline</span><strong>{esc(bl['name'])} (#{bl['id']})</strong></div>"
        f"<div class='kv'><span>Baseline Files</span><strong>{bl['file_count']} ({format_bytes(bl['total_bytes'])})</strong></div>"
        f"<div class='kv'><span>Manifest SHA-256</span><strong class='mono'>{esc(bl['manifest_sha256'])}</strong></div>"
        if bl
        else "<div class='kv'><span>Baseline</span><strong>None selected</strong></div>"
    )

    notes_block = (
        f"<section><h2>Analyst Notes</h2><p class='notes'>{esc(report['notes'])}</p></section>"
        if report.get("notes")
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{esc(report['title'])} — FileGuard</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 32px; line-height: 1.5; }}
  .sheet {{ max-width: 1180px; margin: 0 auto; background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 36px 40px; box-shadow: 0 2px 12px rgba(15,23,42,0.05); }}
  header {{ display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f172a; padding-bottom: 20px; margin-bottom: 24px; }}
  h1 {{ margin: 4px 0 6px; font-size: 24px; letter-spacing: -0.02em; }}
  h2 {{ font-size: 16px; margin: 28px 0 12px; color: #0f172a; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; }}
  .brand {{ font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.1em; color: #0d9488; }}
  .meta {{ color: #475569; font-size: 13px; margin: 0 0 12px; }}
  .score-box {{ text-align: right; }}
  .score-val {{ font-size: 36px; font-weight: 700; color: {score_color}; line-height: 1; }}
  .score-label {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: #64748b; margin-top: 4px; }}
  .grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 20px; }}
  .card {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px; }}
  .card .num {{ font-size: 24px; font-weight: 700; }}
  .card .lbl {{ font-size: 12px; color: #64748b; }}
  .kv-box {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px 18px; margin-bottom: 20px; }}
  .kv {{ display: flex; justify-content: space-between; gap: 16px; padding: 4px 0; font-size: 13px; border-bottom: 1px dashed #e2e8f0; }}
  .kv:last-child {{ border-bottom: none; }}
  .kv span {{ color: #64748b; }}
  .mono {{ font-family: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11.5px; overflow-wrap: anywhere; }}
  .nowrap {{ white-space: nowrap; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }}
  th {{ background: #f1f5f9; font-weight: 600; color: #334155; font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.04em; }}
  .clean-banner {{ background: #ecfdf5; border: 1px solid #a7f3d0; color: #065f46; padding: 12px 16px; border-radius: 8px; font-weight: 500; }}
  .notes {{ white-space: pre-wrap; background: #f8fafc; border: 1px solid #e2e8f0; padding: 14px 16px; border-radius: 8px; font-size: 13.5px; }}
  footer {{ margin-top: 32px; padding-top: 14px; border-top: 1px solid #e2e8f0; font-size: 11.5px; color: #64748b; display: flex; justify-content: space-between; }}
  @media print {{ body {{ padding: 0; background: #fff; }} .sheet {{ border: none; box-shadow: none; padding: 12px; }} }}
</style>
</head>
<body>
<div class="sheet">
  <header>
    <div>
      <div class="brand">FileGuard · Endpoint Integrity Report</div>
      <h1>{esc(report['title'])}</h1>
      <p class="meta">Report #{report['id']} · Analyst: {esc(report['analyst'])} · Generated: {esc(report['created_at'])}</p>
    </div>
    <div class="score-box">
      <div class="score-val">{score:.1f}%</div>
      <div class="score-label">Integrity Score</div>
    </div>
  </header>

  <div class="kv-box">
    <div class="kv"><span>Scope Directory</span><strong class="mono">{esc(s.get('scope_directory', ''))}</strong></div>
    {baseline_block}
  </div>

  <div class="grid">
    <div class="card"><div class="num" style="color:#e11d48">{sev.get('CRITICAL', 0)}</div><div class="lbl">Critical Events</div></div>
    <div class="card"><div class="num" style="color:#ea580c">{sev.get('HIGH', 0)}</div><div class="lbl">High Events</div></div>
    <div class="card"><div class="num" style="color:#d97706">{sev.get('MEDIUM', 0)}</div><div class="lbl">Medium Events</div></div>
    <div class="card"><div class="num">{s.get('unacknowledged_events', 0)}</div><div class="lbl">Open / Unacknowledged</div></div>
  </div>

  {notes_block}
  {findings_html}
  <section>
    <h2>Event History & Forensic Evidence ({len(events)} entries)</h2>
    {events_table}
  </section>

  <footer>
    <span>FileGuard File Integrity Monitoring System</span>
    <span>Algorithm: SHA-256 · Verification: Cryptographic Manifest</span>
  </footer>
</div>
</body>
</html>"""
