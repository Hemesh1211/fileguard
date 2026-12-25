/* FileGuard — Frontend Controller & Real-Time SSE Alert Client */

(() => {
  "use strict";

  const VIEW_META = {
    overview: {
      title: "Overview",
      subtitle: "Real-time SHA-256 endpoint integrity status and local alerts.",
    },
    targets: {
      title: "Monitored Targets",
      subtitle: "Configure directories watched recursively by the Watchdog observer.",
    },
    baselines: {
      title: "Baselines & Verification",
      subtitle: "Manage immutable SHA-256 snapshots and verify live disk integrity.",
    },
    compare: {
      title: "Baseline Comparison",
      subtitle: "Diff any two saved baselines or compare a baseline against the live filesystem.",
    },
    events: {
      title: "Change History & Alerts",
      subtitle: "Searchable audit log of created, modified, moved, deleted, and permission events.",
    },
    reports: {
      title: "Investigation Reports",
      subtitle: "Generate formal forensic reports and export as HTML, JSON, or CSV.",
    },
  };

  const state = {
    view: "overview",
    directories: [],
    baselines: [],
    reports: [],
    defaultIgnores: [],
    monitorRunning: false,
    currentManifestFiles: [],
    currentCompareChanges: [],
    activeDrawerEventId: null,
    sse: null,
    soundEnabled: localStorage.getItem("fg_sound") === "true",
    searchTimer: null,
  };

  // ── Utilities ──────────────────────────────────────────────────────────

  function $(id) {
    return document.getElementById(id);
  }

  function esc(val) {
    if (val === null || val === undefined) return "";
    return String(val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function shortHash(hash, len = 12) {
    if (!hash) return "—";
    return hash.length > len ? `${hash.slice(0, len)}…` : hash;
  }

  function fmtTime(iso) {
    if (!iso) return "—";
    return iso.replace("T", " ").slice(0, 19);
  }

  function fmtBytes(bytes) {
    if (bytes === null || bytes === undefined) return "—";
    const abs = Math.abs(bytes);
    if (abs < 1024) return `${bytes} B`;
    const units = ["KB", "MB", "GB", "TB"];
    let val = abs;
    for (const u of units) {
      val /= 1024;
      if (val < 1024) return `${bytes < 0 ? "-" : ""}${val.toFixed(1)} ${u}`;
    }
    return `${bytes} B`;
  }

  function fmtSizeDelta(oldSize, newSize) {
    if (oldSize === null || oldSize === undefined) {
      return newSize !== null && newSize !== undefined ? `+${fmtBytes(newSize)}` : "—";
    }
    if (newSize === null || newSize === undefined) return `-${fmtBytes(oldSize)}`;
    const diff = newSize - oldSize;
    if (diff === 0) return `${fmtBytes(newSize)} (0)`;
    return `${fmtBytes(newSize)} (${diff > 0 ? "+" : ""}${fmtBytes(diff)})`;
  }

  function hashDeltaHtml(oldHash, newHash) {
    if (!oldHash && newHash) {
      return `<span class="hash-chip text-sky">new: ${esc(shortHash(newHash, 10))}</span>`;
    }
    if (oldHash && !newHash) {
      return `<span class="hash-chip text-rose">was: ${esc(shortHash(oldHash, 10))}</span>`;
    }
    if (oldHash && newHash && oldHash === newHash) {
      return `<span class="hash-chip text-emerald">intact: ${esc(shortHash(newHash, 10))}</span>`;
    }
    if (oldHash && newHash) {
      return `<span class="hash-chip">${esc(shortHash(oldHash, 8))}</span> <span class="text-muted">→</span> <span class="hash-chip">${esc(shortHash(newHash, 8))}</span>`;
    }
    return "—";
  }

  function severityBadge(sev) {
    const s = sev || "LOW";
    return `<span class="badge sev-${esc(s)}">${esc(s)}</span>`;
  }

  function typeBadge(type) {
    const t = type || "MODIFIED";
    const label = t === "PERMISSION_CHANGED" ? "MODE" : t;
    return `<span class="badge type-${esc(t)}" title="${esc(t)}">${esc(label)}</span>`;
  }

  async function api(url, options = {}) {
    const cfg = {
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    };
    const resp = await fetch(url, cfg);
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || `Request failed (${resp.status})`);
    }
    return data;
  }

  function copyText(text, label = "SHA-256") {
    if (!navigator.clipboard) return;
    navigator.clipboard.writeText(text).then(() => {
      showToast("Copied", `${label} copied to clipboard.`, "ok", 2200);
    });
  }

  function playAlertChime(severity) {
    if (!state.soundEnabled) return;
    try {
      const Ctx = window.AudioContext || window.webkitAudioContext;
      if (!Ctx) return;
      const ctx = new Ctx();
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = "sine";
      osc.frequency.value = severity === "CRITICAL" ? 780 : severity === "HIGH" ? 640 : 520;
      gain.gain.setValueAtTime(0.08, ctx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.18);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start();
      osc.stop(ctx.currentTime + 0.2);
    } catch (_) {
      // AudioContext blocked until user gesture
    }
  }

  function showToast(title, body, variant = "info", duration = 4500) {
    const stack = $("toast-stack");
    const el = document.createElement("div");
    el.className = `toast toast-${variant}`;
    el.innerHTML = `
      <div class="toast-top">
        <span class="toast-title">${esc(title)}</span>
        <button class="icon-close" type="button" aria-label="Dismiss" style="font-size:16px">×</button>
      </div>
      <div class="toast-body">${esc(body)}</div>
    `;
    el.querySelector("button").addEventListener("click", () => el.remove());
    stack.prepend(el);
    // Cap visible toasts
    while (stack.children.length > 5) stack.lastChild.remove();
    if (duration > 0) {
      setTimeout(() => el.remove(), duration);
    }
  }

  // ── Navigation ─────────────────────────────────────────────────────────

  function switchView(view) {
    if (!VIEW_META[view]) return;
    state.view = view;
    document.querySelectorAll(".nav-item").forEach((b) => {
      b.classList.toggle("active", b.dataset.view === view);
    });
    document.querySelectorAll(".view").forEach((sec) => {
      sec.classList.toggle("active", sec.id === `view-${view}`);
    });
    $("page-title").textContent = VIEW_META[view].title;
    $("page-subtitle").textContent = VIEW_META[view].subtitle;

    if (view === "overview") loadOverview();
    if (view === "targets") loadDirectories();
    if (view === "baselines") loadBaselines();
    if (view === "compare") populateCompareSelects();
    if (view === "events") loadEvents();
    if (view === "reports") loadReports();
  }

  // ── Modals & Drawer ────────────────────────────────────────────────────

  function openModal(id) {
    $("modal-backdrop").classList.remove("hidden");
    document.querySelectorAll(".modal").forEach((m) => m.classList.add("hidden"));
    $(id).classList.remove("hidden");
  }

  function closeModals() {
    $("modal-backdrop").classList.add("hidden");
    document.querySelectorAll(".modal").forEach((m) => m.classList.add("hidden"));
    $("report-preview-frame").src = "about:blank";
  }

  function closeDrawer() {
    $("event-drawer").classList.add("hidden");
    state.activeDrawerEventId = null;
  }

  // ── Overview ───────────────────────────────────────────────────────────

  async function loadOverview() {
    try {
      const data = await api("/api/overview");
      const s = data.stats;
      state.directories = data.watched_dirs;
      state.defaultIgnores = data.default_ignore_patterns || [];
      $("desktop-notify-toggle").checked = Boolean(data.settings?.desktop_notifications);

      updateMonitorStatus(data.monitor);
      updateAlertBadge(s.unacknowledged_events);
      populateDirectoryFilters();

      $("kpi-files").textContent = s.tracked_files.toLocaleString();
      $("kpi-bytes").textContent = `${fmtBytes(s.tracked_bytes)} across active baselines`;
      $("kpi-dirs").textContent = s.watched_dirs_total.toLocaleString();
      $("kpi-dirs-meta").textContent = `${data.monitor.watched_count} active Watchdog watch${data.monitor.watched_count === 1 ? "" : "es"}`;
      $("kpi-unack").textContent = s.unacknowledged_events.toLocaleString();
      $("kpi-unack").className = `kpi-value tabular ${s.unacknowledged_events > 0 ? "text-amber" : "text-emerald"}`;
      $("kpi-total-events").textContent = `${s.events_total.toLocaleString()} total recorded events`;
      $("kpi-baselines").textContent = s.baselines_total.toLocaleString();
      $("kpi-reports").textContent = `${s.reports_total} investigation report${s.reports_total === 1 ? "" : "s"}`;

      // Severity breakdown bars
      const sc = s.severity_counts || {};
      const maxVal = Math.max(1, sc.CRITICAL || 0, sc.HIGH || 0, sc.MEDIUM || 0, sc.LOW || 0);
      for (const lvl of ["CRITICAL", "HIGH", "MEDIUM", "LOW"]) {
        const val = sc[lvl] || 0;
        const low = lvl.toLowerCase();
        $(`cnt-${low}`).textContent = val;
        $(`bar-${low}`).style.width = `${Math.round((val / maxVal) * 100)}%`;
      }

      renderOverviewEvents(data.recent_events || []);
    } catch (err) {
      showToast("Error loading overview", err.message, "critical");
    }
  }

  function renderOverviewEvents(events) {
    const tbody = $("overview-events-body");
    if (!events.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">No change events detected yet. Files match baseline integrity.</td></tr>`;
      return;
    }
    tbody.innerHTML = events
      .map(
        (ev) => `
        <tr data-event-id="${ev.id}" style="cursor:pointer">
          <td class="mono tabular">${esc(fmtTime(ev.detected_at))}</td>
          <td>${severityBadge(ev.severity)}</td>
          <td>${typeBadge(ev.event_type)}</td>
          <td class="path-cell">${esc(ev.rel_path)}</td>
          <td>${hashDeltaHtml(ev.old_hash, ev.new_hash)}</td>
          <td><span class="badge ${ev.acknowledged ? "state-ack" : "state-open"}">${ev.acknowledged ? "ACK" : "OPEN"}</span></td>
        </tr>`
      )
      .join("");
    tbody.querySelectorAll("tr[data-event-id]").forEach((row) => {
      row.addEventListener("click", () => openEventDrawer(Number(row.dataset.eventId)));
    });
  }

  function updateMonitorStatus(monitor) {
    state.monitorRunning = Boolean(monitor.running);
    const dot = $("watchdog-dot");
    const txt = $("watchdog-status-text");
    const btn = $("toggle-monitor-btn");
    if (state.monitorRunning) {
      dot.className = "status-dot online";
      txt.textContent = `Watching ${monitor.watched_count} dir${monitor.watched_count === 1 ? "" : "s"}`;
      btn.textContent = "Pause Monitor";
    } else {
      dot.className = "status-dot paused";
      txt.textContent = "Monitor paused";
      btn.textContent = "Resume Monitor";
    }
  }

  function updateAlertBadge(count) {
    const badge = $("sidebar-alert-badge");
    if (count > 0) {
      badge.textContent = count > 99 ? "99+" : String(count);
      badge.classList.remove("hidden");
    } else {
      badge.classList.add("hidden");
    }
  }

  function populateDirectoryFilters() {
    const dirOpts = state.directories
      .map((d) => `<option value="${d.id}">${esc(d.name)}</option>`)
      .join("");

    const keepVal = (el, html) => {
      const prev = el.value;
      el.innerHTML = html;
      if ([...el.options].some((o) => o.value === prev)) el.value = prev;
    };

    keepVal($("baseline-dir-filter"), `<option value="">All directories</option>${dirOpts}`);
    keepVal($("ev-filter-dir"), `<option value="">All targets</option>${dirOpts}`);
    keepVal($("rep-dir"), `<option value="">All monitored directories</option>${dirOpts}`);
    keepVal($("bl-dir-select"), dirOpts || `<option value="">No targets configured</option>`);
  }

  // ── Directories (Targets) ──────────────────────────────────────────────

  async function loadDirectories() {
    try {
      const data = await api("/api/directories");
      state.directories = data.directories || [];
      populateDirectoryFilters();
      const tbody = $("targets-body");
      if (!state.directories.length) {
        tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No monitored directories yet. Click "Add Directory" to start protecting a folder.</td></tr>`;
        return;
      }
      tbody.innerHTML = state.directories
        .map((d) => {
          const bl = d.active_baseline;
          const blInfo = bl
            ? `<strong>${esc(bl.name)}</strong><div class="mono-subtle">${bl.file_count} files · ${fmtBytes(bl.total_bytes)}</div>`
            : `<span class="text-muted">None yet</span>`;
          return `
            <tr>
              <td><strong>${esc(d.name)}</strong></td>
              <td class="path-cell">${esc(d.path)}</td>
              <td>${blInfo}</td>
              <td>${d.recursive ? "Recursive" : "Top-level"}</td>
              <td class="tabular">${d.unacknowledged_events > 0 ? `<span class="text-amber">${d.unacknowledged_events} open</span>` : `<span class="text-emerald">0</span>`}</td>
              <td><span class="badge ${d.enabled ? "state-active" : "state-paused"}">${d.enabled ? "ACTIVE" : "PAUSED"}</span></td>
              <td class="col-actions">
                <div class="row-actions">
                  ${bl ? `<button class="btn btn-sm btn-secondary" data-verify-bl="${bl.id}" type="button">Verify</button>` : ""}
                  <button class="btn btn-sm btn-secondary" data-bl-dir="${d.id}" type="button">Baseline</button>
                  <button class="btn btn-sm btn-ghost" data-toggle-dir="${d.id}" data-enabled="${d.enabled}" type="button">${d.enabled ? "Pause" : "Enable"}</button>
                  <button class="btn btn-sm btn-danger-outline" data-del-dir="${d.id}" data-name="${esc(d.name)}" type="button">Remove</button>
                </div>
              </td>
            </tr>`;
        })
        .join("");

      tbody.querySelectorAll("[data-verify-bl]").forEach((btn) => {
        btn.addEventListener("click", () => runVerify(Number(btn.dataset.verifyBl)));
      });
      tbody.querySelectorAll("[data-bl-dir]").forEach((btn) => {
        btn.addEventListener("click", () => {
          $("bl-dir-select").value = btn.dataset.blDir;
          $("bl-name").value = "";
          $("bl-desc").value = "";
          openModal("modal-create-baseline");
        });
      });
      tbody.querySelectorAll("[data-toggle-dir]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const id = Number(btn.dataset.toggleDir);
          const enabled = btn.dataset.enabled === "true";
          try {
            await api(`/api/directories/${id}`, {
              method: "PATCH",
              body: JSON.stringify({ enabled: !enabled }),
            });
            showToast("Target updated", `Directory monitoring ${enabled ? "paused" : "enabled"}.`, "ok", 2500);
            loadDirectories();
            loadOverview();
          } catch (err) {
            showToast("Update failed", err.message, "critical");
          }
        });
      });
      tbody.querySelectorAll("[data-del-dir]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const id = Number(btn.dataset.delDir);
          const name = btn.dataset.name;
          if (!confirm(`Stop monitoring "${name}" and remove its saved baselines? Your actual files on disk will NOT be touched.`)) return;
          try {
            await api(`/api/directories/${id}`, { method: "DELETE" });
            showToast("Target removed", `Removed "${name}" from monitoring.`, "ok", 2800);
            loadDirectories();
            loadOverview();
          } catch (err) {
            showToast("Remove failed", err.message, "critical");
          }
        });
      });
    } catch (err) {
      $("targets-body").innerHTML = `<tr><td colspan="7" class="empty-cell text-rose">Failed to load monitored targets: ${esc(err.message)}</td></tr>`;
      showToast("Error loading targets", err.message, "critical");
    }
  }

  // ── Baselines & Integrity Verification ─────────────────────────────────

  async function loadBaselines() {
    try {
      const dirId = $("baseline-dir-filter").value;
      const url = dirId ? `/api/baselines?watched_dir_id=${encodeURIComponent(dirId)}` : "/api/baselines";
      const data = await api(url);
      state.baselines = data.baselines || [];
      const tbody = $("baselines-body");
      if (!state.baselines.length) {
        tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">No baselines saved yet. Capture a baseline to enable SHA-256 verification.</td></tr>`;
        return;
      }
      tbody.innerHTML = state.baselines
        .map(
          (b) => `
          <tr>
            <td>
              <strong>${esc(b.name)}</strong>
              <div class="mono-subtle">${esc(b.watched_dir_name)}</div>
            </td>
            <td class="tabular" style="white-space:nowrap">
              <strong>${b.file_count.toLocaleString()}</strong>
              <div class="mono-subtle">${fmtBytes(b.total_bytes)}</div>
            </td>
            <td><span class="hash-chip" title="${esc(b.manifest_sha256)}">${esc(shortHash(b.manifest_sha256, 8))}</span></td>
            <td class="mono tabular" style="white-space:nowrap">${esc(fmtTime(b.created_at).slice(0, 16))}</td>
            <td><span class="badge ${b.is_active ? "state-active" : "state-ack"}">${b.is_active ? "ACTIVE" : "ARCHIVED"}</span></td>
            <td class="col-actions">
              <div class="row-actions">
                <button class="btn btn-sm btn-secondary" data-verify="${b.id}" type="button">Verify</button>
                <button class="btn btn-sm btn-secondary" data-manifest="${b.id}" type="button">Manifest</button>
                ${!b.is_active ? `<button class="btn btn-sm btn-ghost" data-activate="${b.id}" type="button">Activate</button>` : ""}
                <button class="btn btn-sm btn-danger-outline" data-del-bl="${b.id}" data-name="${esc(b.name)}" type="button">Delete</button>
              </div>
            </td>
          </tr>`
        )
        .join("");

      tbody.querySelectorAll("[data-verify]").forEach((btn) =>
        btn.addEventListener("click", () => runVerify(Number(btn.dataset.verify)))
      );
      tbody.querySelectorAll("[data-manifest]").forEach((btn) =>
        btn.addEventListener("click", () => openManifest(Number(btn.dataset.manifest)))
      );
      tbody.querySelectorAll("[data-activate]").forEach((btn) =>
        btn.addEventListener("click", async () => {
          try {
            await api(`/api/baselines/${btn.dataset.activate}/activate`, { method: "POST" });
            showToast("Baseline activated", "Watchdog observer reloaded with the selected baseline.", "ok", 2800);
            loadBaselines();
            loadOverview();
          } catch (err) {
            showToast("Activation failed", err.message, "critical");
          }
        })
      );
      tbody.querySelectorAll("[data-del-bl]").forEach((btn) =>
        btn.addEventListener("click", async () => {
          if (!confirm(`Delete baseline "${btn.dataset.name}"?`)) return;
          try {
            await api(`/api/baselines/${btn.dataset.delBl}`, { method: "DELETE" });
            showToast("Baseline deleted", `Deleted "${btn.dataset.name}".`, "ok", 2500);
            loadBaselines();
            loadOverview();
          } catch (err) {
            showToast("Delete failed", err.message, "critical");
          }
        })
      );
    } catch (err) {
      $("baselines-body").innerHTML = `<tr><td colspan="6" class="empty-cell text-rose">Failed to load baselines: ${esc(err.message)}</td></tr>`;
      showToast("Error loading baselines", err.message, "critical");
    }
  }

  async function runVerify(baselineId) {
    try {
      const res = await api(`/api/baselines/${baselineId}/verify`, {
        method: "POST",
        body: JSON.stringify({ record_events: true }),
      });
      switchView("baselines");
      renderVerifyBanner(res);
      if (res.is_clean) {
        showToast("Integrity verified", `All ${res.unchanged} files match SHA-256 baseline.`, "ok", 3500);
      } else {
        showToast(
          "Integrity drift detected",
          `${res.changed_total} difference${res.changed_total === 1 ? "" : "s"} found (score: ${res.integrity_score}%).`,
          "high",
          5000
        );
      }
      loadOverview();
    } catch (err) {
      showToast("Verification failed", err.message, "critical");
    }
  }

  function renderVerifyBanner(res) {
    const box = $("verify-result-container");
    box.classList.remove("hidden");
    const cls = res.is_clean ? "clean" : "alert";
    const rows = (res.changes || [])
      .map(
        (c) => `
        <tr>
          <td>${severityBadge(c.severity)}</td>
          <td>${typeBadge(c.status)}</td>
          <td class="path-cell">${esc(c.rel_path)}</td>
          <td>${hashDeltaHtml(c.old_hash, c.new_hash)}</td>
          <td class="mono">${esc(c.old_mode || "—")} → ${esc(c.new_mode || "—")}</td>
          <td>${esc(c.reason)}</td>
        </tr>`
      )
      .join("");

    box.innerHTML = `
      <div class="verify-banner ${cls}">
        <div class="verify-summary-row">
          <div>
            <strong>${res.is_clean ? "✓ Integrity Verified — Clean" : `⚠ ${res.changed_total} Integrity Finding${res.changed_total === 1 ? "" : "s"}`}</strong>
            <div class="mono-subtle">${esc(res.baseline.name)} · Scanned ${esc(fmtTime(res.scanned_at))} UTC · Intact: ${res.unchanged} · Created: ${res.created} · Modified: ${res.modified} · Deleted: ${res.deleted} · Mode: ${res.permission_changed}</div>
          </div>
          <div class="header-tools">
            <strong class="tabular ${res.is_clean ? "text-emerald" : "text-rose"}" style="font-size:18px">${res.integrity_score}%</strong>
            <button class="btn btn-sm btn-ghost" id="btn-dismiss-verify" type="button">Dismiss</button>
          </div>
        </div>
        ${
          res.changes && res.changes.length
            ? `<div class="table-wrap"><table class="data-table">
                 <thead><tr><th>Severity</th><th>Status</th><th>Path</th><th>SHA-256 Delta</th><th>Mode</th><th>Reason</th></tr></thead>
                 <tbody>${rows}</tbody>
               </table></div>`
            : ""
        }
      </div>
    `;
    $("btn-dismiss-verify").addEventListener("click", () => box.classList.add("hidden"));
  }

  async function openManifest(baselineId) {
    try {
      const data = await api(`/api/baselines/${baselineId}`);
      const bl = data.baseline;
      state.currentManifestFiles = data.files || [];
      $("modal-manifest-title").textContent = bl.name;
      $("modal-manifest-sub").textContent = `${bl.watched_dir_path} · ${bl.file_count} files · Manifest: ${bl.manifest_sha256}`;
      $("manifest-search").value = "";
      renderManifestRows("");
      openModal("modal-manifest");
    } catch (err) {
      showToast("Failed to load manifest", err.message, "critical");
    }
  }

  function renderManifestRows(query) {
    const q = query.trim().toLowerCase();
    const filtered = state.currentManifestFiles.filter(
      (f) => !q || f.rel_path.toLowerCase().includes(q) || f.sha256.toLowerCase().includes(q)
    );
    const tbody = $("manifest-body");
    if (!filtered.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">No files match your filter.</td></tr>`;
      return;
    }
    tbody.innerHTML = filtered
      .map(
        (f) => `
        <tr>
          <td class="path-cell">${esc(f.rel_path)}${f.is_symlink ? ` <span class="text-muted">→ ${esc(f.symlink_target || "")}</span>` : ""}</td>
          <td>
            <button class="hash-chip" style="cursor:pointer" data-copy-hash="${esc(f.sha256)}" title="Click to copy full SHA-256">
              ${esc(shortHash(f.sha256, 18))}
            </button>
          </td>
          <td class="mono tabular">${fmtBytes(f.size_bytes)}</td>
          <td class="mono">${esc(f.mode_octal)}</td>
          <td class="mono">${f.uid}:${f.gid}</td>
          <td class="mono tabular">${esc(fmtTime(f.mtime_iso))}</td>
        </tr>`
      )
      .join("");
    tbody.querySelectorAll("[data-copy-hash]").forEach((btn) =>
      btn.addEventListener("click", () => copyText(btn.dataset.copyHash, "Full SHA-256"))
    );
  }

  // ── Baseline Comparison ────────────────────────────────────────────────

  async function populateCompareSelects() {
    try {
      const data = await api("/api/baselines");
      state.baselines = data.baselines || [];
      const srcEl = $("compare-source");
      const tgtEl = $("compare-target");
      const opts = state.baselines
        .map((b) => `<option value="${b.id}">#${b.id} ${esc(b.name)} (${esc(b.watched_dir_name)})</option>`)
        .join("");

      const prevSrc = srcEl.value;
      const prevTgt = tgtEl.value;
      srcEl.innerHTML = opts || `<option value="">No baselines available</option>`;
      tgtEl.innerHTML = `<option value="live">Live Filesystem (Current Disk)</option>${opts}`;

      if ([...srcEl.options].some((o) => o.value === prevSrc)) srcEl.value = prevSrc;
      if ([...tgtEl.options].some((o) => o.value === prevTgt)) tgtEl.value = prevTgt;
    } catch (err) {
      showToast("Error loading baselines", err.message, "critical");
    }
  }

  async function runCompare() {
    const srcId = $("compare-source").value;
    const tgtVal = $("compare-target").value;
    if (!srcId) {
      showToast("Select a baseline", "Create a baseline first to compare states.", "info");
      return;
    }
    try {
      const res = await api("/api/baselines/compare", {
        method: "POST",
        body: JSON.stringify({
          source_baseline_id: Number(srcId),
          target_baseline_id: tgtVal === "live" ? null : Number(tgtVal),
        }),
      });
      $("compare-results").classList.remove("hidden");
      $("cmp-score").textContent = `${res.integrity_score}%`;
      $("cmp-score").className = `kpi-value tabular ${res.is_clean ? "text-emerald" : res.integrity_score >= 70 ? "text-amber" : "text-rose"}`;
      $("cmp-manifest-match").textContent = res.manifest_match ? "Manifest SHA-256 identical" : "Manifest SHA-256 differs";
      $("cmp-unchanged").textContent = res.unchanged.toLocaleString();
      $("cmp-modified").textContent = (res.modified + res.permission_changed).toLocaleString();
      $("cmp-meta-detail").textContent = `${res.modified} content · ${res.permission_changed} mode/owner`;
      $("cmp-add-del").textContent = (res.created + res.deleted).toLocaleString();
      $("cmp-add-del-detail").textContent = `${res.created} created · ${res.deleted} deleted`;

      state.currentCompareChanges = res.changes || [];
      $("cmp-filter-status").value = "";
      renderCompareRows("");
    } catch (err) {
      showToast("Comparison failed", err.message, "critical");
    }
  }

  function renderCompareRows(statusFilter) {
    const tbody = $("compare-diff-body");
    const rows = state.currentCompareChanges.filter((c) => !statusFilter || c.status === statusFilter);
    if (!rows.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No differences found for the selected filter. Both states match.</td></tr>`;
      return;
    }
    tbody.innerHTML = rows
      .map(
        (c) => `
        <tr>
          <td>${severityBadge(c.severity)}</td>
          <td>${typeBadge(c.status)}</td>
          <td class="path-cell">${esc(c.rel_path)}</td>
          <td>${c.old_hash ? `<span class="hash-chip" title="${esc(c.old_hash)}">${esc(shortHash(c.old_hash, 12))}</span>` : "—"}</td>
          <td>${c.new_hash ? `<span class="hash-chip" title="${esc(c.new_hash)}">${esc(shortHash(c.new_hash, 12))}</span>` : "—"}</td>
          <td class="mono">${fmtSizeDelta(c.old_size, c.new_size)}<div class="mono-subtle">${esc(c.old_mode || "—")} → ${esc(c.new_mode || "—")}</div></td>
          <td>${esc(c.reason)}</td>
        </tr>`
      )
      .join("");
  }

  // ── Events / Change History ────────────────────────────────────────────

  async function loadEvents() {
    const params = new URLSearchParams();
    const search = $("ev-search").value.trim();
    const dirId = $("ev-filter-dir").value;
    const type = $("ev-filter-type").value;
    const sev = $("ev-filter-severity").value;
    const ack = $("ev-filter-ack").value;

    if (search) params.set("search", search);
    if (dirId) params.set("watched_dir_id", dirId);
    if (type) params.set("event_type", type);
    if (sev) params.set("severity", sev);
    if (ack !== "") params.set("acknowledged", ack);
    params.set("limit", "250");

    try {
      const data = await api(`/api/events?${params.toString()}`);
      const events = data.events || [];
      $("ev-count-label").textContent = `Showing ${events.length} of ${data.total} event${data.total === 1 ? "" : "s"}`;
      const tbody = $("events-body");
      if (!events.length) {
        tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">No change events match the current filters.</td></tr>`;
        return;
      }
      tbody.innerHTML = events
        .map(
          (ev) => `
          <tr data-event-id="${ev.id}">
            <td class="mono tabular">${esc(fmtTime(ev.detected_at))}</td>
            <td>${severityBadge(ev.severity)}</td>
            <td>${typeBadge(ev.event_type)}</td>
            <td>${esc(ev.watched_dir_name || "—")}</td>
            <td class="path-cell">${esc(ev.rel_path)}</td>
            <td>${hashDeltaHtml(ev.old_hash, ev.new_hash)}</td>
            <td class="mono-subtle">${esc(ev.source)}</td>
            <td><span class="badge ${ev.acknowledged ? "state-ack" : "state-open"}">${ev.acknowledged ? "ACK" : "OPEN"}</span></td>
          </tr>`
        )
        .join("");

      tbody.querySelectorAll("tr[data-event-id]").forEach((row) =>
        row.addEventListener("click", () => openEventDrawer(Number(row.dataset.eventId)))
      );
    } catch (err) {
      showToast("Error loading events", err.message, "critical");
    }
  }

  async function openEventDrawer(eventId) {
    try {
      const data = await api(`/api/events/${eventId}`);
      const ev = data.event;
      state.activeDrawerEventId = ev.id;
      const sevEl = $("drawer-severity");
      sevEl.className = `badge sev-${ev.severity}`;
      sevEl.textContent = ev.severity;
      $("drawer-title").textContent = `${ev.event_type} · #${ev.id}`;

      const hashBlock = (label, val) => {
        if (!val) return "";
        return `
          <div>
            <div class="hash-box-label"><span>${label}</span><button class="link-btn" data-copy="${esc(val)}" type="button">Copy</button></div>
            <div class="hash-box">${esc(val)}</div>
          </div>`;
      };

      $("drawer-body").innerHTML = `
        <div class="detail-section">
          <h3>Event Metadata</h3>
          <div class="detail-kv"><span>Detected (UTC)</span><strong class="mono">${esc(ev.detected_at)}</strong></div>
          <div class="detail-kv"><span>Source</span><strong class="mono">${esc(ev.source)}</strong></div>
          <div class="detail-kv"><span>Target</span><strong>${esc(ev.watched_dir_name || "—")}</strong></div>
          <div class="detail-kv"><span>Relative Path</span><strong class="mono" style="overflow-wrap:anywhere;text-align:right">${esc(ev.rel_path)}</strong></div>
          ${ev.old_path ? `<div class="detail-kv"><span>Previous Path</span><strong class="mono" style="overflow-wrap:anywhere;text-align:right">${esc(ev.old_path)}</strong></div>` : ""}
          <div class="detail-kv"><span>Reason</span><strong style="text-align:right">${esc(ev.reason)}</strong></div>
        </div>

        <div class="detail-section">
          <h3>Cryptographic SHA-256 Evidence</h3>
          ${hashBlock("Previous SHA-256", ev.old_hash)}
          ${hashBlock("New SHA-256", ev.new_hash)}
          ${!ev.old_hash && !ev.new_hash ? `<div class="text-muted">No hash recorded</div>` : ""}
        </div>

        <div class="detail-section">
          <h3>OS Metadata Delta</h3>
          <div class="detail-kv"><span>Size</span><strong class="mono">${fmtSizeDelta(ev.old_size, ev.new_size)}</strong></div>
          <div class="detail-kv"><span>Permissions (Octal)</span><strong class="mono">${esc(ev.old_mode || "—")} → ${esc(ev.new_mode || "—")}</strong></div>
          <div style="margin-top:2px">
            <div class="hash-box-label"><span>Absolute Path</span><button class="link-btn" data-copy="${esc(ev.abs_path)}" type="button">Copy</button></div>
            <div class="hash-box" style="word-break:normal;overflow-wrap:anywhere">${esc(ev.abs_path)}</div>
          </div>
        </div>

        <div class="detail-section">
          <h3>Investigation Note &amp; Triage</h3>
          <textarea class="textarea-input" id="drawer-note" rows="3" placeholder="Add analyst verification note or ticket reference…">${esc(ev.ack_note || "")}</textarea>
          <div class="header-tools" style="justify-content:space-between;margin-top:4px">
            <span class="badge ${ev.acknowledged ? "state-ack" : "state-open"}">${ev.acknowledged ? "Acknowledged" : "Open Alert"}</span>
            <div class="header-tools">
              <button class="btn btn-sm btn-secondary" id="drawer-save-note" type="button">Save Note</button>
              <button class="btn btn-sm ${ev.acknowledged ? "btn-ghost" : "btn-primary"}" id="drawer-toggle-ack" type="button">
                ${ev.acknowledged ? "Reopen" : "Acknowledge"}
              </button>
            </div>
          </div>
        </div>
      `;

      $("drawer-body").querySelectorAll("[data-copy]").forEach((btn) =>
        btn.addEventListener("click", () => copyText(btn.dataset.copy, "SHA-256"))
      );
      $("drawer-save-note").addEventListener("click", async () => {
        try {
          const updated = await api(`/api/events/${ev.id}/ack`, {
            method: "POST",
            body: JSON.stringify({ acknowledged: ev.acknowledged, note: $("drawer-note").value }),
          });
          showToast("Note saved", `Updated note for event #${updated.event.id}.`, "ok", 2200);
          loadEvents();
        } catch (err) {
          showToast("Save failed", err.message, "critical");
        }
      });
      $("drawer-toggle-ack").addEventListener("click", async () => {
        try {
          const nextAck = !ev.acknowledged;
          await api(`/api/events/${ev.id}/ack`, {
            method: "POST",
            body: JSON.stringify({ acknowledged: nextAck, note: $("drawer-note").value }),
          });
          showToast(nextAck ? "Acknowledged" : "Reopened", `Event #${ev.id} status updated.`, "ok", 2200);
          openEventDrawer(ev.id);
          loadOverview();
          if (state.view === "events") loadEvents();
        } catch (err) {
          showToast("Update failed", err.message, "critical");
        }
      });

      $("event-drawer").classList.remove("hidden");
    } catch (err) {
      showToast("Error loading event", err.message, "critical");
    }
  }

  // ── Reports ────────────────────────────────────────────────────────────

  async function loadReports() {
    try {
      const [repData, blData] = await Promise.all([api("/api/reports"), api("/api/baselines")]);
      state.reports = repData.reports || [];
      state.baselines = blData.baselines || [];

      const repBl = $("rep-baseline");
      const prevBl = repBl.value;
      repBl.innerHTML =
        `<option value="">Auto (Active baseline)</option>` +
        state.baselines
          .map((b) => `<option value="${b.id}">#${b.id} ${esc(b.name)} (${esc(b.watched_dir_name)})</option>`)
          .join("");
      if ([...repBl.options].some((o) => o.value === prevBl)) repBl.value = prevBl;

      const tbody = $("reports-body");
      if (!state.reports.length) {
        tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No investigation reports generated yet. Use the form above to compile your first report.</td></tr>`;
        return;
      }
      tbody.innerHTML = state.reports
        .map((r) => {
          const s = r.summary || {};
          const score = s.integrity_score ?? 100;
          const scoreCls = score >= 95 ? "text-emerald" : score >= 70 ? "text-amber" : "text-rose";
          return `
            <tr>
              <td><strong>${esc(r.title)}</strong></td>
              <td>${esc(s.scope_name || "Global Scope")}</td>
              <td>${esc(r.analyst)}</td>
              <td class="tabular ${scoreCls}"><strong>${Number(score).toFixed(1)}%</strong></td>
              <td class="tabular">${s.total_events ?? 0}</td>
              <td class="mono tabular">${esc(fmtTime(r.created_at))}</td>
              <td class="col-actions">
                <div class="row-actions">
                  <button class="btn btn-sm btn-secondary" data-preview-rep="${r.id}" data-title="${esc(r.title)}" type="button">Preview</button>
                  <a class="btn btn-sm btn-ghost" href="/api/reports/${r.id}/export/html" download>HTML</a>
                  <a class="btn btn-sm btn-ghost" href="/api/reports/${r.id}/export/json" download>JSON</a>
                  <a class="btn btn-sm btn-ghost" href="/api/reports/${r.id}/export/csv" download>CSV</a>
                  <button class="btn btn-sm btn-danger-outline" data-del-rep="${r.id}" type="button">Delete</button>
                </div>
              </td>
            </tr>`;
        })
        .join("");

      tbody.querySelectorAll("[data-preview-rep]").forEach((btn) =>
        btn.addEventListener("click", () => {
          $("modal-rep-title").textContent = btn.dataset.title;
          $("report-preview-frame").src = `/api/reports/${btn.dataset.previewRep}/export/html?inline=1`;
          openModal("modal-report-preview");
        })
      );
      tbody.querySelectorAll("[data-del-rep]").forEach((btn) =>
        btn.addEventListener("click", async () => {
          if (!confirm("Delete this saved investigation report?")) return;
          try {
            await api(`/api/reports/${btn.dataset.delRep}`, { method: "DELETE" });
            showToast("Report deleted", "Saved report removed.", "ok", 2200);
            loadReports();
            loadOverview();
          } catch (err) {
            showToast("Delete failed", err.message, "critical");
          }
        })
      );
    } catch (err) {
      showToast("Error loading reports", err.message, "critical");
    }
  }

  // ── Real-Time SSE Alerts ───────────────────────────────────────────────

  function connectSSE() {
    if (state.sse) state.sse.close();
    const sseDot = $("sse-dot");
    const sseText = $("sse-status-text");

    const source = new EventSource("/api/alerts/stream");
    state.sse = source;

    source.addEventListener("connected", () => {
      sseDot.className = "status-dot small online";
      sseText.textContent = "Live alert stream active";
    });

    source.addEventListener("alert", (e) => {
      try {
        const ev = JSON.parse(e.data);
        const variant = ev.severity === "CRITICAL" ? "critical" : ev.severity === "HIGH" ? "high" : "info";
        showToast(`[${ev.severity}] ${ev.event_type}`, ev.rel_path, variant, 5500);
        playAlertChime(ev.severity);

        // Live refresh active views without disrupting modals/inputs
        loadOverview();
        if (state.view === "events") loadEvents();
        if (state.view === "targets") loadDirectories();
      } catch (_) {
        // Ignore malformed frame
      }
    });

    source.onerror = () => {
      sseDot.className = "status-dot small offline";
      sseText.textContent = "Stream reconnecting…";
    };
  }

  // ── Event Binding ──────────────────────────────────────────────────────

  function bindEvents() {
    document.querySelectorAll(".nav-item").forEach((btn) =>
      btn.addEventListener("click", () => switchView(btn.dataset.view))
    );

    $("btn-view-all-events").addEventListener("click", () => switchView("events"));

    $("toggle-monitor-btn").addEventListener("click", async () => {
      try {
        const endpoint = state.monitorRunning ? "/api/monitor/stop" : "/api/monitor/start";
        const status = await api(endpoint, { method: "POST" });
        updateMonitorStatus(status);
        showToast(
          status.running ? "Monitor active" : "Monitor paused",
          status.running ? "Watchdog real-time monitoring resumed." : "Real-time monitoring paused.",
          "ok",
          2600
        );
      } catch (err) {
        showToast("Monitor toggle failed", err.message, "critical");
      }
    });

    $("sound-toggle").checked = state.soundEnabled;
    $("sound-toggle").addEventListener("change", (e) => {
      state.soundEnabled = e.target.checked;
      localStorage.setItem("fg_sound", state.soundEnabled ? "true" : "false");
    });

    $("desktop-notify-toggle").addEventListener("change", async (e) => {
      try {
        const res = await api("/api/settings", {
          method: "PUT",
          body: JSON.stringify({ desktop_notifications: e.target.checked }),
        });
        if (e.target.checked && !res.has_notify_send) {
          showToast("Heads up", "notify-send is not installed on this host; alerts remain active in the browser.", "info", 4000);
        }
      } catch (err) {
        showToast("Setting update failed", err.message, "critical");
      }
    });

    // Quick actions
    $("btn-quick-baseline").addEventListener("click", () => {
      $("bl-name").value = "";
      $("bl-desc").value = "";
      openModal("modal-create-baseline");
    });
    $("btn-create-baseline-view").addEventListener("click", () => {
      $("bl-name").value = "";
      $("bl-desc").value = "";
      openModal("modal-create-baseline");
    });

    $("btn-quick-verify").addEventListener("click", () => {
      const targetDir = state.directories.find((d) => d.active_baseline);
      if (!targetDir) {
        showToast("No active baseline", "Add a directory and capture a baseline first.", "info");
        return;
      }
      runVerify(targetDir.active_baseline.id);
    });

    $("btn-open-add-dir").addEventListener("click", () => {
      $("add-dir-name").value = "";
      $("add-dir-path").value = "";
      $("add-dir-ignores").value = state.defaultIgnores.join(", ");
      openModal("modal-add-dir");
    });

    // Close modals & drawer
    document.querySelectorAll("[data-close-modal]").forEach((b) => b.addEventListener("click", closeModals));
    $("modal-backdrop").addEventListener("click", closeModals);
    $("btn-close-drawer").addEventListener("click", closeDrawer);
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        closeModals();
        closeDrawer();
      }
    });

    // Demo simulator buttons
    document.querySelectorAll("[data-demo]").forEach((btn) =>
      btn.addEventListener("click", async () => {
        const action = btn.dataset.demo;
        btn.disabled = true;
        try {
          const res = await api("/api/demo/simulate", {
            method: "POST",
            body: JSON.stringify({ action }),
          });
          showToast("Demo Sandbox", res.message, "ok", 2800);
        } catch (err) {
          showToast("Simulation failed", err.message, "critical");
        } finally {
          btn.disabled = false;
        }
      })
    );

    // Forms
    $("form-add-dir").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("/api/directories", {
          method: "POST",
          body: JSON.stringify({
            name: $("add-dir-name").value.trim(),
            path: $("add-dir-path").value.trim(),
            ignore_patterns: $("add-dir-ignores").value,
            recursive: $("add-dir-recursive").checked,
            create_initial_baseline: $("add-dir-baseline").checked,
          }),
        });
        closeModals();
        showToast("Target added", "Directory is now monitored by FileGuard.", "ok", 3000);
        loadDirectories();
        loadOverview();
      } catch (err) {
        showToast("Could not add target", err.message, "critical");
      }
    });

    $("form-create-baseline").addEventListener("submit", async (e) => {
      e.preventDefault();
      const dirId = Number($("bl-dir-select").value);
      if (!dirId) return;
      try {
        const res = await api("/api/baselines", {
          method: "POST",
          body: JSON.stringify({
            watched_dir_id: dirId,
            name: $("bl-name").value.trim(),
            description: $("bl-desc").value.trim(),
            set_active: $("bl-set-active").checked,
          }),
        });
        closeModals();
        showToast("Baseline captured", `${res.baseline.file_count} files hashed with SHA-256.`, "ok", 3200);
        loadBaselines();
        loadOverview();
      } catch (err) {
        showToast("Baseline failed", err.message, "critical");
      }
    });

    $("baseline-dir-filter").addEventListener("change", loadBaselines);
    $("manifest-search").addEventListener("input", (e) => renderManifestRows(e.target.value));

    $("btn-run-compare").addEventListener("click", runCompare);
    $("cmp-filter-status").addEventListener("change", (e) => renderCompareRows(e.target.value));

    // Event filters
    $("ev-search").addEventListener("input", () => {
      clearTimeout(state.searchTimer);
      state.searchTimer = setTimeout(loadEvents, 200);
    });
    ["ev-filter-dir", "ev-filter-type", "ev-filter-severity", "ev-filter-ack"].forEach((id) =>
      $(id).addEventListener("change", loadEvents)
    );

    const doAckAll = async () => {
      try {
        const res = await api("/api/events/ack-all", { method: "POST", body: JSON.stringify({}) });
        showToast("Acknowledged", `Marked ${res.acknowledged_count} alert(s) as acknowledged.`, "ok", 2600);
        loadOverview();
        if (state.view === "events") loadEvents();
      } catch (err) {
        showToast("Action failed", err.message, "critical");
      }
    };
    $("btn-ack-all").addEventListener("click", doAckAll);
    $("btn-ack-all-overview").addEventListener("click", doAckAll);

    $("btn-clear-acked").addEventListener("click", async () => {
      if (!confirm("Delete all acknowledged event records from history?")) return;
      try {
        const res = await api("/api/events?acknowledged_only=true", { method: "DELETE" });
        showToast("Cleared", `Removed ${res.deleted_count} acknowledged event(s).`, "ok", 2600);
        loadEvents();
        loadOverview();
      } catch (err) {
        showToast("Clear failed", err.message, "critical");
      }
    });

    // Report form
    $("report-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = $("btn-generate-report");
      btn.disabled = true;
      try {
        const res = await api("/api/reports", {
          method: "POST",
          body: JSON.stringify({
            title: $("rep-title").value.trim(),
            analyst: $("rep-analyst").value.trim(),
            watched_dir_id: $("rep-dir").value ? Number($("rep-dir").value) : null,
            baseline_id: $("rep-baseline").value ? Number($("rep-baseline").value) : null,
            notes: $("rep-notes").value.trim(),
            run_live_scan: $("rep-live-scan").checked,
          }),
        });
        $("rep-title").value = "";
        $("rep-notes").value = "";
        showToast("Report generated", `Saved investigation report #${res.report.id}.`, "ok", 3200);
        loadReports();
        loadOverview();
      } catch (err) {
        showToast("Report failed", err.message, "critical");
      } finally {
        btn.disabled = false;
      }
    });

    $("btn-print-report").addEventListener("click", () => {
      const frame = $("report-preview-frame");
      if (frame.contentWindow) frame.contentWindow.print();
    });
  }

  // ── Init ───────────────────────────────────────────────────────────────

  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    loadOverview();
    connectSSE();
  });
})();
