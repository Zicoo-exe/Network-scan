const state = {
  tab: "dashboard",
  severityFilter: "All",
  page: 0,
  pageSize: 5,
  paused: false,
  expandedAlertId: null,
  data: null,
  timer: null,
  refreshSeconds: 4,
};

const SEV_COLORS = {
  Critical: "#c92b22",
  High: "#e37214",
  Medium: "#e0ad12",
  Low: "#53a332",
};

function showToast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.hidden = false;
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => { el.hidden = true; }, 2600);
}

function esc(str) {
  return String(str ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

async function fetchDashboard() {
  try {
    const res = await fetch("/api/dashboard");
    const data = await res.json();
    state.data = data;
    renderDashboard(data);
    if (state.tab === "reports") renderReports(data);
    if (state.tab === "settings") fillSettings(data.settings);
    const desired = Math.max(2, Number(data.settings?.refresh_seconds || 4));
    if (desired !== state.refreshSeconds) {
      state.refreshSeconds = desired;
      resetPolling();
    }
  } catch (err) {
    console.error("Failed to fetch dashboard:", err);
  }
}

async function fetchLogs() {
  const q = encodeURIComponent(document.getElementById("logSearchInput").value || "");
  const sev = encodeURIComponent(document.getElementById("logSeverityFilter").value || "all");
  const res = await fetch(`/api/logs?q=${q}&severity=${sev}`);
  const data = await res.json();
  const tbody = document.getElementById("fullLogsBody");
  tbody.innerHTML = data.logs.map((l) => `
    <tr>
      <td>${esc(l.time)}</td>
      <td>${esc(l.event)}</td>
      <td><span class="sev-badge sev-${esc(l.severity)}">${esc(l.severity)}</span></td>
      <td>${esc(l.username)}</td>
      <td>${esc(l.source)}</td>
      <td class="${String(l.outcome).includes("Fail") ? "outcome-fail" : "outcome-ok"}">${esc(l.outcome)}</td>
    </tr>
  `).join("") || `<tr><td colspan="6" class="muted-text">No matching logs.</td></tr>`;

  const host = state.data?.live_stats;
  if (host) {
    document.getElementById("hostMetaInfo").textContent =
      `${host.hostname} (${host.local_ip}) • ${host.active_connections} TCP conns • ${host.latency_ms ?? "—"} ms latency`;
  }
  const cbody = document.getElementById("connectionsBody");
  cbody.innerHTML = (data.connections || []).map((c) => `
    <tr>
      <td>${esc(c.local)}</td>
      <td>${esc(c.remote)}</td>
      <td>${esc(c.state)}</td>
      <td>${esc(c.pid)}</td>
    </tr>
  `).join("") || `<tr><td colspan="4" class="muted-text">No active external TCP connections sampled yet.</td></tr>`;
}

async function fetchThreats() {
  const res = await fetch("/api/threats");
  const data = await res.json();
  document.getElementById("blockedCountLabel").textContent = `${data.blocked_ips.length} blocked`;
  document.getElementById("threatsBody").innerHTML = data.threats.map((t) => `
    <tr>
      <td><strong>${esc(t.ip)}</strong></td>
      <td>${esc(t.top_type)}</td>
      <td>${t.alerts}</td>
      <td>
        <span class="sev-badge ${t.risk_score >= 60 ? "sev-Critical" : t.risk_score >= 30 ? "sev-High" : "sev-Medium"}">
          ${t.risk_score}/100
        </span>
      </td>
      <td>${esc(t.last_seen)}</td>
      <td>
        <button class="btn-sm ${t.blocked ? "success" : "danger"}" data-block-ip="${esc(t.ip)}">
          ${t.blocked ? "Unblock" : "Block IP"}
        </button>
      </td>
    </tr>
  `).join("");
}

function renderDashboard(data) {
  document.getElementById("kpiCritical").textContent = data.kpis.Critical;
  document.getElementById("kpiHigh").textContent = data.kpis.High;
  document.getElementById("kpiMedium").textContent = data.kpis.Medium;
  document.getElementById("kpiLow").textContent = data.kpis.Low;

  const ls = data.live_stats;
  document.getElementById("hostQuickStat").textContent =
    `Host Conns: ${ls.active_connections} • ${ls.latency_ms ?? "—"}ms`;

  document.getElementById("dsHost").textContent = ls.hostname || "—";
  document.getElementById("dsIp").textContent = ls.local_ip || "—";
  document.getElementById("dsGateway").textContent = ls.gateway || "—";
  document.getElementById("dsRx").textContent = `${ls.rx_kbps ?? 0} KB/s`;
  document.getElementById("dsTx").textContent = `${ls.tx_kbps ?? 0} KB/s`;
  document.getElementById("dsConns").textContent = ls.active_connections ?? 0;
  document.getElementById("dsListen").textContent = ls.listening_ports ?? 0;
  document.getElementById("dsLatency").textContent = ls.latency_ms != null ? `${ls.latency_ms} ms` : "—";
  document.getElementById("dsScan").textContent = ls.last_scan || "—";

  // Filter alerts
  const filtered = state.severityFilter === "All"
    ? data.alerts
    : data.alerts.filter((a) => a.severity === state.severityFilter);

  const totalPages = Math.max(1, Math.ceil(filtered.length / state.pageSize));
  if (state.page >= totalPages) state.page = 0;
  const start = state.page * state.pageSize;
  const slice = filtered.slice(start, start + state.pageSize);

  document.getElementById("activeFilterLabel").textContent = state.severityFilter;
  document.getElementById("clearFilterBtn").hidden = state.severityFilter === "All";
  document.getElementById("alertsPageInfo").textContent =
    filtered.length ? `Showing ${start + 1}-${Math.min(start + state.pageSize, filtered.length)} of ${filtered.length}` : "No alerts";

  const tbody = document.getElementById("activeAlertsBody");
  tbody.innerHTML = slice.map((a) => {
    const expanded = state.expandedAlertId === a.id;
    const row = `
      <tr data-alert-id="${a.id}">
        <td>${esc(a.time)}</td>
        <td><span class="status-dot dot-${esc(a.severity)}"></span>${esc(a.type)}</td>
        <td><span class="sev-badge sev-${esc(a.severity)}">${esc(a.severity)}</span></td>
        <td>${esc(a.source)}</td>
        <td>${esc(a.status)}</td>
      </tr>
    `;
    if (!expanded) return row;
    return row + `
      <tr class="alert-detail-row">
        <td colspan="5">
          <div class="detail-flex">
            <div>
              <strong>Details:</strong> ${esc(a.details)}
              <span class="muted-text"> (User: ${esc(a.username)} • Source: ${esc(a.origin)})</span>
            </div>
            <div class="detail-actions">
              <button class="btn-sm" data-action="status" data-id="${a.id}" data-status="Under Review">Investigate</button>
              <button class="btn-sm success" data-action="status" data-id="${a.id}" data-status="Resolved">Resolve</button>
              <button class="btn-sm danger" data-action="status" data-id="${a.id}" data-status="Blocked">Block IP</button>
            </div>
          </div>
        </td>
      </tr>
    `;
  }).join("");

  // Top offenses
  document.getElementById("topOffensesList").innerHTML = data.top_offenses.map((o) => `
    <li><span class="offense-name">${esc(o.name)}</span><span class="offense-count">${o.count}</span></li>
  `).join("");

  // Recent incidents
  document.getElementById("recentIncidentsList").innerHTML = data.recent_incidents.slice(0, 4).map((i) => `
    <li><span class="folder-icon">📁</span><span>${esc(i.title)}</span></li>
  `).join("");

  // Log timeline
  document.getElementById("logTimelineBody").innerHTML = data.log_timeline.slice(0, 7).map((l) => `
    <tr>
      <td>${esc(l.time)}</td>
      <td>${esc(l.event)}</td>
      <td>${esc(l.username)}</td>
      <td>${esc(l.source)}</td>
      <td class="${String(l.outcome).includes("Fail") || String(l.outcome).includes("Alert") ? "outcome-fail" : "outcome-ok"}">${esc(l.outcome)}</td>
    </tr>
  `).join("");

  renderLineChart("timeSeriesChart", data.time_series);
  renderDonut("donutChart", "donutLegend", data.distribution);
  renderBreakdownChart("breakdownChart", data.breakdown_series);
}

function renderLineChart(containerId, series) {
  const el = document.getElementById(containerId);
  const w = 360, h = 135, pad = 26;
  const maxVal = Math.max(6, ...series.flatMap((d) => [d.high, d.low]));
  const stepX = series.length > 1 ? (w - pad * 2) / (series.length - 1) : 0;

  const toPt = (i, v) => {
    const x = pad + i * stepX;
    const y = h - pad - (v / maxVal) * (h - pad * 1.8);
    return [x, y];
  };

  const highPts = series.map((d, i) => toPt(i, d.high));
  const lowPts = series.map((d, i) => toPt(i, d.low));
  const pathStr = (pts) => pts.map((p, i) => `${i === 0 ? "M" : "L"}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(" ");

  const gridLines = [0, 0.5, 1].map((t) => {
    const y = h - pad - t * (h - pad * 1.8);
    return `<line x1="${pad}" y1="${y}" x2="${w - pad}" y2="${y}" stroke="#2f3846" stroke-dasharray="2,3" />`;
  }).join("");

  const labels = series.map((d, i) => {
    const x = pad + i * stepX;
    return `<text x="${x}" y="${h - 6}" fill="#8e9aad" font-size="9" text-anchor="middle">${esc(d.label)}</text>`;
  }).join("");

  el.innerHTML = `
    <svg viewBox="0 0 ${w} ${h}" width="100%" height="100%">
      ${gridLines}
      <path d="${pathStr(highPts)}" fill="none" stroke="#f08a24" stroke-width="2.2" />
      <path d="${pathStr(lowPts)}" fill="none" stroke="#64b842" stroke-width="2.2" />
      ${highPts.map((p) => `<circle cx="${p[0]}" cy="${p[1]}" r="3" fill="#f08a24"/>`).join("")}
      ${lowPts.map((p) => `<circle cx="${p[0]}" cy="${p[1]}" r="3" fill="#64b842"/>`).join("")}
      ${labels}
    </svg>
  `;
}

function renderDonut(chartId, legendId, dist) {
  const keys = ["Critical", "High", "Medium", "Low"];
  const total = keys.reduce((s, k) => s + (dist[k] || 0), 0) || 1;
  const r = 52, cx = 75, cy = 75, stroke = 26;
  const circ = 2 * Math.PI * r;
  let offset = 0;

  const arcs = keys.map((k) => {
    const frac = (dist[k] || 0) / total;
    const len = frac * circ;
    const svg = `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${SEV_COLORS[k]}" stroke-width="${stroke}" stroke-dasharray="${len.toFixed(2)} ${circ.toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 ${cx} ${cy})" />`;
    offset += len;
    return svg;
  }).join("");

  document.getElementById(chartId).innerHTML = `
    <svg viewBox="0 0 150 150" width="150" height="150">
      <circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="#2a3240" stroke-width="${stroke}" />
      ${arcs}
    </svg>
  `;

  document.getElementById(legendId).innerHTML = keys.map((k) => `
    <div class="legend-row">
      <span class="legend-left"><span class="legend-swatch" style="background:${SEV_COLORS[k]}"></span>${k}</span>
      <strong>${dist[k] || 0}%</strong>
    </div>
  `).join("");
}

function renderBreakdownChart(containerId, series) {
  const el = document.getElementById(containerId);
  const w = 520, h = 140, pad = 28;
  const maxVal = Math.max(8, ...series.map((d) => d.high + d.critical));
  const stepX = series.length > 1 ? (w - pad * 2) / (series.length - 1) : 0;

  const pts = series.map((d, i) => [
    pad + i * stepX,
    h - pad - ((d.high + d.critical) / maxVal) * (h - pad * 1.6),
  ]);
  const line = pts.map((p, i) => `${i === 0 ? "M" : "L"}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(" ");
  const area = `${line} L${pts[pts.length - 1][0]},${h - pad} L${pts[0][0]},${h - pad} Z`;

  el.innerHTML = `
    <svg viewBox="0 0 ${w} ${h}" width="100%" height="100%">
      <defs>
        <linearGradient id="redGrad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#e04b3e" stop-opacity="0.35"/>
          <stop offset="100%" stop-color="#e04b3e" stop-opacity="0.02"/>
        </linearGradient>
      </defs>
      ${[0, 0.5, 1].map((t) => {
        const y = h - pad - t * (h - pad * 1.6);
        return `<line x1="${pad}" y1="${y}" x2="${w - pad}" y2="${y}" stroke="#2d3645" />`;
      }).join("")}
      <path d="${area}" fill="url(#redGrad)" />
      <path d="${line}" fill="none" stroke="#e0564a" stroke-width="2.2" />
      ${pts.map((p) => `<circle cx="${p[0]}" cy="${p[1]}" r="3.5" fill="#e0564a"/>`).join("")}
      ${series.map((d, i) => `<text x="${pad + i * stepX}" y="${h - 8}" fill="#8e9aad" font-size="10" text-anchor="middle">${esc(d.label)}</text>`).join("")}
    </svg>
  `;
}

function renderReports(data) {
  const ls = data.live_stats;
  const totalOpen = data.kpis.Critical + data.kpis.High + data.kpis.Medium + data.kpis.Low;
  document.getElementById("reportMetrics").innerHTML = `
    <div class="metric-box"><div class="label">Total Open Alerts</div><div class="val">${totalOpen}</div></div>
    <div class="metric-box"><div class="label">Active Host Connections</div><div class="val">${ls.active_connections}</div></div>
    <div class="metric-box"><div class="label">Unique Remote IPs</div><div class="val">${ls.unique_remote_ips}</div></div>
    <div class="metric-box"><div class="label">Listening Ports</div><div class="val">${ls.listening_ports}</div></div>
    <div class="metric-box"><div class="label">Blocked IPs</div><div class="val">${data.blocked_ips.length}</div></div>
    <div class="metric-box"><div class="label">Internet Latency</div><div class="val">${ls.latency_ms ?? "—"} ms</div></div>
  `;
}

function fillSettings(s) {
  document.getElementById("setMode").value = s.mode;
  document.getElementById("setRefresh").value = s.refresh_seconds;
  document.getElementById("setThreshold").value = s.conn_threshold;
  document.getElementById("setAutoMonitor").checked = !!s.auto_monitor;
}

function resetPolling() {
  clearInterval(state.timer);
  state.timer = setInterval(() => {
    if (state.paused) return;
    fetchDashboard();
    if (state.tab === "logs") fetchLogs();
    if (state.tab === "threats") fetchThreats();
  }, state.refreshSeconds * 1000);
}

// Event bindings
document.querySelectorAll(".nav-tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    state.tab = btn.dataset.tab;
    document.querySelectorAll(".nav-tab").forEach((b) => b.classList.toggle("active", b === btn));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${state.tab}`));
    if (state.tab === "logs") fetchLogs();
    if (state.tab === "threats") fetchThreats();
    if (state.tab === "reports" && state.data) renderReports(state.data);
    if (state.tab === "settings" && state.data) fillSettings(state.data.settings);
  });
});

document.getElementById("quickSettingsBtn").addEventListener("click", () => {
  document.querySelector('.nav-tab[data-tab="settings"]').click();
});

document.querySelectorAll(".kpi-card").forEach((card) => {
  card.addEventListener("click", () => {
    const f = card.dataset.filter;
    state.severityFilter = state.severityFilter === f ? "All" : f;
    state.page = 0;
    if (state.data) renderDashboard(state.data);
  });
});

document.getElementById("clearFilterBtn").addEventListener("click", () => {
  state.severityFilter = "All";
  state.page = 0;
  if (state.data) renderDashboard(state.data);
});

document.getElementById("activeAlertsBody").addEventListener("click", async (e) => {
  const actionBtn = e.target.closest("button[data-action='status']");
  if (actionBtn) {
    e.stopPropagation();
    const id = actionBtn.dataset.id;
    const status = actionBtn.dataset.status;
    await fetch(`/api/alerts/${id}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status }),
    });
    showToast(`Alert #${id} marked as ${status}`);
    fetchDashboard();
    return;
  }
  const row = e.target.closest("tr[data-alert-id]");
  if (row) {
    const id = Number(row.dataset.alertId);
    state.expandedAlertId = state.expandedAlertId === id ? null : id;
    if (state.data) renderDashboard(state.data);
  }
});

document.getElementById("threatsBody").addEventListener("click", async (e) => {
  const btn = e.target.closest("button[data-block-ip]");
  if (!btn) return;
  const ip = btn.dataset.blockIp;
  const res = await fetch("/api/threats/toggle-block", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ip }),
  });
  const data = await res.json();
  showToast(data.blocked ? `Blocked IP ${ip}` : `Unblocked IP ${ip}`);
  fetchThreats();
  fetchDashboard();
});

document.getElementById("simulateBtn").addEventListener("click", async () => {
  const res = await fetch("/api/simulate", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}",
  });
  const data = await res.json();
  showToast(`Injected ${data.alert.severity} alert: ${data.alert.type}`);
  fetchDashboard();
});

document.getElementById("refreshBtn").addEventListener("click", () => {
  fetchDashboard();
  if (state.tab === "logs") fetchLogs();
  if (state.tab === "threats") fetchThreats();
  showToast("Dashboard refreshed");
});

document.getElementById("prevPageBtn").addEventListener("click", () => {
  if (state.page > 0) { state.page--; renderDashboard(state.data); }
});
document.getElementById("nextPageBtn").addEventListener("click", () => {
  state.page++; renderDashboard(state.data);
});
document.getElementById("pauseBtn").addEventListener("click", (e) => {
  state.paused = !state.paused;
  e.target.classList.toggle("active", state.paused);
  document.getElementById("livePill").style.opacity = state.paused ? "0.45" : "1";
  showToast(state.paused ? "Live polling paused" : "Live polling resumed");
});

document.getElementById("logSearchInput").addEventListener("input", fetchLogs);
document.getElementById("logSeverityFilter").addEventListener("change", fetchLogs);

document.getElementById("settingsForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const payload = {
    mode: document.getElementById("setMode").value,
    refresh_seconds: Number(document.getElementById("setRefresh").value),
    conn_threshold: Number(document.getElementById("setThreshold").value),
    auto_monitor: document.getElementById("setAutoMonitor").checked,
  };
  await fetch("/api/settings", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  document.getElementById("settingsSavedMsg").textContent = "Saved!";
  setTimeout(() => { document.getElementById("settingsSavedMsg").textContent = ""; }, 2000);
  state.refreshSeconds = payload.refresh_seconds;
  resetPolling();
  showToast("Monitoring settings updated");
});

// Boot
fetchDashboard();
resetPolling();
