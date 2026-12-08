"use strict";

(() => {
  const state = {
    monitors: [],
    incidents: [],
    overview: null,
    expandedHistory: new Set(),
    demoMode: false,
    sweeping: false,
  };

  const els = {
    demoBadge: document.getElementById("demo-badge"),
    themeToggleBtn: document.getElementById("theme-toggle-btn"),
    themeIcon: document.getElementById("theme-icon"),
    themeLabel: document.getElementById("theme-label"),
    sweepNowBtn: document.getElementById("sweep-now-btn"),
    sweepBtnText: document.getElementById("sweep-btn-text"),
    addMonitorBtn: document.getElementById("add-monitor-btn"),
    systemBeacon: document.getElementById("system-beacon"),
    systemStatusText: document.getElementById("system-status-text"),
    lastSweepText: document.getElementById("last-sweep-text"),
    metricUptime: document.getElementById("metric-uptime"),
    metricCounts: document.getElementById("metric-counts"),
    metricLatency: document.getElementById("metric-latency"),
    metricIncidents: document.getElementById("metric-incidents"),
    monitorsGrid: document.getElementById("monitors-grid"),
    incidentsList: document.getElementById("incidents-list"),
    incidentCountPill: document.getElementById("incident-count-pill"),
    webhookForm: document.getElementById("webhook-form"),
    webhookProvider: document.getElementById("webhook-provider"),
    webhookEnabled: document.getElementById("webhook-enabled"),
    webhookUrl: document.getElementById("webhook-url"),
    previewWebhookBtn: document.getElementById("preview-webhook-btn"),
    payloadFormatTag: document.getElementById("payload-format-tag"),
    payloadPreview: document.getElementById("webhook-payload-preview"),
    modalBackdrop: document.getElementById("add-modal-backdrop"),
    closeModalBtn: document.getElementById("close-modal-btn"),
    cancelModalBtn: document.getElementById("cancel-modal-btn"),
    addMonitorForm: document.getElementById("add-monitor-form"),
    monName: document.getElementById("mon-name"),
    monUrl: document.getElementById("mon-url"),
    monMethod: document.getElementById("mon-method"),
    monInterval: document.getElementById("mon-interval"),
    monThreshold: document.getElementById("mon-threshold"),
    toastContainer: document.getElementById("toast-container"),
  };

  function showToast(message, kind = "ok") {
    const toast = document.createElement("div");
    toast.className = `toast toast-${kind}`;
    toast.textContent = message;
    els.toastContainer.appendChild(toast);
    setTimeout(() => {
      toast.remove();
    }, 4200);
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("pulsewatch_theme", theme);
    if (theme === "arctic") {
      els.themeIcon.textContent = "☾";
      els.themeLabel.textContent = "Midnight NOC";
    } else {
      els.themeIcon.textContent = "☀";
      els.themeLabel.textContent = "Arctic Light";
    }
  }

  function initTheme() {
    const saved = localStorage.getItem("pulsewatch_theme") || "midnight";
    applyTheme(saved);
  }

  async function apiJson(url, options = {}) {
    const resp = await fetch(url, {
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    });
    const text = await resp.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = null;
    }
    if (!resp.ok) {
      let detail = `HTTP ${resp.status}`;
      if (data && data.detail) {
        if (Array.isArray(data.detail)) {
          detail = data.detail.map((d) => d.msg || JSON.stringify(d)).join("; ");
        } else {
          detail = String(data.detail);
        }
      }
      const err = new Error(detail);
      err.status = resp.status;
      throw err;
    }
    return data;
  }

  function formatShortTime(isoStr) {
    if (!isoStr) return "—";
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return isoStr;
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  function buildSparklineSvg(history, thresholdMs, status) {
    const svgNS = "http://www.w3.org/2000/svg";
    const width = 320;
    const height = 46;
    const padY = 5;

    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    svg.setAttribute("class", "sparkline-svg");
    svg.setAttribute("preserveAspectRatio", "none");

    const pointsData = history && history.length > 0 ? history : [{ latency_ms: 0, ok: true }];
    const latencies = pointsData.map((p) => Number(p.latency_ms) || 0);
    const maxVal = Math.max(...latencies, thresholdMs * 0.6, 50);
    const minVal = 0;
    const span = Math.max(1, maxVal - minVal);

    // Threshold dashed guide line
    const threshY = height - padY - ((Math.min(thresholdMs, maxVal) - minVal) / span) * (height - padY * 2);
    const guide = document.createElementNS(svgNS, "line");
    guide.setAttribute("x1", "0");
    guide.setAttribute("x2", String(width));
    guide.setAttribute("y1", threshY.toFixed(1));
    guide.setAttribute("y2", threshY.toFixed(1));
    guide.setAttribute("stroke", "rgba(148, 163, 184, 0.25)");
    guide.setAttribute("stroke-dasharray", "3 3");
    guide.setAttribute("stroke-width", "1");
    svg.appendChild(guide);

    const coords = latencies.map((val, idx) => {
      const x = latencies.length === 1 ? width / 2 : (idx / (latencies.length - 1)) * width;
      const y = height - padY - ((val - minVal) / span) * (height - padY * 2);
      return [x, y];
    });

    const strokeColor =
      status === "DOWN"
        ? "var(--status-down)"
        : status === "DEGRADED"
        ? "var(--status-degraded)"
        : "var(--accent-cyan)";

    const polyPoints = coords.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(" ");

    // Area fill
    const areaPath = document.createElementNS(svgNS, "polygon");
    const areaPoints = `0,${height} ${polyPoints} ${width},${height}`;
    areaPath.setAttribute("points", areaPoints);
    areaPath.setAttribute(
      "fill",
      status === "DOWN"
        ? "rgba(244, 63, 94, 0.14)"
        : status === "DEGRADED"
        ? "rgba(245, 158, 11, 0.14)"
        : "rgba(56, 189, 248, 0.14)"
    );
    svg.appendChild(areaPath);

    // Line
    const polyline = document.createElementNS(svgNS, "polyline");
    polyline.setAttribute("fill", "none");
    polyline.setAttribute("stroke", strokeColor);
    polyline.setAttribute("stroke-width", "2");
    polyline.setAttribute("stroke-linejoin", "round");
    polyline.setAttribute("stroke-linecap", "round");
    polyline.setAttribute("points", polyPoints);
    svg.appendChild(polyline);

    // Latest point dot
    const last = coords[coords.length - 1];
    const dot = document.createElementNS(svgNS, "circle");
    dot.setAttribute("cx", last[0].toFixed(1));
    dot.setAttribute("cy", last[1].toFixed(1));
    dot.setAttribute("r", "3.2");
    dot.setAttribute("fill", strokeColor);
    svg.appendChild(dot);

    return svg;
  }

  function renderOverview(ov) {
    state.demoMode = Boolean(ov.demo_mode);
    els.demoBadge.classList.toggle("hidden", !state.demoMode);

    els.systemStatusText.textContent = ov.system_status;
    els.systemBeacon.className = "beacon " + (ov.system_status === "DEGRADED" ? "beacon-degraded" : "beacon-up");
    if (ov.down_count > 0) {
      els.systemBeacon.className = "beacon beacon-down";
    }
    els.lastSweepText.textContent = `Last sweep: ${formatShortTime(ov.last_sweep_at)}`;
    els.metricUptime.textContent = `${ov.global_uptime_pct.toFixed(2)}%`;
    els.metricCounts.textContent = `${ov.up_count} UP · ${ov.degraded_count} DEGRADED · ${ov.down_count} DOWN`;
    els.metricLatency.textContent = `${ov.mean_latency_ms.toFixed(1)} ms`;
    els.metricIncidents.textContent = String(ov.active_incidents);
  }

  function renderMonitors() {
    els.monitorsGrid.replaceChildren();

    if (state.monitors.length === 0) {
      const empty = document.createElement("div");
      empty.className = "panel";
      empty.textContent = "No endpoints monitored yet. Click + Add Endpoint to begin.";
      els.monitorsGrid.appendChild(empty);
      return;
    }

    for (const mon of state.monitors) {
      const card = document.createElement("article");
      const statusLower = mon.status.toLowerCase();
      card.className = `monitor-card is-${statusLower}`;

      // Top row
      const top = document.createElement("div");
      top.className = "mon-top";

      const identity = document.createElement("div");
      identity.className = "mon-identity";

      const beacon = document.createElement("span");
      beacon.className = `beacon beacon-${statusLower === "pending" ? "degraded" : statusLower}`;
      identity.appendChild(beacon);

      const nameWrap = document.createElement("div");
      nameWrap.style.minWidth = "0";
      const title = document.createElement("div");
      title.className = "mon-name";
      title.textContent = mon.name;

      const urlEl = document.createElement("div");
      urlEl.className = "mon-url mono";
      urlEl.textContent = `${mon.method} ${mon.url}`;
      urlEl.title = mon.url;

      nameWrap.appendChild(title);
      nameWrap.appendChild(urlEl);
      identity.appendChild(nameWrap);

      const badges = document.createElement("div");
      badges.className = "mon-badges";

      const codeBadge = document.createElement("span");
      codeBadge.className = `badge badge-${statusLower === "pending" ? "degraded" : statusLower}`;
      codeBadge.textContent = mon.last_status_code ? `${mon.last_status_code} ${mon.status}` : mon.status;
      badges.appendChild(codeBadge);

      const sslBadge = document.createElement("span");
      let sslClass = "badge badge-ssl";
      if (mon.ssl_days_left !== null) {
        if (mon.ssl_days_left <= 7) sslClass += " ssl-crit";
        else if (mon.ssl_days_left <= 30) sslClass += " ssl-warn";
      }
      sslBadge.className = sslClass;
      sslBadge.textContent = mon.ssl_days_left !== null ? `SSL: ${mon.ssl_days_left}d` : "SSL: —";
      badges.appendChild(sslBadge);

      top.appendChild(identity);
      top.appendChild(badges);
      card.appendChild(top);

      // Metrics row
      const metrics = document.createElement("div");
      metrics.className = "mon-metrics";

      const latVal = mon.last_latency_ms;
      const latClass =
        latVal === null
          ? ""
          : mon.status === "DOWN" || latVal > mon.latency_threshold_ms
          ? "val-down"
          : latVal > mon.latency_threshold_ms * 0.7
          ? "val-degraded"
          : "val-up";
      const metricItems = [
        ["LATENCY", latVal !== null ? `${latVal.toFixed(1)} ms` : "—", latClass],
        ["UPTIME", `${mon.uptime_pct.toFixed(1)}%`, mon.uptime_pct >= 99 ? "val-up" : mon.uptime_pct >= 90 ? "val-degraded" : "val-down"],
        ["THRESHOLD", `${mon.latency_threshold_ms} ms`, ""],
      ];
      for (const [labelText, valText, extraClass] of metricItems) {
        const cell = document.createElement("div");
        cell.className = "metric-cell";
        const lbl = document.createElement("span");
        lbl.className = "metric-cell-label";
        lbl.textContent = labelText;
        const val = document.createElement("span");
        val.className = `metric-cell-val mono ${extraClass}`.trim();
        val.textContent = valText;
        cell.appendChild(lbl);
        cell.appendChild(val);
        metrics.appendChild(cell);
      }
      card.appendChild(metrics);

      // Sparkline
      const sparkWrap = document.createElement("div");
      sparkWrap.className = "sparkline-wrap";
      const sparkHead = document.createElement("div");
      sparkHead.className = "sparkline-header mono";
      const leftSpan = document.createElement("span");
      leftSpan.textContent = `LATENCY SPARKLINE (${mon.history.length} PROBES)`;
      const rightSpan = document.createElement("span");
      rightSpan.textContent = formatShortTime(mon.last_checked_at);
      sparkHead.appendChild(leftSpan);
      sparkHead.appendChild(rightSpan);
      sparkWrap.appendChild(sparkHead);
      sparkWrap.appendChild(buildSparklineSvg(mon.history, mon.latency_threshold_ms, mon.status));
      card.appendChild(sparkWrap);

      // Actions row
      const actions = document.createElement("div");
      actions.className = "mon-actions";

      const leftActs = document.createElement("div");
      leftActs.className = "mon-actions-left";

      const probeBtn = document.createElement("button");
      probeBtn.type = "button";
      probeBtn.className = "btn btn-secondary btn-sm";
      probeBtn.textContent = "Probe Now";
      probeBtn.addEventListener("click", () => handleSingleProbe(mon.id, probeBtn));
      leftActs.appendChild(probeBtn);

      const histBtn = document.createElement("button");
      histBtn.type = "button";
      histBtn.className = "btn btn-ghost btn-sm";
      const isExpanded = state.expandedHistory.has(mon.id);
      histBtn.textContent = isExpanded ? "Hide History" : "Check History";
      histBtn.addEventListener("click", () => {
        if (state.expandedHistory.has(mon.id)) {
          state.expandedHistory.delete(mon.id);
        } else {
          state.expandedHistory.add(mon.id);
        }
        renderMonitors();
      });
      leftActs.appendChild(histBtn);

      const rightActs = document.createElement("div");
      rightActs.className = "mon-actions-right";

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn btn-danger-ghost btn-sm";
      delBtn.textContent = "Remove";
      delBtn.addEventListener("click", () => handleDeleteMonitor(mon.id, mon.name));
      rightActs.appendChild(delBtn);

      actions.appendChild(leftActs);
      actions.appendChild(rightActs);
      card.appendChild(actions);

      // Expandable History Drawer
      if (isExpanded) {
        const drawer = document.createElement("div");
        drawer.className = "history-drawer";
        const table = document.createElement("table");
        table.className = "history-table mono";

        const thead = document.createElement("thead");
        const headRow = document.createElement("tr");
        for (const h of ["Time", "Code", "Latency", "Result"]) {
          const th = document.createElement("th");
          th.textContent = h;
          headRow.appendChild(th);
        }
        thead.appendChild(headRow);
        table.appendChild(thead);

        const tbody = document.createElement("tbody");
        const recent = [...mon.history].reverse().slice(0, 10);
        for (const pt of recent) {
          const tr = document.createElement("tr");
          const cells = [
            formatShortTime(pt.checked_at),
            pt.status_code !== null ? String(pt.status_code) : "ERR",
            `${pt.latency_ms.toFixed(1)} ms`,
            pt.ok ? "OK" : (pt.error_detail || "FAIL"),
          ];
          for (const c of cells) {
            const td = document.createElement("td");
            td.textContent = c;
            tr.appendChild(td);
          }
          tbody.appendChild(tr);
        }
        table.appendChild(tbody);
        drawer.appendChild(table);
        card.appendChild(drawer);
      }

      els.monitorsGrid.appendChild(card);
    }
  }

  function renderIncidents() {
    els.incidentsList.replaceChildren();
    els.incidentCountPill.textContent = String(state.incidents.length);

    if (state.incidents.length === 0) {
      const empty = document.createElement("div");
      empty.className = "incident-item";
      empty.textContent = "No incidents recorded. All probes within SLA.";
      els.incidentsList.appendChild(empty);
      return;
    }

    for (const inc of state.incidents) {
      const item = document.createElement("div");
      item.className = "incident-item";

      const top = document.createElement("div");
      top.className = "incident-top";

      const title = document.createElement("span");
      title.className = "incident-title";
      title.textContent = `${inc.monitor_name} — ${inc.title}`;

      const badge = document.createElement("span");
      const sevClass =
        inc.severity === "CRITICAL"
          ? "badge-down"
          : inc.severity === "WARNING"
          ? "badge-degraded"
          : "badge-up";
      badge.className = `badge ${sevClass}`;
      badge.textContent = inc.severity;

      top.appendChild(title);
      top.appendChild(badge);
      item.appendChild(top);

      const detail = document.createElement("p");
      detail.className = "incident-detail";
      detail.textContent = inc.detail;
      item.appendChild(detail);

      const meta = document.createElement("div");
      meta.className = "incident-meta mono";
      const timeText = document.createElement("span");
      timeText.textContent = inc.resolved_at
        ? `Opened ${formatShortTime(inc.created_at)} · Resolved ${formatShortTime(inc.resolved_at)}`
        : `Active since ${formatShortTime(inc.created_at)}`;

      const inspectBtn = document.createElement("button");
      inspectBtn.type = "button";
      inspectBtn.className = "btn btn-ghost btn-sm";
      inspectBtn.textContent = "Inspect Alert JSON";
      inspectBtn.addEventListener("click", () => {
        els.payloadFormatTag.textContent = inc.webhook_format;
        els.payloadPreview.textContent = inc.webhook_payload_json;
        showToast("Loaded incident webhook payload into inspector.", "ok");
      });

      meta.appendChild(timeText);
      meta.appendChild(inspectBtn);
      item.appendChild(meta);

      els.incidentsList.appendChild(item);
    }
  }

  async function loadAllData() {
    try {
      const [overview, monitors, incidents, webhook] = await Promise.all([
        apiJson("/api/overview"),
        apiJson("/api/monitors"),
        apiJson("/api/incidents"),
        apiJson("/api/webhook"),
      ]);
      state.overview = overview;
      state.monitors = monitors;
      state.incidents = incidents;

      renderOverview(overview);
      renderMonitors();
      renderIncidents();

      els.webhookProvider.value = webhook.provider;
      els.webhookEnabled.checked = Boolean(webhook.enabled);
      els.webhookUrl.value = webhook.webhook_url || "";
    } catch (err) {
      showToast(`Failed to load telemetry: ${err.message}`, "error");
    }
  }

  async function handleSweepAll() {
    if (state.sweeping) return;
    state.sweeping = true;
    els.sweepNowBtn.classList.add("sweeping");
    els.sweepNowBtn.disabled = true;
    els.sweepBtnText.textContent = "Probing Endpoints...";

    try {
      const res = await apiJson("/api/check-now", { method: "POST" });
      await loadAllData();
      showToast(`Live sweep complete (${res.swept} endpoints probed).`, "ok");
    } catch (err) {
      showToast(`Sweep failed: ${err.message}`, "error");
    } finally {
      state.sweeping = false;
      els.sweepNowBtn.classList.remove("sweeping");
      els.sweepNowBtn.disabled = false;
      els.sweepBtnText.textContent = "Run Live Sweep Now";
    }
  }

  async function handleSingleProbe(monitorId, btn) {
    const orig = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Probing...";
    try {
      const res = await apiJson(`/api/monitors/${monitorId}/probe`, { method: "POST" });
      await loadAllData();
      const r = res.result;
      showToast(
        `Probe: ${r.status} (${r.status_code ?? "ERR"}) in ${r.latency_ms.toFixed(1)} ms`,
        r.ok ? "ok" : "warn"
      );
    } catch (err) {
      showToast(`Probe error: ${err.message}`, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = orig;
    }
  }

  async function handleDeleteMonitor(monitorId, name) {
    if (state.demoMode) {
      showToast("Read-only public demo mode: removing monitors is disabled.", "warn");
      return;
    }
    try {
      await apiJson(`/api/monitors/${monitorId}`, { method: "DELETE" });
      await loadAllData();
      showToast(`Removed monitor "${name}".`, "ok");
    } catch (err) {
      showToast(err.message, err.status === 403 ? "warn" : "error");
    }
  }

  async function loadWebhookPreview() {
    const provider = els.webhookProvider.value;
    try {
      const res = await apiJson(`/api/webhook/test?provider=${encodeURIComponent(provider)}`, {
        method: "POST",
      });
      els.payloadFormatTag.textContent = res.provider;
      els.payloadPreview.textContent = JSON.stringify(res.payload, null, 2);
    } catch (err) {
      showToast(`Preview failed: ${err.message}`, "error");
    }
  }

  function openAddModal() {
    if (state.demoMode) {
      showToast("Read-only public demo mode: adding monitors is disabled.", "warn");
      return;
    }
    els.modalBackdrop.classList.remove("hidden");
    els.monName.focus();
  }

  function closeAddModal() {
    els.modalBackdrop.classList.add("hidden");
  }

  // Event Listeners
  els.themeToggleBtn.addEventListener("click", () => {
    const current = document.documentElement.getAttribute("data-theme") || "midnight";
    applyTheme(current === "midnight" ? "arctic" : "midnight");
  });

  els.sweepNowBtn.addEventListener("click", handleSweepAll);
  els.addMonitorBtn.addEventListener("click", openAddModal);
  els.closeModalBtn.addEventListener("click", closeAddModal);
  els.cancelModalBtn.addEventListener("click", closeAddModal);
  els.modalBackdrop.addEventListener("click", (e) => {
    if (e.target === els.modalBackdrop) closeAddModal();
  });

  els.addMonitorForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const submitBtn = document.getElementById("submit-monitor-btn");
    const origText = submitBtn.textContent;
    submitBtn.disabled = true;
    submitBtn.textContent = "Probing...";
    const payload = {
      name: els.monName.value.trim(),
      url: els.monUrl.value.trim(),
      method: els.monMethod.value,
      interval_sec: Number(els.monInterval.value) || 60,
      latency_threshold_ms: Number(els.monThreshold.value) || 800,
    };
    try {
      await apiJson("/api/monitors", { method: "POST", body: JSON.stringify(payload) });
      els.addMonitorForm.reset();
      closeAddModal();
      await loadAllData();
      showToast(`Monitor "${payload.name}" created and probed.`, "ok");
    } catch (err) {
      showToast(err.message, err.status === 403 ? "warn" : "error");
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = origText;
    }
  });

  els.previewWebhookBtn.addEventListener("click", loadWebhookPreview);
  els.webhookProvider.addEventListener("change", loadWebhookPreview);

  els.webhookForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (state.demoMode) {
      showToast("Read-only public demo mode: saving webhooks is disabled.", "warn");
      return;
    }
    try {
      await apiJson("/api/webhook", {
        method: "PUT",
        body: JSON.stringify({
          provider: els.webhookProvider.value,
          webhook_url: els.webhookUrl.value.trim(),
          enabled: els.webhookEnabled.checked,
        }),
      });
      showToast("Webhook configuration saved.", "ok");
    } catch (err) {
      showToast(err.message, err.status === 403 ? "warn" : "error");
    }
  });

  document.addEventListener("keydown", (e) => {
    const tag = (e.target && e.target.tagName) || "";
    const inInput = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
    if (e.key === "Escape") {
      closeAddModal();
      return;
    }
    if (inInput || e.metaKey || e.ctrlKey || e.altKey) return;
    if (e.key.toLowerCase() === "r") {
      e.preventDefault();
      handleSweepAll();
    } else if (e.key.toLowerCase() === "n") {
      e.preventDefault();
      openAddModal();
    } else if (e.key.toLowerCase() === "t") {
      e.preventDefault();
      const current = document.documentElement.getAttribute("data-theme") || "midnight";
      applyTheme(current === "midnight" ? "arctic" : "midnight");
    }
  });

  // Boot
  initTheme();
  loadAllData();
  loadWebhookPreview();
})();
