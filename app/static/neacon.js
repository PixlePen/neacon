/* Neacon · Nolden.Tech – Oberflächenlogik ohne Framework */
(() => {
  "use strict";
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => [...el.querySelectorAll(s)];
  const CSRF = document.querySelector('meta[name="csrf"]')?.content || "";
  const STATUS = { online: "Online", offline: "Offline", unknown: "Unbekannt", warning: "Warnung" };
  const SVC_STATUS = { online: "OK", offline: "Störung", unknown: "Unbekannt", warning: "Warnung" };
  const store = {
    get(k, d) { try { const v = localStorage.getItem(k); return v === null ? d : v; } catch (e) { return d; } },
    set(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* egal */ } },
  };
  // Server-Modus: alle Pfade einer Organisation liegen unter /o/<id> (data-base am <body>)
  const B = () => (document.body && document.body.dataset.base) || "";
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const fmtMs = (v) => (v === null || v === undefined ? "–" : Number(v) < 1 ? "< 1 ms" : `${Number(v) < 10 ? Number(v).toFixed(1) : Math.round(v)} ms`);
  const TH = () => (window.__NEACON_TH__ || { fail: 3, rec: 2 });

  async function api(url, opts = {}) {
    const res = await fetch(url, { headers: { "X-CSRF-Token": CSRF, Accept: "application/json" }, ...opts });
    if (!res.ok) {
      let msg = `HTTP ${res.status}`;
      try { msg = (await res.json()).detail || msg; } catch (e) { /* egal */ }
      throw new Error(msg);
    }
    return res.json();
  }

  /* ---------------- Matrix-Hintergrund (wie nolden.tech) ---------------- */
  function matrix() {
    const canvas = $("#matrix");
    if (!canvas || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const ctx = canvas.getContext("2d");
    const chars = "01アイウエオカキクケコｱｲｳｴｵ<>/{}[]#$%NEACON".split("");
    let cols = [], size = 16, last = 0;
    const resize = () => {
      canvas.width = innerWidth; canvas.height = innerHeight;
      cols = Array(Math.ceil(canvas.width / size)).fill(0).map(() => Math.random() * -60);
    };
    resize(); addEventListener("resize", resize);
    const draw = (t) => {
      requestAnimationFrame(draw);
      if (document.body.classList.contains("fx-off") || document.hidden || t - last < 70) return;
      last = t;
      ctx.fillStyle = "rgba(3, 9, 6, 0.16)"; ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.font = `${size - 2}px "JetBrains Mono", monospace`;
      cols.forEach((y, i) => {
        ctx.fillStyle = Math.random() > 0.975 ? "#eafff1" : "#41ff8a";
        ctx.fillText(chars[(Math.random() * chars.length) | 0], i * size, y * size);
        cols[i] = y * size > canvas.height && Math.random() > 0.975 ? 0 : y + 1;
      });
    };
    requestAnimationFrame(draw);
  }

  function fxToggle() {
    const btn = $("#fx-toggle");
    const apply = () => {
      const off = store.get("neacon.fx", "on") === "off";
      document.body.classList.toggle("fx-off", off);
      if (btn) btn.textContent = `Animationen: ${off ? "Aus" : "An"}`;
    };
    apply();
    btn?.addEventListener("click", () => { store.set("neacon.fx", store.get("neacon.fx", "on") === "off" ? "on" : "off"); apply(); });
  }

  /* ---------------- Bestätigungsdialog ---------------- */
  function confirmDialog(text, okLabel = "Bestätigen") {
    return new Promise((resolve) => {
      const dlg = $("#confirm-dialog");
      if (!dlg || !dlg.showModal) { resolve(window.confirm(text)); return; }
      $(".confirm-text", dlg).textContent = text;
      $(".confirm-ok", dlg).textContent = okLabel;
      dlg.returnValue = "";
      dlg.showModal();
      dlg.addEventListener("close", () => resolve(dlg.returnValue === "ok"), { once: true });
    });
  }

  function forms() {
    $$("form[data-confirm]").forEach((form) => {
      form.addEventListener("submit", async (ev) => {
        if (form.dataset.confirmed) return;
        ev.preventDefault();
        if (await confirmDialog(form.dataset.confirm, form.dataset.confirmOk || "Bestätigen")) {
          form.dataset.confirmed = "1";
          form.requestSubmit();
        }
      });
    });
    $$("form:not([method=dialog])").forEach((form) => form.addEventListener("submit", (ev) => {
      if (ev.defaultPrevented) return;
      const btn = form.querySelector("button[type=submit], button:not([type])");
      if (btn) setTimeout(() => btn.classList.add("loading"), 0);
    }));
    $$("select[data-nav-select]").forEach((sel) => sel.addEventListener("change", () => { if (sel.value) location.href = sel.value; }));
    $$("[data-copy]").forEach((b) => b.addEventListener("click", async () => {
      const el = document.getElementById(b.dataset.copy);
      try { await navigator.clipboard.writeText(el.value || el.textContent); b.textContent = "Kopiert ✓"; } catch (e) { el.select?.(); }
    }));
    $$("[data-open-dialog]").forEach((btn) => btn.addEventListener("click", () => {
      const dlg = document.getElementById(btn.dataset.openDialog);
      dlg?.showModal();
      dlg?.querySelector("input, textarea")?.focus();
    }));
    $$("dialog [data-close]").forEach((btn) => btn.addEventListener("click", () => btn.closest("dialog").close()));
    if (location.hash === "#neu") ($("#host-dialog") || $("#service-dialog"))?.showModal();
    // Flash-Meldungen nach einiger Zeit ausblenden + URL säubern
    if ($(".flash")) {
      const url = new URL(location.href); url.searchParams.delete("msg"); url.searchParams.delete("err");
      history.replaceState(null, "", url.pathname + url.search + url.hash);
      setTimeout(() => $$(".flash.ok").forEach((f) => f.remove()), 6000);
    }
    // Externe Links: im Desktop-Fenster über das System öffnen
    $$('a[data-external]').forEach((a) => a.addEventListener("click", (ev) => {
      ev.preventDefault();
      api("/system/open-website", { method: "POST" }).catch(() => window.open(a.href, "_blank"));
    }));
    $$("[data-action=open-server-web]").forEach((a) => a.addEventListener("click", (ev) => {
      ev.preventDefault();
      api("/server/open", { method: "POST", body: JSON.stringify({ path: "/" }) }).catch((e) => alert(e.message));
    }));
    $$("[data-action=open-backups]").forEach((b) => b.addEventListener("click", () => api("/system/open-backups", { method: "POST" }).catch((e) => alert(e.message))));
    $$("[data-action=open-data]").forEach((b) => b.addEventListener("click", () => api("/system/open-data-dir", { method: "POST" }).catch((e) => alert(e.message))));
  }

  /* ---------------- Host-Tabellen ---------------- */
  const beats = (list, n = 24) => {
    const arr = (list || []).slice(-n);
    const pad = Array(Math.max(0, n - arr.length)).fill("");
    return `<span class="beats" title="Letzte ${arr.length} Prüfungen">${[...pad, ...arr].map((s) => `<i class="${esc(s)}"></i>`).join("")}</span>`;
  };
  const MAINT = (x) => (x.maintenance ? ` <span class="pill maint" title="Wartungsfenster aktiv – keine Benachrichtigungen">Wartung</span>` : "")
    + (x.unreachable_via ? ` <span class="pill unknown" title="Abhängigkeit: ${esc(x.unreachable_via)} ist gestört – keine Einzelmeldung">nicht erreichbar · ${esc(x.unreachable_via)}</span>` : "")
    + (x.shutdown ? ` <span class="pill paused" title="Gerät ${esc(x.device)} wurde ordnungsgemäß heruntergefahren – keine Benachrichtigungen">${esc(x.shutdown_label || "Heruntergefahren")}</span>` : "")
    + (x.probe_offline ? ` <span class="pill unknown" title="Der prüfende Agent ${esc(x.probe)} ist offline – Zustand wird gerade nicht bewertet">Probe offline</span>` : "");
  const pill = (h) => basePill(h) + MAINT(h);
  const basePill = (h) => {
    if (h.checking) return `<span class="pill unknown checking">Prüft…</span>`;
    if (!h.enabled) return `<span class="pill paused">Pausiert</span>`;
    if (h.confirming && h.status === "online") return `<span class="pill unknown" title="${h.fail_streak} von ${TH().fail} Fehlschlägen – wird jede Minute nachgeprüft">Instabil ${h.fail_streak}/${TH().fail}</span>`;
    if (h.confirming && h.status === "offline") return `<span class="pill offline" title="${h.ok_streak} von ${TH().rec} Erfolgen bis „online“">Erholt ${h.ok_streak}/${TH().rec}</span>`;
    return `<span class="pill ${esc(h.status)}">${esc(STATUS[h.status] || h.status)}</span>`;
  };
  const portTags = (ports) => (ports && ports.length ? `<span class="ports">${ports.map((p) => `<span class="tag"><b>${Number(p.port)}</b> ${esc(p.name)}</span>`).join("")}</span>` : `<span class="muted">–</span>`);
  const nameCell = (h) => `<span class="host-name">${esc(h.label || h.ip)}</span><span class="sub">${esc(h.role || (h.label ? "" : "ohne Bezeichnung"))}${h.probe ? ` · via Agent ${esc(h.probe)}` : ""}</span>`;

  const RENDER = {
    compact: (h) => `<tr class="clickable" data-href="${B()}/hosts/${Number(h.id)}">
      <td>${pill(h)}</td><td>${nameCell(h)}</td><td><code>${esc(h.ip)}</code></td>
      <td class="num">${fmtMs(h.latency_ms)}</td><td>${beats(h.beats)}</td></tr>`,
    full: (h) => `<tr class="clickable" data-href="${B()}/hosts/${Number(h.id)}" data-status="${h.enabled ? esc(h.status) : "paused"}" data-search="${esc([h.ip, h.label, h.role, (h.open_ports || []).map((p) => p.port + " " + p.name).join(" ")].join(" ").toLowerCase())}">
      <td>${pill(h)}</td><td>${nameCell(h)}</td><td><code>${esc(h.ip)}</code></td>
      <td>${portTags(h.open_ports)}</td><td class="num">${fmtMs(h.latency_ms)}</td>
      <td>${beats(h.beats)}</td><td><span class="muted">${esc(h.last_check || "–")}</span></td></tr>`,
  };

  function renderHosts(hosts) {
    $$("[data-host-table]").forEach((tbody) => {
      const mode = tbody.dataset.hostTable;
      const cols = mode === "full" ? 7 : 5;
      tbody.innerHTML = hosts.length
        ? hosts.map(RENDER[mode]).join("")
        : `<tr><td colspan="${cols}"><div class="empty"><div class="big">$ neacon hosts --list</div>Noch keine Hosts erfasst. Lege einen Host an oder starte einen autorisierten Scan.</div></td></tr>`;
    });
    applyFilter();
  }

  function renderSummary(s) {
    $$("[data-kpi]").forEach((el) => {
      const key = el.dataset.kpi;
      let v = s[key];
      if (key === "availability_24h") v = v === null ? "–" : `${v}<small> %</small>`;
      else if (key === "avg_latency_ms") v = v === null ? "–" : v < 1 ? `&lt; 1<small> ms</small>` : `${v}<small> ms</small>`;
      el.innerHTML = v;
    });
    if (s.services) {
      const sv = s.services, ok = sv.online + sv.warning, bad = sv.offline + sv.warning;
      $$('[data-kpi-services]').forEach((el) => { el.innerHTML = sv.total ? `${ok}<small> / ${sv.total}</small>` : "–"; });
      const sb = $("[data-service-alert]");
      if (sb) { sb.textContent = bad; sb.hidden = !bad; }
    }
    const badge = $("[data-offline-count]");
    if (badge) { badge.textContent = s.offline; badge.hidden = !s.offline; }
    const title = s.offline ? `(${s.offline}) Neacon` : "Neacon";
    if (!document.title.startsWith(title)) document.title = document.title.replace(/^(\(\d+\) )?Neacon/, title);
  }

  function renderEvents(events) {
    const box = $("[data-event-log]");
    if (!box) return;
    box.innerHTML = events.length
      ? events.map((e) => `<div class="ln ${esc(e.type)}"><span class="t">${esc(e.time_short)}</span><span class="msg"><b>${esc(e.type_label)}</b> ${esc(e.host)} · ${esc(e.message)}</span></div>`).join("") + `<div class="ln"><span class="prompt">$</span><span class="cursor-blink"></span></div>`
      : `<div class="ln"><span class="prompt">$</span><span class="msg muted">Noch keine Ereignisse – sobald Hosts geprüft werden, erscheinen sie hier.</span></div>`;
  }

  const svcPill = (x) => svcBasePill(x) + MAINT(x);
  const svcBasePill = (x) => {
    if (x.checking) return `<span class="pill unknown checking">Prüft…</span>`;
    if (!x.enabled) return `<span class="pill paused">Pausiert</span>`;
    if (x.confirming && x.status !== "offline") return `<span class="pill unknown" title="Wird jede Minute nachgeprüft">Instabil ${x.fail_streak}/${TH().fail}</span>`;
    if (x.confirming && x.status === "offline") return `<span class="pill offline">Erholt ${x.ok_streak}/${TH().rec}</span>`;
    return `<span class="pill ${esc(x.status)}">${esc(SVC_STATUS[x.status] || x.status)}</span>`;
  };
  const kindBadge = (k) => `<span class="kind ${esc(k)}">${esc(k.toUpperCase())}</span>`;
  const svcName = (x) => `<span class="host-name">${esc(x.name)}</span><span class="sub target" title="${esc(x.target)}">${esc(x.target)}${x.host ? " · " + esc(x.host) : ""}</span>`;
  const SVC_RENDER = {
    full: (x) => `<tr class="clickable" data-href="${B()}/services/${Number(x.id)}" data-status="${x.enabled ? esc(x.status) : "paused"}" data-search="${esc([x.name, x.target, x.host, x.kind].join(" ").toLowerCase())}">
      <td>${svcPill(x)}</td><td>${svcName(x)}</td><td>${kindBadge(x.kind)}</td><td class="summary-text"><span class="clamp" title="${esc(x.summary || "")}">${esc(x.summary || "–")}</span></td>
      <td class="num">${fmtMs(x.latency_ms)}</td><td>${beats(x.beats)}</td><td><span class="muted">${esc(x.last_check || "–")}</span></td></tr>`,
    compact: (x) => `<tr class="clickable" data-href="${B()}/services/${Number(x.id)}"><td>${svcPill(x)}</td><td>${svcName(x)}</td><td>${kindBadge(x.kind)}</td>
      <td class="summary-text"><span class="clamp" title="${esc(x.summary || "")}">${esc(x.summary || "–")}</span></td><td>${beats(x.beats, 12)}</td></tr>`,
  };
  function renderServices(list) {
    $$("[data-service-table]").forEach((tbody) => {
      const mode = tbody.dataset.serviceTable === "full" ? "full" : "compact";
      tbody.innerHTML = list.length ? list.map(SVC_RENDER[mode]).join("")
        : `<tr><td colspan="${mode === "full" ? 7 : 5}"><div class="empty"><div class="big">$ neacon services --list</div>Noch keine Dienstprüfungen. Prüfe Webseiten, Zertifikate oder DNS über „Dienst hinzufügen“.</div></td></tr>`;
    });
    applyFilter();
  }

  let filter = "all";
  function applyFilter() {
    const q = ($("#host-search")?.value || "").trim().toLowerCase();
    $$('[data-host-table="full"] tr[data-status], [data-service-table="full"] tr[data-status]').forEach((tr) => {
      const okStatus = filter === "all" || tr.dataset.status === filter;
      const okText = !q || tr.dataset.search.includes(q);
      tr.hidden = !(okStatus && okText);
    });
  }

  function tables() {
    document.addEventListener("click", (ev) => {
      const tr = ev.target.closest("tr[data-href]");
      if (tr && !ev.target.closest("a, button, form")) location.href = tr.dataset.href;
    });
    $("#host-search")?.addEventListener("input", applyFilter);
    $$(".chip[data-filter]").forEach((c) => c.addEventListener("click", () => {
      $$(".chip[data-filter]").forEach((x) => x.classList.remove("active"));
      c.classList.add("active"); filter = c.dataset.filter; applyFilter();
    }));
  }

  async function refresh() {
    try {
      if ($("[data-host-table]")) renderHosts(await api(B() + "/api/hosts"));
      const svcTable = $("[data-service-table]");
      if (svcTable) renderServices(await api(B() + "/api/services" + (svcTable.dataset.hostId ? `?host_id=${Number(svcTable.dataset.hostId)}` : "")));
      if ($("[data-problem-table]")) renderProblems(await api(B() + "/api/problems"));
      if ($("[data-kpi]") || $("[data-event-log]") || $("[data-offline-count]")) {
        const s = await api(B() + "/api/summary");
        renderSummary(s.summary);
        renderEvents(s.events);
      }
      $("#live-state")?.replaceChildren(document.createTextNode("Live · aktualisiert " + new Date().toLocaleTimeString("de-DE")));
    } catch (e) {
      $("#live-state")?.replaceChildren(document.createTextNode("Verbindung unterbrochen – neuer Versuch…"));
    }
  }

  /* ---------------- 0.9.7: Problemliste wie bei Zabbix ---------------- */
  const SEV_CLS = { critical: "offline", warning: "warning", info: "info" };
  let lastProblems = null;
  const probFilter = { sev: store.get("neacon.prob.sev", "all"), hideAcked: store.get("neacon.prob.acked", "0") === "1",
                       hideQuiet: store.get("neacon.prob.quiet", "1") === "1" };
  const ICO = (n) => $(`#prob-icons`)?.content.querySelector(`[data-i="${n}"]`)?.innerHTML || "";
  function problemActions(tb, p) {
    const d = tb.dataset, base = d.base, csrf = `<input type="hidden" name="csrf" value="${esc(d.csrf)}">`;
    const back = `<input type="hidden" name="back" value="${esc(base)}/">`;
    let out = "";
    if (p.ticket_id) out += `<a class="btn sm ghost" href="${esc(base)}/tickets/${Number(p.ticket_id)}" title="Ticket öffnen">${ICO("ticket")} ${esc(p.ticket_number || "Ticket")}</a>`;
    else if (d.canTicket === "1") out += `<form class="inline-form" method="post" action="${esc(base)}/alerts/${Number(p.id)}/ticket">${csrf}<button class="btn sm ghost icon-btn" type="submit" title="Ticket aus diesem Problem anlegen" aria-label="Ticket anlegen">${ICO("ticket")}</button></form>`;
    if (p.remote_url && d.canRemote === "1") out += `<a class="btn sm ghost icon-btn" href="${esc(p.remote_url)}" target="_blank" rel="noopener" title="Fernwartung auf diesem Gerät starten" aria-label="Fernwartung">${ICO("monitor")}</a>`;
    if (p.service && d.canExclude === "1") out += `<form class="inline-form" method="post" action="${esc(base)}/health/exclude">${csrf}${back}<input type="hidden" name="name" value="${esc(p.service)}"><button class="btn sm ghost icon-btn" type="submit" title="Dienst „${esc(p.service)}“ in dieser Organisation nicht mehr prüfen" aria-label="Dienst ausnehmen">${ICO("pause")}</button></form>`;
    if (p.quiet) out += `<span class="pill maint" title="Wartung, Abhängigkeit oder heruntergefahren – wird nicht gemeldet">still</span>`;
    else if (p.acked) out += `<span class="pill online" title="${esc(p.acked_by)}${p.ack_comment ? ": " + esc(p.ack_comment) : ""}">bestätigt</span>`;
    else if (d.canAck === "1") out += `<form class="inline-form" method="post" action="${esc(base)}/alerts/${Number(p.id)}/ack">${csrf}${back}<input type="hidden" name="comment" value=""><button class="btn sm" type="submit" title="Bestätigen: jemand kümmert sich – stoppt die Eskalation">${ICO("check")} Bestätigen</button></form>`;
    else out += `<span class="pill unknown">offen</span>`;
    return out;
  }
  let probPauseUntil = 0, probSig = "";
  function renderProblems(data, force = false) {
    const tb = $("[data-problem-table]");
    if (!tb || !data) return;
    lastProblems = data;
    // Nicht neu zeichnen, solange gerade ein Knopf in der Liste abgeschickt wird (Firefox bricht sonst das Formular ab)
    if (!force && Date.now() < probPauseUntil) return;
    const sig = JSON.stringify([data, probFilter]);
    if (!force && sig === probSig) return;
    probSig = sig;
    const c = data.counts || {};
    $$("[data-sev-count]").forEach((el) => { const k = el.dataset.sevCount; el.textContent = k === "all" ? (c.critical || 0) + (c.warning || 0) + (c.info || 0) : (c[k] || 0); });
    $$(".sev-chip").forEach((ch) => ch.classList.toggle("active", ch.dataset.sev === probFilter.sev));
    const list = (data.problems || []).filter((p) => (probFilter.sev === "all" || p.severity === probFilter.sev)
      && !(probFilter.hideAcked && p.acked) && !(probFilter.hideQuiet && p.quiet));
    tb.innerHTML = list.length ? list.map((p) => `<tr class="sev-row ${esc(p.severity)}${p.acked || p.quiet ? " dim" : ""}">
      <td><span class="pill ${SEV_CLS[p.severity] || "unknown"}">${esc(p.severity_label)}</span></td>
      <td><a class="host-name" href="${esc(p.href)}">${esc(p.device)}</a></td>
      <td class="problem-text">${esc(p.problem)}${p.acked && p.acked_by ? `<span class="sub">bestätigt von ${esc(p.acked_by)}${p.ack_comment ? " · " + esc(p.ack_comment) : ""}</span>` : ""}</td>
      <td class="nowrap"><span class="mono">${esc(p.duration)}</span><span class="sub">${esc(p.opened)}</span></td>
      <td class="num"><div class="row-actions">${problemActions(tb, p)}</div></td></tr>`).join("")
      : `<tr><td colspan="5"><div class="empty ok-empty"><div class="big">$ neacon problems</div>${(data.problems || []).length ? "Keine Probleme für diesen Filter." : "Keine offenen Probleme – alles in Ordnung."}</div></td></tr>`;
  }
  function problemsUi() {
    if (!$("[data-problem-table]")) return;
    const hideA = $("[data-hide-acked]"), hideQ = $("[data-hide-quiet]");
    if (hideA) hideA.checked = probFilter.hideAcked;
    if (hideQ) hideQ.checked = probFilter.hideQuiet;
    $$(".sev-chip").forEach((ch) => ch.addEventListener("click", () => { probFilter.sev = ch.dataset.sev; store.set("neacon.prob.sev", probFilter.sev); renderProblems(lastProblems, true); }));
    hideA?.addEventListener("change", () => { probFilter.hideAcked = hideA.checked; store.set("neacon.prob.acked", hideA.checked ? "1" : "0"); renderProblems(lastProblems, true); });
    hideQ?.addEventListener("change", () => { probFilter.hideQuiet = hideQ.checked; store.set("neacon.prob.quiet", hideQ.checked ? "1" : "0"); renderProblems(lastProblems, true); });
    $("[data-problem-table]").addEventListener("submit", () => { probPauseUntil = Date.now() + 8000; }, true);
    $("[data-problem-table]").addEventListener("pointerdown", () => { probPauseUntil = Math.max(probPauseUntil, Date.now() + 3000); }, true);
  }

  /* ---------------- Host-Detail ---------------- */
  function drawChart(svg, series) {
    const W = svg.clientWidth || 700, H = 190, P = { l: 44, r: 10, t: 12, b: 22 };
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    const pts = series.filter((p) => p.ms !== null && (p.status === "online" || p.status === "warning"));
    if (!series.length) { svg.innerHTML = `<text x="${W / 2}" y="${H / 2}" text-anchor="middle">Noch keine Messwerte</text>`; return; }
    const max = Math.max(5, ...pts.map((p) => p.ms)) * 1.15;
    const t0 = series[0].t, t1 = series[series.length - 1].t || t0 + 1;
    const x = (t) => P.l + ((t - t0) / Math.max(1, t1 - t0)) * (W - P.l - P.r);
    const y = (v) => H - P.b - (v / max) * (H - P.t - P.b);
    let out = "";
    for (let i = 0; i <= 3; i++) {
      const v = (max / 3) * i, yy = y(v);
      out += `<line x1="${P.l}" x2="${W - P.r}" y1="${yy}" y2="${yy}" stroke="rgba(65,255,138,.08)"/><text x="${P.l - 8}" y="${yy + 3}" text-anchor="end">${Math.round(v)}</text>`;
    }
    series.filter((p) => p.status !== "online" && p.status !== "warning").forEach((p) => {
      out += `<rect x="${x(p.t) - 2}" y="${P.t}" width="4" height="${H - P.t - P.b}" fill="${p.status === "offline" ? "rgba(255,107,107,.45)" : "rgba(244,208,111,.4)"}" rx="2"/>`;
    });
    if (pts.length) {
      const line = pts.map((p, i) => `${i ? "L" : "M"}${x(p.t).toFixed(1)},${y(p.ms).toFixed(1)}`).join(" ");
      const area = `${line} L${x(pts[pts.length - 1].t).toFixed(1)},${H - P.b} L${x(pts[0].t).toFixed(1)},${H - P.b} Z`;
      out += `<defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#41ff8a" stop-opacity=".35"/><stop offset="1" stop-color="#41ff8a" stop-opacity="0"/></linearGradient></defs>`;
      out += `<path d="${area}" fill="url(#g)"/><path d="${line}" fill="none" stroke="#41ff8a" stroke-width="2" stroke-linejoin="round" style="filter:drop-shadow(0 0 6px rgba(65,255,138,.6))"/>`;
      const lp = pts[pts.length - 1];
      out += `<circle cx="${x(lp.t)}" cy="${y(lp.ms)}" r="4" fill="#41ff8a"/>`;
    }
    const fmt = (t) => new Date(t * 1000).toLocaleString("de-DE", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
    out += `<text x="${P.l}" y="${H - 5}">${fmt(t0)}</text><text x="${W - P.r}" y="${H - 5}" text-anchor="end">${fmt(t1)}</text>`;
    svg.innerHTML = out;
  }

  async function hostDetail() {
    const svg = $("#latency-chart");
    if (!svg) return;
    const id = svg.dataset.host;
    const seriesUrl = svg.dataset.seriesUrl || `${B()}/api/hosts/${id}/series`;
    const load = async () => { try { drawChart(svg, await api(seriesUrl)); } catch (e) { /* still */ } };
    await load();
    addEventListener("resize", load);
    $("#check-now")?.addEventListener("click", async (ev) => {
      const btn = ev.currentTarget; btn.classList.add("loading");
      const label = btn.innerHTML; btn.innerHTML = "Prüfe…";
      try {
        const r = await api(btn.dataset.checkUrl || `${B()}/hosts/${id}/check`, { method: "POST" });
        if (r && r.queued) setTimeout(() => location.reload(), 6000); else location.reload();
      }
      catch (e) { btn.innerHTML = label; btn.classList.remove("loading"); alert(e.message); }
    });
  }

  /* ---------------- Dienst-Formular: Felder je Prüfart ---------------- */
  function kindSwitch() {
    $$("[data-kind-switch]").forEach((sw) => {
      const form = sw.closest("form");
      const apply = () => {
        const kind = (form.querySelector('input[name=kind]:checked') || form.querySelector('input[name=kind]')).value;
        $$("fieldset.kind-fields", form).forEach((fs) => { fs.hidden = fs.dataset.kind !== kind; });
      };
      sw.addEventListener("change", apply);
      apply();
    });
  }

  /* ---------------- Scan-Fortschritt ---------------- */
  function scanJob() {
    const box = $("[data-scan-job]");
    if (!box) return;
    const id = box.dataset.scanJob;
    const tick = async () => {
      let j;
      try { j = await api(`/api/scans/jobs/${id}`); } catch (e) { setTimeout(tick, 2000); return; }
      $("[data-job-bar]", box).style.width = `${j.percent}%`;
      $("[data-job-text]", box).textContent = `${j.done} / ${j.total} Adressen geprüft · ${j.found} erreichbar · ${j.elapsed_s}s`;
      if (j.state === "running") { setTimeout(tick, 900); return; }
      if (j.state === "done" && j.scan_id) location.href = `/scans/${j.scan_id}?msg=scan_done&new=${j.new_hosts}`;
      else { $("[data-job-text]", box).textContent = j.state === "cancelled" ? "Scan abgebrochen." : (j.error || "Scan fehlgeschlagen."); $("[data-job-cancel]", box)?.remove(); }
    };
    tick();
    $("[data-job-cancel]", box)?.addEventListener("click", () => api(`/api/scans/jobs/${id}/cancel`, { method: "POST" }).catch(() => {}));
  }


  /* ---------------- 0.9.0: Leistungsdiagramme der Agenten ---------------- */
  const SERIES_VARS = ["--s1", "--s2", "--s3", "--s4"];
  const cssVar = (n, d) => (getComputedStyle(document.documentElement).getPropertyValue(n) || "").trim() || d;
  const fmtRate = (bytes) => {
    if (bytes === null || bytes === undefined || isNaN(bytes)) return "–";
    let v = Number(bytes) * 8; const u = ["bit/s", "kbit/s", "Mbit/s", "Gbit/s"]; let i = 0;
    while (v >= 1000 && i < u.length - 1) { v /= 1000; i++; }
    return `${v < 10 && i ? v.toFixed(1).replace(".", ",") : Math.round(v)} ${u[i]}`;
  };
  const fmtPct = (v) => (v === null || v === undefined || isNaN(v) ? "–" : `${Math.round(v)} %`);
  const avgOf = (v) => (Array.isArray(v) ? v[0] : v);

  function lineChart(fig, cfg, data) {
    const svg = $("svg", fig), legend = $(".mlegend", fig);
    const W = svg.clientWidth || 700, H = 200, P = { l: 52, r: 12, t: 12, b: 24 };
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    let pts = data.points || [], groupSize = 1;
    // Mehr Messpunkte als Pixel: zu Gruppen zusammenfassen (Mittel, Min, Max) – ruhigeres Bild, nichts geht verloren
    const maxPts = Math.max(60, Math.floor((W - 60) / 2));
    if (pts.length > maxPts) {
      const size = Math.ceil(pts.length / maxPts), out = [];
      groupSize = size;
      for (let i = 0; i < pts.length; i += size) {
        const grp = pts.slice(i, i + size), v = {};
        new Set(grp.flatMap((p) => Object.keys(p.v))).forEach((k) => {
          const xs = grp.map((p) => p.v[k]).filter((x) => x !== undefined);
          const avg = xs.reduce((a, x) => a + avgOf(x), 0) / xs.length;
          v[k] = [avg, Math.min(...xs.map((x) => (Array.isArray(x) ? x[1] : x))), Math.max(...xs.map((x) => (Array.isArray(x) ? x[2] : x)))];
        });
        out.push({ t: grp[grp.length - 1].t, v, n: grp.length });
      }
      pts = out;
    }
    const series = cfg.series.filter((s) => pts.some((p) => p.v[s.key] !== undefined)).slice(0, 4);
    if (!series.length) {
      svg.innerHTML = `<text x="${W / 2}" y="${H / 2}" text-anchor="middle" class="ch-empty">Keine Messwerte in diesem Zeitraum</text>`;
      legend.innerHTML = ""; return;
    }
    series.forEach((s, i) => { s.color = cssVar(SERIES_VARS[i], "#21a85d"); });
    const t0 = data.from, t1 = data.to;
    let max = cfg.max;
    if (!max) {
      max = Math.max(1, ...pts.flatMap((p) => series.map((s) => avgOf(p.v[s.key]) || 0)));
      const mag = Math.pow(10, Math.floor(Math.log10(max))); max = Math.ceil((max * 1.1) / mag) * mag;
      if (cfg.integer) max = Math.max(4, Math.ceil(max / 4) * 4);   // ganze Zahlen auf der Achse
    }
    P.l = Math.max(44, 14 + 6.6 * Math.max(...[0, 1, 2, 3, 4].map((i) => String(cfg.fmtAxis((max / 4) * i)).length)));
    const x = (t) => P.l + ((t - t0) / Math.max(1, t1 - t0)) * (W - P.l - P.r);
    const y = (v) => H - P.b - (Math.min(v, max) / max) * (H - P.t - P.b);
    const step = ({ raw: 60, h: 3600, d: 86400 }[data.level] || 60) * groupSize;
    let out = "";
    for (let i = 0; i <= 4; i++) {
      const v = (max / 4) * i, yy = y(v);
      out += `<line class="ch-grid" x1="${P.l}" x2="${W - P.r}" y1="${yy}" y2="${yy}"/><text class="ch-axis" x="${P.l - 8}" y="${yy + 3}" text-anchor="end">${cfg.fmtAxis(v)}</text>`;
    }
    // Zeitachse an glatten Zeitpunkten (volle Stunden, Mitternacht, Monatsanfang)
    const span = t1 - t0, maxTicks = Math.max(2, Math.min(8, Math.floor((W - P.l) / 90)));
    const ticks = [];
    if (span <= 2 * 86400) {
      const stepH = [1, 2, 3, 4, 6, 12].find((h) => span / (h * 3600) <= maxTicks) || 12;
      const d = new Date(t0 * 1000); d.setMinutes(0, 0, 0);
      while (d.getTime() / 1000 <= t1) { if (d.getTime() / 1000 >= t0 && d.getHours() % stepH === 0) ticks.push([d.getTime() / 1000, d.toLocaleTimeString("de-DE", { hour: "2-digit", minute: "2-digit" })]); d.setHours(d.getHours() + 1); }
    } else if (span <= 60 * 86400) {
      const stepD = [1, 2, 7, 14].find((n) => span / (n * 86400) <= maxTicks) || 14;
      const d = new Date(t0 * 1000); d.setHours(0, 0, 0, 0); let i = 0;
      while (d.getTime() / 1000 <= t1) { if (d.getTime() / 1000 >= t0 && i++ % stepD === 0) ticks.push([d.getTime() / 1000, d.toLocaleDateString("de-DE", { day: "2-digit", month: "2-digit" })]); d.setDate(d.getDate() + 1); }
    } else {
      const d = new Date(t0 * 1000); d.setHours(0, 0, 0, 0); d.setDate(1); let i = 0;
      const stepM = span / (30 * 86400) > maxTicks ? 2 : 1;
      while (d.getTime() / 1000 <= t1) { if (d.getTime() / 1000 >= t0 && i++ % stepM === 0) ticks.push([d.getTime() / 1000, d.toLocaleDateString("de-DE", { month: "short", year: "2-digit" })]); d.setMonth(d.getMonth() + 1); }
    }
    ticks.forEach(([t, label]) => {
      out += `<line class="ch-tick" x1="${x(t)}" x2="${x(t)}" y1="${H - P.b}" y2="${H - P.b + 4}"/><text class="ch-axis" x="${x(t)}" y="${H - 6}" text-anchor="middle">${label}</text>`;
    });
    (cfg.thresholds || []).forEach((th) => {
      if (th.v === null || th.v === undefined || th.v > max) return;
      const ly = th.cls === "warn" ? y(th.v) + 12 : y(th.v) - 4;   // Warnung unter, Kritisch über der Linie
      out += `<line class="ch-th ${th.cls}" x1="${P.l}" x2="${W - P.r}" y1="${y(th.v)}" y2="${y(th.v)}"/><text class="ch-th-l ${th.cls}" x="${W - P.r - 4}" y="${ly}" text-anchor="end">${th.label} ${cfg.fmt(th.v)}</text>`;
    });
    series.forEach((s) => {
      let d = "", prev = null;
      pts.forEach((p) => {
        const v = avgOf(p.v[s.key]);
        if (v === undefined || v === null) { prev = null; return; }
        const gap = prev !== null && p.t - prev > step * 3;
        d += `${!d || gap || prev === null ? "M" : "L"}${x(p.t).toFixed(1)},${y(v).toFixed(1)} `;
        prev = p.t;
      });
      out += `<path d="${d}" fill="none" stroke="${s.color}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>`;
      if (pts.length < 40) {      // wenige Messpunkte: als Punkte zeigen, sonst sind kurze Linien kaum sichtbar
        pts.forEach((p) => {
          const v = avgOf(p.v[s.key]);
          if (v !== undefined && v !== null) out += `<circle cx="${x(p.t).toFixed(1)}" cy="${y(v).toFixed(1)}" r="4" fill="${s.color}" stroke="var(--panel-solid)" stroke-width="2"/>`;
        });
      }
    });
    out += `<line class="ch-cross" x1="0" x2="0" y1="${P.t}" y2="${H - P.b}" visibility="hidden"/><rect class="ch-hit" x="${P.l}" y="${P.t}" width="${W - P.l - P.r}" height="${H - P.t - P.b}" fill="transparent"/>`;
    svg.innerHTML = out;
    const last = (k) => { for (let i = pts.length - 1; i >= 0; i--) if (pts[i].v[k] !== undefined) return avgOf(pts[i].v[k]); return null; };
    legend.innerHTML = series.map((s) => `<span><i style="background:${s.color}"></i>${esc(s.label)} <b>${cfg.fmt(last(s.key))}</b></span>`).join("");
    let tip = $(".ch-tip", fig);
    if (!tip) { tip = document.createElement("div"); tip.className = "ch-tip"; tip.hidden = true; fig.appendChild(tip); }
    const cross = $(".ch-cross", svg), hit = $(".ch-hit", svg);
    const move = (ev) => {
      const r = svg.getBoundingClientRect(), px = ((ev.clientX - r.left) / r.width) * W;
      const t = t0 + ((px - P.l) / (W - P.l - P.r)) * (t1 - t0);
      let best = null;
      pts.forEach((p) => { if (!best || Math.abs(p.t - t) < Math.abs(best.t - t)) best = p; });
      if (!best) return;
      cross.setAttribute("x1", x(best.t)); cross.setAttribute("x2", x(best.t)); cross.setAttribute("visibility", "visible");
      const when = new Date(best.t * 1000).toLocaleString("de-DE", data.level === "d" ? { day: "2-digit", month: "2-digit", year: "numeric" } : { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
      const agg = best.n > 1 ? ` (Mittel aus ${best.n} Werten)` : data.level === "h" ? " (Stundenmittel)" : data.level === "d" ? " (Tagesmittel)" : "";
      tip.innerHTML = `<div class="ch-when">${when}${agg}</div>` + series.map((s) => {
        const v = best.v[s.key]; if (v === undefined) return "";
        const range = Array.isArray(v) ? ` <span class="muted">${cfg.fmt(v[1])}–${cfg.fmt(v[2])}</span>` : "";
        return `<div><i style="background:${s.color}"></i>${esc(s.label)} <b>${cfg.fmt(avgOf(v))}</b>${range}</div>`;
      }).join("");
      tip.hidden = false;
      const fx = (x(best.t) / W) * r.width;
      tip.style.left = `${Math.min(Math.max(0, fx + 12), r.width - tip.offsetWidth)}px`;
    };
    hit.addEventListener("mousemove", move);
    hit.addEventListener("mouseleave", () => { tip.hidden = true; cross.setAttribute("visibility", "hidden"); });
  }

  function metricCharts() {
    const box = $("[data-metrics-url]");
    if (!box) return;
    let range = "24h", data = null;
    const draw = () => {
      if (!data) return;
      const th = data.thresholds || {};
      const lo = (a, b) => [a, b].filter((v) => v !== null && v !== undefined).sort((p, q) => p - q)[0];
      const loadTh = [{ v: lo(th.cpu?.warn, th.mem?.warn), cls: "warn", label: "Warnung" }, { v: lo(th.cpu?.crit, th.mem?.crit), cls: "crit", label: "Kritisch" }];
      lineChart($('[data-chart="load"]', box).closest("figure"), {
        max: 100, fmt: fmtPct, fmtAxis: (v) => `${Math.round(v)} %`, thresholds: loadTh,
        series: [{ key: "cpu", label: "CPU" }, { key: "mem", label: "Arbeitsspeicher" }] }, data);
      const disks = [...new Set((data.points || []).flatMap((p) => Object.keys(p.v).filter((k) => k.startsWith("disk:"))))].sort();
      lineChart($('[data-chart="disk"]', box).closest("figure"), {
        max: 100, fmt: fmtPct, fmtAxis: (v) => `${Math.round(v)} %`,
        thresholds: [{ v: th.disk?.warn, cls: "warn", label: "Warnung" }, { v: th.disk?.crit, cls: "crit", label: "Kritisch" }],
        series: disks.map((k) => ({ key: k, label: k.slice(5) })) }, data);
      lineChart($('[data-chart="net"]', box).closest("figure"), {
        fmt: fmtRate, fmtAxis: fmtRate,
        series: [{ key: "net_rx", label: "Empfangen" }, { key: "net_tx", label: "Gesendet" }] }, data);
    };
    const load = async () => {
      try { data = await api(`${box.dataset.metricsUrl}?range=${range}`); draw(); } catch (e) { /* still */ }
    };
    $$("[data-metric-ranges] [data-range]").forEach((c) => c.addEventListener("click", () => {
      $$("[data-metric-ranges] [data-range]").forEach((x) => x.classList.remove("active"));
      c.classList.add("active"); range = c.dataset.range; load();
    }));
    load();
    setInterval(() => { if (range === "24h" && !document.hidden) load(); }, 60000);
    let rt; addEventListener("resize", () => { clearTimeout(rt); rt = setTimeout(draw, 150); });
  }

  function snmpChart() {
    const fig = $("[data-snmp-url]");
    if (!fig) return;
    const kind = fig.dataset.snmpKind;
    const draw = (data) => {
      const keys = [...new Set((data.points || []).flatMap((p) => Object.keys(p.v)))];
      if (kind === "ups") {
        lineChart(fig, { max: 100, fmt: fmtPct, fmtAxis: (v) => `${Math.round(v)} %`,
          series: [{ key: "charge", label: "Akku" }, { key: "load", label: "Last" }] }, data);
      } else if (kind === "printer") {
        lineChart(fig, { max: 100, fmt: fmtPct, fmtAxis: (v) => `${Math.round(v)} %`, thresholds: [],
          series: keys.filter((k) => k.startsWith("supply:")).sort().map((k) => ({ key: k, label: k.slice(7) })) }, data);
      } else {
        const sel = $("[data-snmp-port]", fig);
        const choice = sel ? sel.value : "ports";
        const hasBw = keys.includes("rx_total");
        if (choice !== "ports" && hasBw) {
          const fmtBps = (v) => {
            if (v === null || v === undefined) return "–";
            const u = [["Gbit/s", 1e9], ["Mbit/s", 1e6], ["kbit/s", 1e3]].find(([, f]) => v >= f);
            return u ? `${(v / u[1]).toFixed(1).replace(".", ",")} ${u[0]}` : `${Math.round(v)} bit/s`;
          };
          const k = choice ? [`rx:${choice}`, `tx:${choice}`] : ["rx_total", "tx_total"];
          lineChart(fig, { fmt: fmtBps, fmtAxis: fmtBps, thresholds: [],
            series: [{ key: k[0], label: "Empfangen" }, { key: k[1], label: "Gesendet" }] }, data);
        } else {
          lineChart(fig, { integer: true, fmt: (v) => (v === null || v === undefined ? "–" : String(Math.round(v))), fmtAxis: (v) => String(Math.round(v)),
            series: [{ key: "ports_up", label: "Aktive Ports" }] }, data);
        }
      }
    };
    $("[data-snmp-port]", fig)?.addEventListener("change", () => data && draw(data));
    let data = null;
    const load = async () => { try { data = await api(fig.dataset.snmpUrl); draw(data); } catch (e) { /* still */ } };
    load(); setInterval(() => { if (!document.hidden) load(); }, 60000);
    let rt; addEventListener("resize", () => { clearTimeout(rt); rt = setTimeout(() => data && draw(data), 150); });
  }

  function tableFilters() {
    // 0.9.4: <input data-table-filter="tabellen-id"> filtert Zeilen mit data-search
    $$("[data-table-filter]").forEach((inp) => inp.addEventListener("input", () => {
      const q = inp.value.trim().toLowerCase();
      $$(`#${inp.dataset.tableFilter} tbody tr`).forEach((tr) => { tr.hidden = q && !(tr.dataset.search || "").includes(q); });
    }));
  }

  function depFields() {
    // Felder nur zeigen, wenn eine Auswahl passt: data-dep="name=wert"
    $$("[data-dep-src]").forEach((src) => {
      const form = src.closest("form");
      const sync = () => $$("[data-dep]", form).forEach((el) => {
        const [name, val] = el.dataset.dep.split("=");
        const s = $(`[data-dep-src="${name}"]`, form);
        if (s) el.hidden = s.value !== val;
      });
      src.addEventListener("change", sync); sync();
    });
  }

  function agentForms() {
    $$("[data-svc-filter]").forEach((inp) => inp.addEventListener("input", () => {
      const q = inp.value.trim().toLowerCase();
      $$(".svc-opt", inp.closest("form")).forEach((l) => { l.hidden = q && !l.dataset.text.includes(q) && !l.querySelector("input").checked; });
    }));
    $$("[data-trigger-form]").forEach((form) => {
      const sel = $("[data-trigger-metric]", form);
      const sync = () => $$("[data-only]", form).forEach((el) => { el.hidden = !el.dataset.only.split(" ").includes(sel.value); });
      sel.addEventListener("change", sync); sync();
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    fxToggle(); matrix(); forms(); tables(); hostDetail(); scanJob(); kindSwitch(); metricCharts(); agentForms(); snmpChart(); depFields(); tableFilters(); problemsUi();
    const init = window.__NEACON__ || {};
    if (init.hosts) renderHosts(init.hosts);
    if (init.services) renderServices(init.services);
    if (init.summary) renderSummary(init.summary);
    if (init.events) renderEvents(init.events);
    if (init.problems) renderProblems({ problems: init.problems, counts: init.counts });
    if (document.body.dataset.live) { refresh(); setInterval(refresh, 5000); }
  });
})();
