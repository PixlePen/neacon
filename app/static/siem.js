/* Neacon 1.1 – SIEM Live-Zentrale: Lagekarte, Ereignisstrom, Verlauf. Ohne Fremdbibliotheken. */
(function () {
  "use strict";
  const root = document.getElementById("siem");
  if (!root) return;

  const SRC = root.dataset.src;
  const BASE = root.dataset.base || "";
  const POLL = 3000;
  const reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const css = getComputedStyle(document.documentElement);
  const C = {
    green: css.getPropertyValue("--green").trim() || "#41ff8a",
    gold: css.getPropertyValue("--gold").trim() || "#f4d06f",
    red: css.getPropertyValue("--danger").trim() || "#ff6b6b",
    text: css.getPropertyValue("--text").trim() || "#eafff1",
    muted: css.getPropertyValue("--muted").trim() || "#9bc7ac",
    dim: css.getPropertyValue("--dim").trim() || "#5f8a70",
    mono: css.getPropertyValue("--mono").trim() || "monospace",
  };
  const SEV = { info: C.dim, notice: C.green, warning: C.gold, critical: C.red };
  const STATE = { ok: C.green, info: C.green, warning: C.gold, critical: C.red, silent: "#7f8f86", idle: "#3d5a49" };
  const STATE_TEXT = { ok: "Alles ruhig", warning: "Auffälligkeiten", critical: "Kritische Lage" };
  const NODE_TEXT = { ok: "liefert, unauffällig", warning: "Warnung offen", critical: "kritisches Problem offen",
                      silent: "liefert nicht mehr", idle: "hat noch nie geliefert" };

  const $ = (sel, el) => (el || root).querySelector(sel);
  const $$ = (sel, el) => Array.from((el || root).querySelectorAll(sel));
  const k = (name) => $(`[data-k="${name}"]`);

  let since = 0, minutes = 60, timer = null, failures = 0, first = true;
  let filter = "", onlyBad = false, paused = false, focus = null;
  let data = null;
  const feedItems = [];       // neueste zuerst
  const names = {};           // agent_id → Name

  // ------------------------------------------------------------------ Hilfen
  function fmtTime(iso) {
    const d = new Date(iso);
    return d.toLocaleTimeString("de-DE", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }
  function ago(iso) {
    if (!iso) return "nie";
    const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
    if (s < 60) return "gerade eben";
    if (s < 3600) return `vor ${Math.round(s / 60)} Min.`;
    if (s < 86400) return `vor ${Math.round(s / 3600)} Std.`;
    return `vor ${Math.round(s / 86400)} Tagen`;
  }
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function nodeKey(ev) { return ev.ip ? "n:" + ev.ip : "a:" + ev.agent_id; }

  // ------------------------------------------------------------------ Lagekarte
  const map = $("[data-siem-map]");
  const mctx = map.getContext("2d");
  const tip = $(".siem-tip");
  const panel = $(".siem-panel");
  let W = 0, H = 0, DPR = 1;
  const nodes = new Map();    // key → {key, x, y, tx, ty, r, state, name, ...}
  const particles = [];
  const rings = [];
  const spawnQueue = [];
  let sweep = 0, last = performance.now(), hover = null;

  function resize() {
    const r = map.getBoundingClientRect();
    DPR = Math.min(window.devicePixelRatio || 1, 2);
    W = Math.max(200, r.width); H = Math.max(200, r.height);
    map.width = Math.round(W * DPR); map.height = Math.round(H * DPR);
    mctx.setTransform(DPR, 0, 0, DPR, 0, 0);
    layout();
    drawTimeline();
  }

  function layout() {
    if (!data) return;
    const cx = W / 2, cy = H / 2;
    const R = radius();
    const devs = data.devices.slice();
    const inner = devs.length > 18 ? Math.ceil(devs.length / 2) : devs.length;
    devs.forEach((d, i) => {
      const ring = i < inner ? 0 : 1;
      const count = ring === 0 ? inner : devs.length - inner;
      const idx = ring === 0 ? i : i - inner;
      const a = -Math.PI / 2 + (idx / Math.max(1, count)) * Math.PI * 2 + (ring ? Math.PI / Math.max(1, count) : 0);
      const rr = R * (ring ? 0.72 : (devs.length > 18 ? 0.48 : 0.56));
      upsert("a:" + d.id, cx + Math.cos(a) * rr, cy + Math.sin(a) * rr, d, "device", a);
    });
    // Netzwerkgeräte (Syslog) außen, in der Nähe ihrer Standort-Probe
    const byProbe = {};
    (data.network || []).forEach((n) => (byProbe[n.agent_id] = byProbe[n.agent_id] || []).push(n));
    Object.entries(byProbe).forEach(([aid, list]) => {
      const probe = nodes.get("a:" + aid);
      const base = probe ? probe.angle : 0;
      list.forEach((n, j) => {
        const spread = Math.min(0.9, 0.22 * list.length);
        const a = base + (list.length > 1 ? (j / (list.length - 1) - 0.5) * spread : 0);
        const rr = R * 0.86;
        const state = n.bad ? "warning" : "ok";
        upsert("n:" + n.ip, cx + Math.cos(a) * rr, cy + Math.sin(a) * rr,
               { id: n.ip, name: n.name, state, events: n.n, fails: n.fails, probe: +aid }, "net", a);
      });
    });
    const keep = new Set(data.devices.map((d) => "a:" + d.id).concat((data.network || []).map((n) => "n:" + n.ip)));
    for (const key of Array.from(nodes.keys())) if (!keep.has(key) && !nodes.get(key).sticky) nodes.delete(key);
  }

  function upsert(key, x, y, d, type, angle) {
    let n = nodes.get(key);
    if (!n) {
      n = { key, x, y, pulse: 0, heat: 0 };
      nodes.set(key, n);
    }
    Object.assign(n, { tx: x, ty: y, angle, type, id: d.id, name: d.name, state: d.state || "ok", events: d.events || 0,
                       fails: d.fails || 0, bad: d.bad || 0, platform: d.platform || "", last: d.last, error: d.error || "",
                       online: d.online, probe: d.probe });
    n.r = type === "net" ? 5 : 7 + Math.min(6, Math.log2(1 + n.events));
    if (reduce) { n.x = x; n.y = y; }
  }

  function spawn(ev) {
    const n = nodes.get(nodeKey(ev)) || ensureNet(ev);
    if (!n) return;
    n.pulse = 1;
    n.heat = Math.min(1, n.heat + (ev.severity === "critical" ? 1 : ev.severity === "warning" ? 0.6 : 0.25));
    if (ev.severity === "critical" || ev.severity === "warning") rings.push({ n, t: 0, color: SEV[ev.severity] });
    if (reduce) return;
    // Netzwerkgerät → Probe → Zentrum
    const via = n.type === "net" ? nodes.get("a:" + n.probe) : null;
    particles.push({ n, via, t: 0, color: SEV[ev.severity] || C.green,
                     size: ev.severity === "critical" ? 4 : ev.severity === "warning" ? 3.2 : 2.2,
                     speed: 0.55 + Math.random() * 0.25 });
    if (particles.length > 400) particles.splice(0, particles.length - 400);
  }

  function ensureNet(ev) {
    if (!ev.ip) return null;
    const probe = nodes.get("a:" + ev.agent_id);
    if (!probe) return null;
    const R = radius();
    const a = probe.angle + (Math.random() - 0.5) * 0.5;
    upsert("n:" + ev.ip, W / 2 + Math.cos(a) * R * 0.86, H / 2 + Math.sin(a) * R * 0.86,
           { id: ev.ip, name: ev.ip, state: "ok", probe: ev.agent_id }, "net", a);
    const n = nodes.get("n:" + ev.ip);
    n.sticky = true;
    return n;
  }

  function radius() { return (Math.min(W, H) / 2) * (W < 640 ? 0.74 : 1); }
  function lerp(a, b, t) { return a + (b - a) * t; }

  function frame(now) {
    const dt = Math.min(0.1, (now - last) / 1000);
    last = now;
    while (spawnQueue.length && spawnQueue[0].at <= now) spawn(spawnQueue.shift().ev);
    draw(dt);
    requestAnimationFrame(frame);
  }

  function draw(dt) {
    const cx = W / 2, cy = H / 2, R = radius();
    mctx.clearRect(0, 0, W, H);
    const level = data ? data.state : "ok";
    const tone = level === "critical" ? C.red : level === "warning" ? C.gold : C.green;

    // Radarringe und Gitter
    mctx.save();
    mctx.strokeStyle = "rgba(65,255,138,.09)";
    mctx.lineWidth = 1;
    mctx.setLineDash([2, 6]);
    [0.2, 0.46, 0.66, 0.86].forEach((f) => { mctx.beginPath(); mctx.arc(cx, cy, R * f, 0, Math.PI * 2); mctx.stroke(); });
    mctx.setLineDash([]);
    mctx.strokeStyle = "rgba(65,255,138,.05)";
    mctx.beginPath(); mctx.moveTo(cx - R * 0.95, cy); mctx.lineTo(cx + R * 0.95, cy);
    mctx.moveTo(cx, cy - R * 0.95); mctx.lineTo(cx, cy + R * 0.95); mctx.stroke();
    mctx.restore();

    // Radarstrahl
    if (!reduce) {
      sweep = (sweep + dt * 0.7) % (Math.PI * 2);
      const g = mctx.createConicGradient ? mctx.createConicGradient(sweep - 0.9, cx, cy) : null;
      if (g) {
        g.addColorStop(0, "rgba(65,255,138,0)");
        g.addColorStop(0.14, level === "ok" ? "rgba(65,255,138,.10)" : level === "warning" ? "rgba(244,208,111,.10)" : "rgba(255,107,107,.12)");
        g.addColorStop(0.145, "rgba(65,255,138,0)");
        g.addColorStop(1, "rgba(65,255,138,0)");
        mctx.fillStyle = g;
        mctx.beginPath(); mctx.arc(cx, cy, R * 0.9, 0, Math.PI * 2); mctx.fill();
      }
    }

    // Knoten bewegen, Verbindungen
    nodes.forEach((n) => {
      n.x = lerp(n.x, n.tx, Math.min(1, dt * 4));
      n.y = lerp(n.y, n.ty, Math.min(1, dt * 4));
      n.pulse = Math.max(0, n.pulse - dt * 1.6);
      n.heat = Math.max(0, n.heat - dt * 0.08);
    });
    nodes.forEach((n) => {
      const to = n.type === "net" ? nodes.get("a:" + n.probe) : null;
      const tx = to ? to.x : cx, ty = to ? to.y : cy;
      const faded = n.state === "idle" || n.state === "silent";
      mctx.strokeStyle = faded ? "rgba(95,138,112,.12)" : `rgba(65,255,138,${0.08 + n.heat * 0.35})`;
      if (n.state === "warning") mctx.strokeStyle = `rgba(244,208,111,${0.18 + n.heat * 0.4})`;
      if (n.state === "critical") mctx.strokeStyle = `rgba(255,107,107,${0.25 + n.heat * 0.45})`;
      mctx.lineWidth = n.type === "net" ? 0.8 : 1;
      if (faded) mctx.setLineDash([3, 5]);
      mctx.beginPath(); mctx.moveTo(n.x, n.y); mctx.lineTo(tx, ty); mctx.stroke();
      mctx.setLineDash([]);
    });

    // Partikel
    for (let i = particles.length - 1; i >= 0; i--) {
      const p = particles[i];
      p.t += dt * p.speed;
      const legs = p.via ? 2 : 1;
      const u = Math.min(1, p.t);
      let x, y;
      if (legs === 2) {
        const h = u < 0.5 ? u * 2 : (u - 0.5) * 2;
        const a = u < 0.5 ? p.n : p.via, b = u < 0.5 ? p.via : { x: cx, y: cy };
        x = lerp(a.x, b.x, ease(h)); y = lerp(a.y, b.y, ease(h));
      } else {
        x = lerp(p.n.x, cx, ease(u)); y = lerp(p.n.y, cy, ease(u));
      }
      mctx.save();
      mctx.shadowColor = p.color; mctx.shadowBlur = 12;
      mctx.fillStyle = p.color;
      mctx.globalAlpha = u > 0.9 ? (1 - u) * 10 : 1;
      mctx.beginPath(); mctx.arc(x, y, p.size, 0, Math.PI * 2); mctx.fill();
      mctx.restore();
      if (u >= 1) { particles.splice(i, 1); core.hit = Math.min(1, core.hit + 0.15); core.color = p.color; }
    }

    // Schockwellen an Geräten
    for (let i = rings.length - 1; i >= 0; i--) {
      const r = rings[i];
      r.t += dt * (reduce ? 3 : 0.9);
      if (r.t >= 1) { rings.splice(i, 1); continue; }
      mctx.strokeStyle = r.color; mctx.globalAlpha = 1 - r.t; mctx.lineWidth = 2;
      mctx.beginPath(); mctx.arc(r.n.x, r.n.y, r.n.r + r.t * 34, 0, Math.PI * 2); mctx.stroke();
      mctx.globalAlpha = 1;
    }

    // Zentrum (Neacon Server)
    core.hit = Math.max(0, core.hit - dt * 0.8);
    const cr = Math.max(18, R * 0.11);
    const halo = mctx.createRadialGradient(cx, cy, cr * 0.4, cx, cy, cr * 2.6);
    halo.addColorStop(0, hexA(tone, 0.25 + core.hit * 0.3)); halo.addColorStop(1, hexA(tone, 0));
    mctx.fillStyle = halo; mctx.beginPath(); mctx.arc(cx, cy, cr * 2.6, 0, Math.PI * 2); mctx.fill();
    mctx.fillStyle = "#04130b"; mctx.strokeStyle = tone; mctx.lineWidth = 2;
    mctx.beginPath(); mctx.arc(cx, cy, cr, 0, Math.PI * 2); mctx.fill(); mctx.stroke();
    if (!reduce) {
      mctx.strokeStyle = hexA(tone, 0.45); mctx.lineWidth = 1;
      const spin = performance.now() / 2400;
      mctx.beginPath(); mctx.arc(cx, cy, cr + 6, spin, spin + Math.PI * 0.6); mctx.stroke();
      mctx.beginPath(); mctx.arc(cx, cy, cr + 6, spin + Math.PI, spin + Math.PI * 1.6); mctx.stroke();
    }
    mctx.fillStyle = tone; mctx.font = `700 ${Math.max(9, cr * 0.34)}px ${C.mono}`;
    mctx.textAlign = "center"; mctx.textBaseline = "middle";
    mctx.fillText("NEACON", cx, cy - cr * 0.12);
    mctx.fillStyle = C.muted; mctx.font = `600 ${Math.max(8, cr * 0.24)}px ${C.mono}`;
    mctx.fillText(data ? `${data.kpi.per_min}/min` : "…", cx, cy + cr * 0.32);

    // Geräte
    nodes.forEach((n) => {
      const col = STATE[n.state] || C.green;
      const isFocus = focus === n.key, isHover = hover === n;
      if (n.state === "critical" || n.state === "warning") {
        const t = (performance.now() / (n.state === "critical" ? 700 : 1200)) % 1;
        mctx.strokeStyle = hexA(col, reduce ? 0.5 : 0.6 * (1 - t)); mctx.lineWidth = 1.5;
        mctx.beginPath(); mctx.arc(n.x, n.y, n.r + 3 + (reduce ? 4 : t * 14), 0, Math.PI * 2); mctx.stroke();
      }
      mctx.save();
      mctx.shadowColor = col; mctx.shadowBlur = 8 + n.pulse * 18;
      mctx.fillStyle = n.state === "idle" ? "#0b1e14" : hexA(col, 0.22 + n.pulse * 0.5);
      mctx.strokeStyle = col; mctx.lineWidth = isFocus || isHover ? 2.5 : 1.5;
      if (n.state === "idle") mctx.setLineDash([2, 3]);
      if (n.type === "net") {
        mctx.beginPath(); mctx.rect(n.x - n.r, n.y - n.r, n.r * 2, n.r * 2); mctx.fill(); mctx.stroke();
      } else {
        mctx.beginPath(); mctx.arc(n.x, n.y, n.r, 0, Math.PI * 2); mctx.fill(); mctx.stroke();
      }
      mctx.restore();
      if (isFocus) {
        mctx.strokeStyle = C.text; mctx.lineWidth = 1; mctx.setLineDash([3, 3]);
        mctx.beginPath(); mctx.arc(n.x, n.y, n.r + 7, 0, Math.PI * 2); mctx.stroke(); mctx.setLineDash([]);
      }
      // Beschriftung nach außen
      const out = n.angle !== undefined ? n.angle : 0;
      const lx = n.x + Math.cos(out) * (n.r + 9), ly = n.y + Math.sin(out) * (n.r + 9);
      mctx.textAlign = Math.cos(out) > 0.3 ? "left" : Math.cos(out) < -0.3 ? "right" : "center";
      mctx.textBaseline = Math.sin(out) > 0.3 ? "top" : Math.sin(out) < -0.3 ? "bottom" : "middle";
      mctx.font = `${n.type === "net" ? 500 : 600} ${n.type === "net" ? 10 : 11}px ${C.mono}`;
      mctx.fillStyle = n.state === "idle" ? C.dim : isHover || isFocus ? C.text : C.muted;
      const label = n.name.length > 18 ? n.name.slice(0, 17) + "…" : n.name;
      mctx.fillText(label, lx, ly);
      if (n.fails) {
        const bx = n.x + n.r * 0.8, by = n.y - n.r * 0.8;
        const txt = n.fails > 99 ? "99+" : String(n.fails);
        mctx.font = `700 9px ${C.mono}`;
        const w = Math.max(14, mctx.measureText(txt).width + 7);
        mctx.fillStyle = C.red; roundRect(bx - w / 2, by - 7, w, 14, 7); mctx.fill();
        mctx.fillStyle = "#1a0505"; mctx.textAlign = "center"; mctx.textBaseline = "middle";
        mctx.fillText(txt, bx, by + 0.5);
      }
    });

    if (data && !data.devices.length) {
      mctx.fillStyle = C.muted; mctx.font = `500 13px ${C.mono}`; mctx.textAlign = "center";
      mctx.fillText("Noch keine Agenten in dieser Organisation", cx, cy + R * 0.4);
    }
  }
  const core = { hit: 0, color: C.green };

  function ease(t) { return t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2; }
  function roundRect(x, y, w, h, r) {
    mctx.beginPath(); mctx.moveTo(x + r, y); mctx.arcTo(x + w, y, x + w, y + h, r); mctx.arcTo(x + w, y + h, x, y + h, r);
    mctx.arcTo(x, y + h, x, y, r); mctx.arcTo(x, y, x + w, y, r); mctx.closePath();
  }
  function hexA(hex, a) {
    const h = hex.replace("#", "");
    if (h.length !== 6) return hex;
    return `rgba(${parseInt(h.slice(0, 2), 16)},${parseInt(h.slice(2, 4), 16)},${parseInt(h.slice(4, 6), 16)},${Math.max(0, Math.min(1, a))})`;
  }

  function hit(ev) {
    const r = map.getBoundingClientRect();
    const x = ev.clientX - r.left, y = ev.clientY - r.top;
    let best = null, bd = 18 * 18;
    nodes.forEach((n) => { const d = (n.x - x) ** 2 + (n.y - y) ** 2; if (d < Math.max(bd, n.r * n.r)) { bd = d; best = n; } });
    return { n: best, x, y };
  }
  map.addEventListener("mousemove", (ev) => {
    const { n, x, y } = hit(ev);
    hover = n;
    map.style.cursor = n ? "pointer" : "default";
    if (!n) { tip.hidden = true; return; }
    tip.hidden = false;
    tip.replaceChildren(el("b", "", n.name), el("span", "s-" + n.state, NODE_TEXT[n.state] || n.state),
                        el("span", "", `${n.events} Ereignisse · ${n.fails} Fehlversuche`),
                        el("span", "muted", n.type === "net" ? `Syslog über ${(nodes.get("a:" + n.probe) || {}).name || "Probe"}` : `zuletzt ${ago(n.last)}`));
    tip.style.left = Math.min(x + 14, W - 220) + "px";
    tip.style.top = Math.min(y + 14, H - 90) + "px";
  });
  map.addEventListener("mouseleave", () => { hover = null; tip.hidden = true; });
  map.addEventListener("click", (ev) => {
    const { n } = hit(ev);
    setFocus(n && focus !== n.key ? n.key : null);
  });

  function setFocus(key, keepFeed) {
    focus = key;
    if (!keepFeed) renderFeed();
    if (!key) { panel.hidden = true; return; }
    const n = nodes.get(key);
    if (!n) { panel.hidden = true; return; }
    const list = feedItems.filter((e) => nodeKey(e) === key).slice(0, 8);
    const head = el("div", "siem-panel-head");
    head.append(el("b", "", n.name), el("span", "pill " + ({ ok: "online", warning: "warning", critical: "offline" }[n.state] || "paused"), NODE_TEXT[n.state] || n.state));
    const close = el("button", "siem-close", "×");
    close.type = "button"; close.setAttribute("aria-label", "Schließen");
    close.onclick = () => setFocus(null);
    head.append(close);
    const facts = el("div", "siem-panel-facts");
    facts.append(el("span", "", `${n.events} Ereignisse`), el("span", "", `${n.fails} Fehlversuche`),
                 el("span", "", n.type === "net" ? "Syslog-Gerät" : (n.platform === "linux" ? "Linux" : n.platform === "windows" ? "Windows" : "Agent")));
    if (n.error) facts.append(el("span", "warn", n.error));
    const ul = el("ul", "siem-panel-list");
    list.forEach((e) => { const li = el("li"); li.append(el("i", "dot sev-" + e.severity), el("span", "mono", fmtTime(e.at)), el("span", "", e.title)); ul.append(li); });
    if (!list.length) ul.append(el("li", "muted", "Keine Ereignisse in der aktuellen Ansicht."));
    panel.replaceChildren(head, facts, ul);
    if (BASE && n.type !== "net") {
      const links = el("div", "siem-panel-links");
      const a1 = el("a", "btn sm", "Alle Ereignisse"); a1.href = `${BASE}/siem/events?agent=${n.id}`;
      const a2 = el("a", "btn sm ghost", "Agent"); a2.href = `${BASE}/agents/${n.id}`;
      links.append(a1, a2); panel.append(links);
    } else if (BASE) {
      const a1 = el("a", "btn sm", "Ereignisse dieses Geräts"); a1.href = `${BASE}/siem/events?q=${encodeURIComponent(n.id)}`;
      panel.append(a1);
    }
    panel.hidden = false;
  }

  // ------------------------------------------------------------------ Ereignisstrom
  const feed = $("[data-siem-feed]");
  function visible(e) {
    if (focus && nodeKey(e) !== focus) return false;
    if (filter && e.group !== filter) return false;
    if (onlyBad && !(e.severity === "warning" || e.severity === "critical")) return false;
    return true;
  }
  function feedRow(e, fresh) {
    const li = el("li", `sev-${e.severity}${fresh ? " fresh" : ""}`);
    const dev = e.ip ? (nodes.get("n:" + e.ip) || {}).name || e.ip : names[e.agent_id] || "Gerät";
    li.append(el("time", "", fmtTime(e.at)), el("i", "dot sev-" + e.severity), el("span", "tag g-" + e.group, e.label));
    const body = el("div", "t");
    body.append(el("span", "title", e.title), el("span", "dev", dev));
    li.append(body);
    li.title = `${e.title}\n${dev} · ${new Date(e.at).toLocaleString("de-DE")}`;
    li.addEventListener("click", () => setFocus(nodeKey(e)));
    return li;
  }
  function renderFeed() {
    const rows = feedItems.filter(visible).slice(0, 120).map((e) => feedRow(e, false));
    if (!rows.length) rows.push(el("li", "empty", data && data.kpi.devices === 0
      ? "Noch kein Gerät liefert. Agent 1.1 oder neuer nötig – die erste Lieferung kommt etwa eine Minute nach dem Einschalten."
      : "Keine passenden Ereignisse."));
    feed.replaceChildren(...rows);
  }
  function addEvents(list, animate) {
    if (!list.length) return;
    const now = performance.now();
    list.forEach((e, i) => {
      feedItems.unshift(e);
      if (animate) spawnQueue.push({ at: now + (i / list.length) * (POLL - 300), ev: e });
    });
    feedItems.length = Math.min(feedItems.length, 400);
    if (paused) return;
    if (!animate || list.length > 30) { renderFeed(); return; }
    const empty = feed.querySelector(".empty");
    if (empty) empty.remove();
    list.forEach((e, i) => {
      if (!visible(e)) return;
      setTimeout(() => {
        feed.prepend(feedRow(e, true));
        while (feed.children.length > 120) feed.lastChild.remove();
      }, (i / list.length) * (POLL - 300));
    });
  }

  $$("[data-siem-filter]").forEach((b) => b.addEventListener("click", () => {
    $$("[data-siem-filter]").forEach((x) => x.classList.toggle("active", x === b));
    filter = b.dataset.siemFilter; renderFeed();
  }));
  const badBtn = $("[data-siem-bad]");
  badBtn.addEventListener("click", () => { onlyBad = !onlyBad; badBtn.classList.toggle("active", onlyBad); renderFeed(); });
  $("[data-siem-pause]").addEventListener("change", (ev) => { paused = ev.target.checked; if (!paused) renderFeed(); });
  $$("[data-siem-range]").forEach((b) => b.addEventListener("click", () => {
    $$("[data-siem-range]").forEach((x) => x.classList.toggle("active", x === b));
    minutes = +b.dataset.siemRange; poll(true);
  }));
  const wall = document.querySelector("[data-siem-wall]");
  if (wall) wall.addEventListener("click", () => {
    const on = !document.body.classList.contains("siem-wall");
    document.body.classList.toggle("siem-wall", on);
    if (on && document.documentElement.requestFullscreen) document.documentElement.requestFullscreen().catch(() => {});
    if (!on && document.fullscreenElement) document.exitFullscreen().catch(() => {});
    setTimeout(resize, 120);
  });
  document.addEventListener("fullscreenchange", () => {
    if (!document.fullscreenElement && document.body.classList.contains("siem-wall")) { document.body.classList.remove("siem-wall"); setTimeout(resize, 120); }
  });
  document.addEventListener("keydown", (ev) => { if (ev.key === "Escape" && focus) setFocus(null); });

  // ------------------------------------------------------------------ Verlauf
  const tl = $("[data-siem-timeline]");
  const tctx = tl.getContext("2d");
  let bars = [];
  function drawTimeline() {
    if (!data) return;
    const r = tl.getBoundingClientRect();
    const w = Math.max(100, r.width), h = Math.max(80, r.height);
    tl.width = Math.round(w * DPR); tl.height = Math.round(h * DPR);
    tctx.setTransform(DPR, 0, 0, DPR, 0, 0);
    tctx.clearRect(0, 0, w, h);
    const T = data.timeline, pad = 18;
    const max = Math.max(4, ...T.map((b) => b.info + b.notice + b.warning + b.critical));
    const bw = (w - 8) / T.length;
    tctx.strokeStyle = "rgba(65,255,138,.08)"; tctx.lineWidth = 1;
    [0.5, 1].forEach((f) => { const y = h - pad - (h - pad - 6) * f; tctx.beginPath(); tctx.moveTo(0, y); tctx.lineTo(w, y); tctx.stroke(); });
    tctx.fillStyle = C.dim; tctx.font = `500 10px ${C.mono}`; tctx.textAlign = "left"; tctx.textBaseline = "top";
    tctx.fillText(String(max), 2, 2);
    bars = [];
    T.forEach((b, i) => {
      let y = h - pad;
      const x = 4 + i * bw;
      ["info", "notice", "warning", "critical"].forEach((s) => {
        if (!b[s]) return;
        const bh = Math.max(1.5, (b[s] / max) * (h - pad - 6));
        tctx.fillStyle = s === "info" ? "rgba(95,138,112,.75)" : SEV[s];
        tctx.fillRect(x + 0.5, y - bh, Math.max(1, bw - 1.5), bh - 0.5);
        y -= bh;
      });
      bars.push({ x, w: bw, b });
    });
    tctx.fillStyle = C.dim; tctx.textBaseline = "bottom";
    const lab = (t) => new Date(t * 1000).toLocaleTimeString("de-DE", { hour: "2-digit", minute: "2-digit" });
    tctx.textAlign = "left"; tctx.fillText(lab(T[0].t), 4, h);
    tctx.textAlign = "center"; tctx.fillText(lab(T[Math.floor(T.length / 2)].t), w / 2, h);
    tctx.textAlign = "right"; tctx.fillText("jetzt", w - 4, h);
  }
  tl.addEventListener("mousemove", (ev) => {
    const r = tl.getBoundingClientRect();
    const x = ev.clientX - r.left;
    const b = bars.find((q) => x >= q.x && x < q.x + q.w);
    if (!b) { tl.title = ""; return; }
    const v = b.b;
    tl.title = `${new Date(v.t * 1000).toLocaleTimeString("de-DE", { hour: "2-digit", minute: "2-digit" })}: ` +
      `${v.critical} kritisch · ${v.warning} Warnung · ${v.notice} Hinweis · ${v.info} Info`;
  });

  // ------------------------------------------------------------------ Kennzahlen, Listen
  function renderSide() {
    const K = data.kpi;
    k("per_min").textContent = String(K.per_min).replace(".", ",");
    k("fails").textContent = K.fails;
    k("logons").textContent = K.logons;
    k("alerts").textContent = K.alerts;
    k("devices").textContent = `${K.devices}/${K.devices_total}`;
    k("fails").parentElement.classList.toggle("bad", K.fails > 0 && K.warning + K.critical > 0);
    k("alerts").parentElement.classList.toggle("bad", K.critical > 0);
    k("alerts").parentElement.classList.toggle("warn", !K.critical && K.warning > 0);
    const st = $(".siem-state");
    st.dataset.state = data.state;
    k("state").textContent = STATE_TEXT[data.state];
    k("sub").textContent = K.alerts ? [K.critical && `${K.critical} kritisch`, K.warning && `${K.warning} Warnung${K.warning > 1 ? "en" : ""}`,
                                       (K.alerts - K.critical - K.warning) && `${K.alerts - K.critical - K.warning} Hinweis${K.alerts - K.critical - K.warning > 1 ? "e" : ""}`]
                                       .filter(Boolean).join(" · ") : `${K.events} Ereignisse in ${minutes >= 1440 ? "24 Stunden" : minutes >= 360 ? "6 Stunden" : "1 Stunde"}`;
    document.title = (data.state === "ok" ? "" : data.state === "critical" ? "‼ " : "! ") + document.title.replace(/^(‼ |! )/, "");

    ["addr", "user"].forEach((which) => {
      const ol = $(`[data-siem-top="${which}"]`);
      const list = data.top[which] || [];
      const max = Math.max(1, ...list.map((x) => x.n));
      ol.replaceChildren(...(list.length ? list.map((x) => {
        const li = el("li");
        const bar = el("span", "bar"); bar.style.width = (x.n / max) * 100 + "%";
        li.append(bar, el("span", "v mono", x.v), el("b", "", x.n));
        return li;
      }) : [el("li", "empty", "Keine Fehlanmeldungen – gut so.")]));
    });

    const ul = $("[data-siem-alerts]");
    ul.replaceChildren(...(data.alerts.length ? data.alerts.slice(0, 8).map((a) => {
      const li = el("li", "sev-" + a.severity);
      const top = el("div", "a-top");
      top.append(el("span", "pill " + ({ critical: "offline", warning: "warning", info: "info" }[a.severity] || "paused"),
                    { critical: "Kritisch", warning: "Warnung", info: "Hinweis" }[a.severity] || a.severity),
                 el("b", "", a.title));
      if (a.ack) top.append(el("span", "muted", "bestätigt"));
      li.append(top, el("p", "", a.message), el("span", "muted when", ago(a.opened)));
      if (a.agent_id) li.addEventListener("click", () => setFocus("a:" + a.agent_id));
      return li;
    }) : [el("li", "empty ok", "Keine offenen SIEM-Probleme.")]));
  }

  // ------------------------------------------------------------------ Abfrage
  async function poll(reset) {
    clearTimeout(timer);
    if (document.hidden) { timer = setTimeout(poll, POLL); return; }
    try {
      const r = await fetch(`${SRC}${SRC.includes("?") ? "&" : "?"}since=${since}&minutes=${minutes}`, { credentials: "same-origin", headers: { Accept: "application/json" } });
      // Abgelaufene Anmeldung (Umleitung zur Anmeldeseite) oder kurz abgelehnt: Hinweis zeigen, aber weiter nachfragen
      const html = !(r.headers.get("content-type") || "").includes("json");
      if (r.status === 401 || r.status === 403 || (r.ok && html)) {
        failures++;
        root.classList.add("offline");
        k("clock").textContent = (r.status === 403 ? "Zugriff abgelehnt" : "Anmeldung abgelaufen") + " – Seite neu laden";
        timer = setTimeout(poll, 30000);
        return;
      }
      if (!r.ok) throw new Error("HTTP " + r.status);
      const d = await r.json();
      if (d.error) throw new Error(d.error);
      failures = 0;
      data = d;
      d.devices.forEach((x) => (names[x.id] = x.name));
      layout();
      if (first) {
        nodes.forEach((n) => { n.x = n.tx; n.y = n.ty; });
        feedItems.push(...d.events.slice().reverse());
        renderFeed();
      } else {
        addEvents(d.events, true);
      }
      since = d.last_id || since;
      renderSide();
      drawTimeline();
      if (focus) setFocus(focus, true);
      first = false;
      root.classList.remove("offline");
      k("clock").textContent = "live · " + new Date().toLocaleTimeString("de-DE", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
    } catch (e) {
      failures++;
      root.classList.add("offline");
      k("clock").textContent = "Verbindung unterbrochen";
    }
    timer = setTimeout(poll, failures ? Math.min(30000, POLL * (1 + failures)) : POLL);
  }
  document.addEventListener("visibilitychange", () => { if (!document.hidden) poll(); });

  if (window.ResizeObserver) new ResizeObserver(resize).observe(map); else window.addEventListener("resize", resize);
  resize();
  requestAnimationFrame(frame);
  poll();
})();
