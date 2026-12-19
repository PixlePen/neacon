"""1.1: Gerüst der SIEM-Live-Zentrale – gemeinsam für Neacon Server und Neacon Desktop App (ohne Server-Abhängigkeiten).

Die Inhalte füllt ``/static/siem.js`` aus der JSON-Quelle ``data-src``.
"""
from __future__ import annotations

GROUPS = [("", "Alle"), ("auth", "Anmeldungen"), ("priv", "Rechte"), ("account", "Konten"), ("tamper", "Manipulation"),
          ("malware", "Schadsoftware"), ("system", "System"), ("network", "Netzwerk")]


def live_chips() -> str:
    return "".join(f'<button class="chip{" active" if not g else ""}" type="button" data-siem-filter="{g}">{label}</button>' for g, label in GROUPS)


LIVE_HTML = """<div class="siem" id="siem" data-src="{src}" data-org="{org}" data-base="{base}">
  <div class="siem-top">
    <div class="siem-state" data-state="ok"><div class="siem-orb"><span></span></div>
      <div><div class="siem-state-label" data-k="state">Verbinde …</div><div class="siem-state-sub" data-k="sub"></div></div></div>
    <div class="siem-kpis">
      <div class="siem-kpi"><b data-k="per_min">–</b><span>Ereignisse/Min</span></div>
      <div class="siem-kpi"><b data-k="fails">–</b><span>Fehlanmeldungen</span></div>
      <div class="siem-kpi"><b data-k="logons">–</b><span>Anmeldungen</span></div>
      <div class="siem-kpi"><b data-k="alerts">–</b><span>Offene Probleme</span></div>
      <div class="siem-kpi"><b data-k="devices">–</b><span>Geräte liefern</span></div>
    </div>
    <div class="siem-range chips">
      <button class="chip active" type="button" data-siem-range="60">1 Std</button>
      <button class="chip" type="button" data-siem-range="360">6 Std</button>
      <button class="chip" type="button" data-siem-range="1440">24 Std</button>
      <span class="siem-live"><i></i><span data-k="clock">live</span></span>
    </div>
  </div>
  <div class="siem-main">
    <section class="siem-map card"><div class="siem-map-head"><span class="eyebrow">Lagekarte</span>
      <span class="siem-legend"><i class="l-ok"></i>ruhig<i class="l-warning"></i>Warnung<i class="l-critical"></i>kritisch<i class="l-silent"></i>stumm</span></div>
      <canvas data-siem-map aria-label="Lagekarte: Geräte und eingehende Sicherheitsereignisse"></canvas>
      <div class="siem-tip" hidden></div>
      <aside class="siem-panel" hidden></aside>
    </section>
    <section class="siem-stream card"><div class="card-head"><div><span class="eyebrow">Live</span><h2>Ereignisstrom</h2></div>
      <label class="siem-pause"><input type="checkbox" data-siem-pause> Anhalten</label></div>
      <div class="chips siem-filters">{chips}<button class="chip" type="button" data-siem-bad>nur Warnungen</button></div>
      <ol class="siem-feed" data-siem-feed aria-live="polite"></ol></section>
  </div>
  <div class="siem-bottom">
    <section class="card siem-timeline"><div class="card-head"><div><span class="eyebrow">Verlauf</span><h2>Ereignisse über Zeit</h2></div></div>
      <canvas data-siem-timeline aria-label="Ereignisse über Zeit"></canvas></section>
    <section class="card"><div class="card-head"><div><span class="eyebrow">Fehlanmeldungen</span><h2>Top-Herkunft</h2></div></div>
      <ol class="siem-top-list" data-siem-top="addr"></ol></section>
    <section class="card"><div class="card-head"><div><span class="eyebrow">Fehlanmeldungen</span><h2>Top-Konten</h2></div></div>
      <ol class="siem-top-list" data-siem-top="user"></ol></section>
    <section class="card siem-alerts"><div class="card-head"><div><span class="eyebrow">Regeln</span><h2>Offene Probleme</h2></div>
      {alerts_link}</div><ul data-siem-alerts></ul></section>
  </div>
</div>
"""
