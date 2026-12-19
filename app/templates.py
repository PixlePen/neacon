"""Seitengerüst (Sidebar, Kopf, Dialoge) im Nolden.Tech-Design."""
from __future__ import annotations

import html
import json

from .config import APP_NAME, APP_TAGLINE, APP_VERSION, BRAND, BRAND_URL

ICONS = {
    "dashboard": '<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>',
    "hosts": '<rect x="3" y="4" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="18" height="6" rx="1.5"/><path d="M7 7h.01M7 17h.01"/>',
    "scan": '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><path d="M12 12l6-6"/>',
    "events": '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
    "about": '<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5h.01"/>',
    "services": '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 3.8 5.6 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.6-3.8-9S9.5 5.6 12 3z"/>',
    "users": '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.8-3.6 3.4-5.5 6.5-5.5s5.7 1.9 6.5 5.5"/><path d="M16 4.5a3.5 3.5 0 0 1 0 7M18 14.8c2 .8 3.2 2.5 3.6 5.2"/>',
    "user": '<circle cx="12" cy="8" r="4"/><path d="M4 21c1-4.2 4.1-6.5 8-6.5s7 2.3 8 6.5"/>',
    "key": '<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 6l3 3M14 9l2 2"/>',
    "lock": '<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
    "mail": '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/>',
    "plus": '<path d="M12 5v14M5 12h14"/>',
    "refresh": '<path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 4v7h-7"/>',
    "edit": '<path d="M4 20h4L19 9l-4-4L4 16z"/>',
    "upload": '<path d="M12 20V9M7 14l5-5 5 5M5 4h14"/>',
    "restore": '<path d="M4 12a8 8 0 1 0 2.3-5.7"/><path d="M4 4v5h5"/>',
    "trash": '<path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/>',
    "pause": '<path d="M9 5v14M15 5v14"/>',
    "play": '<path d="M7 5l12 7-12 7z"/>',
    "download": '<path d="M12 4v11M7 10l5 5 5-5M5 20h14"/>',
    "search": '<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/>',
    "radar": '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><path d="M12 12l6-6"/><circle cx="12" cy="12" r="1"/>',
    "shield": '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/>',
    "check": '<path d="M5 12l5 5 9-10"/>',
    "alert": '<path d="M12 3l10 18H2z"/><path d="M12 10v5M12 18h.01"/>',
    "back": '<path d="M15 5l-7 7 7 7"/>',
    "ticket": '<path d="M3 8a2 2 0 002-2h14a2 2 0 002 2v2a2 2 0 000 4v2a2 2 0 00-2 2H5a2 2 0 00-2-2v-2a2 2 0 000-4z"/><path d="M14 6v12" stroke-dasharray="2 2"/>',
    "inbox": '<path d="M3 13l3-8h12l3 8v6H3z"/><path d="M3 13h5l1 3h6l1-3h5"/>',
    "folder": '<path d="M3 6h6l2 2h10v11H3z"/>',
    "external": '<path d="M14 4h6v6M20 4l-9 9M18 14v6H4V6h6"/>',
    "bell": '<path d="M6 16V11a6 6 0 0 1 12 0v5l2 2H4z"/><path d="M10 20a2 2 0 0 0 4 0"/>',
    "tool": '<path d="M14.5 5.5a4 4 0 0 0 5 5L12 18a2.1 2.1 0 0 1-3-3l7.5-7.5z"/><path d="M14.5 5.5L17 3l4 4-2.5 2.5"/>',
    "broadcast": '<circle cx="12" cy="12" r="2"/><path d="M8.5 8.5a5 5 0 0 0 0 7M15.5 8.5a5 5 0 0 1 0 7M5.6 5.6a9 9 0 0 0 0 12.8M18.4 5.6a9 9 0 0 1 0 12.8"/>',
    "monitor": '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
    "siem": '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><path d="M12 12l6-6"/><circle cx="12" cy="12" r="1"/>',
    "threats": '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/>',
    "serverweb": '<rect x="3" y="4" width="18" height="14" rx="2"/><path d="M3 8h18M7 6h.01M10 6h.01M8 13l2 2-2 2M12 17h4"/>',
    "agents": '<rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/><circle cx="12" cy="12" r="2"/>',
    "gauge": '<path d="M4 18a8 8 0 1 1 16 0"/><path d="M12 18l4-6"/><path d="M4 18h16"/>',
    "server": '<rect x="3" y="3" width="18" height="7" rx="1.5"/><rect x="3" y="14" width="18" height="7" rx="1.5"/><path d="M7 6.5h.01M7 17.5h.01M11 6.5h6M11 17.5h6"/>',
}


def icon(name: str) -> str:
    return (
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" '
        f'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{ICONS[name]}</svg>'
    )


def esc(value: object) -> str:
    return html.escape("" if value is None else str(value))


SERVER_NAV = [
    ("server", "/server", "Server-Übersicht"),
    ("siem", "/server/siem", "SIEM"),
    ("threats", "/server/threats", "Sicherheitslage"),
    ("serverweb", "/server/web", "Server-Oberfläche"),
    ("scan", "/scans", "Netzwerkscan"),
    ("about", "/about", "System & Info"),
]

NAV = [
    ("dashboard", "/", "Dashboard"),
    ("hosts", "/hosts", "Hosts"),
    ("services", "/services", "Dienste"),
    ("scan", "/scans", "Netzwerkscan"),
    ("events", "/events", "Ereignisse"),
    ("server", "/server", "Neacon Server"),
    ("about", "/about", "System & Info"),
]

MESSAGES = {
    "saved": ("ok", "Host gespeichert. Die erste Prüfung startet in wenigen Sekunden."),
    "updated": ("ok", "Änderungen gespeichert."),
    "deleted": ("ok", "Host und sein Verlauf wurden gelöscht."),
    "paused": ("ok", "Automatische Überwachung pausiert."),
    "resumed": ("ok", "Automatische Überwachung fortgesetzt."),
    "checked": ("ok", "Prüfung abgeschlossen."),
    "scan_done": ("ok", "Scan abgeschlossen."),
    "settings": ("ok", "Einstellungen gespeichert. Sie gelten ab der nächsten Prüfung."),
    "service_saved": ("ok", "Dienstprüfung gespeichert. Die erste Prüfung startet in wenigen Sekunden."),
    "service_deleted": ("ok", "Dienstprüfung und ihr Verlauf wurden gelöscht."),
    "mail_sent": ("ok", "Test-Mail wurde versendet. Bitte Posteingang prüfen."),
    "backup_created": ("ok", "Sicherung erstellt."),
    "restored": ("ok", "Sicherung wiederhergestellt. Vorher wurde automatisch eine Sicherheitskopie des alten Stands angelegt."),
    "update_none": ("ok", "Neacon ist auf dem neuesten Stand."),
    "update_found": ("ok", "Ein Update ist verfügbar."),
    "pushed": ("ok", "An den Neacon Server übertragen:"),
}


def flash(msg: str | None, err: str | None = None, extra: str = "") -> str:
    if err:
        return f'<div class="notice err flash">{icon("alert")}<div>{esc(err)}</div></div>'
    if msg and msg in MESSAGES:
        kind, text = MESSAGES[msg]
        return f'<div class="notice {kind} flash">{icon("check")}<div>{esc(text)}{esc(extra)}</div></div>'
    return ""


def _server_mode() -> bool:
    try:
        from .remote import mode
        return mode() == "server"
    except Exception:
        return False


def page(
    title: str,
    body: str,
    *,
    active: str = "",
    csrf: str = "",
    live: bool = False,
    initial: dict | None = None,
    refresh: bool = False,  # Rückwärtskompatibel (0.2.x)
    thresholds: tuple[int, int] = (3, 2),
) -> str:
    server_mode = _server_mode()
    nav = "".join(
        f'<a href="{href}" class="{"active" if key == active else ""}"'
        + (' data-action="open-server-web"' if key == "serverweb" else "")
        + f'>{icon(key)}<span>{label}</span>'
        + ('<span class="count" data-offline-count hidden>0</span>' if key == "hosts" else "")
        + ('<span class="count" data-service-alert hidden>0</span>' if key == "services" else "")
        + "</a>"
        for key, href, label in (SERVER_NAV if server_mode else NAV)
    )
    init_script = ""
    if initial:
        payload = json.dumps(initial, ensure_ascii=False).replace("</", "<\\/")
        init_script = f"<script>window.__NEACON__ = {payload};</script>"
    live_attr = ' data-live="1"' if (live or refresh) else ""
    if server_mode and active not in ("server", "threats", "siem", "scan", "about"):
        body = (f'<div class="notice ok" style="margin-bottom:18px">{icon("server")}<div><b>Neacon ist mit einem Neacon Server verbunden.</b> '
                f'Die lokale Überwachung auf diesem PC pausiert – deine lokalen Daten bleiben erhalten. '
                f'<a href="/server">Zur Server-Übersicht</a></div></div>') + body
    live_text = "Mit Server verbunden" if server_mode else "Monitoring aktiv"
    return f"""<!doctype html>
<html lang="de">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="theme-color" content="#06100c">
  <meta name="csrf" content="{esc(csrf)}">
  <title>{esc(title)} · {APP_NAME}</title>
  <link rel="icon" href="/static/logo.png">
  <link rel="stylesheet" href="/static/neacon.css?v={APP_VERSION}">
</head>
<body{live_attr}>
<canvas id="matrix" aria-hidden="true"></canvas><div class="scanlines" aria-hidden="true"></div>
<div class="shell">
  <aside class="sidebar">
    <a class="brand" href="/" style="text-decoration:none;color:inherit">
      <img src="/static/logo.png" alt="Nolden.Tech Logo">
      <div><div class="wordmark">Nea<span>con</span></div><div class="by">by {BRAND}</div></div>
    </a>
    <div class="nav-label">Navigation</div>
    <nav class="nav">{nav}</nav>
    <div class="sidebar-foot">
      <div class="live"><span class="dot"></span><span id="live-state">{live_text}</span></div>
      <div>v{APP_VERSION} · lokal · 127.0.0.1</div>
      <div>bauen · testen · verstehen · verbessern</div>
      <button class="toggle-fx" id="fx-toggle" type="button">Animationen: An</button>
    </div>
  </aside>
  <main class="main">
{body}
    <div class="footer-line"><span>{APP_NAME}</span> · ein Werkzeug von <a href="{BRAND_URL}" data-external>{BRAND}</a> · {esc(APP_TAGLINE)}</div>
  </main>
</div>
<dialog id="confirm-dialog">
  <form method="dialog">
    <div class="dlg-head"><h2>Bitte bestätigen</h2></div>
    <div class="dlg-body"><p class="confirm-text" style="color:var(--text)"></p></div>
    <div class="dlg-foot"><button class="btn ghost" value="cancel">Abbrechen</button><button class="btn danger confirm-ok" value="ok">Bestätigen</button></div>
  </form>
</dialog>
<script>window.__NEACON_TH__ = {{fail: {int(thresholds[0])}, rec: {int(thresholds[1])}}};</script>
{init_script}
<script src="/static/neacon.js?v={APP_VERSION}"></script>
</body>
</html>"""


def page_head(eyebrow: str, title: str, subtitle: str = "", actions: str = "") -> str:
    sub = f"<p>{subtitle}</p>" if subtitle else ""
    return f"""<header class="page-head">
  <div><span class="eyebrow">{eyebrow}</span><h1>{title}</h1>{sub}</div>
  <div class="actions">{actions}</div>
</header>"""


def host_form_fields(host=None, default_ports: str = "") -> str:
    def v(key: str, default: str = "") -> str:
        return esc(host[key]) if host is not None and host[key] is not None else esc(default)

    interval = host["check_interval_seconds"] if host is not None else 300
    return f"""<div class="form-grid">
  <label class="field">IP-Adresse<input name="ip" class="mono" value="{v('ip')}" placeholder="10.0.0.52" required autocomplete="off"></label>
  <label class="field">Name / Label<input name="label" value="{v('label')}" placeholder="Jellyfin" maxlength="80"></label>
  <label class="field">Rolle<input name="role" value="{v('role')}" placeholder="Media-Server, Router, NAS …" maxlength="80"></label>
  <label class="field">Prüfintervall (Sekunden)<input name="interval" type="number" min="60" max="86400" step="1" value="{interval}"><span class="hint">Mindestens 60 s · Standard 300 s</span></label>
  <label class="field full">TCP-Ports<input name="ports" class="mono" value="{v('ports')}" placeholder="{esc(default_ports)}"><span class="hint">Kommagetrennt, max. 32 Ports · leer = Standardports</span></label>
  <label class="field full">Notizen<textarea name="notes" placeholder="Standort, VM/CT, Zweck, Ansprechpartner …" maxlength="4000">{v('notes')}</textarea></label>
</div>"""
