"""Seite „Neacon Server“: Verbindung einrichten und Gesamtstatus aller Organisationen anzeigen."""
from __future__ import annotations

import webbrowser
from datetime import datetime

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from starlette.concurrency import run_in_threadpool

from . import main as m
from . import remote
from .config import APP_VERSION
from .templates import esc, icon, page_head

router = APIRouter()
ROLE_DE = {"org_admin": "Org-Admin", "technician": "Techniker", "member": "Anwender", "readonly": "Nur lesen"}
STATUS_DE = {"offline": "Offline", "warning": "Warnung", "online": "Instabil", "unknown": "Unbekannt"}
MSG = {"remote_saved": "Einstellungen gespeichert.", "remote_ok": "Verbindung erfolgreich.",
       "remote_local": "Neacon arbeitet wieder eigenständig – die lokale Überwachung läuft.",
       "remote_forgot": "Server-Verbindung und Token wurden entfernt.", "remote_queued": "Prüfung auf dem Server angefordert.",
       "remote_acked": "Alarm auf dem Server bestätigt.",
       "remote_ca": "Stammzertifikat in Windows eingetragen – die Server-Oberfläche öffnet sich jetzt ohne Warnung."}


def _flash(msg: str, err: str, extra: str = "") -> str:
    if err:
        return f'<div class="notice err flash">{icon("alert")}<div>{esc(err)}</div></div>'
    if msg in MSG:
        return f'<div class="notice ok flash">{icon("check")}<div>{esc(MSG[msg])} {esc(extra)}</div></div>'
    return ""


def _when(iso: str | None) -> str:
    if not iso:
        return "–"
    try:
        return m.fmt_ago(datetime.fromisoformat(iso).timestamp())
    except ValueError:
        return "–"


def _overview_html(snap: dict, cfg: dict) -> str:
    ov = snap["overview"]
    if not ov:
        if snap["error"]:
            return f'<section class="card"><div class="notice err">{icon("alert")}<div><b>Keine Verbindung.</b> {esc(snap["error"])}</div></div></section>'
        return f'<section class="card"><div class="empty"><div class="big">$ neacon connect</div>Verbindung wird aufgebaut …</div></section>'
    t = ov["totals"]
    can_check = (ov.get("token") or {}).get("scope") in ("check", "import")
    stale = f'<div class="notice err" style="margin-bottom:16px">{icon("alert")}<div>Letzte Abfrage fehlgeschlagen: {esc(snap["error"])} – angezeigt wird der Stand von {m.fmt_ago(snap["last_ok"])}.</div></div>' if snap["error"] else ""
    kpis = "".join(
        f'<div class="card kpi {cls}"><div class="num">{n}</div><div class="value">{v}</div><div class="label">{label}</div></div>'
        for n, v, label, cls in (("01", len(ov["organizations"]), "Organisationen", ""), ("02", t["hosts"], "Hosts", ""),
                                 ("03", t["services"], "Dienste", ""), ("04", t["offline"], "Störungen", "bad" if t["offline"] else "ok"),
                                 ("05", t["warning"], "Warnungen", "warn" if t["warning"] else "ok")))
    orgs = ""
    for o in ov["organizations"]:
        s = o["summary"]
        rows = ""
        for p in o["problems"]:
            pill = ('<span class="pill maint">Wartung</span>' if p.get("maintenance") else
                    '<span class="pill paused">Heruntergefahren</span>' if p.get("shutdown") else
                    '<span class="pill unknown">Nicht erreichbar</span>' if p.get("unreachable_via") else
                    f'<span class="pill unknown">Wird bestätigt</span>' if p.get("confirming") and p["status"] == "online" else
                    f'<span class="pill {esc(p["status"])}">{STATUS_DE.get(p["status"], p["status"])}</span>')
            kind = {"asset": "Host", "monitor": "Dienst", "agent": "Agent", "metric": "Schwellwert"}.get(p["type"], p["type"])
            if p.get("acked_by"):
                pill += f' <span class="pill online" title="bestätigt von {esc(p["acked_by"])}">bestätigt</span>'
            check = (f'<form class="inline-form" method="post" action="/server/check/{int(o["id"])}/{p["type"]}/{int(p["id"])}">{m.csrf_field()}'
                     f'<button class="btn sm" type="submit">{icon("refresh")} Prüfen</button></form>') if can_check and p["type"] in ("asset", "monitor") else ""
            if can_check and p.get("alert_id") and not p.get("acked_by"):
                check += (f'<form class="inline-form" method="post" action="/server/ack/{int(o["id"])}/{int(p["alert_id"])}">{m.csrf_field()}'
                          f'<button class="btn sm" type="submit" title="Zeigt allen: ich kümmere mich – stoppt die Eskalation">{icon("check")} Bestätigen</button></form>')
            rows += (f"<tr><td>{pill}</td><td><span class='host-name'>{esc(p['name'])}</span><span class='sub'>{kind}"
                     f"{' · ' + esc(p['ip']) if p.get('ip') else ''}</span></td><td><span class='muted'>{esc(p.get('summary') or '')}</span></td>"
                     f"<td><span class='muted'>{_when(p.get('since')) if p.get('since') else '–'}</span></td><td class='num'>{check}</td></tr>")
        maint = "".join(f'<span class="pill maint" style="margin-right:6px">{esc(w["title"])}</span>' for w in o.get("maintenance", []))
        state = ("<span class='pill offline'>Störung</span>" if any(p["status"] == "offline" and not p.get("maintenance") and not p.get("shutdown") and not p.get("unreachable_via") for p in o["problems"])
                 else "<span class='pill warning'>Warnung</span>" if any(p["status"] == "warning" and not p.get("maintenance") and not p.get("shutdown") and not p.get("unreachable_via") for p in o["problems"])
                 else "<span class='pill online'>Alles in Ordnung</span>")
        path = "/o/" + str(int(o["id"])) + "/"
        orgs += f"""<section class="card">
  <div class="card-head"><div><span class="eyebrow">{esc(ROLE_DE.get(o['role'], o['role']))}</span><h2>{esc(o['name'])} {state}</h2></div>
  <button class="btn sm" type="button" data-server-open="{esc(path)}">{icon('external')} Im Browser öffnen</button></div>
  <p class="mono" style="font-size:.8rem">Hosts {s['online']}/{s['total']} online · Dienste {s['services']['online']}/{s['services']['total']} OK
  {('· Verfügbarkeit 24 h ' + str(s['availability_24h']).replace('.', ',') + ' %') if s.get('availability_24h') is not None else ''}</p>
  {('<p style="margin-top:8px">' + maint + '</p>') if maint else ''}
  {f'<div class="table-wrap" style="margin-top:12px"><table><thead><tr><th>Status</th><th>Ziel</th><th>Ergebnis</th><th>Zuletzt ok</th><th></th></tr></thead><tbody>{rows}</tbody></table></div>' if rows else ''}
</section>"""
    return f"""{stale}<div class="kpis" style="grid-template-columns:repeat(5,minmax(0,1fr))">{kpis}</div>
<p class="muted mono" style="font-size:.75rem;margin:6px 0 16px">{esc(ov['server']['name'])} · v{esc(ov['server']['version'])} · {esc(ov['user']['email'])} · aktualisiert {m.fmt_ago(snap['last_ok'])}</p>
{orgs or '<section class="card"><div class="empty">Dieses Token sieht keine Organisationen.</div></section>'}"""


def _is_windows() -> bool:
    import sys
    return sys.platform == "win32"


def _settings_card(cfg: dict) -> str:
    server_mode = cfg["mode"] == "server"
    return f"""<section class="card">
  <div class="card-head"><div><span class="eyebrow">Betriebsart</span><h2>Eigenständig oder mit Neacon Server</h2></div></div>
  <form method="post" action="/server/settings" autocomplete="off">
    {m.csrf_field()}
    <label class="check"><input type="radio" name="mode" value="local"{'' if server_mode else ' checked'}><span><b>Eigenständig</b> – Neacon überwacht selbst von diesem PC aus (wie bisher)</span></label>
    <label class="check"><input type="radio" name="mode" value="server"{' checked' if server_mode else ''}><span><b>Mit Neacon Server verbinden</b> – Status aller deiner Organisationen im Tray und als Windows-Benachrichtigung; die lokale Überwachung pausiert, deine lokalen Daten bleiben erhalten</span></label>
    <div class="form-grid" style="margin-top:14px">
      <label class="field">Server-Adresse<input name="url" class="mono" value="{esc(cfg['url'])}" placeholder="https://neacon.nolden.tech"></label>
      <label class="field">API-Token<input name="token" type="password" class="mono" autocomplete="off" placeholder="{'•••••••• (gespeichert) – leer lassen = unverändert' if cfg['has_token'] else 'nct_…'}">
      <span class="hint">Im Server unter <i>Konto → API-Tokens</i> erstellen. Empfohlen: „Lesen, prüfen + Hosts aus Netzwerkscans anlegen“ – dann kannst du Scan-Treffer direkt an den Server übertragen.</span></label>
      <label class="field full">Stammzertifikat (optional, PEM)<textarea name="ca_pem" rows="4" class="mono" placeholder="-----BEGIN CERTIFICATE----- … nur nötig bei interner CA (auf dem Server: neacon ca-cert)">{esc(cfg['ca_pem'])}</textarea></label>
    </div>
    <p style="margin-top:14px"><button class="btn primary" type="submit">{icon('check')} Speichern &amp; verbinden</button>
    <button class="btn" type="submit" formaction="/server/test">{icon('refresh')} Nur testen</button></p>
  </form>
  {f'<form method="post" action="/server/import-ca" style="margin-top:10px">{m.csrf_field()}<button class="btn sm" type="submit">{icon("shield")} Stammzertifikat in Windows eintragen</button> <span class="muted" style="font-size:.8rem">nötig für das Fenster „Server-Oberfläche“ – Windows fragt einmal nach</span></form>' if cfg['ca_pem'] and _is_windows() else ''}
  {f'<form method="post" action="/server/forget" style="margin-top:10px" data-confirm="Server-Verbindung und gespeichertes Token entfernen?" data-confirm-ok="Entfernen">{m.csrf_field()}<button class="btn sm danger" type="submit">{icon("trash")} Verbindung entfernen</button></form>' if cfg['url'] or cfg['has_token'] else ''}
</section>"""


@router.get("/server", response_class=HTMLResponse)
def server_page(msg: str = "", err: str = "", detail: str = ""):
    cfg = remote.config()
    snap = remote.STATE.snapshot()
    connected = cfg["mode"] == "server"
    if connected:
        head = page_head("Neacon Server", "Server-Übersicht", "Alle Organisationen, auf die dein Token Zugriff hat – aktualisiert alle 30 Sekunden.",
                         f'<a class="btn primary" href="/server/web" data-action="open-server-web">{icon("serverweb")} Server-Oberfläche öffnen</a>')
        content = _overview_html(snap, cfg) + _settings_card(cfg)
    else:
        head = page_head("Betriebsart", "Neacon Server verbinden",
                         "Du betreibst einen zentralen Neacon Server? Dann zeigt dieses Programm dessen Status im Tray und meldet Störungen als Windows-Benachrichtigung.")
        content = _settings_card(cfg) + """<section class="card"><div class="card-head"><div><span class="eyebrow">So geht's</span><h2>In drei Schritten</h2></div></div>
<ol class="list-clean" style="list-style:decimal;padding-left:20px">
<li>Im Neacon Server anmelden → <i>Konto → API-Tokens</i> → Token erstellen (z. B. „Desktop Büro-PC“).</li>
<li>Server-Adresse und Token hier eintragen. Bei interner CA das Stammzertifikat einfügen (<code>neacon ca-cert</code>).</li>
<li>„Mit Neacon Server verbinden“ wählen und speichern.</li></ol></section>"""
    script = """<script>
(function(){
  const csrf = document.querySelector('meta[name=csrf]').content;
  document.querySelectorAll('[data-server-open]').forEach(b => b.addEventListener('click', () => {
    fetch('/server/open', {method:'POST', headers:{'X-CSRF-Token': csrf, 'Content-Type':'application/json'}, body: JSON.stringify({path: b.dataset.serverOpen})});
  }));
  if (document.querySelector('[data-server-open], .empty .big')) {
    setTimeout(function tick(){ if (!document.querySelector('form :focus') && !document.querySelector('dialog[open]')) location.reload(); else setTimeout(tick, 5000); }, 30000);
  }
})();
</script>"""
    return m.render("Neacon Server", head + _flash(msg, err, detail) + content + script, active="server")


SEV_DE = {"critical": ("offline", "Kritisch"), "high": ("warning", "Hoch"), "medium": ("info", "Mittel"), "low": ("paused", "Niedrig")}
LINUX_STATE = {"ok": ("online", "aktuell"), "loading": ("unknown", "Daten werden geladen"), "unsupported": ("paused", "nicht unterstützt"),
               "noinventory": ("paused", "keine Paketliste"), "error": ("warning", "nicht geprüft")}


def _n(v) -> int:
    return int(v) if isinstance(v, (int, float)) else 0


def _open_btn(path: str, label: str = "Im Server öffnen") -> str:
    return f'<button class="btn sm" type="button" data-server-open="{esc(path)}">{icon("external")} {esc(label)}</button>'


def _cve(base: str, c: dict) -> str:
    return f'<button class="linkish mono" type="button" data-server-open="{esc(base)}/{_n(c.get("id"))}">{esc(c.get("cve"))}</button>'


def _threat_programs(base: str, items: list[dict], sure: bool) -> str:
    rows = ""
    for p in items:
        n, hot = _n(p.get("count")), _n(p.get("exploited"))
        pill = (f'<span class="pill offline">{hot} ausgenutzt</span>' if sure and hot else f'<span class="pill warning">{n} kritisch</span>' if sure else
                f'<span class="pill unknown">{n} Hinweis{"e" if n != 1 else ""}</span>')
        todo = ("Version von Hand prüfen" if not sure else f'Aktualisieren auf <b>{esc(p["fixed"])}</b> oder neuer' if p.get("fixed") else
                "Auf die neueste Version aktualisieren")
        cves = p.get("cves") or []
        links = ", ".join(_cve(base, c) for c in cves[:3]) + (f" und {n - 3} weitere" if n > 3 else "")
        devs = "<br>".join(f'{esc(d.get("name"))} <span class="mono muted">{esc(d.get("version") or "")}</span>' for d in (p.get("devices") or [])[:10])
        more = len(p.get("devices") or []) - 10
        rows += (f'<tr><td><span class="host-name">{esc(p.get("software"))}</span><span class="sub">{todo}</span></td><td>{pill}<span class="sub">{links}</span></td>'
                 f'<td>{devs}{f"<br>und {more} weitere" if more > 0 else ""}</td></tr>')
    return f'<div class="table-wrap"><table><thead><tr><th>Programm</th><th>Lücken</th><th>Geräte</th></tr></thead><tbody>{rows}</tbody></table></div>'


def _threat_linux(items: list[dict]) -> str:
    out = ""
    for d in items:
        pk, n, hot = d.get("packages") or [], _n(d.get("count")), _n(d.get("exploited"))
        if n:
            pill = (f'<span class="pill offline">{hot} ausgenutzt</span> ' if hot else "") + f'<span class="pill warning">{n} Paket{"e" if n != 1 else ""}</span>'
            rows = "".join(f'<tr><td><b>{esc(f.get("name"))}</b>{" <span class=" + chr(34) + "tag hot" + chr(34) + ">wird ausgenutzt</span>" if f.get("exploited") else ""}</td>'
                           f'<td class="mono">{esc(f.get("installed"))} → {esc(f.get("fixed"))}</td><td class="mono">{esc(", ".join((f.get("cves") or [])[:3])) or "–"}</td></tr>'
                           for f in pk)
            body = (f'Aktualisieren: <code>{esc(d.get("command"))}</code><details{" open" if hot or n <= 3 else ""}><summary>{n} Paket{"e" if n != 1 else ""} mit '
                    f'Sicherheitsupdate</summary><div class="table-wrap"><table class="linux-pk"><thead><tr><th>Paket</th><th>Installiert → behoben</th><th>Lücken</th></tr></thead>'
                    f'<tbody>{rows}</tbody></table></div></details>')
        else:
            cls, label = LINUX_STATE.get(d.get("state"), ("unknown", "unbekannt"))
            pill, body = f'<span class="pill {cls}">{label}</span>', esc(d.get("error") or "")
        out += (f'<article class="linux-dev"><div class="linux-head"><div><span class="host-name">{esc(d.get("name"))}</span><span class="sub">{esc(d.get("system"))}</span></div>'
                f'<div class="row-actions">{pill}</div></div>{f"<div class=" + chr(34) + "muted linux-body" + chr(34) + f">{body}</div>" if body else ""}</article>')
    return out


def _threat_org(org: dict, data: dict) -> str:
    base = f"/o/{int(org['id'])}/threats"
    nums = data.get("numbers") or {}
    sure, maybe, linux = data.get("affected") or [], data.get("possible") or [], data.get("linux") or []
    kpis = "".join(f'<div class="card kpi {cls}"><div class="value">{_n(nums.get(k))}</div><div class="label">{label}</div></div>' for k, label, cls in (
        ("devices", "Betroffene Geräte", "bad" if _n(nums.get("devices")) else "ok"), ("exploited", "Neu ausgenutzt, 7 Tage", ""),
        ("critical", "Neu kritisch, 7 Tage", ""), ("bsi", "BSI hoch/kritisch, 7 Tage", "")))
    mine = ""
    if _n(nums.get("compared")) or sure or maybe:
        mine += "<h3>Windows-Programme</h3>" + (_threat_programs(base, sure, True) if sure else
                                                f'<p class="ok-line">{icon("check")} Keine bekannte Lücke in den Programmen gefunden.</p>')
    if maybe:
        mine += (f'<details class="threat-more"><summary>Möglicherweise betroffen: {len(maybe)} Programm{"e" if len(maybe) != 1 else ""}</summary>'
                 f'{_threat_programs(base, maybe, False)}</details>')
    if linux:
        mine += f'<h3 style="margin-top:22px">Linux-Pakete</h3>{_threat_linux(linux)}'
    mine = mine or '<p class="muted">Noch keine Paket- oder Programmliste von einem Agenten.</p>'
    rows = ""
    for t in data.get("latest") or []:
        cls, label = SEV_DE.get(t.get("severity"), ("paused", "Ohne Wertung"))
        hit = _n(t.get("devices"))
        day = ".".join(reversed(str(t.get("date") or "").split("-")))
        rows += (f'<tr><td class="mono nowrap">{esc(day)}</td><td><span class="pill {cls}">{label}</span></td><td><span class="host-name">{esc(t.get("title"))}</span>'
                 f'{" <span class=" + chr(34) + "tag hot" + chr(34) + ">Ransomware</span>" if t.get("ransomware") else ""}<span class="sub">{_cve(base, t)}</span></td>'
                 f'<td class="nowrap">{f"<span class=" + chr(34) + "pill offline" + chr(34) + f">{hit} Gerät{chr(101) if hit != 1 else str()}</span>" if hit else "–"}</td></tr>')
    src = "".join(f'<span class="src{" bad" if s.get("error") else "" if s.get("ok") else " wait"}" title="{esc(s.get("error") or "")}">{esc(s.get("name"))}: '
                  f'{"Fehler" if s.get("error") else _when(s.get("ok")) if s.get("ok") else "wartet"}</span>' for s in data.get("sources") or [])
    off = "" if data.get("enabled", True) else f'<div class="notice">{icon("pause")}<div>Der Abruf ist auf dem Server ausgeschaltet – angezeigt wird der letzte Stand.</div></div>'
    return f"""{off}<div class="kpis" style="grid-template-columns:repeat(4,minmax(0,1fr))">{kpis}</div>
<section class="card"><div class="card-head"><div><span class="eyebrow">{esc(org['name'])}</span><h2>Betrifft dich</h2></div>{_open_btn(base)}</div>{mine}</section>
<section class="card"><div class="card-head"><div><span class="eyebrow">Weltweit</span><h2>Zuletzt ausgenutzte Lücken</h2></div>{_open_btn(base + '?view=all', 'Alle Meldungen')}</div>
<div class="table-wrap"><table class="threat-list"><thead><tr><th>Datum</th><th>Stufe</th><th>Lücke</th><th>Bei dir</th></tr></thead><tbody>{rows or '<tr><td colspan="4">Noch keine Daten.</td></tr>'}</tbody></table></div>
<div class="sources">{src}</div></section>"""


@router.get("/server/threats", response_class=HTMLResponse)
async def threats_page(org: int = 0):
    if remote.mode() != "server":
        return m.redirect("/server", err="Die Sicherheitslage kommt vom Neacon Server – bitte zuerst verbinden.")
    err = ""
    body = ""
    tabs = ""
    try:
        ov = remote.STATE.snapshot()["overview"] or await run_in_threadpool(remote.fetch_overview)
        orgs = [o for o in ov["organizations"] if o.get("role") in ("org_admin", "technician")]
        if not orgs:
            err = "Für die Sicherheitslage brauchst du auf dem Server die Rolle Techniker oder Org-Admin."
        else:
            cur = next((o for o in orgs if o["id"] == org), orgs[0])
            if len(orgs) > 1:
                tabs = '<div class="chips" style="margin-bottom:16px">' + "".join(
                    f'<a class="chip{" active" if o is cur else ""}" href="/server/threats?org={int(o["id"])}">{esc(o["name"])}</a>' for o in orgs) + "</div>"
            body = _threat_org(cur, await run_in_threadpool(remote.fetch_threats, cur["id"]))
    except remote.RemoteError as exc:
        err = str(exc)
    if err:
        body = f'<section class="card"><div class="notice err">{icon("alert")}<div>{esc(err)}</div></div></section>'
    head = page_head("Neacon Server", "Sicherheitslage", "Aktuelle Sicherheitslücken und ob sie deine Geräte betreffen.",
                     f'<a class="btn ghost" href="/server/threats{f"?org={org}" if org else ""}">{icon("refresh")} Aktualisieren</a>')
    script = """<script>
(() => {
  const csrf = document.querySelector('meta[name=csrf]').content;
  document.querySelectorAll('[data-server-open]').forEach(b => b.addEventListener('click', () => {
    fetch('/server/open', {method:'POST', headers:{'X-CSRF-Token': csrf, 'Content-Type':'application/json'}, body: JSON.stringify({path: b.dataset.serverOpen})});
  }));
})();
</script>"""
    return m.render("Sicherheitslage", head + tabs + body + script, active="threats")


# --------------------------------------------------------------------------- 1.1: SIEM vom Server

def _siem_orgs(org: int):
    ov = remote.STATE.snapshot()["overview"] or remote.fetch_overview()
    orgs = [o for o in ov["organizations"] if o.get("role") in ("org_admin", "technician")]
    return orgs, next((o for o in orgs if o["id"] == org), orgs[0] if orgs else None)


@router.get("/server/siem", response_class=HTMLResponse)
async def siem_page(org: int = 0):
    if remote.mode() != "server":
        return m.redirect("/server", err="Das SIEM kommt vom Neacon Server – bitte zuerst verbinden.")
    err, body, tabs, cur = "", "", "", None
    try:
        orgs, cur = await run_in_threadpool(_siem_orgs, org)
        if not cur:
            err = "Für das SIEM brauchst du auf dem Server die Rolle Techniker oder Org-Admin."
        else:
            if len(orgs) > 1:
                tabs = '<div class="chips" style="margin-bottom:16px">' + "".join(
                    f'<a class="chip{" active" if o is cur else ""}" href="/server/siem?org={int(o["id"])}">{esc(o["name"])}</a>' for o in orgs) + "</div>"
            first = await run_in_threadpool(remote.fetch_siem, cur["id"])
            if not first.get("enabled"):
                body = (f'<section class="card"><div class="notice">{icon("pause")}<div>Das SIEM ist für <b>{esc(cur["name"])}</b> ausgeschaltet. '
                        f'Einschalten kann ein Techniker oder Org-Admin in der Weboberfläche des Servers.</div></div>'
                        f'<div style="margin-top:14px">{_open_btn(f"/o/{int(cur["id"])}/siem", "SIEM im Server öffnen")}</div></section>')
    except remote.RemoteError as exc:
        err = str(exc)
    if err:
        body = f'<section class="card"><div class="notice err">{icon("alert")}<div>{esc(err)}</div></div></section>'
    elif not body:
        body = _siem_view(int(cur["id"]))
    actions = (f'<button class="btn ghost" type="button" data-siem-wall>{icon("monitor")} Großbild</button>'
               + (_open_btn(f"/o/{int(cur['id'])}/siem/events", "Ereignisse im Server") if cur and not err else ""))
    head = page_head("Neacon Server", "SIEM · Live-Zentrale", "", actions)
    script = """<script>
(() => {
  const csrf = document.querySelector('meta[name=csrf]').content;
  document.querySelectorAll('[data-server-open]').forEach(b => b.addEventListener('click', () => {
    fetch('/server/open', {method:'POST', headers:{'X-CSRF-Token': csrf, 'Content-Type':'application/json'}, body: JSON.stringify({path: b.dataset.serverOpen})});
  }));
})();
</script>"""
    return m.render("SIEM", head + tabs + body + script, active="siem")


def _siem_view(org_id: int) -> str:
    """Gleiche Live-Zentrale wie im Server – Daten holt das Skript über /server/siem/data."""
    from .siem_view import LIVE_HTML, live_chips
    html = LIVE_HTML.format(src=f"/server/siem/data?org={org_id}", org=org_id, base="", chips=live_chips(),
                                       alerts_link=_open_btn(f"/o/{org_id}/alerts", "Alle Alarme"))
    return html + f'<script src="/static/siem.js?v={esc(APP_VERSION)}"></script>'


@router.get("/server/siem/data")
async def siem_data(org: int, since: int = 0, minutes: int = 60):
    if remote.mode() != "server":
        return JSONResponse({"error": "Nicht mit einem Neacon Server verbunden."}, status_code=409)
    try:
        return JSONResponse(await run_in_threadpool(remote.fetch_siem, org, since, minutes), headers={"Cache-Control": "no-store"})
    except remote.RemoteError as exc:
        return JSONResponse({"error": str(exc)}, status_code=502)


@router.post("/server/settings", dependencies=m.CSRF)
async def server_settings(request: Request):
    form = await request.form()
    mode = str(form.get("mode", "local"))
    try:
        remote.save(mode, str(form.get("url", "")), str(form.get("token", "")), str(form.get("ca_pem", "")))
        if mode == "server":
            await run_in_threadpool(remote.STATE.poll_once, None)
            snap = remote.STATE.snapshot()
            if snap["error"]:
                return m.redirect("/server", err=f"Gespeichert, aber noch keine Verbindung: {snap['error']}")
            return m.redirect("/server", msg="remote_saved")
    except remote.RemoteError as exc:
        return m.redirect("/server", err=str(exc))
    return m.redirect("/server", msg="remote_local")


@router.post("/server/test", dependencies=m.CSRF)
async def server_test(request: Request):
    form = await request.form()
    cur = remote.config()
    try:
        cfg = {"url": remote.normalize_url(str(form.get("url", ""))),
               "token": str(form.get("token", "")).strip() or cur["token"],
               "ca_pem": remote.normalize_ca(str(form.get("ca_pem", "")))}
        ov = await run_in_threadpool(remote.fetch_overview, cfg)
    except remote.RemoteError as exc:
        return m.redirect("/server", err=f"Test fehlgeschlagen: {exc}")
    orgs = len(ov.get("organizations", []))
    return m.redirect(f"/server?detail={orgs}%20Organisation{'en' if orgs != 1 else ''}%20sichtbar.", msg="remote_ok")


@router.post("/server/forget", dependencies=m.CSRF)
def server_forget():
    remote.forget()
    return m.redirect("/server", msg="remote_forgot")


@router.post("/server/ack/{org_id}/{alert_id}", dependencies=m.CSRF)
def server_ack(org_id: int, alert_id: int):
    try:
        remote.request(f"/api/v1/organizations/{int(org_id)}/alerts/{int(alert_id)}/ack", method="POST", body={"comment": "über Neacon Desktop"})
    except remote.RemoteError as exc:
        return m.redirect("/server", err=str(exc))
    remote.STATE.wake.set()
    return m.redirect("/server", msg="remote_acked")


@router.post("/server/check/{org_id}/{kind}/{item_id}", dependencies=m.CSRF)
def server_check(org_id: int, kind: str, item_id: int):
    if kind not in ("asset", "monitor"):
        raise HTTPException(status_code=404, detail="Unbekannte Art.")
    try:
        remote.check_now(org_id, kind, item_id)
    except remote.RemoteError as exc:
        return m.redirect("/server", err=str(exc))
    remote.STATE.wake.set()
    return m.redirect("/server", msg="remote_queued")


@router.post("/server/open", dependencies=m.CSRF)
async def server_open(request: Request):
    """Öffnet eine Seite des verbundenen Servers im Standardbrowser (nur Pfade unterhalb der Server-Adresse)."""
    data = await request.json()
    path = str(data.get("path", "/")) if isinstance(data, dict) else "/"
    cfg = remote.config()
    if not cfg["url"] or not path.startswith("/") or path.startswith("//") or "\\" in path or len(path) > 200:
        raise HTTPException(status_code=400, detail="Ungültige Adresse.")
    _open_remote(cfg["url"] + path)
    return {"ok": True}


def _open_remote(url: str) -> None:
    from . import runtime
    if runtime.open_remote:
        runtime.open_remote(url)
    else:
        webbrowser.open(url)


@router.get("/server/web")
def server_web():
    """Ohne JavaScript: Server-Oberfläche öffnen und zur Übersicht zurück."""
    cfg = remote.config()
    if not cfg["url"]:
        return m.redirect("/server", err="Server-Verbindung ist nicht eingerichtet.")
    _open_remote(cfg["url"] + "/")
    return m.redirect("/server")


@router.post("/server/import-ca", dependencies=m.CSRF)
def server_import_ca():
    """Hinterlegtes Stammzertifikat in den Windows-Speicher des Benutzers eintragen (Windows fragt nach Bestätigung).

    Nötig, damit das Fenster „Server-Oberfläche“ (WebView2/Edge) dem Server vertraut.
    """
    import subprocess
    import sys
    import tempfile
    from pathlib import Path

    cfg = remote.config()
    if sys.platform != "win32":
        return m.redirect("/server", err="Nur unter Windows verfügbar.")
    if not cfg["ca_pem"]:
        return m.redirect("/server", err="Es ist kein Stammzertifikat hinterlegt.")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "neacon-server-root.crt"
        path.write_text(cfg["ca_pem"], encoding="ascii", errors="ignore")
        try:
            rc = subprocess.run(["certutil", "-user", "-addstore", "Root", str(path)], timeout=120,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).returncode
        except (OSError, subprocess.TimeoutExpired):
            rc = -1
    if rc != 0:
        return m.redirect("/server", err="Zertifikat wurde nicht importiert (abgebrochen oder fehlgeschlagen).")
    return m.redirect("/server", msg="remote_ca")
