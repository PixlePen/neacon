"""Seiten und API für Dienst-Monitore (HTTP, TLS, DNS)."""
from __future__ import annotations

import json

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse

from . import main as m
from . import services, storage
from .checks import DEFAULT_INTERVAL, DNS_TYPES, KINDS, CheckConfigError, normalize_config
from .models import EVENT_LABELS, STATUS_LABELS
from .templates import esc, flash, icon, page_head

router = APIRouter()


# --------------------------------------------------------------------------- Hilfen


def service_api(mon, beats: dict[int, list[str]], active: set[int]) -> dict:
    return {
        "id": mon["id"],
        "name": mon["name"],
        "kind": mon["kind"],
        "kind_label": KINDS.get(mon["kind"], mon["kind"]),
        "target": mon["target"],
        "status": mon["status"],
        "enabled": bool(mon["enabled"]),
        "checking": mon["id"] in active,
        "confirming": storage.is_confirming(mon),
        "fail_streak": mon["fail_streak"],
        "ok_streak": mon["ok_streak"],
        "summary": mon["summary"],
        "latency_ms": mon["latency_ms"],
        "last_check": m.fmt_short(mon["last_check_at"]),
        "beats": beats.get(mon["id"], []),
        "host": (mon["host_label"] or mon["host_ip"] or "") if mon["host_id"] else "",
        "host_id": mon["host_id"],
    }


def services_payload(host_id: int | None = None) -> list[dict]:
    beats = services.recent_monitor_statuses(24)
    active = m.monitor.active_monitor_ids()
    return [service_api(x, beats, active) for x in services.list_monitors(host_id)]


def service_pill(mon) -> str:
    if not mon["enabled"]:
        return '<span class="pill paused">Pausiert</span>'
    if storage.is_confirming(mon):
        fail_thr, rec_thr = m.thresholds()
        if mon["status"] in ("online", "warning"):
            return f'<span class="pill unknown">Instabil {mon["fail_streak"]}/{fail_thr}</span>'
        return f'<span class="pill offline">Erholt {mon["ok_streak"]}/{rec_thr}</span>'
    st = mon["status"]
    return f'<span class="pill {esc(st)}">{esc(services.STATUS_DE.get(st, st))}</span>'


def kind_badge(kind: str) -> str:
    return f'<span class="kind {esc(kind)}">{esc(KINDS.get(kind, kind).split("-")[0].upper())}</span>'


def service_form(mon=None, host_id: int | None = None) -> str:
    cfg = json.loads(mon["config_json"]) if mon is not None else {}
    kind = mon["kind"] if mon is not None else "http"
    sel_host = mon["host_id"] if mon is not None else host_id

    def v(key: str, default: str = "") -> str:
        val = cfg.get(key, default)
        return esc("" if val is None else val)

    def checked(key: str, default: bool) -> str:
        return " checked" if cfg.get(key, default) else ""

    hosts = storage.list_hosts()
    host_opts = '<option value="">— keinem Host zugeordnet —</option>' + "".join(
        f'<option value="{h["id"]}"{" selected" if sel_host == h["id"] else ""}>{esc(h["label"] or h["ip"])} ({esc(h["ip"])})</option>'
        for h in hosts
    )
    kind_radio = "".join(
        f'<label><input type="radio" name="kind" value="{k}"{" checked" if kind == k else ""}{" disabled" if mon is not None and kind != k else ""}><span>{label}</span></label>'
        for k, label in KINDS.items()
    )
    if mon is not None:  # Art ist nach dem Anlegen fest
        kind_radio += f'<input type="hidden" name="kind" value="{esc(kind)}">'
    dns_opts = "".join(f'<option{" selected" if cfg.get("record_type", "A") == t else ""}>{t}</option>' for t in DNS_TYPES)
    interval = mon["interval_seconds"] if mon is not None else DEFAULT_INTERVAL["http"]
    return f"""<div class="form-grid">
  <div class="field full">Prüfart<div class="seg" data-kind-switch>{kind_radio}</div></div>
  <label class="field">Name<input name="name" value="{esc(mon['name']) if mon is not None else ''}" placeholder="z. B. Nextcloud, Proxmox-Zertifikat, Pi-hole" maxlength="80" required></label>
  <label class="field">Zugehöriger Host<select name="host_id">{host_opts}</select><span class="hint">Optional – Dienst erscheint dann auch beim Host</span></label>

  <fieldset class="kind-fields" data-kind="http">
    <label class="field full">URL<input name="url" class="mono" value="{v('url')}" placeholder="https://cloud.example.lan/status.php"></label>
    <label class="field">Erwartete Statuscodes<input name="expected_status" class="mono" value="{v('expected_status', '200-399')}"><span class="hint">z. B. 200-399 oder 200,401</span></label>
    <label class="field">Suchtext im Inhalt (optional)<input name="keyword" value="{v('keyword')}" maxlength="200" placeholder="z. B. installed"></label>
    <label class="check full"><input type="checkbox" name="verify_tls" value="1"{checked('verify_tls', True)}><span><b>Zertifikat prüfen</b> – für selbst signierte Zertifikate im Homelab deaktivieren</span></label>
  </fieldset>

  <fieldset class="kind-fields" data-kind="tls">
    <label class="field">Host / IP<input name="host" class="mono" value="{v('host')}" placeholder="pve01.example.lan"></label>
    <label class="field">Port<input name="port" type="number" min="1" max="65535" value="{v('port', 443)}"></label>
    <label class="field">Servername (SNI, optional)<input name="server_name" class="mono" value="{v('server_name')}" placeholder="Standard: Host"></label>
    <label class="field">Warnen ab (Tage vor Ablauf)<input name="warn_days" type="number" min="1" max="365" value="{v('warn_days', 21)}"></label>
    <label class="check full"><input type="checkbox" name="require_trusted" value="1"{checked('require_trusted', False)}><span><b>Vertrauenswürdige Kette verlangen</b> – sonst Warnung (selbst signierte Zertifikate werden standardmäßig akzeptiert)</span></label>
  </fieldset>

  <fieldset class="kind-fields" data-kind="dns">
    <label class="field">Name<input name="dns_name" class="mono" value="{v('name')}" placeholder="nas.example.lan"></label>
    <label class="field">Record-Typ<select name="record_type">{dns_opts}</select></label>
    <label class="field">DNS-Server (optional)<input name="server" class="mono" value="{v('server')}" placeholder="z. B. 10.0.0.31 (Pi-hole)"><span class="hint">Leer = Resolver des Systems</span></label>
    <label class="field">Erwartete Antwort (optional)<input name="expected" class="mono" value="{v('expected')}" placeholder="z. B. 10.0.0.20"></label>
  </fieldset>

  <label class="field">Prüfintervall (Sekunden)<input name="interval" type="number" min="60" max="86400" value="{interval}"><span class="hint">Mindestens 60 s · TLS genügt stündlich (3600)</span></label>
</div>"""


async def _read_form(request: Request) -> tuple[str, str, str, dict, int, int | None]:
    form = await request.form()
    kind = str(form.get("kind", ""))
    if kind not in KINDS:
        raise CheckConfigError("Bitte eine Prüfart wählen.")
    name = str(form.get("name", "")).strip()[:80]
    raw = {k: str(form.get(k, "")) for k in ("url", "expected_status", "keyword", "host", "port", "server_name",
                                                 "warn_days", "record_type", "server", "expected")}
    raw["name"] = str(form.get("dns_name", ""))
    raw["verify_tls"] = "1" if form.get("verify_tls") else "0"
    raw["require_trusted"] = "1" if form.get("require_trusted") else "0"
    target, cfg = normalize_config(kind, raw)
    if not name:
        name = target[:80]
    try:
        interval = int(str(form.get("interval") or DEFAULT_INTERVAL[kind]))
    except ValueError as exc:
        raise CheckConfigError("Das Prüfintervall muss eine Zahl sein.") from exc
    if not 60 <= interval <= 86400:
        raise CheckConfigError("Das Prüfintervall muss zwischen 60 und 86400 Sekunden liegen.")
    host_raw = str(form.get("host_id", "")).strip()
    host_id = None
    if host_raw:
        if not host_raw.isdigit() or not storage.get_host(int(host_raw)):
            raise CheckConfigError("Der gewählte Host existiert nicht.")
        host_id = int(host_raw)
    return kind, name, target, cfg, interval, host_id


def services_dialog(host_id: int | None = None) -> str:
    return f"""<dialog id="service-dialog">
  <form method="post" action="/services">
    {m.csrf_field()}
    <div class="dlg-head"><div><span class="eyebrow">Dienste</span><h2>Dienstprüfung hinzufügen</h2></div><button class="btn ghost sm" type="button" data-close>✕</button></div>
    <div class="dlg-body">{service_form(None, host_id)}</div>
    <div class="dlg-foot"><button class="btn ghost" type="button" data-close>Abbrechen</button><button class="btn primary" type="submit">{icon("check")} Speichern</button></div>
  </form>
</dialog>"""


SERVICE_TABLE_HEAD = "<thead><tr><th>Status</th><th>Dienst</th><th>Art</th><th>Ergebnis</th><th class='num'>Antwort</th><th>Verlauf</th><th>Letzte Prüfung</th></tr></thead>"


# --------------------------------------------------------------------------- Seiten


@router.get("/services", response_class=HTMLResponse)
def services_page(msg: str = "", err: str = ""):
    body = f"""
{page_head("Monitoring", "Dienste", "Webseiten, Zertifikate und DNS gezielt prüfen – zusätzlich zur Erreichbarkeit der Hosts.",
           f'<button class="btn primary" type="button" data-open-dialog="service-dialog">{icon("plus")} Dienst hinzufügen</button>')}
{flash(msg, err)}
<section class="card">
  <div class="card-head">
    <div class="toolbar">
      <div class="search">{icon("search")}<input id="host-search" type="search" placeholder="Suchen: Name, Ziel, Host …" autocomplete="off"></div>
      <div class="chips">
        <button class="chip active" data-filter="all">Alle</button><button class="chip" data-filter="online">OK</button>
        <button class="chip" data-filter="warning">Warnung</button><button class="chip" data-filter="offline">Störung</button>
        <button class="chip" data-filter="paused">Pausiert</button>
      </div>
    </div>
  </div>
  <div class="table-wrap"><table>{SERVICE_TABLE_HEAD}<tbody data-service-table="full"></tbody></table></div>
</section>
<section class="card">
  <span class="eyebrow">Prüfarten</span>
  <div class="kpis" style="margin:14px 0 0">
    <div class="card kpi" style="box-shadow:none;margin:0"><div class="num">HTTP</div><h3 style="margin-top:8px">Webseiten &amp; APIs</h3><p>Statuscode, Antwortzeit und optional ein Suchtext im Inhalt.</p></div>
    <div class="card kpi" style="box-shadow:none;margin:0"><div class="num">TLS</div><h3 style="margin-top:8px">Zertifikate</h3><p>Ablaufdatum mit Vorwarnung – auch selbst signierte Zertifikate im Homelab.</p></div>
    <div class="card kpi" style="box-shadow:none;margin:0"><div class="num">DNS</div><h3 style="margin-top:8px">Namensauflösung</h3><p>Liefert dein DNS (z. B. Pi-hole) die erwartete Antwort?</p></div>
  </div>
</section>
{services_dialog()}"""
    return m.render("Dienste", body, active="services", live=True, initial={"services": services_payload()})


@router.post("/services", dependencies=m.CSRF)
async def create_service(request: Request):
    try:
        kind, name, target, cfg, interval, host_id = await _read_form(request)
    except CheckConfigError as exc:
        return m.redirect("/services", err=str(exc))
    mid = services.create_monitor(name, kind, target, cfg, interval, host_id)
    return m.redirect(f"/services/{mid}", msg="service_saved")


@router.get("/services/{monitor_id}", response_class=HTMLResponse)
def service_detail(monitor_id: int, msg: str = "", err: str = ""):
    mon = services.get_monitor(monitor_id)
    if not mon:
        raise HTTPException(status_code=404, detail="Dienstprüfung nicht gefunden")
    results = services.monitor_results(monitor_id, 15)
    events = services.monitor_events(monitor_id, 30)
    enabled = bool(mon["enabled"])
    cfg = json.loads(mon["config_json"])
    rows = "".join(
        f"<tr><td>{m.fmt_time(r['created_at'])}</td><td><span class='pill {esc(r['status'])}'>{esc(services.STATUS_DE.get(r['status'], r['status']))}</span></td>"
        f"<td class='summary-text'>{esc(r['summary'])}</td><td class='num'>{m.fmt_ms(r['latency_ms'])}</td></tr>"
        for r in results
    ) or "<tr><td colspan='4'><div class='empty'><div class='big'>$ neacon services --history</div>Noch keine Prüfungen – die erste startet in wenigen Sekunden.</div></td></tr>"
    ev = "".join(
        f"<div class='ln {esc(e['event_type'])}'><span class='t'>{m.fmt_short(e['created_at'])}</span>"
        f"<span class='msg'><b>{esc(EVENT_LABELS.get(e['event_type'], e['event_type']))}</b> {esc(e['message'])}</span></div>"
        for e in events
    )
    host_link = (f'<a href="/hosts/{mon["host_id"]}">{esc(mon["host_label"] or mon["host_ip"])}</a>' if mon["host_id"] else "–")
    cfg_rows = {
        "http": [("URL", f"<code>{esc(cfg.get('url'))}</code>"), ("Erwartet", f"<code>{esc(cfg.get('expected_status'))}</code>"),
                 ("Suchtext", esc(cfg.get("keyword")) or "–"), ("Zertifikat prüfen", "ja" if cfg.get("verify_tls") else "nein")],
        "tls": [("Ziel", f"<code>{esc(cfg.get('host'))}:{esc(cfg.get('port'))}</code>"), ("SNI", esc(cfg.get("server_name")) or "–"),
                ("Warnen ab", f"{esc(cfg.get('warn_days'))} Tagen"), ("Vertrauen verlangt", "ja" if cfg.get("require_trusted") else "nein")],
        "dns": [("Name", f"<code>{esc(cfg.get('name'))}</code>"), ("Typ", esc(cfg.get("record_type"))),
                ("DNS-Server", esc(cfg.get("server")) or "System"), ("Erwartet", esc(cfg.get("expected")) or "–")],
    }[mon["kind"]]
    meta = "".join(f"<div><dt>{k}</dt><dd>{val}</dd></div>" for k, val in [
        ("Ergebnis", esc(mon["summary"]) or "–"),
        ("Antwortzeit", m.fmt_ms(mon["latency_ms"])),
        ("Letzte Prüfung", f"{m.fmt_ago(mon['last_check_at'])}"),
        ("Zuletzt OK", m.fmt_ago(mon["last_ok_at"]) if mon["last_ok_at"] else "–"),
        ("Intervall", f"alle {m.fmt_interval(mon['interval_seconds'])}" + ("" if enabled else " · pausiert")),
        ("Host", host_link),
        *cfg_rows,
    ])
    toggle = f'{icon("pause")} Pausieren' if enabled else f'{icon("play")} Fortsetzen'
    actions = f"""
<a class="btn ghost" href="/services">{icon("back")} Zurück</a>
<button class="btn primary" type="button" id="check-now" data-check-url="/services/{monitor_id}/check">{icon("refresh")} Jetzt prüfen</button>
<form class="inline-form" method="post" action="/services/{monitor_id}/toggle">{m.csrf_field()}<button class="btn" type="submit">{toggle}</button></form>
<button class="btn" type="button" data-open-dialog="edit-service">{icon("edit")} Bearbeiten</button>
<form class="inline-form" method="post" action="/services/{monitor_id}/delete" data-confirm="Dienstprüfung „{esc(mon['name'])}“ mit Verlauf endgültig löschen?" data-confirm-ok="Endgültig löschen">{m.csrf_field()}<button class="btn danger" type="submit">{icon("trash")} Löschen</button></form>"""
    body = f"""
{page_head(KINDS[mon['kind']] + " · " + esc(mon['target']), esc(mon['name']) + " " + service_pill(mon), "", actions)}
{flash(msg, err)}
<section class="card"><dl class="meta" style="margin-top:0">{meta}</dl></section>
<div class="grid grid-main">
  <section class="card" style="margin:0">
    <div class="card-head"><div><span class="eyebrow">Antwortzeit</span><h2>Verlauf</h2></div><span class="muted mono" style="font-size:.75rem">rot = Störung · gold = Warnung</span></div>
    <svg class="chart" id="latency-chart" data-series-url="/api/services/{monitor_id}/series"></svg>
  </section>
  <section class="terminal" style="align-self:start">
    <div class="bar"><i></i><i></i><i></i><span>events — {esc(mon['name'])}</span></div>
    <div class="body">{ev or "<div class='ln'><span class='msg muted'>Noch keine Ereignisse.</span></div>"}<div class="ln"><span class="prompt">$</span><span class="cursor-blink"></span></div></div>
  </section>
</div>
<section class="card" style="margin-top:20px">
  <div class="card-head"><div><span class="eyebrow">Prüfungen</span><h2>Letzte Ergebnisse</h2></div></div>
  <div class="table-wrap"><table><thead><tr><th>Zeit</th><th>Status</th><th>Ergebnis</th><th class="num">Antwort</th></tr></thead><tbody>{rows}</tbody></table></div>
</section>
<dialog id="edit-service">
  <form method="post" action="/services/{monitor_id}">
    {m.csrf_field()}
    <div class="dlg-head"><div><span class="eyebrow">Dienst bearbeiten</span><h2>{esc(mon['name'])}</h2></div><button class="btn ghost sm" type="button" data-close>✕</button></div>
    <div class="dlg-body">{service_form(mon)}</div>
    <div class="dlg-foot"><button class="btn ghost" type="button" data-close>Abbrechen</button><button class="btn primary" type="submit">{icon("check")} Speichern</button></div>
  </form>
</dialog>"""
    return m.render(mon["name"], body, active="services")


@router.post("/services/{monitor_id}", dependencies=m.CSRF)
async def update_service(monitor_id: int, request: Request):
    mon = services.get_monitor(monitor_id)
    if not mon:
        raise HTTPException(status_code=404, detail="Dienstprüfung nicht gefunden")
    try:
        kind, name, target, cfg, interval, host_id = await _read_form(request)
        if kind != mon["kind"]:
            raise CheckConfigError("Die Prüfart kann nachträglich nicht geändert werden.")
    except CheckConfigError as exc:
        return m.redirect(f"/services/{monitor_id}", err=str(exc))
    services.update_monitor(monitor_id, name, target, cfg, interval, host_id)
    return m.redirect(f"/services/{monitor_id}", msg="updated")


@router.post("/services/{monitor_id}/toggle", dependencies=m.CSRF)
def toggle_service(monitor_id: int):
    mon = services.get_monitor(monitor_id)
    if not mon:
        raise HTTPException(status_code=404, detail="Dienstprüfung nicht gefunden")
    services.set_monitor_enabled(monitor_id, not bool(mon["enabled"]))
    return m.redirect(f"/services/{monitor_id}", msg="resumed" if not mon["enabled"] else "paused")


@router.post("/services/{monitor_id}/delete", dependencies=m.CSRF)
def delete_service(monitor_id: int):
    if not services.delete_monitor(monitor_id):
        raise HTTPException(status_code=404, detail="Dienstprüfung nicht gefunden")
    return m.redirect("/services", msg="service_deleted")


@router.post("/services/{monitor_id}/check", dependencies=m.CSRF)
def check_service(monitor_id: int, request: Request):
    if not services.get_monitor(monitor_id):
        raise HTTPException(status_code=404, detail="Dienstprüfung nicht gefunden")
    if not m.monitor.check_monitor_now(monitor_id):
        raise HTTPException(status_code=409, detail="Dienst wird bereits geprüft – bitte einen Moment warten.")
    fresh = services.get_monitor(monitor_id)
    if m.wants_json(request):
        return {"status": fresh["status"], "summary": fresh["summary"]}
    return m.redirect(f"/services/{monitor_id}", msg="checked")


# --------------------------------------------------------------------------- API


@router.get("/api/services")
def api_services(host_id: int | None = None):
    return services_payload(host_id)


@router.get("/api/services/{monitor_id}/series")
def api_service_series(monitor_id: int):
    if not services.get_monitor(monitor_id):
        raise HTTPException(status_code=404, detail="Dienstprüfung nicht gefunden")
    return services.monitor_series(monitor_id)
