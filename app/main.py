from __future__ import annotations

import ipaddress
import json
import logging
import os
import secrets
import socket
import sys
import time
import webbrowser
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from urllib.parse import quote, urlsplit

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles

from . import runtime, services, storage
from .backup import AutoBackup
from .notify import Notifier
from .updater import AutoUpdateCheck
from .config import APP_NAME, APP_VERSION, BRAND, BRAND_URL, allowed_hosts, data_dir
from .models import DEFAULT_PORTS, EVENT_LABELS, STATUS_LABELS, parse_port_list, ports_to_checks
from .monitor import HostMonitor
from .scanjobs import ScanManager
from .scanner import MAX_HOSTS_PER_SCAN, MAX_PORTS_PER_CHECK, ScanInputError, validate_ip, validate_ports
from .templates import esc, flash, host_form_fields, icon, page, page_head

logger = logging.getLogger("neacon")

STATIC_DIR = Path(__file__).resolve().parent / "static"
CSRF_TOKEN = os.environ.get("NEACON_CSRF") or secrets.token_urlsafe(32)
DEFAULT_PORT_TEXT = ",".join(str(p.port) for p in DEFAULT_PORTS)

monitor = HostMonitor()
scans = ScanManager()
notifier = Notifier()


def _update_found(info) -> None:
    if runtime.notify:
        runtime.notify("Neacon-Update verfügbar", f"Version {info.version} ist bereit. Installation unter System & Info.")


autobackup = AutoBackup()
updatecheck = AutoUpdateCheck(on_found=_update_found)


def _remote_notify(title: str, text: str) -> None:
    if runtime.notify:
        runtime.notify(title, text)


@asynccontextmanager
async def lifespan(app: FastAPI):
    import threading

    from .remote import RemotePoller

    storage.init_db()
    remote_stop = threading.Event()
    if os.environ.get("NEACON_DISABLE_MONITOR") != "1":
        monitor.start()
        notifier.start()
        autobackup.start()
        updatecheck.start()
        RemotePoller(remote_stop, _remote_notify).start()
    try:
        yield
    finally:
        remote_stop.set()
        scans.shutdown()
        updatecheck.stop()
        autobackup.stop()
        monitor.stop()
        notifier.stop()


app = FastAPI(title=APP_NAME, version=APP_VERSION, lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


# --------------------------------------------------------------------------- Sicherheit


def _hostname(netloc: str) -> str:
    netloc = netloc.strip().lower()
    if netloc.startswith("["):
        return netloc.split("]")[0] + "]"
    return netloc.rsplit(":", 1)[0] if netloc.count(":") == 1 else netloc


@app.middleware("http")
async def security_headers(request: Request, call_next):
    # Schutz gegen DNS-Rebinding: nur lokale Host-Header zulassen.
    if _hostname(request.headers.get("host", "")) not in allowed_hosts():
        return PlainTextResponse("Ungültiger Host-Header.", status_code=400)
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("origin")
        if origin and origin != "null" and _hostname(urlsplit(origin).netloc) not in allowed_hosts():
            return PlainTextResponse("Anfrage von fremder Herkunft abgelehnt.", status_code=403)
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'",
    )
    return response


async def verify_csrf(request: Request) -> None:
    token = request.headers.get("x-csrf-token")
    if not token:
        form = await request.form()
        token = str(form.get("csrf", ""))
    if not secrets.compare_digest(token, CSRF_TOKEN):
        raise HTTPException(status_code=403, detail="Sicherheits-Token fehlt oder ist ungültig. Bitte Seite neu laden.")


CSRF = [Depends(verify_csrf)]


def csrf_field() -> str:
    return f'<input type="hidden" name="csrf" value="{CSRF_TOKEN}">'


def wants_json(request: Request) -> bool:
    return "application/json" in request.headers.get("accept", "") or bool(request.headers.get("x-csrf-token"))


def redirect(url: str, *, msg: str = "", err: str = "") -> RedirectResponse:
    sep = "&" if "?" in url else "?"
    if err:
        url += f"{sep}err={quote(err)}"
    elif msg:
        url += f"{sep}msg={quote(msg)}"
    return RedirectResponse(url, status_code=303)


def thresholds() -> tuple[int, int]:
    st = storage.get_settings()
    return int(st["failure_threshold"]), int(st["recovery_threshold"])


def render(title: str, body: str, **kwargs) -> HTMLResponse:
    return HTMLResponse(page(title, body, csrf=CSRF_TOKEN, thresholds=thresholds(), **kwargs))


# --------------------------------------------------------------------------- Format


def fmt_time(value: float | None) -> str:
    if not value:
        return "–"
    dt = datetime.fromtimestamp(value)
    return dt.strftime("%d.%m.%Y %H:%M:%S")


def fmt_short(value: float | None) -> str:
    if not value:
        return "–"
    dt = datetime.fromtimestamp(value)
    if dt.date() == datetime.now().date():
        return dt.strftime("%H:%M:%S")
    return dt.strftime("%d.%m. %H:%M")


def fmt_ago(value: float | None) -> str:
    if not value:
        return "noch nie"
    diff = max(0, time.time() - value)
    if diff < 60:
        return "gerade eben"
    if diff < 3600:
        return f"vor {int(diff // 60)} min"
    if diff < 86400:
        return f"vor {int(diff // 3600)} h"
    return f"vor {int(diff // 86400)} Tagen"


def fmt_ms(value: float | None) -> str:
    if value is None:
        return "–"
    if value < 1:
        return "&lt; 1 ms"
    return f"{value:.1f} ms" if value < 10 else f"{round(value)} ms"


def fmt_interval(seconds: int) -> str:
    if seconds % 3600 == 0:
        return f"{seconds // 3600} h"
    if seconds % 60 == 0:
        return f"{seconds // 60} min"
    return f"{seconds} s"


def host_api(h, beats: dict[int, list[str]], active: set[int]) -> dict:
    return {
        "id": h["id"],
        "ip": h["ip"],
        "label": h["label"],
        "role": h["role"],
        "status": h["status"],
        "enabled": bool(h["enabled"]),
        "checking": h["id"] in active,
        "latency_ms": h["latency_ms"],
        "open_ports": json.loads(h["open_ports_json"] or "[]"),
        "last_check": fmt_short(h["last_check_at"]),
        "last_check_ts": h["last_check_at"],
        "interval": h["check_interval_seconds"],
        "beats": beats.get(h["id"], []),
        "confirming": storage.is_confirming(h),
        "fail_streak": h["fail_streak"],
        "ok_streak": h["ok_streak"],
    }


def hosts_payload() -> list[dict]:
    beats = storage.recent_statuses(24)
    active = monitor.active_ids()
    return [host_api(h, beats, active) for h in storage.list_hosts()]


def event_api(e) -> dict:
    return {
        "id": e["id"],
        "type": e["event_type"],
        "type_label": EVENT_LABELS.get(e["event_type"], e["event_type"]),
        "host": e["monitor_name"] or e["host_label"] or e["host_ip"] or "–",
        "host_id": e["host_id"],
        "monitor_id": e["monitor_id"],
        "message": e["message"].removeprefix("Statuswechsel: "),
        "time_short": fmt_short(e["created_at"]),
        "time": fmt_time(e["created_at"]),
    }


def summary_payload(limit: int = 14) -> dict:
    summ = storage.summary()
    summ["services"] = services.monitor_summary()
    return {"summary": summ, "events": [event_api(e) for e in storage.recent_events(limit)]}


def status_pill(status: str, enabled: bool = True) -> str:
    if not enabled:
        return '<span class="pill paused">Pausiert</span>'
    return f'<span class="pill {esc(status)}">{esc(STATUS_LABELS.get(status, status))}</span>'


def host_pill(host) -> str:
    if not host["enabled"]:
        return status_pill(host["status"], False)
    if storage.is_confirming(host):
        fail_thr, rec_thr = thresholds()
        if host["status"] == "online":
            return f'<span class="pill unknown" title="Wird jede Minute nachgeprüft">Instabil {host["fail_streak"]}/{fail_thr}</span>'
        return f'<span class="pill offline" title="Erfolge bis „online“">Erholt {host["ok_streak"]}/{rec_thr}</span>'
    return status_pill(host["status"])


def port_tags(ports_json: str) -> str:
    ports = json.loads(ports_json or "[]")
    if not ports:
        return '<span class="muted">–</span>'
    return '<span class="ports">' + "".join(
        f'<span class="tag"><b>{int(p["port"])}</b> {esc(p.get("name", "TCP"))}</span>' for p in ports
    ) + "</span>"


def local_subnet_guess() -> str:
    """Leitet aus der lokalen IPv4-Adresse ein /24-Netz ab (ohne Pakete zu senden)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))  # TEST-NET, UDP-connect sendet nichts
            ip = ipaddress.ip_address(s.getsockname()[0])
        if any(ip in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
            return str(ipaddress.ip_network(f"{ip}/24", strict=False))
    except OSError:
        pass
    return "192.168.1.0/24"


# --------------------------------------------------------------------------- Dashboard


@app.get("/", response_class=HTMLResponse)
def index(msg: str = "", err: str = ""):
    from .remote import mode as remote_mode
    if remote_mode() == "server":
        return RedirectResponse("/server", status_code=303)
    summ = summary_payload()
    has_hosts = summ["summary"]["total"] > 0
    kpis = "".join(
        f"""<div class="card kpi {cls}"><div class="num">{num}</div><div class="value" data-kpi="{key}">–</div><div class="label">{label}</div></div>"""
        for num, key, label, cls in (
            ("01", "online", "Online", "ok"),
            ("02", "offline", "Offline", "bad"),
            ("03", "unknown", "Unbekannt", "warn"),
            ("04", "availability_24h", "Verfügbarkeit 24 h", ""),
            ("05", "avg_latency_ms", "Ø Antwortzeit", ""),
        )
    ) + '<div class="card kpi"><div class="num">06</div><div class="value" data-kpi-services>–</div><div class="label">Dienste OK</div></div>'
    onboarding = ""
    if not has_hosts:
        onboarding = f"""<section class="card">
  <span class="eyebrow gold">Erste Schritte</span>
  <h2>Willkommen bei Neacon</h2>
  <p>Neacon überwacht Geräte und Dienste in deinem eigenen Netzwerk – lokal, ohne Cloud-Konto.</p>
  <div class="kpis" style="margin-top:18px">
    <div class="card kpi" style="box-shadow:none"><div class="num">01</div><h3 style="margin-top:8px">Host anlegen</h3><p>IP, Name und Ports eines Geräts erfassen.</p><p><a class="btn sm primary" href="/hosts#neu">{icon('plus')} Host hinzufügen</a></p></div>
    <div class="card kpi" style="box-shadow:none"><div class="num">02</div><h3 style="margin-top:8px">Netz scannen</h3><p>Ein autorisiertes /24-Netz nach erreichbaren Geräten durchsuchen.</p><p><a class="btn sm" href="/scans">{icon('scan')} Scan öffnen</a></p></div>
    <div class="card kpi" style="box-shadow:none"><div class="num">03</div><h3 style="margin-top:8px">Zurücklehnen</h3><p>Neacon prüft automatisch und protokolliert Ausfälle.</p></div>
  </div>
</section>"""
    body = f"""
{page_head("Netzwerk · Live-Status", "Dashboard", "Der Zustand deines Netzwerks auf einen Blick.",
           f'<a class="btn" href="/scans">{icon("scan")} Netzwerkscan</a><a class="btn primary" href="/hosts#neu">{icon("plus")} Host hinzufügen</a>')}
{flash(msg, err)}
<div class="kpis">{kpis}</div>
{onboarding}
<div class="grid grid-main">
  <section class="card" style="margin:0">
    <div class="card-head"><div><span class="eyebrow">Inventar</span><h2>Hosts</h2></div><a class="btn sm ghost" href="/hosts">Alle anzeigen →</a></div>
    <div class="table-wrap"><table>
      <thead><tr><th>Status</th><th>Host</th><th>IP</th><th class="num">Antwort</th><th>Verlauf</th></tr></thead>
      <tbody data-host-table="compact"></tbody>
    </table></div>
    <div class="card-head" style="margin-top:26px"><div><span class="eyebrow">Monitoring</span><h2>Dienste</h2></div><a class="btn sm ghost" href="/services">Alle anzeigen →</a></div>
    <div class="table-wrap"><table>
      <thead><tr><th>Status</th><th>Dienst</th><th>Art</th><th>Ergebnis</th><th>Verlauf</th></tr></thead>
      <tbody data-service-table="compact"></tbody>
    </table></div>
  </section>
  <section class="terminal" style="align-self:start">
    <div class="bar"><i></i><i></i><i></i><span>neacon.log — ereignisse</span></div>
    <div class="body">
      <div class="ln"><span class="prompt">$</span><span class="msg">neacon events --tail --live</span></div>
      <div data-event-log></div>
    </div>
  </section>
</div>"""
    from .web_services import services_payload

    return render("Dashboard", body, active="dashboard", live=True,
                  initial={"hosts": hosts_payload(), "services": services_payload(), **summ})


# --------------------------------------------------------------------------- Hosts


@app.get("/hosts", response_class=HTMLResponse)
def hosts_page(msg: str = "", err: str = ""):
    body = f"""
{page_head("Inventar", "Hosts", "Alle erfassten Geräte und Dienste. Klicke einen Eintrag für Verlauf, Notizen und Einstellungen.",
           f'<a class="btn" href="/exports/hosts.csv">{icon("download")} CSV</a><a class="btn" href="/exports/hosts.md">{icon("download")} Markdown</a>'
           f'<button class="btn primary" type="button" data-open-dialog="host-dialog">{icon("plus")} Host hinzufügen</button>')}
{flash(msg, err)}
<section class="card">
  <div class="card-head">
    <div class="toolbar">
      <div class="search">{icon("search")}<input id="host-search" type="search" placeholder="Suchen: IP, Name, Rolle, Port …" autocomplete="off"></div>
      <div class="chips">
        <button class="chip active" data-filter="all">Alle</button><button class="chip" data-filter="online">Online</button>
        <button class="chip" data-filter="offline">Offline</button><button class="chip" data-filter="unknown">Unbekannt</button>
        <button class="chip" data-filter="paused">Pausiert</button>
      </div>
    </div>
  </div>
  <div class="table-wrap"><table>
    <thead><tr><th>Status</th><th>Host</th><th>IP</th><th>Offene Ports</th><th class="num">Antwort</th><th>Verlauf</th><th>Letzte Prüfung</th></tr></thead>
    <tbody data-host-table="full"></tbody>
  </table></div>
</section>
<dialog id="host-dialog">
  <form method="post" action="/hosts">
    {csrf_field()}
    <div class="dlg-head"><div><span class="eyebrow">Inventar</span><h2>Host hinzufügen</h2></div><button class="btn ghost sm" type="button" data-close>✕</button></div>
    <div class="dlg-body">
      <div class="notice" style="margin-bottom:18px">{icon("shield")}<div>Überwache nur Geräte, die du selbst verwaltest oder ausdrücklich prüfen darfst.</div></div>
      {host_form_fields(None, DEFAULT_PORT_TEXT)}
    </div>
    <div class="dlg-foot"><button class="btn ghost" type="button" data-close>Abbrechen</button><button class="btn primary" type="submit">{icon("check")} Host speichern</button></div>
  </form>
</dialog>"""
    return render("Hosts", body, active="hosts", live=True, initial={"hosts": hosts_payload()})


def _validate_host_form(ip: str, ports: str, interval: int) -> tuple[str, str, int]:
    ip_clean = validate_ip(ip)
    try:
        validate_ports(ports_to_checks(parse_port_list(ports)))
    except ValueError as exc:
        raise ScanInputError(str(exc)) from exc
    if interval < 60 or interval > 86400:
        raise ScanInputError("Das Prüfintervall muss zwischen 60 und 86400 Sekunden liegen.")
    normalized_ports = ",".join(str(p) for p in parse_port_list(ports)) if ports.strip() else ""
    return ip_clean, normalized_ports, interval


def _limit(text: str, n: int) -> str:
    return (text or "").strip()[:n]


@app.post("/hosts", dependencies=CSRF)
def save_host(
    ip: str = Form(...),
    label: str = Form(""),
    role: str = Form(""),
    notes: str = Form(""),
    ports: str = Form(""),
    interval: int = Form(300),
):
    try:
        ip_clean, ports_clean, interval = _validate_host_form(ip, ports, interval)
    except ScanInputError as exc:
        return redirect("/hosts", err=str(exc))
    existing = [h for h in storage.list_hosts() if h["ip"] == ip_clean]
    if existing:
        return redirect(f"/hosts/{existing[0]['id']}", err=f"Die IP {ip_clean} ist bereits erfasst – du kannst den Host hier bearbeiten.")
    host_id = storage.add_or_update_host(
        ip_clean, _limit(label, 80), _limit(role, 80), _limit(notes, 4000), ports_clean, interval
    )
    return redirect(f"/hosts/{host_id}", msg="saved")


@app.get("/hosts/{host_id}", response_class=HTMLResponse)
def host_detail(host_id: int, msg: str = "", err: str = ""):
    host = storage.get_host(host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host nicht gefunden")
    events = storage.host_events(host_id, 30)
    checks = storage.host_checks(host_id, 15)
    avail = storage.availability(host_id)
    enabled = bool(host["enabled"])
    title = host["label"] or host["ip"]

    check_rows = "".join(
        f"<tr><td>{fmt_time(c['created_at'])}</td><td>{status_pill(c['status'])}</td>"
        f"<td class='num'>{fmt_ms(c['latency_ms'])}</td>"
        f"<td>{port_tags(c['open_ports_json'])}</td><td><span class='muted'>{esc(c['error']) or '–'}</span></td></tr>"
        for c in checks
    ) or "<tr><td colspan='5'><div class='empty'><div class='big'>$ neacon checks</div>Noch keine Prüfungen – die erste startet automatisch in wenigen Sekunden.</div></td></tr>"
    event_lines = "".join(
        f"<div class='ln {esc(e['event_type'])}'><span class='t'>{fmt_short(e['created_at'])}</span>"
        f"<span class='msg'><b>{esc(EVENT_LABELS.get(e['event_type'], e['event_type']))}</b> {esc(e['message'])}</span></div>"
        for e in events
    )
    toggle_label = f'{icon("pause")} Pausieren' if enabled else f'{icon("play")} Fortsetzen'
    actions = f"""
<a class="btn ghost" href="/hosts">{icon("back")} Zurück</a>
<button class="btn primary" type="button" id="check-now">{icon("refresh")} Jetzt prüfen</button>
<form class="inline-form" method="post" action="/hosts/{host_id}/toggle">{csrf_field()}<button class="btn" type="submit">{toggle_label}</button></form>
<button class="btn" type="button" data-open-dialog="edit-dialog">{icon("edit")} Bearbeiten</button>
<form class="inline-form" method="post" action="/hosts/{host_id}/delete" data-confirm="Host {esc(title)} ({esc(host['ip'])}) mit allen Prüfungen und Ereignissen endgültig löschen?" data-confirm-ok="Endgültig löschen">{csrf_field()}<button class="btn danger" type="submit">{icon("trash")} Löschen</button></form>"""
    meta = "".join(
        f"<div><dt>{k}</dt><dd>{v}</dd></div>"
        for k, v in (
            ("IP-Adresse", f"<code>{esc(host['ip'])}</code>"),
            ("Rolle", esc(host["role"]) or "–"),
            ("Antwortzeit", fmt_ms(host["latency_ms"])),
            ("Verfügbarkeit 24 h", f"{avail} %" if avail is not None else "–"),
            ("Letzte Prüfung", f"{fmt_ago(host['last_check_at'])}<span class='sub muted' style='display:block;font-weight:400;font-size:.8rem'>{fmt_time(host['last_check_at'])}</span>"),
            ("Zuletzt online", fmt_ago(host["last_seen_at"]) if host["last_seen_at"] else "–"),
            ("Intervall", f"alle {fmt_interval(host['check_interval_seconds'])}" + ("" if enabled else " · pausiert")),
            ("Geprüfte Ports", f"<code>{esc(host['ports'] or 'Standard')}</code>"),
        )
    )
    body = f"""
{page_head("Host · " + esc(host['ip']), esc(title) + " " + host_pill(host), esc(host['role']) or "", actions)}
{flash(msg, err)}
<section class="card">
  <div class="card-head"><div><span class="eyebrow">Überblick</span><h2>Offene Ports</h2></div></div>
  {port_tags(host['open_ports_json'])}
  <dl class="meta">{meta}</dl>
</section>
<div class="grid grid-main">
  <section class="card" style="margin:0">
    <div class="card-head"><div><span class="eyebrow">Antwortzeit</span><h2>Latenz-Verlauf</h2></div><span class="muted mono" style="font-size:.75rem">letzte 96 Prüfungen · rot = offline</span></div>
    <svg class="chart" id="latency-chart" data-host="{host_id}"></svg>
  </section>
  <section class="card" style="margin:0">
    <div class="card-head"><div><span class="eyebrow">Dokumentation</span><h2>Notizen</h2></div><button class="btn sm ghost" type="button" data-open-dialog="edit-dialog">{icon("edit")} Bearbeiten</button></div>
    {f'<div class="notes">{esc(host["notes"])}</div>' if host['notes'] else '<p>Keine Notizen. Halte hier Standort, VM/CT, Zweck oder Besonderheiten fest.</p>'}
  </section>
</div>
<div class="grid grid-main" style="margin-top:20px">
  <section class="card" style="margin:0">
    <div class="card-head"><div><span class="eyebrow">Prüfungen</span><h2>Verlauf</h2></div></div>
    <div class="table-wrap"><table>
      <thead><tr><th>Zeit</th><th>Status</th><th class="num">Antwort</th><th>Offene Ports</th><th>Hinweis</th></tr></thead>
      <tbody>{check_rows}</tbody>
    </table></div>
  </section>
  <section class="terminal" style="align-self:start">
    <div class="bar"><i></i><i></i><i></i><span>events — {esc(host['ip'])}</span></div>
    <div class="body">{event_lines or "<div class='ln'><span class='msg muted'>Noch keine Ereignisse.</span></div>"}<div class="ln"><span class="prompt">$</span><span class="cursor-blink"></span></div></div>
  </section>
</div>
{_host_services_html(host_id)}
<dialog id="edit-dialog">
  <form method="post" action="/hosts/{host_id}">
    {csrf_field()}
    <div class="dlg-head"><div><span class="eyebrow">Host bearbeiten</span><h2>{esc(title)}</h2></div><button class="btn ghost sm" type="button" data-close>✕</button></div>
    <div class="dlg-body">{host_form_fields(host, DEFAULT_PORT_TEXT)}</div>
    <div class="dlg-foot"><button class="btn ghost" type="button" data-close>Abbrechen</button><button class="btn primary" type="submit">{icon("check")} Speichern</button></div>
  </form>
</dialog>"""
    from .web_services import services_payload

    return render(title, body, active="hosts", live=True, initial={"services": services_payload(host_id)})


def _host_services_html(host_id: int) -> str:
    from .web_services import services_dialog

    return f"""<section class="card" style="margin-top:20px">
  <div class="card-head"><div><span class="eyebrow">Monitoring</span><h2>Dienste dieses Hosts</h2></div>
    <button class="btn sm" type="button" data-open-dialog="service-dialog">{icon("plus")} Dienst hinzufügen</button></div>
  <div class="table-wrap"><table>
    <thead><tr><th>Status</th><th>Dienst</th><th>Art</th><th>Ergebnis</th><th>Verlauf</th></tr></thead>
    <tbody data-service-table="compact" data-host-id="{host_id}"></tbody>
  </table></div>
</section>
{services_dialog(host_id)}"""


@app.post("/hosts/{host_id}", dependencies=CSRF)
def update_host(
    host_id: int,
    ip: str = Form(...),
    label: str = Form(""),
    role: str = Form(""),
    notes: str = Form(""),
    ports: str = Form(""),
    interval: int = Form(300),
):
    if not storage.get_host(host_id):
        raise HTTPException(status_code=404, detail="Host nicht gefunden")
    try:
        ip_clean, ports_clean, interval = _validate_host_form(ip, ports, interval)
        storage.update_host(host_id, ip_clean, _limit(label, 80), _limit(role, 80), _limit(notes, 4000), ports_clean, interval)
    except (ScanInputError, storage.HostExistsError) as exc:
        return redirect(f"/hosts/{host_id}", err=str(exc))
    return redirect(f"/hosts/{host_id}", msg="updated")


@app.post("/hosts/{host_id}/toggle", dependencies=CSRF)
def toggle_host(host_id: int):
    host = storage.get_host(host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host nicht gefunden")
    enable = not bool(host["enabled"])
    storage.set_host_enabled(host_id, enable)
    return redirect(f"/hosts/{host_id}", msg="resumed" if enable else "paused")


@app.post("/hosts/{host_id}/delete", dependencies=CSRF)
def delete_host(host_id: int):
    if not storage.delete_host(host_id):
        raise HTTPException(status_code=404, detail="Host nicht gefunden")
    return redirect("/hosts", msg="deleted")


@app.post("/hosts/{host_id}/check", dependencies=CSRF)
def check_single_host(host_id: int, request: Request):
    host = storage.get_host(host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host nicht gefunden")
    if not monitor.check_now(host_id):
        raise HTTPException(status_code=409, detail="Host wird bereits geprüft – bitte einen Moment warten.")
    if wants_json(request):
        fresh = storage.get_host(host_id)
        return {"status": fresh["status"], "latency_ms": fresh["latency_ms"]}
    return redirect(f"/hosts/{host_id}", msg="checked")


# --------------------------------------------------------------------------- Scans


def _scan_subtitle() -> str:
    from .remote import mode as remote_mode
    if remote_mode() == "server":
        return ("Finde erreichbare Geräte in einem kleinen, autorisierten Netz – z. B. nach einem Umzug. "
                "Die Treffer überträgst du anschließend mit einem Klick in eine Organisation auf deinem Neacon Server.")
    return "Finde erreichbare Geräte in einem kleinen, autorisierten Netz. Gefundene Hosts werden automatisch ins Inventar übernommen."


@app.get("/scans", response_class=HTMLResponse)
def scans_page(job: int | None = None, msg: str = "", err: str = "", cidr: str = "", ports: str = ""):
    current = scans.get(job) if job else scans.current()
    job_card = ""
    if current is not None and (current.state == "running" or job):
        job_card = f"""<section class="card" data-scan-job="{current.id}">
  <div class="card-head"><div><span class="eyebrow">Scan läuft</span><h2><code>{esc(current.cidr)}</code></h2></div>
  <button class="btn sm danger" type="button" data-job-cancel>Abbrechen</button></div>
  <div class="progress"><span data-job-bar></span></div>
  <p class="mono" style="font-size:.8rem" data-job-text>Starte …</p>
</section>"""
    history = "".join(
        f"<tr class='clickable' data-href='/scans/{s['id']}'><td><code>#{s['id']}</code></td><td>{fmt_time(s['created_at'])}</td>"
        f"<td><code>{esc(s['cidr'])}</code></td><td class='num'>{s['result_count']}</td>"
        f"<td class='num'>{(str(s['duration_s']) + ' s') if s['duration_s'] is not None else '–'}</td>"
        f"<td><a class='btn sm' href='/exports/{s['id']}.md'>{icon('download')} .md</a></td></tr>"
        for s in storage.recent_scans(15)
    ) or "<tr><td colspan='6'><div class='empty'><div class='big'>$ neacon scan --history</div>Noch keine Scans gespeichert.</div></td></tr>"
    body = f"""
{page_head("Discovery", "Netzwerkscan", _scan_subtitle())}
{flash(msg, err)}
{job_card}
<div class="grid grid-main">
  <section class="card" style="margin:0">
    <div class="card-head"><div><span class="eyebrow">Neuer Scan</span><h2>Autorisierten Scan starten</h2></div></div>
    <div class="notice" style="margin-bottom:18px">{icon("shield")}<div><b>Nur eigene oder ausdrücklich freigegebene Netze scannen.</b><br>
      Das Scannen fremder Netze ohne Erlaubnis kann rechtlich unzulässig sein. Neacon nutzt ausschließlich Ping und
      TCP-Verbindungsversuche auf die angegebenen Ports – keine Exploits, keine Passwortversuche, keine Stealth-Techniken.</div></div>
    <form method="post" action="/scans">
      {csrf_field()}
      <div class="form-grid">
        <label class="field">Netzwerk (CIDR)<input name="cidr" class="mono" value="{esc(cidr or local_subnet_guess())}" required><span class="hint">Max. {MAX_HOSTS_PER_SCAN} Adressen, z. B. 192.168.1.0/24</span></label>
        <label class="field">TCP-Ports<input name="ports" class="mono" value="{esc(ports or DEFAULT_PORT_TEXT)}"><span class="hint">Max. {MAX_PORTS_PER_CHECK} Ports</span></label>
        <label class="check full"><input type="checkbox" name="authorized" value="1" required>
          <span>Ich verwalte dieses Netzwerk selbst oder bin ausdrücklich berechtigt, es zu prüfen.</span></label>
      </div>
      <p style="margin-top:18px"><button class="btn primary" type="submit"{" disabled" if (scans.current() and scans.current().state == "running") else ""}>{icon("scan")} Scan starten</button></p>
    </form>
  </section>
  <section class="terminal" style="align-self:start">
    <div class="bar"><i></i><i></i><i></i><span>scan-policy.sh</span></div>
    <div class="body">
      <div class="ln"><span class="prompt">$</span><span class="msg">neacon scan --policy</span></div>
      <div class="ln"><span class="t">max_hosts</span><span class="msg">{MAX_HOSTS_PER_SCAN}</span></div>
      <div class="ln"><span class="t">max_ports</span><span class="msg">{MAX_PORTS_PER_CHECK}</span></div>
      <div class="ln"><span class="t">methods</span><span class="msg">icmp-echo, tcp-connect</span></div>
      <div class="ln"><span class="t">parallel</span><span class="msg">1 Scan gleichzeitig</span></div>
      <div class="ln"><span class="t">exploits</span><span class="msg"><b style="color:var(--danger)">nein</b></span></div>
      <div class="ln"><span class="t">stealth</span><span class="msg"><b style="color:var(--danger)">nein</b></span></div>
      <div class="ln"><span class="prompt">$</span><span class="cursor-blink"></span></div>
    </div>
  </section>
</div>
<section class="card" style="margin-top:20px">
  <div class="card-head"><div><span class="eyebrow">Historie</span><h2>Letzte Scans</h2></div></div>
  <div class="table-wrap"><table>
    <thead><tr><th>ID</th><th>Zeitpunkt</th><th>Netz</th><th class="num">Gefunden</th><th class="num">Dauer</th><th>Export</th></tr></thead>
    <tbody>{history}</tbody>
  </table></div>
</section>"""
    return render("Netzwerkscan", body, active="scan")


@app.post("/scans", dependencies=CSRF)
def start_scan(cidr: str = Form(...), ports: str = Form(""), authorized: str = Form("")):
    if authorized != "1":
        return redirect(f"/scans?cidr={quote(cidr)}&ports={quote(ports)}", err="Bitte bestätige, dass du dieses Netzwerk prüfen darfst.")
    try:
        job = scans.start(cidr, ports)
    except ScanInputError as exc:
        return redirect(f"/scans?cidr={quote(cidr)}&ports={quote(ports)}", err=str(exc))
    return redirect(f"/scans?job={job.id}")


# Kompatibilität mit 0.2.x
@app.post("/scan", dependencies=CSRF)
def start_scan_legacy(cidr: str = Form(...), ports: str = Form(""), authorized: str = Form("")):
    return start_scan(cidr, ports, authorized)


@app.get("/api/scans/jobs/{job_id}")
def scan_job_status(job_id: int):
    job = scans.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Scan-Job nicht gefunden")
    return job.as_dict()


@app.post("/api/scans/jobs/{job_id}/cancel", dependencies=CSRF)
def scan_job_cancel(job_id: int):
    return {"cancelled": scans.cancel(job_id)}


@app.get("/scans/{scan_id}", response_class=HTMLResponse)
def scan_detail(scan_id: int, msg: str = "", err: str = "", new: int | None = None, pushed: str = ""):
    scan = storage.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan nicht gefunden")
    rows = storage.scan_results(scan_id)
    from .remote import mode as remote_mode
    known = {h["ip"]: h["id"] for h in storage.list_hosts()} if remote_mode() != "server" else {}
    body_rows = "".join(
        f"<tr{(' class=clickable data-href=/hosts/' + str(known[r['ip']])) if r['ip'] in known else ''}>"
        f"<td>{status_pill(r['status'])}</td><td><code>{esc(r['ip'])}</code></td><td>{esc(r['hostname']) or '–'}</td>"
        f"<td>{port_tags(r['open_ports_json'])}</td><td class='num'>{fmt_ms(r['latency_ms'])}</td></tr>"
        for r in rows
    ) or "<tr><td colspan='5'><div class='empty'><div class='big'>$ neacon scan --results</div>In diesem Netz wurden keine erreichbaren Geräte gefunden.</div></td></tr>"
    extra = f" {new} neue Hosts wurden ins Inventar übernommen." if new else ""
    if msg == "pushed":
        extra = " " + pushed[:300]
    body = f"""
{page_head(f"Scan #{scan_id} · {fmt_time(scan['created_at'])}", f"<code>{esc(scan['cidr'])}</code>",
           f"{scan['result_count']} erreichbare Geräte" + (f" · Dauer {scan['duration_s']} s" if scan['duration_s'] is not None else ""),
           f'<a class="btn ghost" href="/scans">{icon("back")} Zurück</a><a class="btn" href="/exports/{scan_id}.md">{icon("download")} Markdown-Export</a>')}
{flash(msg, err, extra)}
{_push_card(scan_id, scan, rows) if rows else ""}
<section class="card">
  <div class="table-wrap"><table>
    <thead><tr><th>Status</th><th>IP</th><th>Hostname</th><th>Offene Ports</th><th class="num">Antwort</th></tr></thead>
    <tbody>{body_rows}</tbody>
  </table></div>
</section>"""
    return render(f"Scan {scan_id}", body, active="scan")


def _push_card(scan_id: int, scan, rows) -> str:
    """Im verbundenen Modus: Scan-Treffer in eine Organisation des Neacon Servers übertragen."""
    from . import remote
    if remote.mode() != "server":
        return ""
    ov = remote.STATE.snapshot()["overview"]
    if not ov:
        return f'<section class="card"><div class="notice err">{icon("alert")}<div>Keine Verbindung zum Neacon Server – Übertragen ist gerade nicht möglich. <a href="/server">Zur Server-Übersicht</a></div></div></section>'
    orgs = [o for o in ov["organizations"] if o.get("can_import")]
    if not orgs:
        return (f'<section class="card"><div class="notice">{icon("shield")}<div><b>An den Server übertragen</b> ist mit diesem Token nicht möglich. '
                'Erstelle im Server unter <i>Konto → API-Tokens</i> ein Token mit dem Umfang „Lesen, prüfen + Hosts aus Netzwerkscans anlegen“ '
                '(Rolle Techniker oder Org-Admin) und trage es unter <a href="/server">Neacon Server</a> ein.</div></div></section>')
    opts = "".join(f'<option value="{int(o["id"])}">{esc(o["name"])}</option>' for o in orgs)
    checks = "".join(
        f'<label class="check" style="margin:4px 0"><input type="checkbox" name="ip" value="{esc(r["ip"])}" checked>'
        f'<span><code>{esc(r["ip"])}</code> {esc(r["hostname"] or "")}</span></label>' for r in rows)
    return f"""<section class="card">
  <div class="card-head"><div><span class="eyebrow">Neacon Server</span><h2>Treffer an den Server übertragen</h2></div></div>
  <form method="post" action="/scans/{scan_id}/push">
    {csrf_field()}
    <div class="form-grid">
      <label class="field">Ziel-Organisation<select name="org">{opts}</select></label>
      <label class="field">Ports für die Überwachung<input name="ports" class="mono" value="{esc(scan['ports'] or DEFAULT_PORT_TEXT)}"></label>
    </div>
    <details style="margin-top:12px"><summary class="muted" style="cursor:pointer">Auswahl anpassen ({len(rows)} Hosts)</summary>
      <div style="columns:2 260px;margin-top:8px">{checks}</div></details>
    <p style="margin-top:14px"><button class="btn primary" type="submit">{icon("upload")} An Server übertragen</button>
    <span class="muted" style="font-size:.8rem">&nbsp; Bereits vorhandene IPs werden übersprungen – auf dem Server wird nichts überschrieben.</span></p>
  </form>
</section>"""


@app.post("/scans/{scan_id}/push", dependencies=CSRF)
async def scan_push(scan_id: int, request: Request):
    from starlette.concurrency import run_in_threadpool

    from . import remote
    scan = storage.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan nicht gefunden")
    form = await request.form()
    org = str(form.get("org", ""))
    ports = str(form.get("ports", "")).strip()
    chosen = {str(x) for x in form.getlist("ip")}
    rows = {r["ip"]: r for r in storage.scan_results(scan_id)}
    hosts = [{"ip": ip, "label": (rows[ip]["hostname"] or "")[:80], "ports": ports} for ip in rows if ip in chosen]
    if not org.isdigit():
        return redirect(f"/scans/{scan_id}", err="Bitte eine Organisation wählen.")
    try:
        res = await run_in_threadpool(remote.push_hosts, int(org), hosts, f"Neacon-Desktop-Scan {scan['cidr']}")
    except remote.RemoteError as exc:
        return redirect(f"/scans/{scan_id}", err=str(exc))
    remote.STATE.wake.set()
    c, k = int(res.get("created", 0)), int(res.get("skipped", 0))
    text = f"{c} {'Host' if c == 1 else 'Hosts'} auf dem Server angelegt" + (f", {k} {'war' if k == 1 else 'waren'} schon vorhanden." if k else ".")
    if res.get("errors"):
        text += f" {len(res['errors'])} abgelehnt (z. B. {res['errors'][0].get('ip')}: {res['errors'][0].get('fehler')})."
    return redirect(f"/scans/{scan_id}?pushed=" + quote(text), msg="pushed")


# --------------------------------------------------------------------------- Ereignisse


@app.get("/events", response_class=HTMLResponse)
def events_page(type: str = ""):
    kind = type if type in EVENT_LABELS else ""
    events = storage.recent_events(300, kind or None)
    chips = "".join(
        f'<a class="chip{" active" if kind == k else ""}" href="/events{("?type=" + k) if k else ""}">{label}</a>'
        for k, label in [("", "Alle"), ("outage", "Ausfälle"), ("warning", "Warnungen"), ("recovered", "Wiederhergestellt"),
                         ("status", "Statuswechsel"), ("created", "Angelegt"), ("updated", "Bearbeitet"), ("paused", "Pausiert")]
    )
    pill_cls = {"outage": "offline", "recovered": "online", "status": "online", "warning": "warning"}

    def target(e) -> tuple[str, str, str]:
        if e["monitor_id"] and e["monitor_name"]:
            sub = f"Dienst · {e['host_label'] or e['host_ip']}" if e["host_ip"] else "Dienst"
            return f"/services/{e['monitor_id']}", e["monitor_name"], sub
        if e["host_ip"]:
            return f"/hosts/{e['host_id']}", e["host_label"] or e["host_ip"], e["host_ip"]
        return "", "", ""

    rows = ""
    for e in events:
        href, name, sub = target(e)
        if not href:
            continue
        rows += (
            f"<tr class='clickable' data-href='{href}'><td>{fmt_time(e['created_at'])}</td>"
            f"<td><span class='pill {pill_cls.get(e['event_type'], 'unknown')}'>{esc(EVENT_LABELS.get(e['event_type'], e['event_type']))}</span></td>"
            f"<td><span class='host-name'>{esc(name)}</span><span class='sub'><code>{esc(sub)}</code></span></td>"
            f"<td>{esc(e['message'])}</td></tr>"
        )
    rows = rows or "<tr><td colspan='4'><div class='empty'><div class='big'>$ neacon events</div>Keine Ereignisse für diesen Filter.</div></td></tr>"
    body = f"""
{page_head("Protokoll", "Ereignisse", "Ausfälle, Wiederherstellungen und Änderungen – nachvollziehbar dokumentiert.")}
<section class="card">
  <div class="card-head"><div class="chips">{chips}</div><span class="muted mono" style="font-size:.75rem">max. 300 Einträge</span></div>
  <div class="table-wrap"><table>
    <thead><tr><th>Zeit</th><th>Typ</th><th>Host / Dienst</th><th>Meldung</th></tr></thead>
    <tbody>{rows}</tbody>
  </table></div>
</section>"""
    return render("Ereignisse", body, active="events", live=False)


# --------------------------------------------------------------------------- System


@app.get("/about", response_class=HTMLResponse)
def about_page(msg: str = "", err: str = ""):
    s = storage.summary()
    st = storage.get_settings()
    desktop = os.environ.get("NEACON_DESKTOP") == "1"
    open_btn = f'<button class="btn sm" type="button" data-action="open-data">{icon("folder")} Datenordner öffnen</button>' if desktop and sys.platform == "win32" else ""
    quit_btn = (
        f'<form class="inline-form" method="post" action="/system/quit" data-confirm="Neacon vollständig beenden? Das Monitoring stoppt dann." data-confirm-ok="Beenden">'
        f'{csrf_field()}<button class="btn sm danger" type="submit">{icon("pause")} Neacon beenden</button></form>'
        if runtime.desktop_active() else ""
    )
    close_opts = "".join(
        f'<label class="check"><input type="radio" name="close_action" value="{val}"{" checked" if st["close_action"] == val else ""}><span>{label}</span></label>'
        for val, label in (("tray", "<b>Im Hintergrund weiterlaufen</b> – Neacon bleibt im Infobereich (Tray) und überwacht weiter"),
                           ("quit", "<b>Beenden</b> – Fenster schließen beendet auch das Monitoring"))
    )
    settings_card = f"""<section class="card">
  <div class="card-head"><div><span class="eyebrow">Einstellungen</span><h2>Monitoring &amp; Verhalten</h2></div></div>
  <form method="post" action="/settings">
    {csrf_field()}
    <div class="form-grid">
      <label class="field">Fehlschläge bis „Offline“<input name="failure_threshold" type="number" min="1" max="10" value="{esc(st['failure_threshold'])}">
        <span class="hint">Erst nach so vielen fehlgeschlagenen Prüfungen in Folge gilt ein Host als ausgefallen. Nachgeprüft wird dann jede Minute.</span></label>
      <label class="field">Erfolge bis „Online“<input name="recovery_threshold" type="number" min="1" max="10" value="{esc(st['recovery_threshold'])}">
        <span class="hint">So viele erfolgreiche Prüfungen in Folge, bevor ein ausgefallener Host wieder als erreichbar gilt.</span></label>
      <div class="field full">Fenster schließen{close_opts}</div>
      <div class="field full">Benachrichtigungen<label class="check"><input type="checkbox" name="notify_desktop" value="1"{" checked" if st["notify_desktop"] == "1" else ""}><span><b>Windows-Benachrichtigung</b> bei bestätigtem Ausfall und bei Wiederherstellung</span></label></div>
    </div>
    <p style="margin-top:18px"><button class="btn primary" type="submit">{icon("check")} Einstellungen speichern</button></p>
  </form>
</section>"""
    from . import notify
    from .web_system import system_cards

    ob = notify.outbox_status()
    pw_hint = ("Gespeichert (Windows-verschlüsselt) – leer lassen, um es beizubehalten." if notify.has_password()
               else ("Wird mit Windows-DPAPI verschlüsselt gespeichert." if notify.can_store_password()
                     else "Unter Linux nur über die Umgebungsvariable NEACON_SMTP_PASSWORD."))
    sec_opts = "".join(f'<option value="{k}"{" selected" if st["smtp_security"] == k else ""}>{label}</option>'
                       for k, label in (("starttls", "STARTTLS (meist Port 587)"), ("ssl", "SSL/TLS (meist Port 465)"), ("none", "Keine (nur im LAN)")))
    ob_line = (f"Versendet: {ob['sent']} · ausstehend: {ob['pending']} · fehlgeschlagen: {ob['failed']}"
               + (f" · zuletzt {fmt_ago(ob['last_sent'])}" if ob["last_sent"] else ""))
    email_card = f"""<section class="card">
  <div class="card-head"><div><span class="eyebrow">Benachrichtigungen</span><h2>E-Mail (SMTP)</h2></div>
    <form class="inline-form" method="post" action="/settings/email/test">{csrf_field()}<button class="btn sm" type="submit">{icon("mail")} Test-Mail senden</button></form></div>
  <form method="post" action="/settings/email" autocomplete="off">
    {csrf_field()}
    <div class="form-grid">
      <label class="check full"><input type="checkbox" name="email_enabled" value="1"{" checked" if st["email_enabled"] == "1" else ""}><span><b>E-Mail bei bestätigtem Ausfall, Warnung und Wiederherstellung</b> – mehrere Ereignisse werden gebündelt, bei Fehlern wird erneut versucht</span></label>
      <label class="field">SMTP-Server<input name="smtp_host" class="mono" value="{esc(st['smtp_host'])}" placeholder="smtp.example.de"></label>
      <label class="field">Port<input name="smtp_port" type="number" min="1" max="65535" value="{esc(st['smtp_port'])}"></label>
      <label class="field">Verschlüsselung<select name="smtp_security">{sec_opts}</select></label>
      <label class="field">Benutzername (optional)<input name="smtp_user" value="{esc(st['smtp_user'])}" autocomplete="off"></label>
      <label class="field">Passwort<input name="smtp_password" type="password" autocomplete="new-password" placeholder="{'••••••••' if notify.has_password() else ''}"{'' if notify.can_store_password() else ' disabled'}><span class="hint">{esc(pw_hint)}</span></label>
      <label class="field">Absender<input name="mail_from" value="{esc(st['mail_from'])}" placeholder="neacon@example.de"></label>
      <label class="field full">Empfänger<input name="mail_to" value="{esc(st['mail_to'])}" placeholder="admin@example.de, technik@example.de"><span class="hint">Mehrere Adressen mit Komma trennen (max. 10)</span></label>
      {'<label class="check full"><input type="checkbox" name="smtp_password_clear" value="1"><span>Gespeichertes Passwort löschen</span></label>' if notify.has_password() else ''}
    </div>
    <p class="mono" style="font-size:.75rem">{esc(ob_line)}{(' · letzter Fehler: ' + esc(ob['last_error'])) if ob['last_error'] else ''}</p>
    <p style="margin-top:14px"><button class="btn primary" type="submit">{icon("check")} E-Mail-Einstellungen speichern</button></p>
  </form>
</section>"""
    body = f"""
{page_head("System", "System & Info", "Version, Einstellungen, Speicherorte und Grundsätze von Neacon.", quit_btn)}
{flash(msg, err)}
{settings_card}
{email_card}
{system_cards()}
<div class="grid grid-2">
  <section class="card" style="margin:0">
    <div class="card-head"><div><span class="eyebrow">Programm</span><h2>Neacon {APP_VERSION}</h2></div>{open_btn}</div>
    <dl class="kv">
      <dt>Hersteller</dt><dd><a href="{BRAND_URL}" data-external>{BRAND}</a></dd>
      <dt>Monitoring</dt><dd>{"aktiv" if monitor.running else "gestoppt"} · max. 2 parallele Prüfungen</dd>
      <dt>Hosts</dt><dd>{s['total']} erfasst · {s['paused']} pausiert</dd>
      <dt>Prüfungen 24 h</dt><dd>{s['checks_24h']}</dd>
      <dt>Datenordner</dt><dd><code>{esc(data_dir())}</code></dd>
      <dt>Datenbank</dt><dd><code>{esc(storage.DB_PATH)}</code></dd>
      <dt>Python</dt><dd><code>{esc(sys.version.split()[0])}</code></dd>
    </dl>
  </section>
  <section class="card" style="margin:0">
    <div class="card-head"><div><span class="eyebrow gold">Verantwortung</span><h2>Was Neacon bewusst nicht ist</h2></div></div>
    <p>Neacon ist ein Admin- und Monitoring-Werkzeug, kein offensives Pentest-Tool.</p>
    <ul class="list-clean" style="margin-top:12px">
      <li>keine Exploits und keine Passwortversuche</li>
      <li>keine Stealth-Techniken oder aggressiven Portscans</li>
      <li>Scans auf max. {MAX_HOSTS_PER_SCAN} Adressen und {MAX_PORTS_PER_CHECK} Ports begrenzt</li>
      <li>läuft ausschließlich lokal auf 127.0.0.1 – kein Cloud-Konto</li>
      <li>Dienstprüfungen (HTTP, TLS, DNS) sind rein lesend – keine Anmeldeversuche</li>
      <li>speichert keine Zugangsdaten zu überwachten Systemen; ein optionales SMTP-Passwort nur Windows-verschlüsselt</li>
    </ul>
  </section>

  <section class="terminal" style="align-self:start">
    <div class="bar"><i></i><i></i><i></i><span>about.sh</span></div>
    <div class="body">
      <div class="ln"><span class="prompt">$</span><span class="msg">whoami</span></div>
      <div class="ln"><span class="msg">neacon — ein Werkzeug von {BRAND}</span></div>
      <div class="ln"><span class="prompt">$</span><span class="msg">cat motto.txt</span></div>
      <div class="ln"><span class="msg" style="color:var(--green)">bauen · testen · verstehen · verbessern</span></div>
      <div class="ln"><span class="prompt">$</span><span class="cursor-blink"></span></div>
    </div>
  </section>
</div>"""
    return render("System & Info", body, active="about", live=False)


@app.post("/settings", dependencies=CSRF)
async def save_settings(request: Request):
    form = await request.form()
    values = {k: str(form[k]) for k in ("failure_threshold", "recovery_threshold", "close_action") if k in form}
    values["notify_desktop"] = "1" if form.get("notify_desktop") else "0"
    try:
        storage.set_settings(values)
    except ValueError as exc:
        return redirect("/about", err=str(exc))
    return redirect("/about", msg="settings")


@app.post("/settings/email", dependencies=CSRF)
async def save_email_settings(request: Request):
    from . import notify

    form = await request.form()
    values = {k: str(form.get(k, "")) for k in ("smtp_host", "smtp_port", "smtp_security", "smtp_user", "mail_from", "mail_to")}
    values["email_enabled"] = "1" if form.get("email_enabled") else "0"
    try:
        if values["email_enabled"] == "1" and not (values["smtp_host"].strip() and values["mail_from"].strip() and values["mail_to"].strip()):
            raise ValueError("Für E-Mail-Benachrichtigungen bitte Server, Absender und Empfänger eintragen.")
        storage.set_settings(values)
        if form.get("smtp_password_clear"):
            notify.store_password("")
        elif form.get("smtp_password"):
            notify.store_password(str(form.get("smtp_password")))
    except (ValueError, notify.MailError) as exc:
        return redirect("/about", err=str(exc))
    return redirect("/about", msg="settings")


@app.post("/settings/email/test", dependencies=CSRF)
def send_test_mail():
    from . import notify

    try:
        notify.send_mail(
            "[Neacon] Test-Mail",
            "Hallo!\n\nDiese Test-Mail bestätigt, dass Neacon Benachrichtigungen versenden kann.\n\n—\n"
            f"{APP_NAME} {APP_VERSION} · ein Werkzeug von {BRAND} · {BRAND_URL}",
        )
    except notify.MailError as exc:
        return redirect("/about", err=f"Test-Mail fehlgeschlagen: {exc}")
    return redirect("/about", msg="mail_sent")


@app.post("/system/quit", dependencies=CSRF)
def system_quit(request: Request):
    if not runtime.desktop_active():
        raise HTTPException(status_code=400, detail="Nur im Desktop-Betrieb verfügbar.")
    import threading

    threading.Timer(0.3, runtime.request_quit).start()  # Antwort zuerst ausliefern
    body = f"""{page_head("System", "Neacon wird beendet …", "Das Monitoring wird gestoppt. Du kannst dieses Fenster schließen.")}"""
    return HTMLResponse(page("Beenden", body, csrf=CSRF_TOKEN))


@app.post("/system/show-window")
def system_show_window(request: Request):
    """Lokale IPC: eine zweite Neacon-Instanz holt das vorhandene Fenster nach vorn."""
    key = request.headers.get("x-instance-key", "")
    if not runtime.show_window or not secrets.compare_digest(key, runtime.instance_key):
        raise HTTPException(status_code=403, detail="Nicht erlaubt.")
    runtime.show_window()
    return {"ok": True}


@app.post("/system/quit-ipc")
def system_quit_ipc(request: Request):
    """Lokale IPC für Installer/Updater: Neacon sauber beenden."""
    key = request.headers.get("x-instance-key", "")
    if not runtime.request_quit or not secrets.compare_digest(key, runtime.instance_key):
        raise HTTPException(status_code=403, detail="Nicht erlaubt.")
    import threading

    threading.Timer(0.2, runtime.request_quit).start()
    return {"ok": True}


@app.post("/system/open-data-dir", dependencies=CSRF)
def open_data_dir():
    if sys.platform != "win32":
        raise HTTPException(status_code=400, detail="Nur unter Windows verfügbar.")
    os.startfile(str(data_dir()))  # type: ignore[attr-defined]
    return {"ok": True}


@app.post("/system/open-website", dependencies=CSRF)
def open_website():
    webbrowser.open(BRAND_URL)
    return {"ok": True}


# --------------------------------------------------------------------------- Exporte & API


def _download(content: str, filename: str, media: str) -> Response:
    return Response(content, media_type=media, headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@app.get("/exports/hosts.csv")
def export_hosts_csv():
    return _download(storage.hosts_csv(), f"neacon-hosts-{datetime.now():%Y%m%d}.csv", "text/csv; charset=utf-8")


@app.get("/exports/hosts.md")
def export_hosts_md():
    return _download(storage.hosts_markdown(), f"neacon-inventar-{datetime.now():%Y%m%d}.md", "text/markdown; charset=utf-8")


@app.get("/exports/{scan_id}.md")
def export_markdown(scan_id: int):
    if not storage.get_scan(scan_id):
        raise HTTPException(status_code=404, detail="Scan nicht gefunden")
    return _download(storage.markdown_export(scan_id), f"neacon-scan-{scan_id}.md", "text/markdown; charset=utf-8")


@app.get("/api/hosts")
def api_hosts():
    return hosts_payload()


@app.get("/api/summary")
def api_summary():
    return summary_payload()


@app.get("/api/hosts/{host_id}/series")
def api_series(host_id: int):
    if not storage.get_host(host_id):
        raise HTTPException(status_code=404, detail="Host nicht gefunden")
    return storage.latency_series(host_id)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "app": APP_NAME, "version": APP_VERSION}


# --------------------------------------------------------------------------- Fehlerseiten


@app.exception_handler(HTTPException)
async def http_error(request: Request, exc: HTTPException):
    if request.url.path.startswith("/api/") or wants_json(request):
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
    body = f"""
{page_head(f"Fehler {exc.status_code}", "Da ist etwas schiefgelaufen")}
<section class="card"><div class="notice err">{icon("alert")}<div>{esc(exc.detail)}</div></div>
<p style="margin-top:18px"><a class="btn primary" href="/">{icon("back")} Zum Dashboard</a></p></section>"""
    return HTMLResponse(page("Fehler", body, csrf=CSRF_TOKEN), status_code=exc.status_code)


# --------------------------------------------------------------------------- Module
from .web_services import router as services_router  # noqa: E402
from .web_system import router as system_router  # noqa: E402
from .web_server import router as server_router  # noqa: E402

app.include_router(services_router)
app.include_router(system_router)
app.include_router(server_router)
