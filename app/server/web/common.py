"""Gemeinsame Bausteine der Server-Oberfläche: Sitzung, CSRF, Layout, Formatierung."""
from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from ...config import APP_VERSION, BRAND, BRAND_URL
from ...templates import esc, icon
from .. import authz, db
from ..config import get_settings
from ..security import token_hash


# --------------------------------------------------------------------------- Ausnahmen

class LoginRequired(Exception):
    pass


class MfaStep(Exception):
    """Sitzung existiert, zweiter Faktor fehlt noch (Code eingeben oder MFA einrichten)."""

    def __init__(self, target: str) -> None:
        self.target = target


# --------------------------------------------------------------------------- Sitzung

@dataclass
class Ctx:
    """Angemeldeter Benutzer + Sitzung für eine Anfrage."""
    user: dict
    session: dict
    request: Request
    token: dict | None = None   # gesetzt, wenn die Anfrage per API-Token kommt

    @property
    def csrf(self) -> str:
        return self.session["csrf_token"]

    @property
    def ip(self) -> str:
        return client_ip(self.request)

    @property
    def orgs(self) -> list[dict]:
        if not hasattr(self, "_orgs"):
            orgs = authz.memberships(self.user["id"])
            if self.token and self.token["organization_id"]:
                orgs = [o for o in orgs if o["id"] == self.token["organization_id"]]
            self._orgs = orgs
        return self._orgs


def cookie_name() -> str:
    return "__Host-neacon_session" if get_settings().cookie_secure else "neacon_session"


def client_ip(request: Request) -> str:
    return (request.client.host if request.client else "") or ""


def load_session(request: Request) -> tuple[dict, dict] | None:
    token = request.cookies.get(cookie_name())
    if not token or len(token) > 200:
        return None
    st = get_settings()
    row = db.one(
        """SELECT s.*, row_to_json(u.*) AS u FROM sessions s JOIN users u ON u.id = s.user_id
           WHERE s.token_hash = %s AND s.expires_at > now()
             AND s.last_seen_at > now() - make_interval(mins => %s) AND u.status = 'active'""",
        (token_hash(token), st.session_idle_minutes),
    )
    if not row:
        return None
    user = row.pop("u")
    if row["last_seen_at"] < datetime.now(timezone.utc) - timedelta(seconds=60):
        with db.tx() as con:
            con.execute("UPDATE sessions SET last_seen_at = now() WHERE id = %s", (row["id"],))
    return row, user


def create_session(user_id: int, mfa_passed: bool, request: Request) -> str:
    token = secrets.token_urlsafe(32)
    st = get_settings()
    with db.tx() as con:
        con.execute(
            """INSERT INTO sessions (token_hash, user_id, csrf_token, mfa_passed, ip, user_agent, expires_at)
               VALUES (%s, %s, %s, %s, %s, %s, now() + make_interval(days => %s))""",
            (token_hash(token), user_id, secrets.token_urlsafe(32), mfa_passed, client_ip(request),
             (request.headers.get("user-agent") or "")[:200], st.session_max_days),
        )
    return token


def set_session_cookie(response, token: str) -> None:
    st = get_settings()
    response.set_cookie(cookie_name(), token, httponly=True, secure=st.cookie_secure, samesite="lax", path="/",
                        max_age=st.session_max_days * 86400)


def clear_session_cookie(response) -> None:
    response.delete_cookie(cookie_name(), path="/", secure=get_settings().cookie_secure, httponly=True, samesite="lax")


def end_session(session_id: int) -> None:
    with db.tx() as con:
        con.execute("DELETE FROM sessions WHERE id = %s", (session_id,))


def end_other_sessions(user_id: int, keep_session_id: int | None = None) -> int:
    with db.tx() as con:
        return con.execute("DELETE FROM sessions WHERE user_id = %s AND id IS DISTINCT FROM %s::bigint",
                           (user_id, keep_session_id)).rowcount


async def get_ctx(request: Request, *, allow_mfa_pending: bool = False) -> Ctx:
    auth = request.headers.get("authorization", "")
    if auth[:7].lower() == "bearer ":
        from .. import tokens
        if not request.url.path.startswith("/api/v1/"):
            raise HTTPException(status_code=401, detail="API-Tokens gelten nur für /api/v1.")
        found = tokens.authenticate(auth[7:].strip(), client_ip(request))
        if not found:
            raise HTTPException(status_code=401, detail="API-Token ungültig, abgelaufen oder widerrufen.",
                                headers={"WWW-Authenticate": "Bearer"})
        token, user = found
        user = {**user, "is_platform_admin": False}   # Tokens erhalten nie Plattform-Rechte
        return Ctx(user=user, session={"id": None, "csrf_token": "", "mfa_passed": True}, request=request, token=token)
    loaded = load_session(request)
    if not loaded:
        raise LoginRequired()
    session, user = loaded
    ctx = Ctx(user=user, session=session, request=request)
    if not allow_mfa_pending:
        if not session["mfa_passed"]:
            raise MfaStep("/login/mfa" if user["mfa_enabled"] else "/account/mfa/setup")
        if not user["mfa_enabled"] and authz.mfa_required(user):
            raise MfaStep("/account/mfa/setup")
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        await verify_csrf(request, session)
    return ctx


async def verify_csrf(request: Request, session: dict) -> None:
    token = request.headers.get("x-csrf-token")
    if not token:
        ctype = request.headers.get("content-type", "")
        if "form" in ctype:
            form = await request.form()
            token = str(form.get("csrf", ""))
    if not token or not secrets.compare_digest(token, session["csrf_token"]):
        raise HTTPException(status_code=403, detail="Sicherheits-Token fehlt oder ist ungültig. Bitte Seite neu laden.")


# --------------------------------------------------------------------------- Formatierung

def fmt_dt(value: datetime | None) -> str:
    if not value:
        return "–"
    return value.astimezone().strftime("%d.%m.%Y %H:%M:%S")


def fmt_short(value: datetime | None) -> str:
    if not value:
        return "–"
    local = value.astimezone()
    if local.date() == datetime.now().astimezone().date():
        return local.strftime("%H:%M:%S")
    return local.strftime("%d.%m. %H:%M")


def fmt_ago(value: datetime | None) -> str:
    if not value:
        return "noch nie"
    diff = max(0.0, (datetime.now(timezone.utc) - value).total_seconds())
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


def redirect(url: str, *, msg: str = "", err: str = "") -> RedirectResponse:
    sep = "&" if "?" in url else "?"
    if err:
        url += f"{sep}err={quote(err)}"
    elif msg:
        url += f"{sep}msg={quote(msg)}"
    return RedirectResponse(url, status_code=303)


def csrf_field(ctx: Ctx) -> str:
    return f'<input type="hidden" name="csrf" value="{esc(ctx.csrf)}">'


MESSAGES = {
    "saved": "Gespeichert.",
    "catalog_adopted": "Aus dem Katalog übernommen.",
    "catalog_refreshed": "Skript auf den aktuellen Katalogstand gebracht.",
    "created": "Angelegt.",
    "deleted": "Gelöscht.",
    "paused": "Automatische Überwachung pausiert.",
    "resumed": "Automatische Überwachung fortgesetzt.",
    "queued": "Prüfung angefordert – das Ergebnis erscheint in wenigen Sekunden.",
    "pw_changed": "Passwort geändert. Andere Sitzungen wurden abgemeldet.",
    "pw_set": "Passwort gespeichert – du kannst dich jetzt anmelden.",
    "mfa_on": "Zwei-Faktor-Anmeldung ist aktiv.",
    "mfa_off": "Zwei-Faktor-Anmeldung wurde deaktiviert.",
    "sessions_ended": "Alle anderen Sitzungen wurden abgemeldet.",
    "mail_sent": "Test-Mail wurde versendet.",
    "channel_saved": "Benachrichtigungskanal gespeichert.",
    "channel_test": "Testnachricht wurde zugestellt.",
    "maint_saved": "Wartungsfenster gespeichert. In diesem Zeitraum werden keine Benachrichtigungen verschickt.",
    "maint_ended": "Wartungsfenster beendet.",
    "status_saved": "Statusseite gespeichert.",
    "status_rotated": "Neuer Link erzeugt – der alte Link funktioniert nicht mehr.",
    "token_revoked": "Token widerrufen.",
    "agent_saved": "Agent gespeichert.",
    "alert_acked": "Alarm bestätigt. Die Eskalation ist gestoppt; der Alarm schließt sich, sobald das Problem behoben ist.",
    "scan_imported": "Treffer als Hosts übernommen. Sie werden ab sofort vom Agenten vor Ort geprüft.",
    "template_saved": "Vorlage gespeichert. Agenten übernehmen Dienste und Schwellwerte mit dem nächsten Messwert.",
    "template_deleted": "Vorlage gelöscht.",
    "trigger_saved": "Schwellwert gespeichert. Er gilt ab dem nächsten Messwert (etwa 1 Minute).",
    "trigger_deleted": "Schwellwert gelöscht.",
    "services_saved": "Überwachte Dienste gespeichert. Der Agent übernimmt sie mit dem nächsten Heartbeat.",
    "agent_disabled": "Agent deaktiviert – er wird ab sofort abgewiesen.",
    "agent_enabled": "Agent wieder aktiviert.",
    "agent_deleted": "Agent entfernt. Seine Prüfziele werden wieder vom Server geprüft.",
    "code_revoked": "Registrierungscode zurückgezogen.",
    "imported": "Import abgeschlossen.",
    "member_added": "Mitglied hinzugefügt.",
    "ticket_created": "Ticket angelegt.",
    "ticket_reply": "Antwort gespeichert.",
    "ticket_note": "Interne Notiz gespeichert – nur für Techniker sichtbar.",
    "ticket_moved": "Ticket zugeordnet.",
    "mailbox_ok": "Verbindung zum Postfach erfolgreich (IMAP und SMTP).",
    "mailbox_fetched": "Postfach abgerufen:",
    "script_started": "Skript gestartet – der Agent führt es beim nächsten Kontakt aus (meist innerhalb von 30 Sekunden).",
    "refresh_requested": "Angefordert – der Agent liest Software und Updates mit dem nächsten Heartbeat neu ein (Ergebnis nach wenigen Minuten).",
    "threats_requested": "Abruf angefordert – neue Meldungen erscheinen in ein bis zwei Minuten.",
    "threats_recent": "Die Quellen wurden gerade erst abgerufen. Bitte ein paar Minuten warten.",
    "threats_dismissed": "Ausgeblendet. Neue Lücken in diesem Programm werden weiterhin gemeldet.",
    "update_requested": "Aktualisierung angefordert – der Agent holt das signierte Update mit dem nächsten Heartbeat.",
}


def flash(request: Request) -> str:
    err = request.query_params.get("err")
    msg = request.query_params.get("msg")
    if err:
        return f'<div class="notice err flash">{icon("alert")}<div>{esc(err[:400])}</div></div>'
    if msg in MESSAGES:
        detail = request.query_params.get("detail", "")[:300]
        return f'<div class="notice ok flash">{icon("check")}<div>{esc(MESSAGES[msg])} {esc(detail)}</div></div>'
    return ""


def page_head(eyebrow: str, title: str, subtitle: str = "", actions: str = "") -> str:
    sub = f"<p>{subtitle}</p>" if subtitle else ""
    return f"""<header class="page-head">
  <div><span class="eyebrow">{eyebrow}</span><h1>{title}</h1>{sub}</div>
  <div class="actions">{actions}</div>
</header>"""


# --------------------------------------------------------------------------- Layout

ROLE_LABEL = authz.ROLE_LABELS


def page(ctx: Ctx | None, title: str, body: str, *, active: str = "", org: authz.OrgAccess | None = None,
         live: bool = False, initial: dict | None = None, bare: bool = False, thresholds: tuple[int, int] = (3, 2)) -> HTMLResponse:
    st = get_settings()
    head = f"""<!doctype html>
<html lang="de">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="theme-color" content="#06100c">
  <meta name="csrf" content="{esc(ctx.csrf) if ctx else ''}">
  <meta name="referrer" content="no-referrer">
  <title>{esc(title)} · {esc(st.instance_name)}</title>
  <link rel="icon" href="/static/logo.png">
  <link rel="stylesheet" href="/static/neacon.css?v={APP_VERSION}">
</head>"""
    tail = f"""<dialog id="confirm-dialog">
  <form method="dialog">
    <div class="dlg-head"><h2>Bitte bestätigen</h2></div>
    <div class="dlg-body"><p class="confirm-text" style="color:var(--text)"></p></div>
    <div class="dlg-foot"><button class="btn ghost" value="cancel">Abbrechen</button><button class="btn danger confirm-ok" value="ok">Bestätigen</button></div>
  </form>
</dialog>
<script>window.__NEACON_TH__ = {{fail: {int(thresholds[0])}, rec: {int(thresholds[1])}}};</script>
{('<script>window.__NEACON__ = ' + json.dumps(initial, ensure_ascii=False, default=str).replace('</', '<\\/') + ';</script>') if initial else ''}
<script src="/static/neacon.js?v={APP_VERSION}"></script>
</body>
</html>"""
    if bare or ctx is None:
        html = f"""{head}
<body class="auth-body">
<canvas id="matrix" aria-hidden="true"></canvas><div class="scanlines" aria-hidden="true"></div>
<main class="auth-wrap">
  <div class="auth-brand"><img src="/static/logo.png" alt="Nolden.Tech Logo"><div><div class="wordmark">Nea<span>con</span> <small class="server-badge">Server</small></div><div class="by">by {BRAND}</div></div></div>
  {body}
  <div class="footer-line" style="text-align:center"><span>Neacon Server</span> v{APP_VERSION} · <a href="{BRAND_URL}" target="_blank" rel="noopener">{BRAND}</a></div>
</main>
{tail}"""
        return HTMLResponse(html)

    base = f"/o/{org.org_id}" if org else ""
    nav_items = []
    if org:
        nav_items += [
            ("dashboard", f"{base}/", "Dashboard"),
            ("alerts", f"{base}/alerts", "Alarme"),
            ("tickets", f"{base}/tickets", "Tickets"),
            ("hosts", f"{base}/hosts", "Hosts"),
            ("services", f"{base}/services", "Dienste"),
            ("events", f"{base}/events", "Ereignisse"),
        ]
        if org.can(authz.REMOTE):
            nav_items.append(("remote", f"{base}/remote", "Fernwartung"))
        nav_items.append(("maintenance", f"{base}/maintenance", "Wartung"))
        if org.can(authz.SIEM):
            nav_items.append(("siem", f"{base}/siem", "SIEM"))
        if org.can(authz.AGENTS):
            nav_items.append(("threats", f"{base}/threats", "Sicherheitslage"))
            nav_items.append(("agents", f"{base}/agents", "Agenten"))
            nav_items.append(("triggers", f"{base}/triggers", "Schwellwerte"))
            nav_items.append(("templates", f"{base}/templates", "Vorlagen"))
            nav_items.append(("scripts", f"{base}/scripts", "Skripte"))
        if org.can(authz.MEMBERS):
            nav_items.append(("notifications", f"{base}/notifications", "Benachrichtigungen"))
            nav_items.append(("statuspage", f"{base}/statuspage", "Statusseite"))
            nav_items.append(("members", f"{base}/members", "Organisation"))
    nav = "".join(
        f'<a href="{href}" class="{"active" if key == active else ""}">{icon(_icon_for(key))}<span>{label}</span>'
        + ('<span class="count" data-offline-count hidden>0</span>' if key == "hosts" else "")
        + ('<span class="count" data-service-alert hidden>0</span>' if key == "services" else "")
        + (_alert_badge(org.org_id) if key == "alerts" else "")
        + (_ticket_badge(org) if key == "tickets" else "")
        + (_threat_badge(org.org_id) if key == "threats" else "")
        + (_siem_badge(org.org_id) if key == "siem" else "")
        + "</a>"
        for key, href, label in nav_items
    )
    admin_nav = ""
    if ctx.user.get("is_platform_admin"):
        admin_nav = f"""<div class="nav-label">Plattform</div><nav class="nav">
<a href="/admin" class="{'active' if active == 'admin' else ''}">{icon('shield')}<span>Verwaltung</span></a>
<a href="/admin/users" class="{'active' if active == 'admin-users' else ''}">{icon('users')}<span>Benutzer</span></a>
<a href="/admin/audit" class="{'active' if active == 'admin-audit' else ''}">{icon('events')}<span>Audit-Log</span></a>
<a href="/admin/settings" class="{'active' if active == 'admin-settings' else ''}">{icon('about')}<span>Einstellungen</span></a>
<a href="/admin/support" class="{'active' if active == 'admin-support' else ''}">{icon('mail')}<span>Support-Postfach</span></a>
</nav>"""
    staff_orgs = [o for o in ctx.orgs if authz.TICKETS in authz.PERMISSIONS.get(o["role"], frozenset())]
    if len(staff_orgs) > 1:
        admin_nav = f"""<div class="nav-label">Support</div><nav class="nav">
<a href="/tickets" class="{'active' if active == 'all-tickets' else ''}">{icon('inbox')}<span>Alle Tickets</span></a></nav>""" + admin_nav
    orgs = ctx.orgs
    if len(orgs) > 1 or (org is None and orgs):
        opts = "".join(f'<option value="/o/{o["id"]}/"{" selected" if org and o["id"] == org.org_id else ""}>{esc(o["name"])}</option>' for o in orgs)
        if org is None:
            opts = '<option value="">Organisation wählen …</option>' + opts
        org_box = f'<label class="org-switch"><span>Organisation</span><select data-nav-select>{opts}</select></label>'
    elif org:
        org_box = f'<div class="org-switch"><span>Organisation</span><b>{esc(org.org_name)}</b></div>'
    else:
        org_box = ""
    role = f'{esc(ROLE_LABEL.get(org.role, org.role))}' if org else ("Plattform-Admin" if ctx.user.get("is_platform_admin") else "")
    html = f"""{head}
<body{' data-live="1"' if live else ''} data-base="{base}">
<canvas id="matrix" aria-hidden="true"></canvas><div class="scanlines" aria-hidden="true"></div>
<div class="shell">
  <aside class="sidebar">
    <a class="brand" href="/" style="text-decoration:none;color:inherit">
      <img src="/static/logo.png" alt="Nolden.Tech Logo">
      <div><div class="wordmark">Nea<span>con</span> <small class="server-badge">Server</small></div><div class="by">by {BRAND}</div></div>
    </a>
    {org_box}
    {'<div class="nav-label">Navigation</div><nav class="nav">' + nav + '</nav>' if nav else ''}
    {admin_nav}
    <div class="sidebar-foot">
      <a class="user-box" href="/account">{icon('user')}<span><b>{esc(ctx.user.get('display_name') or ctx.user['email'])}</b><small>{role}</small></span></a>
      <form method="post" action="/logout" class="inline-form">{csrf_field(ctx)}<button class="toggle-fx" type="submit">Abmelden</button></form>
      <div class="live" style="margin-top:8px"><span class="dot"></span><span id="live-state">Server verbunden</span></div>
      <div>Neacon Server v{APP_VERSION}</div>
      <button class="toggle-fx" id="fx-toggle" type="button">Animationen: An</button>
    </div>
  </aside>
  <main class="main">
{body}
    <div class="footer-line"><span>Neacon Server</span> · ein Werkzeug von <a href="{BRAND_URL}" target="_blank" rel="noopener">{BRAND}</a> · bauen · testen · verstehen · verbessern</div>
  </main>
</div>
{tail}"""
    return HTMLResponse(html)


def _alert_badge(org_id: int) -> str:
    from .. import db
    row = db.one("""SELECT count(*) AS n FROM alerts WHERE organization_id = %s AND closed_at IS NULL
                    AND NOT quiet AND acked_at IS NULL""", (org_id,))
    n = int(row["n"]) if row else 0
    return f'<span class="count" title="unbestätigte Alarme">{n}</span>' if n else ""


def _siem_badge(org_id: int) -> str:
    """1.1: offene SIEM-Probleme (Warnung/kritisch) an der Navigation."""
    from .. import db
    row = db.one("""SELECT count(*) AS n FROM alerts WHERE organization_id = %s AND closed_at IS NULL AND severity <> 'info'
                    AND alert_key LIKE 'agent:%%:siem:%%'""", (org_id,))
    return f'<span class="count" title="Offene SIEM-Probleme">{row["n"]}</span>' if row and row["n"] else ""


def _threat_badge(org_id: int) -> str:
    from .. import db, threats
    row = db.one(f"""SELECT count(DISTINCT m.software_key) AS n FROM threat_matches m JOIN threats t ON t.id = m.threat_id
                     WHERE m.organization_id = %s AND m.certainty = 'affected' AND t.exploited AND {threats._OPEN}""", (org_id,))
    n = int(row["n"]) if row else 0
    return f'<span class="count" title="Programme mit aktiv ausgenutzter Lücke">{n}</span>' if n else ""


def _ticket_badge(org: authz.OrgAccess) -> str:
    if not org.can(authz.TICKETS):
        return ""
    from .. import db
    row = db.one("""SELECT count(*) FILTER (WHERE status = 'neu' OR triage) AS n FROM tickets
                    WHERE organization_id = %s AND status IN ('neu','offen','in_bearbeitung','wartet_auf_kunde')""", (org.org_id,))
    n = int(row["n"]) if row else 0
    return f'<span class="count" title="neue Tickets">{n}</span>' if n else ""


def _icon_for(key: str) -> str:
    return {"members": "users", "maintenance": "tool", "notifications": "bell", "statuspage": "broadcast", "triggers": "gauge", "alerts": "alert", "templates": "folder", "tickets": "ticket", "remote": "monitor", "scripts": "edit", "threats": "shield", "siem": "radar"}.get(key, key)


def error_page(ctx: Ctx | None, status: int, title: str, text: str) -> HTMLResponse:
    body = f"""{page_head(f"Fehler {status}", esc(title))}
<section class="card"><div class="notice err">{icon("alert")}<div>{esc(text)}</div></div>
<p style="margin-top:18px"><a class="btn primary" href="/">{icon("back")} Zur Startseite</a></p></section>"""
    resp = page(ctx, title, body, bare=ctx is None)
    resp.status_code = status
    return resp
