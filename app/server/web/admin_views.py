"""Plattform-Verwaltung (nur Plattform-Admins): Organisationen, Benutzer, Einstellungen, Audit-Log."""
from __future__ import annotations

import re
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse

from ...config import APP_VERSION
from ...templates import esc, icon
from .. import accounts, audit, authz, db, mailer, repo
from ..config import get_settings
from ..security import encrypt
from .common import Ctx, csrf_field, flash, fmt_ago, fmt_dt, get_ctx, page, page_head, redirect
from .members_views import EMAIL_RE, audit_table, link_box, role_select

router = APIRouter()


async def admin_ctx(request: Request) -> Ctx:
    ctx = await get_ctx(request)
    try:
        authz.require_platform_admin(ctx.user)
    except authz.Forbidden:
        audit.write("access.denied", actor=ctx.user, ip=ctx.ip, outcome="denied", details={"pfad": request.url.path})
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    return ctx


# --------------------------------------------------------------------------- Übersicht & Organisationen

SC_PILL = {"ok": "online", "info": "unknown", "warn": "warning", "crit": "offline"}


def selfcheck_card() -> str:
    """0.9.5: Ergebnis der Selbstüberwachung (läuft alle 5 Minuten im Worker)."""
    from .. import selfcheck
    data = selfcheck.last()
    res = data.get("results") or []
    if not res:
        return ('<section class="card"><div class="card-head"><div><span class="eyebrow">Betrieb</span><h2>Selbstüberwachung</h2></div></div>'
                '<p class="muted">Noch kein Ergebnis – der Worker prüft etwa eine Minute nach dem Start und dann alle 5 Minuten.</p></section>')
    worst = selfcheck.overall(res)
    when = ""
    try:
        from datetime import datetime
        when = f" · Stand {fmt_ago(datetime.fromisoformat(data['at']))}"
    except (KeyError, ValueError, TypeError):
        pass
    rows = "".join(f"<tr><td><span class='pill {SC_PILL[r['state']]}'>{esc(selfcheck.LABEL[r['state']])}</span></td>"
                   f"<td>{esc(r['label'])}</td><td>{esc(r['message'])}</td></tr>" for r in res)
    head = {"ok": "Alles in Ordnung", "info": "In Ordnung, mit Hinweisen", "warn": "Bitte prüfen", "crit": "Handlungsbedarf"}[worst]
    return f"""<section class="card"><div class="card-head"><div><span class="eyebrow">Betrieb{when}</span><h2>Selbstüberwachung: {head}</h2></div></div>
<p class="muted" style="font-size:.85rem;margin-top:0">Wechselt eine Prüfung auf Warnung oder kritisch, bekommen alle Plattform-Admins eine E-Mail (SMTP unter Einstellungen).</p>
<div class="table-wrap"><table><thead><tr><th>Zustand</th><th>Prüfung</th><th>Ergebnis</th></tr></thead><tbody>{rows}</tbody></table></div></section>"""


@router.get("/admin", response_class=HTMLResponse)
async def admin_home(request: Request):
    ctx = await admin_ctx(request)
    ov = repo.platform_overview()
    orgs = repo.list_organizations()
    workers = "".join(
        f"<tr><td class='mono'>{esc(w['name'])}</td><td>{'<span class=\"pill online\">Aktiv</span>' if w['alive'] else '<span class=\"pill offline\">Keine Meldung</span>'}</td>"
        f"<td>{fmt_ago(w['last_seen'])}</td><td class='num'>{w['checks_run']}</td><td class='mono'>{esc(w['version'])}</td></tr>"
        for w in ov["workers"]) or "<tr><td colspan='5'><div class='empty'>Kein Worker hat sich gemeldet. Läuft der Container <code>worker</code>?</div></td></tr>"
    my_orgs = {o["id"] for o in ctx.orgs}
    rows = "".join(
        f"""<tr><td><span class="host-name">{esc(o['name'])}</span><span class="sub">{esc(o['notes'][:80])}</span></td>
<td>{'<span class="pill online">Aktiv</span>' if o['status'] == 'active' else '<span class="pill paused">Deaktiviert</span>'}</td>
<td class="num">{o['members']}</td><td class="num">{o['assets']}</td><td class="num">{o['monitors']}</td>
<td class="num" style="white-space:nowrap">{f'<a class="btn sm" href="/o/{o["id"]}/">Öffnen</a>' if o['id'] in my_orgs else ''}
<a class="btn sm ghost" href="/admin/orgs/{o['id']}">Verwalten</a></td></tr>""" for o in orgs
    ) or "<tr><td colspan='6'><div class='empty'><div class='big'>$ neacon orgs</div>Noch keine Organisation – lege die erste an.</div></td></tr>"
    kpis = "".join(f'<div class="card kpi"><div class="num">{n}</div><div class="value">{v}</div><div class="label">{l}</div></div>'
                   for n, v, l in (("01", ov["orgs"], "Organisationen"), ("02", ov["users"], "Benutzer"), ("03", ov["assets"], "Hosts"),
                                   ("04", ov["monitors"], "Dienste"), ("05", ov["checks_24h"], "Prüfungen 24 h")))
    body = f"""{page_head("Plattform", "Verwaltung", f"Neacon Server {APP_VERSION} · {esc(get_settings().public_url)}")}
{flash(request)}
<div class="kpis">{kpis}</div>
{selfcheck_card()}
<section class="card">
  <div class="card-head"><div><span class="eyebrow">Mandanten</span><h2>Organisationen</h2></div></div>
  <div class="table-wrap"><table><thead><tr><th>Name</th><th>Status</th><th class="num">Mitglieder</th><th class="num">Hosts</th><th class="num">Dienste</th><th class="num">Aktion</th></tr></thead><tbody>{rows}</tbody></table></div>
  <form method="post" action="/admin/orgs" style="margin-top:20px">{csrf_field(ctx)}
    <div class="form-grid">
      <label class="field">Name der Organisation<input name="name" required maxlength="80" placeholder="z. B. Kanzlei Müller oder Nolden.Tech intern"></label>
      <label class="field">Notiz<input name="notes" maxlength="200"></label>
      <label class="check full"><input type="checkbox" name="join" value="1" checked><span>Mich selbst als <b>Org-Admin</b> eintragen</span></label>
    </div>
    <p style="margin-top:14px"><button class="btn primary" type="submit">{icon('plus')} Organisation anlegen</button></p>
  </form>
</section>
<section class="card"><div class="card-head"><div><span class="eyebrow">Betrieb</span><h2>Monitoring-Worker</h2></div></div>
<div class="table-wrap"><table><thead><tr><th>Name</th><th>Status</th><th>Letzte Meldung</th><th class="num">Prüfungen</th><th>Version</th></tr></thead><tbody>{workers}</tbody></table></div></section>"""
    return page(ctx, "Verwaltung", body, active="admin")


@router.post("/admin/orgs")
async def create_org(request: Request):
    ctx = await admin_ctx(request)
    form = await request.form()
    name = str(form.get("name", "")).strip()[:80]
    if len(name) < 2:
        return redirect("/admin", err="Bitte einen Namen mit mindestens 2 Zeichen angeben.")
    try:
        with db.tx() as con:
            oid = repo.create_organization(name, str(form.get("notes", "")).strip()[:200], con=con)
            if form.get("join"):
                repo.set_membership(ctx.user["id"], oid, "org_admin", con=con)
            audit.write("org.created", actor=ctx.user, org_id=oid, ip=ctx.ip, details={"name": name, "selbst_beigetreten": bool(form.get("join"))}, con=con)
    except repo.Conflict as exc:
        return redirect("/admin", err=str(exc))
    return redirect(f"/o/{oid}/" if form.get("join") else "/admin", msg="created")


@router.get("/admin/orgs/{org_id}", response_class=HTMLResponse)
async def org_admin_page(org_id: int, request: Request):
    return await _org_admin_page(org_id, request, "")


async def _org_admin_page(org_id: int, request: Request, extra: str):
    """``extra`` ist vom Server erzeugtes HTML (z. B. Einladungslink) – niemals aus der Anfrage übernehmen."""
    ctx = await admin_ctx(request)
    o = repo.get_organization(org_id)
    if not o:
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    members = repo.org_members(org_id)
    rows = "".join(
        f"<tr><td><a href='/admin/users/{m['id']}'>{esc(m['email'])}</a></td><td>{esc(authz.ROLE_LABELS.get(m['role'], m['role']))}</td>"
        f"<td>{'Aktiv' if m['activated'] else 'Einladung offen'}</td><td>{fmt_ago(m['last_login_at']) if m['last_login_at'] else 'noch nie'}</td></tr>"
        for m in members) or "<tr><td colspan='4'><div class='empty'>Keine Mitglieder.</div></td></tr>"
    is_member = any(m["id"] == ctx.user["id"] for m in members)
    body = f"""{page_head("Organisation", esc(o['name']), f"angelegt {fmt_dt(o['created_at'])}",
                     f'<a class="btn ghost" href="/admin">{icon("back")} Zurück</a>' + (f'<a class="btn" href="/o/{org_id}/">Öffnen</a>' if is_member else ''))}
{flash(request)}{extra}
<div class="grid grid-2">
<section class="card" style="margin:0"><div class="card-head"><div><span class="eyebrow">Stammdaten</span><h2>Einstellungen</h2></div></div>
  <form method="post" action="/admin/orgs/{org_id}">{csrf_field(ctx)}
    <div class="form-grid">
      <label class="field full">Name<input name="name" value="{esc(o['name'])}" required maxlength="80"></label>
      <label class="field full">Notiz<input name="notes" value="{esc(o['notes'])}" maxlength="200"></label>
      <label class="field full">Status<select name="status"><option value="active"{' selected' if o['status'] == 'active' else ''}>Aktiv</option>
      <option value="disabled"{' selected' if o['status'] != 'active' else ''}>Deaktiviert (kein Zugriff für Mitglieder)</option></select></label>
    </div><p style="margin-top:12px"><button class="btn sm primary" type="submit">{icon('check')} Speichern</button></p></form></section>
<section class="card" style="margin:0"><div class="card-head"><div><span class="eyebrow">Zugriff</span><h2>Mitglied hinzufügen</h2></div></div>
  <form method="post" action="/admin/orgs/{org_id}/members">{csrf_field(ctx)}
    <div class="form-grid"><label class="field">E-Mail<input name="email" type="email" required></label>
    <label class="field">Name (neu)<input name="display_name" maxlength="80"></label>
    <label class="field full">Rolle{role_select('role', 'org_admin')}</label></div>
    <p style="margin-top:12px"><button class="btn sm" type="submit">{icon('plus')} Hinzufügen / einladen</button></p></form>
  <p class="muted" style="font-size:.8rem;margin-top:10px">Plattform-Admins sehen Kundendaten nur als Mitglied – ein Selbst-Eintrag wird im Audit-Log protokolliert.</p></section>
</div>
<section class="card" style="margin-top:20px"><div class="card-head"><div><span class="eyebrow">Mitglieder</span><h2>{len(members)} Benutzer</h2></div></div>
<div class="table-wrap"><table><thead><tr><th>E-Mail</th><th>Rolle</th><th>Status</th><th>Letzte Anmeldung</th></tr></thead><tbody>{rows}</tbody></table></div></section>"""
    return page(ctx, o["name"], body, active="admin")


@router.post("/admin/orgs/{org_id}")
async def update_org(org_id: int, request: Request):
    ctx = await admin_ctx(request)
    if not repo.get_organization(org_id):
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    form = await request.form()
    name = str(form.get("name", "")).strip()[:80]
    status = str(form.get("status", "active"))
    if len(name) < 2 or status not in ("active", "disabled"):
        return redirect(f"/admin/orgs/{org_id}", err="Ungültige Eingabe.")
    try:
        repo.update_organization(org_id, name=name, status=status, notes=str(form.get("notes", "")).strip()[:200])
    except repo.Conflict as exc:
        return redirect(f"/admin/orgs/{org_id}", err=str(exc))
    audit.write("org.updated", actor=ctx.user, org_id=org_id, ip=ctx.ip, details={"name": name, "status": status})
    return redirect(f"/admin/orgs/{org_id}", msg="saved")


@router.post("/admin/orgs/{org_id}/members", response_class=HTMLResponse)
async def admin_add_member(org_id: int, request: Request):
    ctx = await admin_ctx(request)
    o = repo.get_organization(org_id)
    if not o:
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    form = await request.form()
    email, role = str(form.get("email", "")).strip()[:254], str(form.get("role", ""))
    if not EMAIL_RE.match(email) or role not in authz.ROLES:
        return redirect(f"/admin/orgs/{org_id}", err="Bitte gültige E-Mail und Rolle angeben.")
    user = repo.get_user_by_email(email)
    if user:
        repo.set_membership(user["id"], org_id, role)
        audit.write("member.added", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="user", object_id=user["id"],
                    details={"email": email, "rolle": role, "durch": "Plattform-Admin"})
        return redirect(f"/admin/orgs/{org_id}", msg="member_added")
    uid, link = accounts.invite_user(email, str(form.get("display_name", "")).strip()[:80], actor=ctx.user, ip=ctx.ip,
                                     org_id=org_id, role=role)
    mailed = accounts.try_mail_link(email, link, "invite", o["name"])
    return await _org_admin_page(org_id, request, link_box(link, email, mailed))


# --------------------------------------------------------------------------- Benutzer

@router.get("/admin/users", response_class=HTMLResponse)
async def users_page(request: Request):
    return await _users_page(request, "")


async def _users_page(request: Request, extra: str):
    ctx = await admin_ctx(request)
    users = repo.list_users()
    rows = "".join(
        f"""<tr class="clickable" data-href="/admin/users/{u['id']}"><td><span class="host-name">{esc(u['display_name'] or u['email'])}</span><span class="sub">{esc(u['email'])}</span></td>
<td>{'<span class="pill paused">Deaktiviert</span>' if u['status'] != 'active' else '<span class="pill unknown">Einladung offen</span>' if not u['password_hash'] else '<span class="pill online">Aktiv</span>'}</td>
<td>{'<span class="tag"><b>Plattform-Admin</b></span>' if u['is_platform_admin'] else ''}{'<span class="tag"><b>2FA</b></span>' if u['mfa_enabled'] else ''}</td>
<td><span class="muted" style="font-size:.82rem">{esc(', '.join(f"{x['org']} ({authz.ROLE_LABELS.get(x['role'], x['role'])})" for x in u['orgs'])) or '–'}</span></td>
<td>{fmt_ago(u['last_login_at']) if u['last_login_at'] else 'noch nie'}</td></tr>""" for u in users)
    body = f"""{page_head("Plattform", "Benutzer", "Alle Konten dieser Neacon-Instanz.")}
{flash(request)}{extra}
<section class="card"><div class="table-wrap"><table><thead><tr><th>Benutzer</th><th>Status</th><th>Merkmale</th><th>Organisationen</th><th>Letzte Anmeldung</th></tr></thead><tbody>{rows}</tbody></table></div></section>
<section class="card"><div class="card-head"><div><span class="eyebrow">Neu</span><h2>Benutzer einladen</h2></div></div>
<form method="post" action="/admin/users">{csrf_field(ctx)}
  <div class="form-grid"><label class="field">E-Mail<input name="email" type="email" required></label>
  <label class="field">Name<input name="display_name" maxlength="80"></label>
  <label class="check full"><input type="checkbox" name="platform_admin" value="1"><span><b>Plattform-Admin</b> – darf Organisationen, Benutzer und Einstellungen verwalten</span></label></div>
  <p style="margin-top:12px"><button class="btn primary" type="submit">{icon('plus')} Einladen</button></p></form></section>"""
    return page(ctx, "Benutzer", body, active="admin-users")


@router.post("/admin/users", response_class=HTMLResponse)
async def create_user(request: Request):
    ctx = await admin_ctx(request)
    form = await request.form()
    email = str(form.get("email", "")).strip()[:254]
    if not EMAIL_RE.match(email):
        return redirect("/admin/users", err="Bitte eine gültige E-Mail-Adresse angeben.")
    try:
        uid, link = accounts.invite_user(email, str(form.get("display_name", "")).strip()[:80], actor=ctx.user, ip=ctx.ip,
                                         platform_admin=bool(form.get("platform_admin")))
    except repo.Conflict as exc:
        return redirect("/admin/users", err=str(exc))
    mailed = accounts.try_mail_link(email, link, "invite")
    return await _users_page(request, link_box(link, email, mailed))


def _user_or_404(user_id: int) -> dict:
    u = repo.get_user(user_id)
    if not u:
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    return u


@router.get("/admin/users/{user_id}", response_class=HTMLResponse)
async def user_page(user_id: int, request: Request):
    return await _user_page(user_id, request, "")


async def _user_page(user_id: int, request: Request, extra: str):
    ctx = await admin_ctx(request)
    u = _user_or_404(user_id)
    mems = db.all_("""SELECT o.id, o.name, m.role FROM memberships m JOIN organizations o ON o.id = m.organization_id
                      WHERE m.user_id = %s ORDER BY lower(o.name)""", (user_id,))
    rows = "".join(
        f"""<tr><td>{esc(m['name'])}</td><td><form class="inline-form row-form" method="post" action="/admin/users/{user_id}/membership">{csrf_field(ctx)}
<input type="hidden" name="org_id" value="{m['id']}">{role_select('role', m['role'], True)}<button class="btn sm" type="submit">Ändern</button></form></td>
<td class="num"><form class="inline-form" method="post" action="/admin/users/{user_id}/membership/remove">{csrf_field(ctx)}<input type="hidden" name="org_id" value="{m['id']}">
<button class="btn sm danger" type="submit">Entfernen</button></form></td></tr>""" for m in mems) or "<tr><td colspan='3'><div class='empty'>Keine Mitgliedschaften.</div></td></tr>"
    org_opts = "".join(f'<option value="{o["id"]}">{esc(o["name"])}</option>' for o in repo.list_organizations())
    self_ = user_id == ctx.user["id"]
    body = f"""{page_head("Benutzer", esc(u['display_name'] or u['email']), esc(u['email']), f'<a class="btn ghost" href="/admin/users">{icon("back")} Zurück</a>')}
{flash(request)}{extra}
<div class="grid grid-2">
<section class="card" style="margin:0"><div class="card-head"><div><span class="eyebrow">Konto</span><h2>Status &amp; Sicherheit</h2></div></div>
<dl class="kv"><dt>Status</dt><dd>{'Aktiv' if u['status'] == 'active' else 'Deaktiviert'}</dd>
<dt>Passwort</dt><dd>{('gesetzt ' + fmt_ago(u['password_changed_at'])) if u['password_hash'] else 'noch nicht gesetzt (Einladung offen)'}</dd>
<dt>Zwei-Faktor</dt><dd>{'aktiv' if u['mfa_enabled'] else 'nicht eingerichtet'}</dd>
<dt>Letzte Anmeldung</dt><dd>{fmt_dt(u['last_login_at'])}</dd>
<dt>Gesperrt bis</dt><dd>{fmt_dt(u['locked_until'])}</dd>
<dt>Plattform-Admin</dt><dd>{'ja' if u['is_platform_admin'] else 'nein'}</dd></dl>
<div class="actions" style="margin-top:16px">
<form class="inline-form" method="post" action="/admin/users/{user_id}/link">{csrf_field(ctx)}<button class="btn sm" type="submit">{icon('key')} {'Einladungslink' if not u['password_hash'] else 'Passwort-Reset-Link'}</button></form>
{f'<form class="inline-form" method="post" action="/admin/users/{user_id}/mfa-reset" data-confirm="Zwei-Faktor für {esc(u["email"])} zurücksetzen? Der Benutzer muss es bei der nächsten Anmeldung neu einrichten.">{csrf_field(ctx)}<button class="btn sm" type="submit">2FA zurücksetzen</button></form>' if u['mfa_enabled'] else ''}
{'' if self_ else f'<form class="inline-form" method="post" action="/admin/users/{user_id}/status">{csrf_field(ctx)}<button class="btn sm {"danger" if u["status"] == "active" else ""}" type="submit">{"Deaktivieren" if u["status"] == "active" else "Aktivieren"}</button></form>'}
{'' if self_ else f'<form class="inline-form" method="post" action="/admin/users/{user_id}/platform" data-confirm="Plattform-Admin-Recht {"entziehen" if u["is_platform_admin"] else "vergeben"}?">{csrf_field(ctx)}<button class="btn sm" type="submit">{"Admin-Recht entziehen" if u["is_platform_admin"] else "Zum Plattform-Admin machen"}</button></form>'}
</div></section>
<section class="card" style="margin:0"><div class="card-head"><div><span class="eyebrow">Zugriff</span><h2>Organisationen</h2></div></div>
<div class="table-wrap"><table><tbody>{rows}</tbody></table></div>
<form method="post" action="/admin/users/{user_id}/membership" style="margin-top:14px">{csrf_field(ctx)}
<div class="form-grid"><label class="field">Organisation<select name="org_id">{org_opts}</select></label><label class="field">Rolle{role_select('role', 'technician')}</label></div>
<p style="margin-top:10px"><button class="btn sm" type="submit">{icon('plus')} Zuordnen</button></p></form></section>
</div>"""
    return page(ctx, u["email"], body, active="admin-users")


@router.post("/admin/users/{user_id}/link", response_class=HTMLResponse)
async def user_link(user_id: int, request: Request):
    ctx = await admin_ctx(request)
    u = _user_or_404(user_id)
    purpose = "reset" if u["password_hash"] else "invite"
    link = accounts.create_link(user_id, purpose, ctx.user)
    audit.write("user.link_created", actor=ctx.user, ip=ctx.ip, object_type="user", object_id=user_id, details={"zweck": purpose})
    mailed = accounts.try_mail_link(u["email"], link, purpose)
    return await _user_page(user_id, request, link_box(link, u["email"], mailed))


@router.post("/admin/users/{user_id}/mfa-reset")
async def user_mfa_reset(user_id: int, request: Request):
    ctx = await admin_ctx(request)
    _user_or_404(user_id)
    accounts.reset_mfa(user_id, ctx.user, ctx.ip)
    return redirect(f"/admin/users/{user_id}", msg="saved")


@router.post("/admin/users/{user_id}/status")
async def user_status(user_id: int, request: Request):
    ctx = await admin_ctx(request)
    u = _user_or_404(user_id)
    if user_id == ctx.user["id"]:
        return redirect(f"/admin/users/{user_id}", err="Du kannst dich nicht selbst deaktivieren.")
    accounts.set_status(user_id, "disabled" if u["status"] == "active" else "active", ctx.user, ctx.ip)
    return redirect(f"/admin/users/{user_id}", msg="saved")


@router.post("/admin/users/{user_id}/platform")
async def user_platform(user_id: int, request: Request):
    ctx = await admin_ctx(request)
    u = _user_or_404(user_id)
    if user_id == ctx.user["id"]:
        return redirect(f"/admin/users/{user_id}", err="Das eigene Admin-Recht kann nicht selbst entzogen werden.")
    with db.tx() as con:
        con.execute("UPDATE users SET is_platform_admin = %s, updated_at = now() WHERE id = %s", (not u["is_platform_admin"], user_id))
        con.execute("DELETE FROM sessions WHERE user_id = %s", (user_id,))
        audit.write("user.updated", actor=ctx.user, ip=ctx.ip, object_type="user", object_id=user_id,
                    details={"plattform_admin": not u["is_platform_admin"]}, con=con)
    return redirect(f"/admin/users/{user_id}", msg="saved")


@router.post("/admin/users/{user_id}/membership")
async def user_membership(user_id: int, request: Request):
    ctx = await admin_ctx(request)
    u = _user_or_404(user_id)
    form = await request.form()
    org_raw, role = str(form.get("org_id", "")), str(form.get("role", ""))
    if not org_raw.isdigit() or role not in authz.ROLES or not repo.get_organization(int(org_raw)):
        return redirect(f"/admin/users/{user_id}", err="Ungültige Organisation oder Rolle.")
    org_id = int(org_raw)
    current = db.one("SELECT role FROM memberships WHERE user_id=%s AND organization_id=%s", (user_id, org_id))
    if current and current["role"] == "org_admin" and role != "org_admin" and repo.org_admin_count(org_id) <= 1:
        return redirect(f"/admin/users/{user_id}", err="Die Organisation braucht mindestens einen Org-Admin.")
    repo.set_membership(user_id, org_id, role)
    audit.write("member.role_changed" if current else "member.added", actor=ctx.user, org_id=org_id, ip=ctx.ip,
                object_type="user", object_id=user_id, details={"email": u["email"], "rolle": role, "durch": "Plattform-Admin"})
    return redirect(f"/admin/users/{user_id}", msg="saved")


@router.post("/admin/users/{user_id}/membership/remove")
async def user_membership_remove(user_id: int, request: Request):
    ctx = await admin_ctx(request)
    u = _user_or_404(user_id)
    org_raw = str((await request.form()).get("org_id", ""))
    if not org_raw.isdigit():
        return redirect(f"/admin/users/{user_id}", err="Ungültige Organisation.")
    org_id = int(org_raw)
    current = db.one("SELECT role FROM memberships WHERE user_id=%s AND organization_id=%s", (user_id, org_id))
    if current and current["role"] == "org_admin" and repo.org_admin_count(org_id) <= 1:
        return redirect(f"/admin/users/{user_id}", err="Die Organisation braucht mindestens einen Org-Admin.")
    if repo.remove_membership(user_id, org_id):
        audit.write("member.removed", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="user", object_id=user_id,
                    details={"email": u["email"], "durch": "Plattform-Admin"})
    return redirect(f"/admin/users/{user_id}", msg="saved")


# --------------------------------------------------------------------------- Einstellungen & Audit

@router.get("/admin/settings", response_class=HTMLResponse)
async def settings_page(request: Request):
    ctx = await admin_ctx(request)
    st = repo.get_settings()
    from . import threats_views
    ob = mailer.outbox_status()
    sec = "".join(f'<option value="{k}"{" selected" if st["smtp_security"] == k else ""}>{l}</option>'
                  for k, l in (("starttls", "STARTTLS (meist 587)"), ("ssl", "SSL/TLS (meist 465)"), ("none", "Keine (nur LAN)")))
    body = f"""{page_head("Plattform", "Einstellungen", "Gelten für alle Organisationen dieser Instanz.")}
{flash(request)}
<div class="grid grid-2">
<section class="card" style="margin:0"><div class="card-head"><div><span class="eyebrow">Monitoring</span><h2>Entprellung</h2></div></div>
<form method="post" action="/admin/settings/monitoring">{csrf_field(ctx)}
<div class="form-grid"><label class="field">Fehlschläge bis „Offline“<input name="failure_threshold" type="number" min="1" max="10" value="{esc(st['failure_threshold'])}"></label>
<label class="field">Erfolge bis „Online“<input name="recovery_threshold" type="number" min="1" max="10" value="{esc(st['recovery_threshold'])}"></label></div>
<p style="margin-top:12px"><button class="btn sm primary" type="submit">{icon('check')} Speichern</button></p></form>
<p class="muted" style="font-size:.82rem;margin-top:14px">Aufbewahrung der Prüfverläufe: {get_settings().retention_days} Tage (<code>NEACON_RETENTION_DAYS</code>).</p></section>
<section class="card" style="margin:0"><div class="card-head"><div><span class="eyebrow">Benachrichtigungen</span><h2>SMTP-Server</h2></div>
<form class="inline-form" method="post" action="/admin/settings/testmail">{csrf_field(ctx)}<button class="btn sm" type="submit">{icon('mail')} Test-Mail an mich</button></form></div>
<form method="post" action="/admin/settings/smtp" autocomplete="off">{csrf_field(ctx)}
<div class="form-grid">
<label class="field">Server<input name="smtp_host" class="mono" value="{esc(st['smtp_host'])}" placeholder="smtp.example.de"></label>
<label class="field">Port<input name="smtp_port" type="number" min="1" max="65535" value="{esc(st['smtp_port'])}"></label>
<label class="field">Verschlüsselung<select name="smtp_security">{sec}</select></label>
<label class="field">Benutzer<input name="smtp_user" value="{esc(st['smtp_user'])}" autocomplete="off"></label>
<label class="field">Passwort<input name="smtp_password" type="password" autocomplete="new-password" placeholder="{'••••••••  (gespeichert)' if st['smtp_password_enc'] else ''}"><span class="hint">Verschlüsselt gespeichert. Leer lassen = unverändert.</span></label>
<label class="field">Absender<input name="mail_from" value="{esc(st['mail_from'])}" placeholder="neacon@example.de"></label>
</div>
<p class="mono" style="font-size:.75rem;margin-top:10px">Versendet: {ob['sent']} · ausstehend: {ob['pending']} · fehlgeschlagen: {ob['failed']}{(' · letzter Fehler: ' + esc(ob['last_error'])) if ob['last_error'] else ''}</p>
<p style="margin-top:12px"><button class="btn sm primary" type="submit">{icon('check')} Speichern</button></p></form>
<p class="muted" style="font-size:.82rem;margin-top:10px">Empfänger legt jede Organisation unter <i>Benachrichtigungen</i> fest.</p></section>
</div>
{await _remote_status_card()}
{threats_views.platform_card(ctx)}
<section class="card" style="margin-top:20px"><div class="card-head"><div><span class="eyebrow">Sicherheit</span><h2>Ziele für Webhooks &amp; Push</h2></div></div>
<form method="post" action="/admin/settings/targets">{csrf_field(ctx)}
<div class="check-row"><label><input type="checkbox" name="allow_private_targets" value="1"{' checked' if st['allow_private_targets'] == '1' else ''}>
Benachrichtigungen an Ziele im <b>internen Netz</b> erlauben (z. B. Home Assistant, eigener ntfy-Server, http://)</label></div>
<p class="muted" style="font-size:.82rem;margin-top:10px">Standard: aus. Webhook-Adressen tragen Org-Admins ein – ohne diese Sperre könnten sie den Worker
Anfragen an interne Systeme schicken lassen. Für ein eigenes Homelab unbedenklich, bei Kunden-Organisationen nur mit Bedacht aktivieren.
Loopback und Link-Local (z. B. Cloud-Metadaten) bleiben immer gesperrt.</p>
<p style="margin-top:12px"><button class="btn sm primary" type="submit">{icon('check')} Speichern</button></p></form></section>"""
    return page(ctx, "Einstellungen", body, active="admin-settings")


async def _remote_status_card() -> str:
    import asyncio
    from .. import mesh
    st = await asyncio.to_thread(mesh.status)
    url = get_settings().public_url + "/mesh/"
    pill = f'<span class="pill {"online" if st["ok"] else ("paused" if st["message"] == "nicht eingerichtet" else "offline")}">{esc(st["message"])}</span>'
    return f"""<section class="card" style="margin-top:20px"><div class="card-head"><div><span class="eyebrow">Fernwartung</span><h2>MeshCentral</h2></div></div>
<p style="margin:0 0 8px">{pill}</p>
<p class="muted" style="font-size:.85rem;margin:0">Läuft als Container „meshcentral“ unter <code>{esc(url)}</code>. Neacon legt pro Organisation eine
Gerätegruppe an und startet Sitzungen über zeitlich begrenzte Links – Techniker brauchen kein eigenes MeshCentral-Konto.
Hinter Nginx Proxy Manager muss beim Proxy-Host <b>„Websockets Support“</b> eingeschaltet sein.</p></section>"""


@router.post("/admin/settings/targets")
async def save_targets(request: Request):
    ctx = await admin_ctx(request)
    allow = (await request.form()).get("allow_private_targets") == "1"
    repo.set_settings({"allow_private_targets": "1" if allow else "0"})
    audit.write("settings.updated", actor=ctx.user, ip=ctx.ip, details={"interne_ziele": allow})
    return redirect("/admin/settings", msg="saved")


@router.post("/admin/settings/threats")
async def save_threats(request: Request):
    ctx = await admin_ctx(request)
    on = (await request.form()).get("threat_feeds") == "1"
    repo.set_settings({"threat_feeds": "1" if on else "0"})
    audit.write("settings.updated", actor=ctx.user, ip=ctx.ip, details={"sicherheitslage_abrufen": on})
    return redirect("/admin/settings", msg="saved")


@router.post("/admin/settings/monitoring")
async def save_monitoring(request: Request):
    ctx = await admin_ctx(request)
    form = await request.form()
    try:
        f, r = int(str(form.get("failure_threshold"))), int(str(form.get("recovery_threshold")))
        if not (1 <= f <= 10 and 1 <= r <= 10):
            raise ValueError
    except ValueError:
        return redirect("/admin/settings", err="Bitte Werte zwischen 1 und 10 angeben.")
    repo.set_settings({"failure_threshold": str(f), "recovery_threshold": str(r)})
    audit.write("settings.updated", actor=ctx.user, ip=ctx.ip, details={"fehlschlaege": f, "erfolge": r})
    return redirect("/admin/settings", msg="saved")


@router.post("/admin/settings/smtp")
async def save_smtp(request: Request):
    ctx = await admin_ctx(request)
    form = await request.form()
    host = str(form.get("smtp_host", "")).strip()
    sender = str(form.get("mail_from", "")).strip()
    security = str(form.get("smtp_security", "starttls"))
    try:
        port = int(str(form.get("smtp_port") or 587))
    except ValueError:
        port = 0
    if host and not re.fullmatch(r"[A-Za-z0-9.\-:\[\]]{1,253}", host):
        return redirect("/admin/settings", err="Ungültiger SMTP-Server.")
    if not 1 <= port <= 65535 or security not in ("starttls", "ssl", "none"):
        return redirect("/admin/settings", err="Ungültiger Port oder Verschlüsselung.")
    if sender and not EMAIL_RE.match(sender):
        return redirect("/admin/settings", err="Ungültige Absenderadresse.")
    values = {"smtp_host": host, "smtp_port": str(port), "smtp_security": security,
              "smtp_user": str(form.get("smtp_user", "")).strip()[:200], "mail_from": sender}
    pw = str(form.get("smtp_password", ""))
    if pw:
        values["smtp_password_enc"] = encrypt(pw)
    repo.set_settings(values)
    audit.write("settings.updated", actor=ctx.user, ip=ctx.ip, details={"smtp": host, "passwort_geaendert": bool(pw)})
    return redirect("/admin/settings", msg="saved")


@router.post("/admin/settings/testmail")
async def test_mail(request: Request):
    ctx = await admin_ctx(request)
    try:
        mailer.send("[Neacon] Test-Mail", f"Diese Test-Mail bestätigt, dass dein Neacon Server ({get_settings().public_url}) E-Mails versenden kann.\n\n— Neacon · Nolden.Tech",
                    [ctx.user["email"]])
    except mailer.MailError as exc:
        return redirect("/admin/settings", err=f"Test-Mail fehlgeschlagen: {exc}")
    return redirect("/admin/settings", msg="mail_sent")


@router.get("/admin/audit", response_class=HTMLResponse)
async def audit_page(request: Request):
    ctx = await admin_ctx(request)
    body = f"""{page_head("Plattform", "Audit-Log", "Anmeldungen, Rechteänderungen und Datenänderungen aller Organisationen (letzte 300).")}
<section class="card">{audit_table(repo.audit_entries(None, 300), show_org=True)}</section>"""
    return page(ctx, "Audit-Log", body, active="admin-audit")


# --------------------------------------------------------------------------- 0.9.2: Support-Postfach

OUTCOME_DE = {"new": "neues Ticket", "reopen_new": "neues Ticket (Bezug auf geschlossenes)", "reply": "Antwort",
              "duplicate": "doppelt", "rate_limited": "Limit pro Absender", "auto": "automatische Mail (Abwesenheit o. ä.)", "no_sender": "ohne Absender",
              "bounce": "Unzustellbar-Meldung", "list": "Newsletter/Liste", "spam": "Spam", "own": "eigene Adresse",
              "too_large": "zu groß", "error": "Fehler"}


@router.get("/admin/support", response_class=HTMLResponse)
async def support_page(request: Request):
    from .. import mailbox, tickets
    ctx = await admin_ctx(request)
    cfg = mailbox.config()
    st = mailbox.status()
    inbox = tickets.inbox_org_id()
    orgs = repo.list_organizations()
    sec = lambda cur, opts: "".join(f'<option value="{k}"{" selected" if cur == k else ""}>{l}</option>' for k, l in opts)  # noqa: E731
    org_opts = '<option value="">— bitte wählen —</option>' + "".join(
        f'<option value="{o["id"]}"{" selected" if o["id"] == inbox else ""}>{esc(o["name"])}</option>' for o in orgs)
    if not cfg["enabled"]:
        state = '<span class="pill paused">aus</span>'
    elif st:
        state = (f'<span class="pill {"online" if st.get("ok") else "offline"}">{"verbunden" if st.get("ok") else "Fehler"}</span> '
                 f'<span class="muted" style="font-size:.82rem">{esc(st.get("message", ""))}</span>')
    else:
        state = '<span class="pill unknown">wartet auf ersten Abruf</span>'
    log = ""
    for r in mailbox.recent_log():
        link = f"<a href='/o/{r['organization_id']}/tickets/{r['ticket_id']}'>{esc(r['number'])}</a>" if r["ticket_id"] else "–"
        log += (f"<tr><td>{fmt_dt(r['received_at'])}</td><td class='mono' style='font-size:.8rem'>{esc(r['sender'])}</td>"
                f"<td>{esc(OUTCOME_DE.get(r['outcome'], r['outcome']))}</td><td>{link}</td></tr>")
    out = ""
    for r in mailbox.outbox_log():
        pill = {"sent": "online", "pending": "warning", "failed": "offline"}[r["state"]]
        out += (f"<tr><td>{fmt_dt(r['created_at'])}</td><td class='mono' style='font-size:.8rem'>{esc(r['to_addr'])}</td>"
                f"<td>{esc(r['subject'][:80])}</td><td><span class='pill {pill}'>{esc(r['state'])}</span>"
                f"{(' <span class=muted style=font-size:.75rem>' + esc(r['last_error'][:120]) + '</span>') if r['last_error'] else ''}</td></tr>")
    body = f"""{page_head("Plattform", "Support-Postfach", "Mails an dieses Postfach werden zu Tickets; Antworten der Techniker gehen von hier aus raus.",
                          f'<form class="inline-form" method="post" action="/admin/support/test">{csrf_field(ctx)}<button class="btn ghost" type="submit">{icon("shield")} Verbindung testen</button></form>'
                          + (f'<form class="inline-form" method="post" action="/admin/support/fetch">{csrf_field(ctx)}<button class="btn" type="submit">{icon("refresh")} Jetzt abrufen</button></form>'
                             f'<form class="inline-form" method="post" action="/admin/support/fetch">{csrf_field(ctx)}<input type="hidden" name="hours" value="24">'
                             f'<button class="btn" type="submit" title="Mails der letzten 24 Stunden erneut prüfen – schon verarbeitete werden nicht doppelt angelegt">{icon("restore")} Letzte 24 h nachholen</button></form>'
                             if cfg["enabled"] else ""))}
{flash(request)}
<section class="card"><div class="card-head"><div><span class="eyebrow">Status</span><h2>{state}</h2></div></div>
<form method="post" action="/admin/support" autocomplete="off">{csrf_field(ctx)}
<div class="check-row"><label><input type="checkbox" name="enabled" value="1"{' checked' if cfg['enabled'] else ''}> <b>Postfach abrufen und Tickets per Mail aktivieren</b></label></div>
<div class="form-grid" style="margin-top:12px">
<label class="field">Adresse<input name="address" class="mono" value="{esc(cfg['address'])}" placeholder="support@nolden.tech"></label>
<label class="field">Absendername<input name="from_name" value="{esc(cfg['from_name'])}" placeholder="Nolden.Tech Support"></label>
<label class="field">Benutzername<input name="username" class="mono" value="{esc(cfg['username'])}" autocomplete="off" placeholder="meist die Adresse"></label>
<label class="field">Passwort<input name="password" type="password" autocomplete="new-password" placeholder="{'••••••••  (gespeichert)' if cfg['password_enc'] else ''}">
<span class="hint">Verschlüsselt gespeichert. Leer lassen = unverändert.</span></label>
<label class="field">IMAP-Server<input name="imap_host" class="mono" value="{esc(cfg['imap_host'])}" placeholder="mail.nolden.tech"></label>
<label class="field">IMAP-Port<input name="imap_port" type="number" min="1" max="65535" value="{cfg['imap_port']}"></label>
<label class="field">IMAP-Verschlüsselung<select name="imap_security">{sec(cfg['imap_security'], (("ssl", "SSL/TLS (meist 993)"), ("starttls", "STARTTLS (meist 143)")))}</select></label>
<label class="field">Ordner<input name="folder" class="mono" value="{esc(cfg['folder'])}"></label>
<label class="field">SMTP-Server<input name="smtp_host" class="mono" value="{esc(cfg['smtp_host'])}" placeholder="mail.nolden.tech"></label>
<label class="field">SMTP-Port<input name="smtp_port" type="number" min="1" max="65535" value="{cfg['smtp_port']}"></label>
<label class="field">SMTP-Verschlüsselung<select name="smtp_security">{sec(cfg['smtp_security'], (("starttls", "STARTTLS (meist 587)"), ("ssl", "SSL/TLS (meist 465)")))}</select></label>
<label class="field">Ticket-Eingang<select name="inbox_org">{org_opts}</select>
<span class="hint">Hier landen Mails von unbekannten Absendern (z. B. private Adressen) zum Zuordnen.</span></label>
</div>
<div class="check-row" style="margin-top:10px"><label><input type="checkbox" name="auto_reply" value="1"{' checked' if cfg['auto_reply'] else ''}>
Eingangsbestätigung mit Ticketnummer an den Absender senden <span class="muted">(höchstens {mailbox.MAX_AUTO_PER_DAY} pro Absender und Tag)</span></label></div>
<p class="muted" style="font-size:.82rem;margin-top:10px">Neacon übernimmt Mails ab dem Aktivieren{(" (" + fmt_dt(__import__("datetime").datetime.fromisoformat(cfg["activated_at"])) + ")") if cfg.get("activated_at") else ""} – ältere mit „Letzte 24 h nachholen“ – und verändert, verschiebt oder löscht im Postfach nichts.
Abwesenheitsnotizen, Unzustellbar-Meldungen, Newsletter und Spam werden ignoriert; pro Absender höchstens {mailbox.MAX_NEW_PER_DAY} neue Tickets am Tag.</p>
<p style="margin-top:12px"><button class="btn primary" type="submit">{icon('check')} Speichern</button></p></form></section>
<div class="grid grid-2">
<section class="card" style="margin:0"><div class="card-head"><div><span class="eyebrow">Eingang</span><h2>Zuletzt verarbeitet</h2></div></div>
<div class="table-wrap"><table><thead><tr><th>Zeit</th><th>Absender</th><th>Ergebnis</th><th>Ticket</th></tr></thead>
<tbody>{log or "<tr><td colspan=4><div class='empty'>Noch keine Mails.</div></td></tr>"}</tbody></table></div></section>
<section class="card" style="margin:0"><div class="card-head"><div><span class="eyebrow">Ausgang</span><h2>Versendete Mails</h2></div></div>
<div class="table-wrap"><table><thead><tr><th>Zeit</th><th>An</th><th>Betreff</th><th>Stand</th></tr></thead>
<tbody>{out or "<tr><td colspan=4><div class='empty'>Noch keine.</div></td></tr>"}</tbody></table></div></section>
</div>"""
    return page(ctx, "Support-Postfach", body, active="admin-support")


@router.post("/admin/support")
async def support_save(request: Request):
    from .. import mailbox
    ctx = await admin_ctx(request)
    form = await request.form()
    inbox = str(form.get("inbox_org", ""))
    if inbox and (not inbox.isdigit() or not repo.get_organization(int(inbox))):
        return redirect("/admin/support", err="Unbekannte Organisation.")
    try:
        cfg = mailbox.save_config(dict(form))
    except mailbox.MailError as exc:
        return redirect("/admin/support", err=str(exc))
    repo.set_settings({"ticket_inbox_org": inbox if inbox.isdigit() else ""})
    if cfg["enabled"] and not inbox:
        return redirect("/admin/support", err="Gespeichert – bitte noch einen Ticket-Eingang wählen, sonst bleiben Mails unbekannter Absender liegen.")
    audit.write("settings.updated", actor=ctx.user, ip=ctx.ip, details={"support_postfach": cfg["address"], "aktiv": cfg["enabled"],
                                                                        "passwort_geaendert": bool(form.get("password"))})
    return redirect("/admin/support", msg="saved")


@router.post("/admin/support/test")
async def support_test(request: Request):
    import asyncio
    from .. import mailbox
    ctx = await admin_ctx(request)
    cfg = mailbox.config()
    if not (cfg["imap_host"] and cfg["smtp_host"] and cfg["password_enc"]):
        return redirect("/admin/support", err="Bitte zuerst Server und Passwort speichern.")
    res = await asyncio.to_thread(mailbox.test_connection, cfg)
    audit.write("settings.mail_test", actor=ctx.user, ip=ctx.ip, details={k: ok for k, ok, _ in res})
    if all(ok for _, ok, _ in res):
        return redirect("/admin/support", msg="mailbox_ok")
    return redirect("/admin/support", err=" · ".join(f"{k}: {'ok' if ok else 'Fehler – ' + m}" for k, ok, m in res))


@router.post("/admin/support/fetch")
async def support_fetch(request: Request):
    """Sofort abrufen – optional vorher auf „letzte N Stunden“ zurücksetzen (z. B. Testmail vor dem Aktivieren)."""
    import asyncio
    from .. import mailbox
    ctx = await admin_ctx(request)
    if not mailbox.ready():
        return redirect("/admin/support", err="Das Postfach ist nicht aktiviert.")
    hours = str((await request.form()).get("hours", ""))
    try:
        rewound = await asyncio.to_thread(mailbox.catch_up, int(hours)) if hours in ("24",) else None
        r = await asyncio.to_thread(mailbox.fetch_inbox)
    except mailbox.MailError as exc:
        mailbox.set_status(False, str(exc))
        return redirect("/admin/support", err=f"Abruf fehlgeschlagen: {exc}")
    if r.get("waiting"):
        return redirect("/admin/support", err="Mail von unbekanntem Absender wartet – bitte einen Ticket-Eingang wählen und speichern.")
    text = f"{r['new']} neue Tickets, {r['reply']} Antworten, {r['skipped']} ignoriert"
    mailbox.set_status(True, f"Abruf ok – {text}")
    audit.write("settings.mail_fetch", actor=ctx.user, ip=ctx.ip, details={"nachholen_stunden": int(hours) if rewound is not None else 0, **{k: r[k] for k in ("new", "reply", "skipped")}})
    detail = (f"{rewound} Mails der letzten {hours} h geprüft: " if rewound is not None else "") + text + "."
    return redirect(f"/admin/support?detail={quote(detail)}", msg="mailbox_fetched")
