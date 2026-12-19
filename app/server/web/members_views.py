"""Organisationsverwaltung für Org-Admins: Mitglieder, Benachrichtigungen, Import, Audit-Log."""
from __future__ import annotations

import re
import tempfile
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse

from ...templates import esc, icon
from .. import accounts, audit, authz, db, repo
from ..audit import ACTION_LABELS
from ..importer import ImportError_, import_desktop_backup
from .common import Ctx, csrf_field, flash, fmt_ago, fmt_dt, page, page_head, redirect
from .org_views import org_ctx

router = APIRouter()
EMAIL_RE = re.compile(r"^[^@\s<>,;]+@[^@\s<>,;]+\.[^@\s<>,;]+$")
MAX_UPLOAD = 200 * 1024 * 1024


def role_select(name: str = "role", selected: str = "technician", compact: bool = False) -> str:
    return f'<select name="{name}"{" class=compact" if compact else ""}>' + "".join(
        f'<option value="{r}"{" selected" if r == selected else ""}>{authz.ROLE_LABELS[r]}{"" if compact else " – " + authz.ROLE_HINTS[r]}</option>'
        for r in authz.ROLES) + "</select>"


def link_box(link: str, email: str, mailed: bool) -> str:
    return f"""<section class="card"><div class="notice ok">{icon('key')}<div><b>Einrichtungslink für {esc(email)}</b><br>
{'Der Link wurde zusätzlich per E-Mail verschickt. ' if mailed else 'Bitte gib den Link sicher weiter (z. B. persönlich oder per Messenger). '}Er ist 72 Stunden gültig und nur einmal nutzbar.</div></div>
<div class="toolbar" style="margin-top:14px"><input id="setup-link" class="mono" readonly value="{esc(link)}"><button class="btn sm" type="button" data-copy="setup-link">Kopieren</button></div></section>"""


def fmt_details(details: dict | None) -> str:
    def val(v):
        return "ja" if v is True else "nein" if v is False else str(v)
    return ", ".join(f"{k.replace('_', ' ')}: {val(v)}" for k, v in (details or {}).items())


def audit_table(rows: list[dict], show_org: bool = False) -> str:
    out = "".join(
        f"<tr><td>{fmt_dt(r['created_at'])}</td>" + (f"<td>{esc(r.get('org_name') or '–')}</td>" if show_org else "")
        + f"<td>{esc(r['actor_label'])}</td><td>{esc(ACTION_LABELS.get(r['action'], r['action']))}</td>"
        f"<td><span class='pill {'online' if r['outcome'] == 'ok' else 'offline'}'>{'ok' if r['outcome'] == 'ok' else 'abgelehnt'}</span></td>"
        f"<td class='mono' style='font-size:.78rem'>{esc(r['object_type'])} {esc(r['object_id'])}</td>"
        f"<td class='mono' style='font-size:.78rem'>{esc(r['ip'])}</td>"
        f"<td><span class='muted' style='font-size:.8rem'>{esc(fmt_details(r['details']))[:160]}</span></td></tr>"
        for r in rows)
    head = "<th>Zeit</th>" + ("<th>Organisation</th>" if show_org else "") + "<th>Wer</th><th>Aktion</th><th>Ergebnis</th><th>Objekt</th><th>IP</th><th>Details</th>"
    return f"<div class='table-wrap'><table><thead><tr>{head}</tr></thead><tbody>{out or '<tr><td colspan=8><div class=empty>Noch keine Einträge.</div></td></tr>'}</tbody></table></div>"


async def _members_page(ctx: Ctx, org: authz.OrgAccess, request: Request, extra: str = "") -> HTMLResponse:
    org_id = org.org_id
    o = repo.get_organization(org_id)
    members = repo.org_members(org_id)
    b = f"/o/{org_id}"
    rows = ""
    for m in members:
        self_row = m["id"] == ctx.user["id"]
        state = ("<span class='pill paused'>Deaktiviert</span>" if m["status"] != "active" else
                 "<span class='pill unknown'>Einladung offen</span>" if not m["activated"] else
                 "<span class='pill online'>Aktiv</span>")
        rows += f"""<tr><td><span class="host-name">{esc(m['display_name'] or m['email'])}</span>{f'<span class="sub">{esc(m["email"])}</span>' if m['display_name'] else ''}</td>
<td>{state}</td><td>{'<span class="tag"><b>2FA</b></span>' if m['mfa_enabled'] else '<span class="muted">–</span>'}</td>
<td><span class="muted">{fmt_ago(m['last_login_at']) if m['last_login_at'] else 'noch nie'}</span></td>
<td><form class="inline-form row-form" method="post" action="{b}/members/{m['id']}/role">{csrf_field(ctx)}{role_select('role', m['role'], True)}<button class="btn sm" type="submit">Ändern</button></form></td>
<td class="num" style="white-space:nowrap">
{'' if m['activated'] else f'<form class="inline-form" method="post" action="{b}/members/{m["id"]}/invite">{csrf_field(ctx)}<button class="btn sm" type="submit">{icon("key")} Link neu</button></form>'}
{'' if self_row else f'<form class="inline-form" method="post" action="{b}/members/{m["id"]}/remove" data-confirm="{esc(m["email"])} aus {esc(org.org_name)} entfernen?" data-confirm-ok="Entfernen">{csrf_field(ctx)}<button class="btn sm danger" type="submit">Entfernen</button></form>'}
</td></tr>"""
    body = f"""{page_head(f"{esc(org.org_name)} · Verwaltung", "Organisation", "Mitglieder, Rollen, Import und Audit-Log.")}
{flash(request)}
{extra}
<section class="card">
  <div class="card-head"><div><span class="eyebrow">Zugriff</span><h2>Mitglieder</h2></div></div>
  <div class="table-wrap"><table><thead><tr><th>Benutzer</th><th>Status</th><th>MFA</th><th>Letzte Anmeldung</th><th>Rolle</th><th class="num">Aktion</th></tr></thead><tbody>{rows}</tbody></table></div>
  <form method="post" action="{b}/members" style="margin-top:20px">
    {csrf_field(ctx)}
    <div class="form-grid">
      <label class="field">E-Mail<input name="email" type="email" required placeholder="kollegin@example.de"></label>
      <label class="field">Name (für neue Benutzer)<input name="display_name" maxlength="80"></label>
      <label class="field full">Rolle{role_select()}</label>
    </div>
    <p style="margin-top:14px"><button class="btn primary" type="submit">{icon('plus')} Mitglied hinzufügen / einladen</button>
    <span class="muted" style="font-size:.8rem">&nbsp; Neue Benutzer erhalten einen Einrichtungslink. Admins und Techniker müssen Zwei-Faktor einrichten.</span></p>
  </form>
</section>
<section class="card">
  <div class="card-head"><div><span class="eyebrow">Übernahme</span><h2>Aus Neacon Desktop importieren</h2></div></div>
  <p>Hosts und Dienste aus einer Desktop-Sicherung (<i>System &amp; Info → Jetzt sichern</i>) übernehmen. Vorhandene IPs werden übersprungen, nichts wird überschrieben.</p>
  <form method="post" action="{b}/import" enctype="multipart/form-data" style="margin-top:12px" data-confirm="Hosts und Dienste aus der Sicherung in {esc(org.org_name)} importieren?" data-confirm-ok="Importieren">
    {csrf_field(ctx)}<input type="file" name="file" accept=".zip" required>
    <p style="margin-top:12px"><button class="btn sm" type="submit">{icon('upload')} Importieren</button></p>
  </form>
</section>
<section class="card" style="margin-top:20px">
  <div class="card-head"><div><span class="eyebrow">Revision</span><h2>Audit-Log dieser Organisation</h2></div><span class="muted mono" style="font-size:.75rem">letzte 100</span></div>
  {audit_table(repo.audit_entries(org_id, 100))}
</section>"""
    return page(ctx, "Organisation", body, org=org, active="members")


@router.get("/o/{org_id}/members", response_class=HTMLResponse)
async def members_page(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MEMBERS)
    return await _members_page(ctx, org, request)


@router.post("/o/{org_id}/members", response_class=HTMLResponse)
async def add_member(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MEMBERS)
    form = await request.form()
    email = str(form.get("email", "")).strip()[:254]
    role = str(form.get("role", ""))
    if not EMAIL_RE.match(email) or role not in authz.ROLES:
        return redirect(f"/o/{org_id}/members", err="Bitte eine gültige E-Mail-Adresse und Rolle angeben.")
    user = repo.get_user_by_email(email)
    if user:
        if db.one("SELECT 1 AS x FROM memberships WHERE user_id=%s AND organization_id=%s", (user["id"], org_id)):
            return redirect(f"/o/{org_id}/members", err=f"{email} ist bereits Mitglied.")
        repo.set_membership(user["id"], org_id, role)
        audit.write("member.added", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="user", object_id=user["id"],
                    details={"email": email, "rolle": role})
        return redirect(f"/o/{org_id}/members", msg="member_added")
    try:
        uid, link = accounts.invite_user(email, str(form.get("display_name", "")).strip()[:80], actor=ctx.user, ip=ctx.ip,
                                         org_id=org_id, role=role)
    except repo.Conflict as exc:
        return redirect(f"/o/{org_id}/members", err=str(exc))
    mailed = accounts.try_mail_link(email, link, "invite", org.org_name)
    return await _members_page(ctx, org, request, link_box(link, email, mailed))


def _member_or_404(org_id: int, user_id: int) -> dict:
    row = db.one("""SELECT u.*, m.role FROM memberships m JOIN users u ON u.id = m.user_id
                    WHERE m.organization_id = %s AND m.user_id = %s""", (org_id, user_id))
    if not row:
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    return row


@router.post("/o/{org_id}/members/{user_id}/role")
async def change_role(org_id: int, user_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MEMBERS)
    m = _member_or_404(org_id, user_id)
    role = str((await request.form()).get("role", ""))
    if role not in authz.ROLES:
        return redirect(f"/o/{org_id}/members", err="Ungültige Rolle.")
    if m["role"] == "org_admin" and role != "org_admin" and repo.org_admin_count(org_id) <= 1:
        return redirect(f"/o/{org_id}/members", err="Die Organisation braucht mindestens einen Org-Admin.")
    repo.set_membership(user_id, org_id, role)
    audit.write("member.role_changed", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="user", object_id=user_id,
                details={"email": m["email"], "von": m["role"], "nach": role})
    return redirect(f"/o/{org_id}/members", msg="saved")


@router.post("/o/{org_id}/members/{user_id}/remove")
async def remove_member(org_id: int, user_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MEMBERS)
    m = _member_or_404(org_id, user_id)
    if user_id == ctx.user["id"]:
        return redirect(f"/o/{org_id}/members", err="Du kannst dich nicht selbst entfernen.")
    if m["role"] == "org_admin" and repo.org_admin_count(org_id) <= 1:
        return redirect(f"/o/{org_id}/members", err="Die Organisation braucht mindestens einen Org-Admin.")
    repo.remove_membership(user_id, org_id)
    with db.tx() as con:  # bestehende Sitzungen behalten keinen Zugriff: Rechte werden pro Anfrage geprüft
        audit.write("member.removed", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="user", object_id=user_id,
                    details={"email": m["email"]}, con=con)
    return redirect(f"/o/{org_id}/members", msg="deleted")


@router.post("/o/{org_id}/members/{user_id}/invite", response_class=HTMLResponse)
async def reinvite(org_id: int, user_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MEMBERS)
    m = _member_or_404(org_id, user_id)
    others = db.one("SELECT count(*) AS n FROM memberships WHERE user_id=%s AND organization_id<>%s", (user_id, org_id))["n"]
    if m["password_hash"] is not None or others or m["is_platform_admin"]:
        return redirect(f"/o/{org_id}/members", err="Für bereits aktivierte oder organisationsübergreifende Konten kann nur ein Plattform-Admin neue Links erstellen.")
    link = accounts.create_link(user_id, "invite", ctx.user)
    audit.write("user.link_created", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="user", object_id=user_id)
    mailed = accounts.try_mail_link(m["email"], link, "invite", org.org_name)
    return await _members_page(ctx, org, request, link_box(link, m["email"], mailed))


@router.post("/o/{org_id}/settings")
async def org_settings(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MEMBERS)
    form = await request.form()
    raw = str(form.get("notify_emails", ""))
    addrs = [a.strip() for a in raw.replace(";", ",").split(",") if a.strip()]
    bad = [a for a in addrs if not EMAIL_RE.match(a)]
    if bad or len(addrs) > 10:
        return redirect(f"/o/{org_id}/notifications", err=f"Ungültige Empfängeradresse: {bad[0]}" if bad else "Maximal 10 Empfänger.")
    repo.update_organization(org_id, notify_emails=", ".join(addrs))
    info = form.get("notify_info") == "1"
    with db.tx() as con:
        con.execute("UPDATE organizations SET notify_info = %s WHERE id = %s", (info, org_id))
    audit.write("org.updated", actor=ctx.user, org_id=org_id, ip=ctx.ip, details={"empfaenger": len(addrs), "info": info})
    return redirect(f"/o/{org_id}/notifications", msg="saved")


@router.post("/o/{org_id}/import")
async def import_backup(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.IMPORT)
    form = await request.form()
    upload = form.get("file")
    if upload is None or not hasattr(upload, "read"):
        return redirect(f"/o/{org_id}/members", err="Bitte eine Sicherungsdatei auswählen.")
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "upload.zip"
        size = 0
        with open(target, "wb") as fh:
            while chunk := await upload.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_UPLOAD:
                    return redirect(f"/o/{org_id}/members", err="Die Datei ist zu groß.")
                fh.write(chunk)
        try:
            stats = import_desktop_backup(target, org_id)
        except ImportError_ as exc:
            return redirect(f"/o/{org_id}/members", err=f"Import nicht möglich: {exc}")
    audit.write("import.desktop", actor=ctx.user, org_id=org_id, ip=ctx.ip, details=stats)
    if not (stats["hosts"] or stats["services"]):
        return redirect(f"/o/{org_id}/members", err=f"Nichts importiert – {stats['hosts_skipped']} Hosts und "
                                                    f"{stats['services_skipped']} Dienste waren schon vorhanden oder ungültig.")
    from urllib.parse import quote
    detail = (f"{stats['hosts']} Hosts und {stats['services']} Dienste übernommen"
              + (f", {stats['hosts_skipped'] + stats['services_skipped']} übersprungen" if stats['hosts_skipped'] + stats['services_skipped'] else "")
              + ". Der Worker prüft sie in den nächsten Sekunden.")
    return redirect(f"/o/{org_id}/hosts?detail={quote(detail)}", msg="imported")
