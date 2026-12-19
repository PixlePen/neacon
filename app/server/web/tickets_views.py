"""0.9.2: Tickets – Techniker-Ansicht, Anwenderportal, Ticket-Eingang, Einstellungen."""
from __future__ import annotations

from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, Response

from ...templates import esc, icon
from .. import audit, authz, db, repo, tickets as T
from .common import Ctx, csrf_field, flash, fmt_ago, fmt_dt, get_ctx, page, page_head, redirect
from .org_views import org_ctx
from .remote_views import ticket_remote_box

router = APIRouter()
STATUS_PILL = {"neu": "unknown", "offen": "warning", "in_bearbeitung": "online", "wartet_auf_kunde": "maint",
               "geloest": "online", "geschlossen": "paused"}
PRIO_PILL = {"kritisch": "offline", "hoch": "warning", "normal": "unknown", "niedrig": "paused"}


def _status(s: str) -> str:
    return f'<span class="pill {STATUS_PILL.get(s, "unknown")}">{esc(T.STATUSES.get(s, s))}</span>'


def _prio(p: str) -> str:
    return f'<span class="pill {PRIO_PILL.get(p, "unknown")}">{esc(T.PRIORITIES.get(p, p))}</span>'


def _due(t: dict) -> str:
    if t["status"] not in T.OPEN:
        return "<span class='muted'>–</span>"
    now = T.now()
    if not t["first_response_at"] and t["due_response_at"]:
        when, label = t["due_response_at"], "Reaktion"
    elif t["due_resolve_at"]:
        when, label = t["due_resolve_at"], "Lösung"
    else:
        return "–"
    secs = (when - now).total_seconds()
    if secs < 0:
        return f'<span class="pill offline" title="{label} fällig seit {fmt_dt(when)}">{label} überfällig</span>'
    h = secs / 3600
    txt = f"{int(secs // 60)} min" if h < 1 else f"{h:.0f} h" if h < 48 else f"{h / 24:.0f} T"
    return f'<span class="{"due-soon" if h < 2 else "muted"}" title="{label} fällig {fmt_dt(when)}">{label} in {txt}</span>'


async def _files(form) -> list[tuple[str, str, bytes]]:
    out = []
    for f in form.getlist("files"):
        if not hasattr(f, "read") or not getattr(f, "filename", ""):
            continue
        data = await f.read(T.MAX_FILE + 1)
        if len(data) > T.MAX_FILE:
            raise T.TicketError(f"„{f.filename}“ ist größer als {T.MAX_FILE // 1024 // 1024} MB.")
        out.append((f.filename, f.content_type or "application/octet-stream", data))
    return out


def _user(ctx: Ctx) -> dict:
    return db.one("SELECT * FROM users WHERE id = %s", (ctx.user["id"],))


# --------------------------------------------------------------------------- Liste

@router.get("/o/{org_id}/tickets", response_class=HTMLResponse)
async def ticket_list(org_id: int, request: Request, view: str = "", q: str = ""):
    ctx, org = await org_ctx(request, org_id)
    staff = org.can(authz.TICKETS)
    view = view or ("open" if staff else "all")
    b = f"/o/{org_id}"
    items = T.list_tickets(org_id, staff=staff, user=ctx.user, view=view, q=q.strip()[:80])
    rows = ""
    for t in items:
        who = esc(t["requester_name"] or t["requester_email"] or "–")
        tags = (' <span class="tag"><b>Eingang</b></span>' if t["triage"] else "") + \
               (f' <span class="tag">{esc(T.SOURCES[t["source"]])}</span>' if staff else "")
        rows += (f"<tr class='clickable' data-href='{b}/tickets/{t['id']}'><td class='mono'>{esc(t['number'])}</td>"
                 f"<td><span class='host-name'>{esc(t['title'])}</span><span class='sub'>{who}{tags}</span></td>"
                 f"<td>{_status(t['status'])}</td><td>{_prio(t['priority'])}</td>"
                 + (f"<td>{esc(t['assignee_name'] or t['assignee_email'] or '–')}</td><td>{_due(t)}</td>" if staff else "")
                 + f"<td>{fmt_ago(t['updated_at'])}</td></tr>")
    c = T.counts(org_id) if staff else {}
    views = [("open", f"Offen{(' · ' + str(c.get('open'))) if c.get('open') else ''}"), ("mine", "Mir zugewiesen"),
             ("triage", f"Eingang{(' · ' + str(c.get('triage'))) if c.get('triage') else ''}"), ("done", "Gelöst & geschlossen"),
             ("all", "Alle")] if staff else [("all", "Alle"), ("open", "Offen"), ("done", "Erledigt")]
    chips = "".join(f'<a class="chip{" active" if view == k else ""}" href="{b}/tickets?view={k}">{esc(label)}</a>' for k, label in views)
    head_cols = ("<th>Nummer</th><th>Betreff</th><th>Status</th><th>Priorität</th>"
                 + ("<th>Zuständig</th><th>Fällig</th>" if staff else "") + "<th>Aktualisiert</th>")
    actions = f'<a class="btn primary" href="{b}/tickets/new">{icon("plus")} {"Ticket anlegen" if staff else "Störung melden"}</a>'
    if staff:
        actions = f'<a class="btn ghost" href="/tickets">Alle Organisationen</a>' + actions
    if org.can(authz.MEMBERS):
        actions = f'<a class="btn ghost" href="{b}/tickets/settings">{icon("tool")} Einstellungen</a>' + actions
    sub = ("Störungen und Anfragen dieser Organisation – aus dem Portal, per E-Mail, von Technikern und aus Alarmen."
           if staff else "Ihre gemeldeten Störungen und Anfragen. Wir melden uns hier und per E-Mail.")
    body = f"""{page_head(f"{esc(org.org_name)} · Support", "Tickets", sub, actions)}
{flash(request)}
<section class="card"><div class="card-head"><div class="toolbar">
<form class="search" method="get" action="{b}/tickets">{icon("search")}<input type="hidden" name="view" value="{esc(view)}">
<input name="q" type="search" value="{esc(q)}" placeholder="Suchen: Nummer, Betreff, Absender …"></form>
<div class="chips">{chips}</div></div></div>
<div class="table-wrap"><table><thead><tr>{head_cols}</tr></thead>
<tbody>{rows or f"<tr><td colspan=8><div class='empty'><div class='big'>$ neacon tickets</div>{'Keine Tickets in dieser Ansicht.' if staff else 'Sie haben noch keine Tickets. Bei einem Problem einfach „Störung melden“.'}</div></td></tr>"}</tbody></table></div>
</section>"""
    return page(ctx, "Tickets", body, org=org, active="tickets")


@router.get("/tickets", response_class=HTMLResponse)
async def all_tickets(request: Request, view: str = "open"):
    """Offene Tickets aller Organisationen, in denen ich Techniker oder Org-Admin bin."""
    ctx = await get_ctx(request)
    orgs = [o for o in ctx.orgs if authz.TICKETS in authz.PERMISSIONS.get(o["role"], frozenset())]
    rows = ""
    for o in orgs:
        for t in T.list_tickets(o["id"], staff=True, user=ctx.user, view=view if view in ("open", "mine", "triage") else "open"):
            rows += (f"<tr class='clickable' data-href='/o/{o['id']}/tickets/{t['id']}'><td>{esc(o['name'])}</td>"
                     f"<td class='mono'>{esc(t['number'])}</td><td><span class='host-name'>{esc(t['title'])}</span>"
                     f"<span class='sub'>{esc(t['requester_name'] or t['requester_email'] or '–')}{' · Eingang' if t['triage'] else ''}</span></td>"
                     f"<td>{_status(t['status'])}</td><td>{_prio(t['priority'])}</td><td>{esc(t['assignee_name'] or '–')}</td>"
                     f"<td>{_due(t)}</td></tr>")
    chips = "".join(f'<a class="chip{" active" if view == k else ""}" href="/tickets?view={k}">{label}</a>'
                    for k, label in (("open", "Offen"), ("mine", "Mir zugewiesen"), ("triage", "Eingang")))
    body = f"""{page_head("Support", "Tickets aller Organisationen", "Offene Tickets aus allen Organisationen, die du betreust.")}
<section class="card"><div class="card-head"><div class="chips">{chips}</div></div>
<div class="table-wrap"><table><thead><tr><th>Organisation</th><th>Nummer</th><th>Betreff</th><th>Status</th><th>Priorität</th><th>Zuständig</th><th>Fällig</th></tr></thead>
<tbody>{rows or "<tr><td colspan=7><div class='empty'>Keine offenen Tickets.</div></td></tr>"}</tbody></table></div></section>"""
    return page(ctx, "Tickets", body, active="all-tickets")


# --------------------------------------------------------------------------- Neu

@router.get("/o/{org_id}/tickets/new", response_class=HTMLResponse)
async def ticket_new(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id)
    staff = org.can(authz.TICKETS)
    b = f"/o/{org_id}"
    assets = repo.list_assets(org_id)
    dev = '<option value="">— weiß nicht / keins —</option>' + "".join(
        f'<option value="{a["id"]}">{esc(a["label"] or a["ip"])}{(" · " + esc(a["ip"])) if a["label"] else ""}</option>' for a in assets)
    prio = "".join(f'<option value="{k}"{" selected" if k == "normal" else ""}>{v}</option>' for k, v in T.PRIORITIES.items()) if staff else \
        '<option value="normal">Normal</option><option value="hoch">Dringend – ich kann nicht arbeiten</option>'
    members = db.all_("""SELECT u.id, u.email, u.display_name FROM users u JOIN memberships m ON m.user_id = u.id
                         WHERE m.organization_id = %s AND u.status = 'active' ORDER BY lower(u.email)""", (org_id,))
    requester = (f"""<label class="field">Gemeldet von<select name="requester_user"><option value="">— niemand / per E-Mail-Adresse —</option>
{"".join(f'<option value="{u["id"]}">{esc(u["display_name"] or u["email"])} · {esc(u["email"])}</option>' for u in members)}</select></label>
<label class="field">… oder E-Mail-Adresse<input name="requester_email" type="email" placeholder="kunde@example.de">
<span class="hint">Antworten gehen dann per Mail an diese Adresse.</span></label>""" if staff else "")
    body = f"""{page_head(f"{esc(org.org_name)} · Support", "Ticket anlegen" if staff else "Störung melden",
                          "" if staff else "Beschreiben Sie kurz, was nicht funktioniert. Wir melden uns so schnell wie möglich.",
                          f'<a class="btn ghost" href="{b}/tickets">{icon("back")} Zurück</a>')}
{flash(request)}
<section class="card"><form method="post" action="{b}/tickets" enctype="multipart/form-data">{csrf_field(ctx)}
<div class="form-grid">
<label class="field full">Worum geht es?<input name="title" required maxlength="200" placeholder="z. B. Drucker im Büro druckt nicht"></label>
<label class="field full">Beschreibung<textarea name="body" rows="7" required maxlength="50000"
 placeholder="Was ist passiert? Seit wann? Gibt es eine Fehlermeldung? Was haben Sie schon versucht?"></textarea></label>
<label class="field">Wie dringend?<select name="priority">{prio}</select></label>
<label class="field">Betroffenes Gerät (optional)<select name="asset">{dev}</select></label>
{requester}
<label class="field full">Dateien oder Bildschirmfotos (optional)<input type="file" name="files" multiple>
<span class="hint">Bis zu {T.MAX_FILES} Dateien, je höchstens {T.MAX_FILE // 1024 // 1024} MB.</span></label>
</div>
<p style="margin-top:14px"><button class="btn primary" type="submit">{icon("check")} {"Ticket anlegen" if staff else "Absenden"}</button></p>
</form></section>"""
    return page(ctx, "Neues Ticket", body, org=org, active="tickets")


@router.post("/o/{org_id}/tickets")
async def ticket_create(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id)
    staff = org.can(authz.TICKETS)
    form = await request.form()
    try:
        files = await _files(form)
        asset = int(form["asset"]) if str(form.get("asset", "")).isdigit() else None
        prio = str(form.get("priority", "normal"))
        if not staff and prio not in ("normal", "hoch"):
            prio = "normal"
        me = _user(ctx)
        req_user, req_email = (me, "")
        if staff:
            ru = str(form.get("requester_user", ""))
            req_user = db.one("""SELECT u.* FROM users u JOIN memberships m ON m.user_id = u.id
                                 WHERE u.id = %s AND m.organization_id = %s""", (int(ru), org_id)) if ru.isdigit() else None
            req_email = str(form.get("requester_email", "")).strip().lower()[:200]
            if req_email and "@" not in req_email:
                raise T.TicketError("Ungültige E-Mail-Adresse.")
        with db.tx() as con:
            t = T.create(con, org_id=org_id, title=str(form.get("title", "")), body=str(form.get("body", "")),
                         source="technician" if staff else "portal", priority=prio, requester_user=req_user,
                         requester_email=req_email, author_user=me, author_staff=staff, created_by=ctx.user["email"],
                         asset_id=asset, files=files)
    except T.TicketError as exc:
        return redirect(f"/o/{org_id}/tickets/new", err=str(exc))
    audit.write("ticket.created", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="ticket", object_id=t["id"],
                details={"nummer": t["number"], "titel": t["title"]})
    return redirect(f"/o/{org_id}/tickets/{t['id']}", msg="ticket_created")


# --------------------------------------------------------------------------- Detail

def _get(org_id: int, ticket_id: int, ctx: Ctx, staff: bool) -> dict:
    t = T.get(org_id, ticket_id, staff=staff, user=ctx.user)
    if not t:
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    return t


def _conversation(org_id: int, t: dict, staff: bool) -> str:
    atts: dict = {}
    for a in T.attachments(t["id"], staff):
        atts.setdefault(a["comment_id"], []).append(a)
    out = ""
    for c in T.comments(t["id"], staff):
        files = "".join(f'<a class="att" href="/o/{org_id}/tickets/{t["id"]}/files/{a["id"]}">{icon("download")} {esc(a["filename"])}'
                        f' <span class="muted">({max(1, a["size"] // 1024)} KB)</span></a>' for a in atts.get(c["id"], []))
        if c["kind"] == "system":
            out += f'<div class="tk-sys">{esc(c["body"])} · <span class="muted">{fmt_dt(c["created_at"])}</span></div>'
            continue
        cls = "internal" if c["visibility"] == "internal" else "staff" if c["author_staff"] else "customer"
        badge = ('<span class="pill maint">intern</span>' if c["visibility"] == "internal" else
                 '<span class="pill online">Support</span>' if c["author_staff"] else '<span class="pill unknown">Kunde</span>')
        via = ' <span class="muted">· per E-Mail</span>' if c["source"] == "email" else ""
        who = esc(c["author_name"] or c["author_email"] or "–")
        mail = f' <span class="muted mono" style="font-size:.75rem">{esc(c["author_email"])}</span>' if staff and c["author_email"] else ""
        out += f"""<article class="tk-msg {cls}"><header>{badge} <b>{who}</b>{mail}{via}<span class="t">{fmt_dt(c['created_at'])}</span></header>
<div class="tk-body">{esc(c['body'])}</div>{f'<div class="tk-files">{files}</div>' if files else ''}</article>"""
    return out


@router.get("/o/{org_id}/tickets/settings", response_class=HTMLResponse)
async def ticket_settings(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MEMBERS)
    o = repo.get_organization(org_id)
    b = f"/o/{org_id}"
    sla = {**T.DEFAULT_SLA, **(o["ticket_sla"] or {})}
    sla_rows = "".join(
        f"<tr><td>{_prio(k)}</td><td><input name='sla_{k}_r' type='number' min='1' max='720' value='{sla[k][0]}' style='width:90px'> h</td>"
        f"<td><input name='sla_{k}_s' type='number' min='1' max='4320' value='{sla[k][1]}' style='width:90px'> h</td></tr>"
        for k in ("kritisch", "hoch", "normal", "niedrig"))
    contacts = db.all_("SELECT * FROM mail_contacts WHERE organization_id = %s ORDER BY email", (org_id,))
    crow = "".join(f"""<tr><td class='mono'>{esc(c['email'])}</td><td>{esc(c['name'])}</td><td>{fmt_dt(c['created_at'])} · {esc(c['created_by'])}</td>
<td class='num'><form class='inline-form' method='post' action='{b}/tickets/settings/contacts/delete'>{csrf_field(ctx)}<input type='hidden' name='email' value='{esc(c['email'])}'>
<button class='btn sm danger' type='submit'>{icon('trash')}</button></form></td></tr>""" for c in contacts)
    body = f"""{page_head(f"{esc(org.org_name)} · Support", "Ticket-Einstellungen", "Wie Mails dieser Organisation zugeordnet werden, Reaktionszeiten und Tickets aus Alarmen.",
                          f'<a class="btn ghost" href="{b}/tickets">{icon("back")} Zurück</a>')}
{flash(request)}
<section class="card"><form method="post" action="{b}/tickets/settings">{csrf_field(ctx)}
<div class="form-grid">
<label class="field full">E-Mail-Domains dieser Organisation<input name="mail_domains" class="mono" value="{esc(o['mail_domains'])}" placeholder="kunde-a.de, kunde-a.com">
<span class="hint">Mails von diesen Domains an das Support-Postfach werden automatisch dieser Organisation zugeordnet. Freemail (gmx, web.de, gmail …) geht nicht – private Adressen bitte über „Absender merken“ im Ticket.</span></label>
</div>
<div class="check-row" style="margin-top:10px"><label><input type="checkbox" name="auto_ticket_critical" value="1"{' checked' if o['auto_ticket_critical'] else ''}>
Bei <b>kritischen Alarmen</b> automatisch ein Ticket anlegen <span class="muted">(sonst per Knopf „Ticket“ auf der Seite Alarme)</span></label></div>
<h3 style="margin:20px 0 6px;font-size:.95rem">Reaktions- und Lösungszeiten (SLA)</h3>
<div class="table-wrap"><table><thead><tr><th>Priorität</th><th>Erste Reaktion</th><th>Lösung</th></tr></thead><tbody>{sla_rows}</tbody></table></div>
<p class="muted" style="font-size:.82rem">Stunden rund um die Uhr. Überschrittene Reaktionszeiten werden einmal über die Kanäle mit „Tickets“ gemeldet.</p>
<p style="margin-top:14px"><button class="btn primary" type="submit">{icon('check')} Speichern</button></p></form></section>
<section class="card"><div class="card-head"><div><span class="eyebrow">Zuordnung</span><h2>Bekannte Absender</h2></div></div>
<p class="muted" style="font-size:.85rem">Einzelne Adressen (auch private), deren Mails immer bei dieser Organisation landen. Entstehen über „Absender merken“ im Ticket.</p>
<div class="table-wrap"><table><thead><tr><th>Adresse</th><th>Name</th><th>Gemerkt</th><th></th></tr></thead>
<tbody>{crow or "<tr><td colspan=4><div class='empty'>Noch keine.</div></td></tr>"}</tbody></table></div></section>"""
    return page(ctx, "Ticket-Einstellungen", body, org=org, active="tickets")


@router.post("/o/{org_id}/tickets/settings")
async def ticket_settings_save(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MEMBERS)
    form = await request.form()
    try:
        domains = T.parse_domains(str(form.get("mail_domains", "")))
        sla = {}
        for k in ("kritisch", "hoch", "normal", "niedrig"):
            r, s = int(str(form.get(f"sla_{k}_r") or 0)), int(str(form.get(f"sla_{k}_s") or 0))
            if not (1 <= r <= 720 and 1 <= s <= 4320 and r <= s):
                raise T.TicketError(f"SLA {T.PRIORITIES[k]}: Reaktion 1–720 h, Lösung 1–4320 h, Reaktion ≤ Lösung.")
            sla[k] = [r, s]
        with db.tx() as con:
            clash = con.execute("""SELECT name FROM organizations WHERE id <> %s AND mail_domains <> ''
                                   AND string_to_array(replace(mail_domains, ' ', ''), ',') && %s LIMIT 1""",
                                (org_id, domains)).fetchone() if domains else None
            if clash:
                raise T.TicketError(f"Eine der Domains ist bereits „{clash['name']}“ zugeordnet.")
            con.execute("UPDATE organizations SET mail_domains = %s, auto_ticket_critical = %s, ticket_sla = %s WHERE id = %s",
                        (", ".join(domains), form.get("auto_ticket_critical") == "1", db_json(sla), org_id))
    except (T.TicketError, ValueError) as exc:
        return redirect(f"/o/{org_id}/tickets/settings", err=str(exc) if isinstance(exc, T.TicketError) else "Bitte Zahlen angeben.")
    audit.write("ticket.settings", actor=ctx.user, org_id=org_id, ip=ctx.ip, details={"domains": domains, "auto": form.get("auto_ticket_critical") == "1"})
    return redirect(f"/o/{org_id}/tickets/settings", msg="saved")


def db_json(v):
    from psycopg.types.json import Jsonb
    return Jsonb(v)


@router.post("/o/{org_id}/tickets/settings/contacts/delete")
async def contact_delete(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MEMBERS)
    email = str((await request.form()).get("email", "")).lower()
    with db.tx() as con:
        con.execute("DELETE FROM mail_contacts WHERE email = %s AND organization_id = %s", (email, org_id))
    audit.write("ticket.contact_deleted", actor=ctx.user, org_id=org_id, ip=ctx.ip, details={"adresse": email})
    return redirect(f"/o/{org_id}/tickets/settings", msg="deleted")


@router.get("/o/{org_id}/tickets/{ticket_id}", response_class=HTMLResponse)
async def ticket_detail(org_id: int, ticket_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id)
    staff = org.can(authz.TICKETS)
    t = _get(org_id, ticket_id, ctx, staff)
    b = f"/o/{org_id}/tickets/{ticket_id}"
    closed = t["status"] == "geschlossen"
    status_after = "".join(f'<option value="{k}"{" selected" if k == "wartet_auf_kunde" else ""}>{v}</option>'
                           for k, v in [("", "Status unverändert"), ("in_bearbeitung", "In Bearbeitung"),
                                        ("wartet_auf_kunde", "Wartet auf Kunde"), ("geloest", "Gelöst")])
    if closed:
        reply = (f'<div class="notice">{icon("about")}<div>Dieses Ticket ist geschlossen. '
                 + (f'Bei einem neuen Problem bitte <a href="/o/{org_id}/tickets/new">ein neues Ticket</a> anlegen.' if not staff else
                    'Zum Weiterbearbeiten rechts den Status ändern.') + "</div></div>")
    else:
        vis = ("""<div class="seg tk-vis"><label><input type="radio" name="visibility" value="public" checked><span>Antwort an Kunde</span></label>
<label><input type="radio" name="visibility" value="internal"><span>Interne Notiz</span></label></div>""" if staff else "")
        mail_hint = (f'<span class="hint">Geht per E-Mail an {esc(t["requester_email"])}.</span>' if staff and t["requester_email"] else "")
        reply = f"""<form class="tk-reply" method="post" action="{b}/comment" enctype="multipart/form-data">{csrf_field(ctx)}
{vis}<textarea name="body" rows="5" maxlength="50000" placeholder="{'Antwort schreiben …' if staff else 'Ihre Nachricht an den Support …'}"></textarea>{mail_hint}
<div class="tk-reply-foot"><input type="file" name="files" multiple>
{f'<select name="status_after">{status_after}</select>' if staff else ''}
<button class="btn primary" type="submit">{icon('check')} Senden</button></div></form>"""
    side = (ticket_remote_box(ctx, org, t) + _sidebar(ctx, org_id, t)) if staff else _customer_side(ctx, org_id, t)
    body = f"""{page_head(f"{esc(t['org_name'])} · Ticket {esc(t['number'])}", f"{esc(t['title'])} {_status(t['status'])}",
                          f"{_prio(t['priority'])} · eröffnet {fmt_dt(t['created_at'])} · {esc(T.SOURCES[t['source']])}",
                          f'<a class="btn ghost" href="/o/{org_id}/tickets">{icon("back")} Zurück</a>')}
{flash(request)}
<div class="tk-layout">
<section class="card tk-main" style="margin:0">{_conversation(org_id, t, staff)}{reply}</section>
<aside class="tk-side">{side}</aside>
</div>"""
    return page(ctx, t["number"], body, org=org, active="tickets")


def _sidebar(ctx: Ctx, org_id: int, t: dict) -> str:
    b = f"/o/{org_id}/tickets/{t['id']}"
    opts = lambda d, cur: "".join(f'<option value="{k}"{" selected" if k == cur else ""}>{v}</option>' for k, v in d.items())  # noqa: E731
    staff = T.staff_users(org_id)
    assignee = '<option value="">— niemand —</option>' + "".join(
        f'<option value="{u["id"]}"{" selected" if u["id"] == t["assignee_user_id"] else ""}>{esc(u["display_name"] or u["email"])}</option>' for u in staff)
    assets = '<option value="">— keins —</option>' + "".join(
        f'<option value="{a["id"]}"{" selected" if a["id"] == t["asset_id"] else ""}>{esc(a["label"] or a["ip"])}</option>' for a in repo.list_assets(org_id))
    me = f'<button class="btn sm ghost" type="submit" name="assign_me" value="1">mir zuweisen</button>' if t["assignee_user_id"] != ctx.user["id"] else ""
    sla = (f"<div><dt>Erste Reaktion</dt><dd>{fmt_dt(t['first_response_at']) if t['first_response_at'] else 'fällig ' + fmt_dt(t['due_response_at'])}</dd></div>"
           f"<div><dt>Lösung fällig</dt><dd>{fmt_dt(t['due_resolve_at'])}</dd></div><div><dt>Stand</dt><dd>{_due(t)}</dd></div>")
    req = esc(t["requester_name"] or "–") + (f"<br><span class='mono' style='font-size:.8rem'>{esc(t['requester_email'])}</span>" if t["requester_email"] else "")
    if t["requester_user_id"]:
        req += "<br><span class='muted' style='font-size:.8rem'>hat ein Portal-Konto</span>"
    triage = ""
    if t["triage"]:
        targets = [o for o in ctx.orgs if authz.TICKETS in authz.PERMISSIONS.get(o["role"], frozenset()) and o["id"] != org_id]
        guess = ""
        if t["requester_email"] and "@" in t["requester_email"]:
            guess = t["requester_email"].split("@", 1)[1]
        triage = f"""<section class="card tk-triage"><span class="eyebrow gold">Ticket-Eingang</span><h3>Kunde zuordnen</h3>
<p class="muted" style="font-size:.82rem">Absender ist noch keiner Organisation bekannt{(' (' + esc(guess) + ')') if guess else ''}.</p>
<form method="post" action="{b}/move">{csrf_field(ctx)}<select name="org" required>
<option value="">— Organisation wählen —</option>{"".join(f'<option value="{o["id"]}">{esc(o["name"])}</option>' for o in targets)}
<option value="{org_id}">bleibt hier (eigene Organisation)</option></select>
<label style="display:flex;gap:8px;align-items:flex-start;margin:10px 0;font-size:.85rem;cursor:pointer"><input type="checkbox" name="remember" value="1" checked style="width:auto;margin-top:3px"> <span>Absender für diese Organisation merken<span class="hint" style="display:block">Nächste Mails von dieser Adresse landen direkt dort.</span></span></label>
<button class="btn primary sm" type="submit">{icon('check')} Zuordnen</button></form></section>"""
    alert = ""
    if t["alert_id"]:
        alert = f"<div><dt>Alarm</dt><dd><a href='/o/{org_id}/alerts'>verknüpft</a></dd></div>"
    return f"""{triage}<section class="card"><span class="eyebrow">Bearbeitung</span>
<form method="post" action="{b}/update">{csrf_field(ctx)}
<label class="field">Status<select name="status">{opts(T.STATUSES, t['status'])}</select></label>
<label class="field">Priorität<select name="priority">{opts(T.PRIORITIES, t['priority'])}</select></label>
<label class="field">Zuständig<select name="assignee">{assignee}</select></label>
<label class="field">Betroffenes Gerät<select name="asset">{assets}</select></label>
<p style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap"><button class="btn primary sm" type="submit">{icon('check')} Speichern</button>{me}</p></form></section>
<section class="card"><span class="eyebrow">Details</span><dl class="meta tk-meta">
<div><dt>Gemeldet von</dt><dd>{req}</dd></div>{sla}{alert}
<div><dt>Quelle</dt><dd>{esc(T.SOURCES[t['source']])}</dd></div></dl></section>"""


def _customer_side(ctx: Ctx, org_id: int, t: dict) -> str:
    b = f"/o/{org_id}/tickets/{t['id']}"
    act = ""
    if t["status"] in T.OPEN:
        act = (f'<form method="post" action="{b}/customer-status">{csrf_field(ctx)}<input type="hidden" name="status" value="geloest">'
               f'<button class="btn sm" type="submit">{icon("check")} Problem ist gelöst</button></form>')
    elif t["status"] == "geloest":
        act = (f'<form method="post" action="{b}/customer-status">{csrf_field(ctx)}<input type="hidden" name="status" value="offen">'
               f'<button class="btn sm" type="submit">{icon("refresh")} Doch nicht gelöst – wieder öffnen</button></form>')
    return f"""<section class="card"><span class="eyebrow">Ihr Ticket</span><dl class="meta tk-meta">
<div><dt>Nummer</dt><dd class="mono">{esc(t['number'])}</dd></div><div><dt>Status</dt><dd>{_status(t['status'])}</dd></div>
<div><dt>Zuständig</dt><dd>{esc(t['assignee_name'] or 'wird zugewiesen')}</dd></div></dl>
<p class="muted" style="font-size:.82rem;margin-top:10px">Sie können auch per E-Mail antworten – einfach die Ticketnummer im Betreff lassen.</p>
<div style="margin-top:10px">{act}</div></section>"""


@router.post("/o/{org_id}/tickets/{ticket_id}/comment")
async def ticket_comment(org_id: int, ticket_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id)
    staff = org.can(authz.TICKETS)
    t = _get(org_id, ticket_id, ctx, staff)
    if t["status"] == "geschlossen":
        return redirect(f"/o/{org_id}/tickets/{ticket_id}", err="Das Ticket ist geschlossen.")
    form = await request.form()
    vis = str(form.get("visibility", "public")) if staff else "public"
    try:
        files = await _files(form)
        with db.tx() as con:
            row = con.execute("SELECT * FROM tickets WHERE id = %s FOR UPDATE", (ticket_id,)).fetchone()
            T.add_comment(con, row, body=str(form.get("body", "")), visibility=vis, author_user=_user(ctx), staff=staff,
                          files=files, new_status=(str(form.get("status_after", "")) or None) if staff and vis == "public" else None)
    except T.TicketError as exc:
        return redirect(f"/o/{org_id}/tickets/{ticket_id}", err=str(exc))
    return redirect(f"/o/{org_id}/tickets/{ticket_id}", msg="ticket_reply" if vis == "public" else "ticket_note")


@router.post("/o/{org_id}/tickets/{ticket_id}/update")
async def ticket_update(org_id: int, ticket_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.TICKETS)
    _get(org_id, ticket_id, ctx, True)
    form = await request.form()
    actor = ctx.user["display_name"] or ctx.user["email"]
    try:
        with db.tx() as con:
            row = con.execute("SELECT * FROM tickets WHERE id = %s FOR UPDATE", (ticket_id,)).fetchone()
            assignee = ctx.user["id"] if form.get("assign_me") else (int(form["assignee"]) if str(form.get("assignee", "")).isdigit() else None)
            asset = int(form["asset"]) if str(form.get("asset", "")).isdigit() else None
            changes = T.set_fields(con, row, actor=actor, status=str(form.get("status", "")) or None,
                                   priority=str(form.get("priority", "")) or None, assignee_id=assignee, asset_id=asset)
    except T.TicketError as exc:
        return redirect(f"/o/{org_id}/tickets/{ticket_id}", err=str(exc))
    if changes:
        audit.write("ticket.updated", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="ticket", object_id=ticket_id,
                    details={"änderungen": changes})
    return redirect(f"/o/{org_id}/tickets/{ticket_id}", msg="saved")


@router.post("/o/{org_id}/tickets/{ticket_id}/move")
async def ticket_move(org_id: int, ticket_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.TICKETS)
    _get(org_id, ticket_id, ctx, True)
    form = await request.form()
    target = int(form["org"]) if str(form.get("org", "")).isdigit() else None
    allowed = {o["id"] for o in ctx.orgs if authz.TICKETS in authz.PERMISSIONS.get(o["role"], frozenset())}
    if target not in allowed:
        return redirect(f"/o/{org_id}/tickets/{ticket_id}", err="Bitte eine Organisation wählen, die du betreust.")
    with db.tx() as con:
        row = con.execute("SELECT * FROM tickets WHERE id = %s FOR UPDATE", (ticket_id,)).fetchone()
        if target == org_id:
            con.execute("UPDATE tickets SET triage = false WHERE id = %s", (ticket_id,))
            T.system_note(con, ticket_id, f"Bleibt bei dieser Organisation – {ctx.user['email']}")
        else:
            T.move_org(con, row, target, ctx.user["display_name"] or ctx.user["email"], form.get("remember") == "1")
    audit.write("ticket.moved", actor=ctx.user, org_id=target, ip=ctx.ip, object_type="ticket", object_id=ticket_id,
                details={"von": org_id, "nach": target, "absender_gemerkt": form.get("remember") == "1"})
    return redirect(f"/o/{target}/tickets/{ticket_id}", msg="ticket_moved")


@router.post("/o/{org_id}/tickets/{ticket_id}/customer-status")
async def ticket_customer_status(org_id: int, ticket_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id)
    t = _get(org_id, ticket_id, ctx, org.can(authz.TICKETS))
    status = str((await request.form()).get("status", ""))
    if (status == "geloest" and t["status"] in T.OPEN) or (status == "offen" and t["status"] == "geloest"):
        with db.tx() as con:
            row = con.execute("SELECT * FROM tickets WHERE id = %s FOR UPDATE", (ticket_id,)).fetchone()
            T._set_status(con, row, status, f"durch {ctx.user['display_name'] or ctx.user['email']}")
            if status == "offen":
                T.notify(con, row, "ticket_reply", f"{row['number']}: vom Kunden wieder geöffnet – {row['title']}")
    return redirect(f"/o/{org_id}/tickets/{ticket_id}", msg="saved")


@router.get("/o/{org_id}/tickets/{ticket_id}/files/{att_id}")
async def ticket_file(org_id: int, ticket_id: int, att_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id)
    staff = org.can(authz.TICKETS)
    _get(org_id, ticket_id, ctx, staff)
    a = T.attachment(ticket_id, att_id, staff)
    if not a:
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    return Response(bytes(a["data"]), media_type="application/octet-stream", headers={
        "Content-Disposition": f"attachment; filename*=UTF-8''{quote(a['filename'])}",
        "X-Content-Type-Options": "nosniff", "Cache-Control": "private, no-store"})


# --------------------------------------------------------------------------- Ticket aus Alarm

@router.post("/o/{org_id}/alerts/{alert_id}/ticket")
async def alert_to_ticket(org_id: int, alert_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.TICKETS)
    with db.tx() as con:
        a = con.execute("SELECT * FROM alerts WHERE id = %s AND organization_id = %s FOR UPDATE", (alert_id, org_id)).fetchone()
        if not a:
            raise HTTPException(status_code=404, detail="Nicht gefunden.")
        t = T.create_from_alert(con, a, ctx.user["email"])
    audit.write("ticket.created", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="ticket", object_id=t["id"],
                details={"nummer": t["number"], "aus_alarm": alert_id})
    return redirect(f"/o/{org_id}/tickets/{t['id']}", msg="ticket_created")
