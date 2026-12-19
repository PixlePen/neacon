"""0.9.4: Software-Inventar, Update-Status und Selbstaktualisierung der Agenten (Oberfläche)."""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

from ...templates import esc, icon
from .. import agent_updates, audit, authz, db, software
from .common import Ctx, csrf_field, flash, fmt_ago, fmt_dt, page, page_head, redirect
from .org_views import org_ctx

router = APIRouter()


def _days(since) -> int:
    return (datetime.now(timezone.utc) - since).days if since else 0


def updates_pill(a: dict) -> str:
    st = a.get("update_status")
    if not st:
        return "<span class='muted'>–</span>"
    parts = []
    if st.get("error") and not st.get("pending"):
        return f"<span class='pill unknown' title='{esc(st['error'])}'>unbekannt</span>"
    if st.get("security"):
        cls = "offline" if _days(a.get("security_since")) >= software.SECURITY_DAYS else "warning"
        parts.append(f"<span class='pill {cls}'>{st['security']} Sicherheit</span>")
    elif st.get("pending"):
        parts.append(f"<span class='pill warning'>{st['pending']} offen</span>")
    if st.get("reboot_required"):
        cls = "offline" if _days(a.get("reboot_since")) >= software.REBOOT_DAYS else "warning"
        parts.append(f"<span class='pill {cls}'>Neustart</span>")
    return " ".join(parts) or "<span class='pill online'>aktuell</span>"


def version_cell(a: dict) -> str:
    v = esc(a.get("agent_version") or "–")
    if a.get("agent_version") and agent_updates.needs_update(a["agent_version"]):
        state = a.get("update_state") or ""
        hint = f" title='{esc(state)}'" if state else ""
        return f"{v} <span class='pill {'unknown' if state else 'warning'}'{hint}>{'Update läuft' if state.startswith(('angeboten', 'lädt', 'installiert', 'übergeben')) else 'Update ' + esc(agent_updates.latest_version())}</span>"
    return v


def agents_header_actions(ctx: Ctx, org) -> str:
    """Knöpfe über der Agentenliste: Software suchen, alle aktualisieren, automatisch an/aus."""
    b = f"/o/{org.org_id}"
    out = f'<a class="btn ghost" href="{b}/software">{icon("search")} Software &amp; Updates</a>'
    latest = agent_updates.latest_version()
    if latest:
        outdated = [r for r in db.all_("SELECT id, agent_version FROM agents WHERE organization_id = %s AND status = 'active'", (org.org_id,))
                    if agent_updates.needs_update(r["agent_version"] or "0.0")]
        if outdated:
            out += (f'<form class="inline-form" method="post" action="{b}/agent-updates">{csrf_field(ctx)}'
                    f'<button class="btn" type="submit" title="Agenten ab 0.9.4 aktualisieren sich selbst; ältere bitte einmal per Setup">'
                    f'{icon("refresh")} {len(outdated)} auf {esc(latest)} aktualisieren</button></form>')
    if org.can(authz.MEMBERS):
        on = db.one("SELECT agent_auto_update FROM organizations WHERE id = %s", (org.org_id,))["agent_auto_update"]
        out += (f'<form class="inline-form" method="post" action="{b}/agent-updates/auto">{csrf_field(ctx)}'
                f'<input type="hidden" name="on" value="{"0" if on else "1"}"><button class="btn ghost" type="submit">'
                f'{icon("check" if on else "pause")} Automatisch aktualisieren: {"an" if on else "aus"}</button></form>')
    return out


def agent_update_notice(ctx: Ctx, org) -> str:
    """Hinweis über der Agentenliste: Staffelung der Selbstaktualisierung und Wahl des Testgeräts."""
    stages = agent_updates.stage_status(org.org_id)
    if not stages:
        return ""
    auto = db.one("SELECT agent_auto_update, agent_pilot_id FROM organizations WHERE id = %s", (org.org_id,))
    lines = "".join(f"<li><b>{'Windows' if st['platform'] == 'windows' else 'Linux'}:</b> {esc(st['text'])}</li>" for st in stages)
    if not auto["agent_auto_update"]:
        lines = "<li>Automatische Aktualisierung ist aus – nur per Knopf.</li>"
    pick = ""
    if org.can(authz.MEMBERS):
        opts = '<option value="">automatisch (am längsten registriertes Gerät)</option>' + "".join(
            f'<option value="{r["id"]}"{" selected" if r["id"] == auto["agent_pilot_id"] else ""}>{esc(r["name"])} · {esc(r["platform"])}</option>'
            for r in db.all_("SELECT id, name, platform FROM agents WHERE organization_id = %s AND status = 'active' ORDER BY lower(name)",
                             (org.org_id,)))
        pick = (f'<form class="inline-form" method="post" action="/o/{org.org_id}/agent-updates/pilot" style="margin-top:8px">'
                f'{csrf_field(ctx)}<label class="muted" style="font-size:.82rem">Testgerät: <select name="pilot">{opts}</select></label>'
                f' <button class="btn sm" type="submit">Übernehmen</button></form>')
    return (f'<div class="notice" style="margin-bottom:16px">{icon("refresh")}<div><b>Agent-Version {esc(agent_updates.latest_version())} verfügbar.</b> '
            f'Zuerst wird das Testgerät aktualisiert, die übrigen Geräte 24 Stunden später.<ul style="margin:6px 0 0;padding-left:18px">{lines}</ul>{pick}</div></div>')


def agent_software_card(ctx: Ctx, org, a: dict) -> str:
    b = f"/o/{org.org_id}/agents/{a['id']}"
    st = a.get("update_status") or {}
    if st:
        rows = [("Ausstehend", f"{st.get('pending', 0)}" + (f" · davon {st['security']} Sicherheit" if st.get("security") else "")),
                ("Neustart nötig", ("ja, seit " + fmt_dt(a["reboot_since"])) if st.get("reboot_required") and a.get("reboot_since") else "nein"),
                ("Zuletzt installiert", fmt_dt(datetime.fromisoformat(st["last_installed"])) if st.get("last_installed") else (st.get("last_installed_text") or "–")),
                ("Geprüft", f"{fmt_ago(a['updates_at'])} · {esc(st.get('source', ''))}")]
        meta = "".join(f"<div><dt>{k}</dt><dd>{v}</dd></div>" for k, v in rows)
        titles = "".join(f"<li>{esc(t)}</li>" for t in st.get("titles") or [])
        err = f'<div class="notice" style="margin-top:10px">{icon("alert")}<div>{esc(st["error"])}</div></div>' if st.get("error") else ""
        upd = (f'<dl class="meta" style="margin-top:0">{meta}</dl>{err}'
               + (f"<details class='svc-edit' style='margin-top:10px'><summary>Ausstehende Updates ({len(st.get('titles') or [])})</summary>"
                  f"<ul class='plain-list'>{titles}</ul></details>" if titles else ""))
    else:
        upd = "<p class='muted'>Noch kein Update-Status – Agenten ab 0.9.4 melden ihn wenige Minuten nach dem Start und dann alle 6 Stunden.</p>"
    items = software.software_for(a["id"])
    srows = "".join(f"<tr data-search='{esc((i['name'] + ' ' + i['publisher']).lower())}'><td>{esc(i['name'])}</td>"
                    f"<td class='mono'>{esc(i['version'])}</td><td>{esc(i['publisher'])}</td><td>{esc(i['installed'])}</td></tr>" for i in items)
    sw = (f"""<div class="toolbar" style="margin:14px 0 8px"><div class="search">{icon('search')}<input type="search" data-table-filter="sw-{a['id']}" placeholder="Software filtern …"></div>
<span class="muted" style="font-size:.82rem">{len(items)} Einträge · erfasst {fmt_ago(a['software_at']) if a.get('software_at') else '–'}</span></div>
<div class="table-wrap" style="max-height:420px;overflow:auto"><table id="sw-{a['id']}"><thead><tr><th>Name</th><th>Version</th><th>Hersteller</th><th>Installiert</th></tr></thead><tbody>{srows}</tbody></table></div>"""
          if items else "<p class='muted' style='margin-top:12px'>Noch kein Software-Inventar.</p>")
    actions = ""
    if org.can(authz.AGENTS):
        actions = (f'<form class="inline-form" method="post" action="{b}/software/refresh">{csrf_field(ctx)}'
                   f'<button class="btn sm" type="submit">{icon("refresh")} Neu einlesen</button></form>')
        if a.get("agent_version") and agent_updates.needs_update(a["agent_version"]):
            actions += (f' <form class="inline-form" method="post" action="{b}/self-update">{csrf_field(ctx)}'
                        f'<button class="btn sm primary" type="submit">{icon("download")} Agent auf {esc(agent_updates.latest_version())} aktualisieren</button></form>')
    state = f"<p class='muted' style='font-size:.82rem;margin:0 0 10px'>Selbstaktualisierung: {esc(a['update_state'])}</p>" if a.get("update_state") else ""
    return f"""<section class="card"><div class="card-head"><div><span class="eyebrow">Wartung</span><h2>Updates &amp; Software</h2></div><div>{actions}</div></div>
{state}{upd}{sw}</section>"""


# --------------------------------------------------------------------------- Aktionen

@router.post("/o/{org_id}/agents/{agent_id}/software/refresh")
async def software_refresh(org_id: int, agent_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    with db.tx() as con:
        con.execute("UPDATE agents SET software_refresh = true WHERE id = %s AND organization_id = %s", (agent_id, org_id))
    return redirect(f"/o/{org_id}/agents/{agent_id}", msg="refresh_requested")


@router.post("/o/{org_id}/agents/{agent_id}/self-update")
async def agent_self_update(org_id: int, agent_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    n = agent_updates.request(org_id, [agent_id])
    if n:
        audit.write("agent.update_requested", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="agent", object_id=agent_id,
                    details={"version": agent_updates.latest_version()})
    return redirect(f"/o/{org_id}/agents/{agent_id}", msg="update_requested")


@router.post("/o/{org_id}/agent-updates")
async def agents_self_update(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    ids = [r["id"] for r in db.all_("SELECT id, agent_version FROM agents WHERE organization_id = %s AND status = 'active'", (org_id,))
           if agent_updates.needs_update(r["agent_version"] or "0.0")]
    n = agent_updates.request(org_id, ids) if ids else 0
    audit.write("agent.update_requested", actor=ctx.user, org_id=org_id, ip=ctx.ip, details={"anzahl": n, "version": agent_updates.latest_version()})
    return redirect(f"/o/{org_id}/agents", msg="update_requested")


@router.post("/o/{org_id}/agent-updates/auto")
async def agents_auto_update(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MEMBERS)
    on = str((await request.form()).get("on")) == "1"
    with db.tx() as con:
        con.execute("UPDATE organizations SET agent_auto_update = %s WHERE id = %s", (on, org_id))
    audit.write("agent.auto_update", actor=ctx.user, org_id=org_id, ip=ctx.ip, details={"aktiv": on})
    return redirect(f"/o/{org_id}/agents", msg="saved")


# --------------------------------------------------------------------------- Übersicht & Suche

@router.post("/o/{org_id}/agent-updates/pilot")
async def agents_pilot(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MEMBERS)
    raw = str((await request.form()).get("pilot", ""))
    pilot = int(raw) if raw.isdigit() and db.one("SELECT 1 FROM agents WHERE id = %s AND organization_id = %s", (int(raw), org_id)) else None
    with db.tx() as con:
        con.execute("UPDATE organizations SET agent_pilot_id = %s WHERE id = %s", (pilot, org_id))
    audit.write("agent.pilot", actor=ctx.user, org_id=org_id, ip=ctx.ip, details={"testgeraet": pilot})
    return redirect(f"/o/{org_id}/agents", msg="saved")


@router.get("/o/{org_id}/software", response_class=HTMLResponse)
async def software_page(org_id: int, request: Request, q: str = ""):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    b = f"/o/{org_id}"
    q = q.strip()[:80]
    rows = ""
    for a in software.overview(org_id):
        st = a["update_status"] or {}
        rows += (f"<tr class='clickable' data-href='{b}/agents/{a['id']}'><td><span class='host-name'>{esc(a['name'])}</span><span class='sub'>{esc(a['hostname'])}</span></td>"
                 f"<td>{updates_pill(a)}</td><td>{st.get('pending', '–') if st else '–'}</td>"
                 f"<td>{fmt_dt(datetime.fromisoformat(st['last_installed'])) if st.get('last_installed') else esc(st.get('last_installed_text', '') or '–')}</td>"
                 f"<td>{a['software_count'] or '–'}</td><td>{fmt_ago(a['updates_at']) if a['updates_at'] else '–'}</td></tr>")
    hits = ""
    if q:
        found = software.search(org_id, q)
        hits = "".join(f"<tr class='clickable' data-href='{b}/agents/{h['agent_id']}'><td>{esc(h['name'])}</td><td class='mono'>{esc(h['version'])}</td>"
                       f"<td>{esc(h['publisher'])}</td><td>{esc(h['agent_name'])}<span class='sub'>{esc(h['hostname'])}</span></td></tr>" for h in found)
        hits = f"""<section class="card"><div class="card-head"><div><span class="eyebrow">Suche</span><h2>„{esc(q)}“ – {len(found)} Treffer</h2></div></div>
<div class="table-wrap"><table><thead><tr><th>Software</th><th>Version</th><th>Hersteller</th><th>Gerät</th></tr></thead>
<tbody>{hits or "<tr><td colspan=4><div class='empty'>Nichts gefunden.</div></td></tr>"}</tbody></table></div></section>"""
    body = f"""{page_head(f"{esc(org.org_name)} · Geräte", "Software &amp; Updates",
                          f"Installierte Programme und ausstehende Updates aller Agenten. Warnung bei Sicherheitsupdates, die länger als {software.SECURITY_DAYS} Tage offen sind, und bei einem Neustart, der länger als {software.REBOOT_DAYS} Tage aussteht.",
                          f'<a class="btn ghost" href="{b}/agents">{icon("back")} Agenten</a>')}
{flash(request)}
<section class="card"><form class="search" method="get" action="{b}/software" style="max-width:520px">{icon('search')}
<input name="q" type="search" value="{esc(q)}" placeholder="Software auf allen Geräten suchen, z. B. „Chrome“, „7-Zip“, „openssl“ …"></form></section>
{hits}
<section class="card"><div class="card-head"><div><span class="eyebrow">Übersicht</span><h2>Update-Stand der Geräte</h2></div></div>
<div class="table-wrap"><table><thead><tr><th>Gerät</th><th>Stand</th><th>Ausstehend</th><th>Zuletzt installiert</th><th>Programme</th><th>Geprüft</th></tr></thead>
<tbody>{rows or "<tr><td colspan=6><div class='empty'>Noch keine Agenten.</div></td></tr>"}</tbody></table></div></section>"""
    return page(ctx, "Software & Updates", body, org=org, active="agents")
