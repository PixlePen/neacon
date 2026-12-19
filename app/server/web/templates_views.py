"""0.9.1: Vorlagen für Gerätetypen verwalten (Techniker + Org-Admin)."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse

from ...templates import esc, icon
from .. import agents, audit, authz, device_templates as dt, metrics
from .common import csrf_field, flash, page, page_head, redirect
from .org_views import org_ctx

router = APIRouter()


def _form(t: dict | None = None) -> str:
    t = t or {"name": "", "description": "", "auto_platform": "", "services": []}
    opts = "".join(f'<option value="{k}"{" selected" if t["auto_platform"] == k else ""}>{esc(v)}</option>' for k, v in dt.PLATFORMS.items())
    return f"""<div class="form-grid">
<label class="field">Name<input name="name" maxlength="80" required value="{esc(t['name'])}" placeholder="z. B. Windows-Server"></label>
<label class="field">Zuweisung<select name="auto_platform">{opts}</select></label>
<label class="field full">Beschreibung<input name="description" maxlength="300" value="{esc(t['description'])}" placeholder="Wofür ist diese Vorlage?"></label>
<label class="field full">Überwachte Dienste (ein Name pro Zeile)<textarea name="services" rows="4" class="mono" placeholder="Spooler&#10;W32Time">{esc(chr(10).join(t['services'] or []))}</textarea>
<span class="hint">Windows-Dienstname bzw. systemd-Unit. Kommen zu den Diensten hinzu, die beim Agenten selbst ausgewählt sind.</span></label>
</div>"""


@router.get("/o/{org_id}/templates", response_class=HTMLResponse)
async def templates_page(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    b = f"/o/{org_id}"
    items = dt.list_templates(org_id)
    rows = "".join(
        f"<tr class='clickable' data-href='{b}/templates/{t['id']}'><td><span class='host-name'>{esc(t['name'])}</span>"
        f"<span class='sub'>{esc(t['description'])}</span></td><td>{esc(dt.PLATFORMS[t['auto_platform']])}</td>"
        f"<td class='num'>{len(t['services'] or [])}</td><td class='num'>{t['trigger_count']}</td><td class='num'>{t['agent_count']}</td></tr>"
        for t in items)
    examples = "" if items else f"""<form method="post" action="{b}/templates/examples" style="margin-top:14px">{csrf_field(ctx)}
<button class="btn" type="submit">{icon('plus')} Beispielvorlagen anlegen (Windows-Server, Linux-Server, Arbeitsplatz)</button></form>"""
    body = f"""{page_head(f"{esc(org.org_name)} · Monitoring", "Vorlagen",
                          "Dienste und Schwellwerte für einen Gerätetyp einmal festlegen und auf viele Agenten anwenden – automatisch nach Plattform oder gezielt.")}
{flash(request)}
<section class="card"><div class="card-head"><div><span class="eyebrow">Gerätetypen</span><h2>Vorlagen</h2></div></div>
<div class="table-wrap"><table><thead><tr><th>Vorlage</th><th>Zuweisung</th><th class="num">Dienste</th><th class="num">Schwellwerte</th><th class="num">Agenten</th></tr></thead>
<tbody>{rows or "<tr><td colspan=5><div class='empty'><div class='big'>$ neacon templates</div>Noch keine Vorlagen.</div></td></tr>"}</tbody></table></div>
{examples}
<p class="muted" style="font-size:.82rem;margin-top:10px">Reihenfolge: Schwellwert am Agenten → aus der Vorlage → Standard der Organisation. Gelten mehrere Vorlagen, gewinnt die ältere.</p></section>
<section class="card"><div class="card-head"><div><span class="eyebrow">Neu</span><h2>Vorlage anlegen</h2></div></div>
<form method="post" action="{b}/templates">{csrf_field(ctx)}{_form()}
<p style="margin-top:14px"><button class="btn primary" type="submit">{icon('plus')} Vorlage speichern</button></p></form></section>"""
    return page(ctx, "Vorlagen", body, org=org, active="templates")


@router.post("/o/{org_id}/templates")
async def template_create(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    f = await request.form()
    try:
        v = dt.validate(str(f.get("name", "")), str(f.get("description", "")), str(f.get("auto_platform", "")), str(f.get("services", "")))
        tid = dt.save(org_id, v, ctx.user["email"])
    except metrics.MetricsError as exc:
        return redirect(f"/o/{org_id}/templates", err=str(exc))
    audit.write("template.created", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="template", object_id=tid, details=v)
    return redirect(f"/o/{org_id}/templates/{tid}", msg="template_saved")


@router.post("/o/{org_id}/templates/examples")
async def template_examples(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    n = dt.create_examples(org_id, ctx.user["email"])
    audit.write("template.created", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="template", details={"beispiele": n})
    return redirect(f"/o/{org_id}/templates", msg="template_saved")


def _get(org_id: int, tid: int) -> dict:
    t = dt.get(org_id, tid)
    if not t:
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    return t


@router.get("/o/{org_id}/templates/{tid}", response_class=HTMLResponse)
async def template_detail(org_id: int, tid: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    t = _get(org_id, tid)
    b = f"/o/{org_id}"
    ag = dt.agents_with_state(org_id, t)
    boxes = "".join(
        f'<label class="svc-opt"><input type="checkbox" name="agent" value="{a["id"]}"{" checked" if a["linked"] else ""}>'
        f'<span>{esc(a["name"])}</span><span class="muted">{esc(a["hostname"])} · {esc(a["platform"] or "–")}'
        f'{" · gilt automatisch" if a["auto"] else ""}</span></label>' for a in ag) or "<p class='muted'>Noch keine Agenten.</p>"
    trig = [x for x in metrics.list_triggers(org_id) if x["template_id"] == tid]
    def thr(x, key):
        v = x[key]
        if v is None:
            return "–"
        return "ja" if x["metric"] == "service" else f"ab {v:g} %".replace(".", ",")

    names = {"cpu": "CPU-Auslastung", "mem": "Arbeitsspeicher", "disk": "Laufwerk", "service": "Dienst"}
    trows = "".join(
        "<tr><td>" + ('<span class="pill online">aktiv</span>' if x["enabled"] else '<span class="pill paused">aus</span>')
        + f"</td><td>{names[x['metric']]}</td><td>{esc(x['selector'] if x['selector'] != '*' else 'alle')}</td>"
        f"<td>{thr(x, 'warn_threshold')}</td><td>{thr(x, 'crit_threshold')}</td>"
        f"<td>{metrics.fmt_duration(int(x['duration_seconds']))}</td></tr>" for x in trig)
    delete = (f'<form class="inline-form" method="post" action="{b}/templates/{tid}/delete" data-confirm="Vorlage „{esc(t["name"])}“ mit ihren '
              f'{len(trig)} Schwellwerten löschen? Agenten behalten ihre eigenen Einstellungen." data-confirm-ok="Löschen">{csrf_field(ctx)}'
              f'<button class="btn danger" type="submit">{icon("trash")} Löschen</button></form>')
    body = f"""{page_head("Vorlage", esc(t['name']), esc(t['description']), f'<a class="btn ghost" href="{b}/templates">{icon("back")} Zurück</a>{delete}')}
{flash(request)}
<div class="grid grid-2">
<section class="card" style="margin:0"><div class="card-head"><div><span class="eyebrow">Einstellungen</span><h2>Vorlage</h2></div></div>
<form method="post" action="{b}/templates/{tid}">{csrf_field(ctx)}{_form(t)}
<p style="margin-top:14px"><button class="btn primary sm" type="submit">{icon('check')} Speichern</button></p></form></section>
<section class="card" style="margin:0"><div class="card-head"><div><span class="eyebrow">Zuweisung</span><h2>Agenten</h2></div></div>
<form method="post" action="{b}/templates/{tid}/agents">{csrf_field(ctx)}<div class="svc-list">{boxes}</div>
<p style="margin-top:12px"><button class="btn primary sm" type="submit">{icon('check')} Zuweisung speichern</button></p></form></section>
</div>
<section class="card" style="margin-top:20px"><div class="card-head"><div><span class="eyebrow">Schwellwerte</span><h2>Schwellwerte dieser Vorlage</h2></div>
<a class="btn sm" href="{b}/triggers?template={tid}#neu">{icon('plus')} Schwellwert hinzufügen</a></div>
<div class="table-wrap"><table><thead><tr><th>Status</th><th>Metrik</th><th>Auswahl</th><th>Warnung</th><th>Kritisch</th><th>Dauer</th></tr></thead>
<tbody>{trows or "<tr><td colspan=6><div class='empty'>Keine eigenen Schwellwerte – es gelten die der Organisation.</div></td></tr>"}</tbody></table></div></section>"""
    return page(ctx, t["name"], body, org=org, active="templates")


@router.post("/o/{org_id}/templates/{tid}")
async def template_update(org_id: int, tid: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    _get(org_id, tid)
    f = await request.form()
    try:
        v = dt.validate(str(f.get("name", "")), str(f.get("description", "")), str(f.get("auto_platform", "")), str(f.get("services", "")))
        dt.save(org_id, v, ctx.user["email"], tid)
    except metrics.MetricsError as exc:
        return redirect(f"/o/{org_id}/templates/{tid}", err=str(exc))
    audit.write("template.updated", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="template", object_id=tid, details=v)
    return redirect(f"/o/{org_id}/templates/{tid}", msg="template_saved")


@router.post("/o/{org_id}/templates/{tid}/agents")
async def template_agents(org_id: int, tid: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    _get(org_id, tid)
    ids = [int(x) for x in (await request.form()).getlist("agent") if str(x).isdigit()]
    dt.set_template_agents(org_id, tid, ids)
    audit.write("template.assigned", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="template", object_id=tid,
                details={"agenten": ids})
    return redirect(f"/o/{org_id}/templates/{tid}", msg="template_saved")


@router.post("/o/{org_id}/templates/{tid}/delete")
async def template_delete(org_id: int, tid: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    t = dt.delete(org_id, tid)
    if t:
        audit.write("template.deleted", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="template", object_id=tid,
                    details={"name": t["name"]})
    return redirect(f"/o/{org_id}/templates", msg="template_deleted")


@router.post("/o/{org_id}/agents/{agent_id}/templates")
async def agent_templates(org_id: int, agent_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    if not agents.get_agent(org_id, agent_id):
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    ids = [int(x) for x in (await request.form()).getlist("template") if str(x).isdigit()]
    dt.set_agent_templates(org_id, agent_id, ids)
    audit.write("agent.templates", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="agent", object_id=agent_id,
                details={"vorlagen": ids})
    return redirect(f"/o/{org_id}/agents/{agent_id}", msg="template_saved")
