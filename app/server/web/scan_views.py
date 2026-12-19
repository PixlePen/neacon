"""0.9.1: Netzwerkscan über einen Agenten starten, Ergebnis ansehen, Treffer als Hosts übernehmen."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse

from ...models import DEFAULT_PORTS
from ...templates import esc, icon
from .. import agent_jobs, agents, audit, authz, db, repo
from .common import Ctx, csrf_field, flash, fmt_ago, fmt_dt, page, page_head, redirect
from .org_views import org_ctx

router = APIRouter()
STATE = {"queued": ("unknown", "wartet auf Agent"), "running": ("warning", "läuft"), "done": ("online", "fertig"),
         "failed": ("offline", "fehlgeschlagen"), "expired": ("paused", "abgelaufen"), "cancelled": ("paused", "abgebrochen")}


def _pill(state: str) -> str:
    cls, label = STATE.get(state, ("unknown", state))
    return f'<span class="pill {cls}">{label}</span>'


def scan_card(ctx: Ctx, org_id: int, a: dict) -> str:
    if not a["probe_enabled"]:
        return ""
    b = f"/o/{org_id}"
    jobs = agent_jobs.list_jobs(org_id, a["id"], 5)
    rows = "".join(
        f"<tr class='clickable' data-href='{b}/agents/{a['id']}/scans/{j['id']}'><td>{_pill(j['state'])}</td>"
        f"<td class='mono'>{esc(j['payload'].get('cidr', ''))}</td><td class='num'>{len((j['result'] or {}).get('hosts') or []) if j['state'] == 'done' else '–'}</td>"
        f"<td>{fmt_ago(j['created_at'])} · {esc(j['created_by'])}</td></tr>" for j in jobs)
    default_ports = ",".join(str(p.port) for p in DEFAULT_PORTS)
    return f"""<section class="card"><div class="card-head"><div><span class="eyebrow">Standort</span><h2>Netzwerkscan über diesen Agenten</h2></div></div>
<p class="muted" style="font-size:.85rem">Findet Geräte im Netz vor Ort (Ping + Port-Check, höchstens 256 Adressen). Nur in den freigegebenen Netzen
<code>{esc(a['allowed_networks'])}</code>. Treffer lassen sich als Hosts übernehmen, die dann direkt von diesem Agenten geprüft werden.</p>
<form method="post" action="{b}/agents/{a['id']}/scans" style="margin-top:12px">{csrf_field(ctx)}
<div class="form-grid"><label class="field">Netz<input name="cidr" class="mono" required value="{esc(agent_jobs.suggested_network(a))}" placeholder="192.168.1.0/24"></label>
<label class="field">Ports<input name="ports" class="mono" value="{default_ports}"><span class="hint">max. 32</span></label></div>
<div class="notice" style="margin-top:10px">{icon('shield')}<div>Nur Netze scannen, die diese Organisation verwaltet. Der Scan wird im Audit-Log festgehalten.</div></div>
<p style="margin-top:12px"><button class="btn primary sm" type="submit">{icon('scan')} Scan starten</button></p></form>
{f'<div class="table-wrap" style="margin-top:14px"><table><thead><tr><th>Status</th><th>Netz</th><th class="num">Treffer</th><th>Gestartet</th></tr></thead><tbody>{rows}</tbody></table></div>' if rows else ''}
</section>"""


def _agent(org_id: int, agent_id: int) -> dict:
    a = agents.get_agent(org_id, agent_id)
    if not a:
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    return a


@router.post("/o/{org_id}/agents/{agent_id}/scans")
async def start_scan(org_id: int, agent_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    a = _agent(org_id, agent_id)
    form = await request.form()
    try:
        jid = agent_jobs.create_scan(org_id, a, str(form.get("cidr", "")), str(form.get("ports", "")), ctx.user["email"])
    except agent_jobs.JobError as exc:
        return redirect(f"/o/{org_id}/agents/{agent_id}", err=str(exc))
    audit.write("agent.scan_started", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="agent_job", object_id=jid,
                details={"agent": a["name"], "netz": str(form.get("cidr", ""))[:50], "ports": str(form.get("ports", ""))[:200]})
    return redirect(f"/o/{org_id}/agents/{agent_id}/scans/{jid}")


@router.get("/o/{org_id}/agents/{agent_id}/scans/{job_id}", response_class=HTMLResponse)
async def scan_page(org_id: int, agent_id: int, job_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    a = _agent(org_id, agent_id)
    j = agent_jobs.get_job(org_id, agent_id, job_id)
    if not j:
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    b = f"/o/{org_id}"
    running = j["state"] in ("queued", "running")
    pr = j["progress"] or {}
    pct = round(100 * pr.get("done", 0) / pr["total"]) if pr.get("total") else 0
    existing = {x["ip"]: x for x in repo.list_assets(org_id)}
    hosts = (j["result"] or {}).get("hosts") or []
    can_import = org.can(authz.ASSET_IMPORT)
    rows = ""
    for h in hosts:
        known = existing.get(h["ip"])
        ports = ", ".join(f"{p['port']}" + (f" {p['name']}" if p.get("name") else "") for p in h["open_ports"]) or "–"
        box = ("<span class='muted'>vorhanden</span>" if known else
               f'<input type="checkbox" name="ip" value="{esc(h["ip"])}" checked>' if can_import else "")
        name = (f'<a href="{b}/hosts/{known["id"]}">{esc(known["label"] or known["ip"])}</a>' if known else esc(h["hostname"]) or "–")
        rows += (f"<tr><td>{box}</td><td class='mono'>{esc(h['ip'])}</td><td>{name}</td>"
                 f"<td class='mono' style='font-size:.8rem'>{esc(ports)}</td><td class='num'>{'' if h['latency_ms'] is None else str(round(h['latency_ms'], 1)) + ' ms'}</td></tr>")
    new = sum(1 for h in hosts if h["ip"] not in existing)
    actions = f'<a class="btn ghost" href="{b}/agents/{agent_id}">{icon("back")} Zurück</a>'
    if running:
        actions += (f'<form class="inline-form" method="post" action="{b}/agents/{agent_id}/scans/{job_id}/cancel">{csrf_field(ctx)}'
                    f'<button class="btn" type="submit">{icon("pause")} Abbrechen</button></form>')
    status = (f"""<div class="progress" style="height:10px;margin:10px 0"><span style="width:{pct}%"></span></div>
<p class="muted mono">{pr.get('done', 0)} / {pr.get('total', '?')} Adressen · {pr.get('found', 0)} gefunden · aktualisiert sich automatisch</p>""" if running else
              f"<p class='muted'>{esc(j['error'])}</p>" if j["error"] else "")
    table = f"""<form method="post" action="{b}/agents/{agent_id}/scans/{job_id}/import">{csrf_field(ctx)}
<div class="table-wrap"><table><thead><tr><th></th><th>IP</th><th>Name</th><th>Offene Ports</th><th class="num">Antwort</th></tr></thead>
<tbody>{rows or "<tr><td colspan=5><div class='empty'>Keine Geräte gefunden.</div></td></tr>"}</tbody></table></div>
{f'<p style="margin-top:12px"><button class="btn primary" type="submit">{icon("plus")} Ausgewählte als Hosts übernehmen ({new} neu)</button> <span class="muted" style="font-size:.82rem">werden von „{esc(a["name"])}“ geprüft</span></p>' if can_import and new else ''}
</form>""" if j["state"] == "done" else ""
    body = f"""{page_head(f"Agent {esc(a['name'])} · Netzwerkscan", f"Scan {esc(j['payload'].get('cidr', ''))} {_pill(j['state'])}",
                          f"gestartet {fmt_dt(j['created_at'])} von {esc(j['created_by'])}", actions)}
{flash(request)}
<section class="card">{status}{table}</section>"""
    resp = page(ctx, "Netzwerkscan", body, org=org, active="agents")
    if running:
        resp.headers["Refresh"] = "3"
    return resp


@router.post("/o/{org_id}/agents/{agent_id}/scans/{job_id}/cancel")
async def cancel_scan(org_id: int, agent_id: int, job_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    if agent_jobs.cancel(org_id, agent_id, job_id):
        audit.write("agent.scan_cancelled", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="agent_job", object_id=job_id)
    return redirect(f"/o/{org_id}/agents/{agent_id}/scans/{job_id}")


@router.post("/o/{org_id}/agents/{agent_id}/scans/{job_id}/import")
async def import_scan(org_id: int, agent_id: int, job_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.ASSET_IMPORT)
    a = _agent(org_id, agent_id)
    j = agent_jobs.get_job(org_id, agent_id, job_id)
    if not j or j["state"] != "done":
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    wanted = set((await request.form()).getlist("ip"))
    hits = {h["ip"]: h for h in (j["result"] or {}).get("hosts") or [] if h["ip"] in wanted}
    existing = {x["ip"] for x in repo.list_assets(org_id)}
    created = 0
    for ip, h in hits.items():
        if ip in existing:
            continue
        try:
            agents.assign_check(org_id, agent_id, ip)
            ports = ",".join(str(p["port"]) for p in h["open_ports"])
            aid = repo.create_asset(org_id, ip=ip, label=h["hostname"].split(".")[0][:80] if h["hostname"] else "", role="",
                                    notes=f"Gefunden per Netzwerkscan über Agent {a['name']}", ports=ports, interval=300,
                                    actor_label=ctx.user["email"])
            with db.tx() as con:
                con.execute("UPDATE assets SET probe_agent_id = %s WHERE id = %s AND organization_id = %s", (agent_id, aid, org_id))
            created += 1
        except (agents.AgentError, repo.Conflict, ValueError):
            continue
    audit.write("import.scan", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="agent_job", object_id=job_id,
                details={"angelegt": created, "agent": a["name"]})
    return redirect(f"/o/{org_id}/hosts", msg="scan_imported")
