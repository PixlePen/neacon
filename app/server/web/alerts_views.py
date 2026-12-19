"""0.9.1: Seite „Alarme“ – offene Probleme bestätigen, Verlauf; JSON-API für Desktop und Skripte."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse

from ...templates import esc, icon
from .. import alerts, audit, authz, db
from .common import csrf_field, flash, fmt_ago, fmt_dt, page, page_head, redirect
from .org_views import org_ctx

router = APIRouter()


def _href(org_id: int, a: dict, can_agents: bool) -> str:
    if a["monitor_id"]:
        return f"/o/{org_id}/services/{a['monitor_id']}"
    if a["asset_id"]:
        return f"/o/{org_id}/hosts/{a['asset_id']}"
    if a["agent_id"] and can_agents:
        return f"/o/{org_id}/agents/{a['agent_id']}"
    return ""


def _sev(a: dict) -> str:
    return {"critical": '<span class="pill offline">Kritisch</span>', "info": '<span class="pill info">Info</span>'}.get(
        a["severity"], '<span class="pill warning">Warnung</span>')


def _state(a: dict) -> str:
    if a["closed_at"]:
        return f'<span class="pill online">behoben</span> <span class="muted">{fmt_dt(a["closed_at"])}</span>'
    if a["quiet"]:
        return '<span class="pill maint" title="Wartung, Abhängigkeit oder heruntergefahren – wird nicht gemeldet">still</span>'
    if a["acked_at"]:
        c = f": {esc(a['ack_comment'])}" if a["ack_comment"] else ""
        return f'<span class="pill online">bestätigt</span> <span class="muted">{esc(a["acked_by"])} · {fmt_ago(a["acked_at"])}{c}</span>'
    return '<span class="pill unknown">unbestätigt</span>'


def alert_json(a: dict) -> dict:
    return {"id": a["id"], "key": a["alert_key"], "kind": a["kind"], "title": a["title"], "severity": a["severity"],
            "quiet": a["quiet"], "message": a["last_message"], "opened_at": a["opened_at"].isoformat(),
            "closed_at": a["closed_at"].isoformat() if a["closed_at"] else None,
            "acked": bool(a["acked_at"]), "acked_by": a["acked_by"] or None, "ack_comment": a["ack_comment"] or None,
            "asset_id": a["asset_id"], "monitor_id": a["monitor_id"], "agent_id": a["agent_id"]}


@router.get("/o/{org_id}/alerts", response_class=HTMLResponse)
async def alerts_page(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id)
    b = f"/o/{org_id}"
    can_ack, can_agents = org.can(authz.ACK), org.can(authz.AGENTS)
    rows, dialogs = "", ""
    can_ticket = org.can(authz.TICKETS)
    open_list = alerts.open_alerts(org_id)
    tnum = {r["id"]: r["number"] for r in db.all_("SELECT id, number FROM tickets WHERE id = ANY(%s)",
                                                  ([a["ticket_id"] for a in open_list if a["ticket_id"]],))} if any(a["ticket_id"] for a in open_list) else {}
    for a in open_list:
        href = _href(org_id, a, can_agents)
        btn = ""
        if a["ticket_id"] and a["ticket_id"] in tnum:
            btn += f'<a class="btn sm ghost" href="{b}/tickets/{a["ticket_id"]}">{icon("ticket")} {esc(tnum[a["ticket_id"]])}</a> '
        elif can_ticket:
            btn += (f'<form class="inline-form" method="post" action="{b}/alerts/{a["id"]}/ticket">{csrf_field(ctx)}'
                    f'<button class="btn sm ghost" type="submit" title="Ticket aus diesem Alarm anlegen">{icon("ticket")} Ticket</button></form> ')
        if can_ack and not a["acked_at"]:
            btn += f'<button class="btn sm" type="button" data-open-dialog="ack-{a["id"]}">{icon("check")} Bestätigen</button>'
            dialogs += f"""<dialog id="ack-{a['id']}"><form method="post" action="{b}/alerts/{a['id']}/ack">{csrf_field(ctx)}
  <div class="dlg-head"><div><span class="eyebrow">Alarm bestätigen</span><h2>{esc(a['title'])}</h2></div><button class="btn ghost sm" type="button" data-close>✕</button></div>
  <div class="dlg-body"><p class="muted" style="margin-top:0">{esc(a['last_message'])}</p>
  <label class="field">Kommentar (optional, für alle sichtbar)<input name="comment" maxlength="500" placeholder="z. B. Kümmere mich, Techniker ist unterwegs"></label>
  <p class="hint">Bestätigen stoppt die Eskalation. Der Alarm schließt sich von selbst, sobald das Problem behoben ist.</p></div>
  <div class="dlg-foot"><button class="btn ghost" type="button" data-close>Abbrechen</button><button class="btn primary" type="submit">{icon('check')} Bestätigen</button></div>
</form></dialog>"""
        name = f'<a href="{href}">{esc(a["title"])}</a>' if href else esc(a["title"])
        rows += (f"<tr><td>{_sev(a)}</td><td><span class='host-name'>{name}</span><span class='sub'>{esc(a['last_message'])[:160]}</span></td>"
                 f"<td>{fmt_ago(a['opened_at'])}<span class='sub'>{fmt_dt(a['opened_at'])}</span></td><td>{_state(a)}</td><td class='num'><div style='display:flex;gap:6px;justify-content:flex-end;align-items:center;white-space:nowrap'>{btn}</div></td></tr>")
    hist = "".join(
        f"<tr><td>{_sev(a)}</td><td>{esc(a['title'])}<span class='sub'>{esc(a['last_message'])[:120]}</span></td>"
        f"<td>{fmt_dt(a['opened_at'])}</td><td>{_state(a)}</td><td>{esc(a['acked_by']) or '–'}</td></tr>"
        for a in alerts.recent_closed(org_id, 50))
    body = f"""{page_head(f"{esc(org.org_name)} · Betrieb", "Alarme",
                          "Offene Probleme aus Hosts, Diensten, Agenten, Schwellwerten und der Problemerkennung (Dienste, Updates, Neustarts, Virenschutz). Bestätigen zeigt: jemand kümmert sich – und stoppt die Eskalation.")}
{flash(request)}
<section class="card"><div class="card-head"><div><span class="eyebrow">Jetzt</span><h2>Offene Alarme</h2></div></div>
<div class="table-wrap"><table><thead><tr><th>Stufe</th><th>Betrifft</th><th>Seit</th><th>Status</th><th></th></tr></thead>
<tbody>{rows or "<tr><td colspan=5><div class='empty'><div class='big'>$ neacon alerts</div>Keine offenen Alarme – alles in Ordnung.</div></td></tr>"}</tbody></table></div></section>
<section class="card"><div class="card-head"><div><span class="eyebrow">Verlauf</span><h2>Zuletzt behoben</h2></div></div>
<div class="table-wrap"><table><thead><tr><th>Stufe</th><th>Betrifft</th><th>Begonnen</th><th>Behoben</th><th>Bestätigt von</th></tr></thead>
<tbody>{hist or "<tr><td colspan=5><div class='empty'>Noch keine behobenen Alarme.</div></td></tr>"}</tbody></table></div></section>
{dialogs}"""
    return page(ctx, "Alarme", body, org=org, active="alerts")


@router.get("/o/{org_id}/alerts/{alert_id}/ack")
@router.get("/o/{org_id}/alerts/{alert_id}/ticket")
async def alert_action_get(org_id: int, alert_id: int, request: Request):
    """Neu geladener bzw. wiederhergestellter Tab: Aktion nicht wiederholen, zur Alarmliste."""
    await org_ctx(request, org_id)
    return redirect(f"/o/{org_id}/alerts")


@router.post("/o/{org_id}/alerts/{alert_id}/ack")
async def ack_alert(org_id: int, alert_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.ACK)
    form = await request.form()
    a = alerts.ack(org_id, alert_id, ctx.user["display_name"] or ctx.user["email"], str(form.get("comment", "")))
    if not a:
        return redirect(f"/o/{org_id}/alerts", err="Alarm ist bereits bestätigt oder geschlossen.")
    audit.write("alert.acked", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="alert", object_id=alert_id,
                details={"titel": a["title"], "kommentar": a["ack_comment"]})
    return redirect(str(form.get("back") or f"/o/{org_id}/alerts") if str(form.get("back", "")).startswith(f"/o/{org_id}/")
                    else f"/o/{org_id}/alerts", msg="alert_acked")


# --------------------------------------------------------------------------- JSON-API

@router.get("/api/v1/organizations/{org_id}/alerts")
async def api_alerts(org_id: int, request: Request, closed: bool = False):
    await org_ctx(request, org_id)
    rows = alerts.recent_closed(org_id, 100) if closed else alerts.open_alerts(org_id)
    return [alert_json(a) for a in rows]


@router.post("/api/v1/organizations/{org_id}/alerts/{alert_id}/ack")
async def api_ack(org_id: int, alert_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.ACK)
    try:
        data = await request.json()
    except ValueError:
        data = {}
    comment = str((data or {}).get("comment", "")) if isinstance(data, dict) else ""
    a = alerts.ack(org_id, alert_id, ctx.user["display_name"] or ctx.user["email"], comment)
    if not a:
        raise HTTPException(status_code=409, detail="Alarm ist bereits bestätigt oder geschlossen.")
    audit.write("alert.acked", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="alert", object_id=alert_id,
                details={"titel": a["title"], "kommentar": a["ack_comment"], "api": True})
    return alert_json(a)
