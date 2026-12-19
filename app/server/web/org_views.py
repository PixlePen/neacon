"""Organisationsbereich: Dashboard, Hosts, Dienste, Ereignisse (+ JSON für die Live-Ansicht)."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

from ...checks import DEFAULT_INTERVAL, DNS_TYPES, KINDS, CheckConfigError, normalize_config
from ...models import DEFAULT_PORTS, EVENT_LABELS, STATUS_LABELS, parse_port_list, ports_to_checks
from ...scanner import ScanInputError, validate_ip, validate_ports
from ...state import is_confirming
from ...templates import esc, icon
from .. import audit, authz, db, maintenance, repo
from ..monitoring import STATUS_DE
from .common import (Ctx, csrf_field, flash, fmt_ago, fmt_dt, fmt_interval, fmt_ms, fmt_short, get_ctx, page, page_head,
                     redirect)

router = APIRouter()
SKINDS = {**KINDS, "snmp": "SNMP"}
SDEFAULT_INTERVAL = {**DEFAULT_INTERVAL, "snmp": 300}
DEFAULT_PORT_TEXT = ",".join(str(p.port) for p in DEFAULT_PORTS)


async def org_ctx(request: Request, org_id: int, perm: str = authz.VIEW) -> tuple[Ctx, authz.OrgAccess]:
    ctx = await get_ctx(request)
    try:
        if ctx.token:
            from ..tokens import SCOPE_PERMS
            if ctx.token["organization_id"] and ctx.token["organization_id"] != org_id:
                raise authz.Forbidden()
            if perm not in SCOPE_PERMS[ctx.token["scope"]]:
                raise authz.NotAllowed()
        access = authz.require_org(ctx.user, org_id, perm)
    except authz.Forbidden:
        audit.write("access.denied", actor=ctx.user, ip=ctx.ip, object_type="organization", object_id=org_id,
                    outcome="denied", details={"pfad": request.url.path})
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    except authz.NotAllowed:
        audit.write("access.denied", actor=ctx.user, org_id=org_id, ip=ctx.ip, outcome="denied",
                    details={"pfad": request.url.path, "recht": perm})
        raise HTTPException(status_code=403, detail="Für diese Aktion fehlt dir die Berechtigung in dieser Organisation.")
    return ctx, access


def _quick_maint(ctx: Ctx, org: authz.OrgAccess, target: str, back: str) -> str:
    from .ops_views import quick_maintenance_button
    return quick_maintenance_button(ctx, org, target, back)


def _render(ctx: Ctx, org: authz.OrgAccess, title: str, body: str, **kw) -> HTMLResponse:
    return page(ctx, title, body, org=org, thresholds=repo.thresholds(), **kw)


def _pill(status: str, enabled: bool = True, labels: dict | None = None) -> str:
    if not enabled:
        return '<span class="pill paused">Pausiert</span>'
    labels = labels or STATUS_LABELS
    return f'<span class="pill {esc(status)}">{esc(labels.get(status, status))}</span>'


def _confirm_pill(row: dict, labels: dict | None = None) -> str:
    if not row["enabled"]:
        return _pill(row["status"], False)
    if is_confirming(row):
        f, r = repo.thresholds()
        if row["status"] in ("online", "warning"):
            return f'<span class="pill unknown" title="Wird jede Minute nachgeprüft">Instabil {row["fail_streak"]}/{f}</span>'
        return f'<span class="pill offline">Erholt {row["ok_streak"]}/{r}</span>'
    return _pill(row["status"], True, labels)


def _ports(ports) -> str:
    ports = ports if isinstance(ports, list) else json.loads(ports or "[]")
    if not ports:
        return '<span class="muted">–</span>'
    return '<span class="ports">' + "".join(
        f'<span class="tag"><b>{int(p["port"])}</b> {esc(p.get("name", "TCP"))}</span>' for p in ports) + "</span>"


# --------------------------------------------------------------------------- JSON für Live-Ansicht

def _probe_label(org_id: int, row: dict) -> str:
    if not row.get("probe_agent_id"):
        return "Neacon Server"
    ag = _agent_map(org_id).get(row["probe_agent_id"])
    if not ag:
        return "–"
    state = "" if ag["online"] and ag["status"] == "active" else ' <span class="pill unknown">Probe offline</span>'
    return f'<a href="/o/{org_id}/agents/{ag["id"]}">Agent {esc(ag["name"])}</a>{state}'


def _parent_label(org_id: int, a: dict) -> str:
    if not a.get("parent_asset_id"):
        return "<span class='muted'>–</span>"
    p = repo.get_asset(org_id, a["parent_asset_id"])
    return f'<a href="/o/{org_id}/hosts/{p["id"]}">{esc(p["label"] or p["ip"])}</a>' if p else "–"


def _device_label(org_id: int, a: dict) -> str:
    if not a.get("device_agent_id"):
        return "<span class='muted'>–</span>"
    ag = db.one("SELECT id, name, online, shutdown_at FROM agents WHERE id = %s AND organization_id = %s", (a["device_agent_id"], org_id))
    if not ag:
        return "–"
    state = " <span class='pill paused'>heruntergefahren</span>" if (not ag["online"] and ag["shutdown_at"]) else ""
    return f'<a href="/o/{org_id}/agents/{ag["id"]}">{esc(ag["name"])}</a>{state}'


def _agent_map(org_id: int) -> dict[int, dict]:
    return {r["id"]: r for r in db.all_("SELECT id, name, online, status, shutdown_at, shutdown_reason FROM agents WHERE organization_id = %s",
                                        (org_id,))}


def _device_info(asset: dict | None, amap: dict) -> dict:
    """Host = Gerät mit Agent: ist es ordnungsgemäß heruntergefahren?"""
    ag = amap.get(asset.get("device_agent_id")) if asset and asset.get("device_agent_id") else None
    down = bool(ag and not ag["online"] and ag["shutdown_at"])
    return {"device": ag["name"] if ag else "", "shutdown": down,
            "shutdown_label": {"suspend": "Ruhezustand", "stop": "Agent beendet"}.get(ag["shutdown_reason"], "Heruntergefahren") if down else ""}


def _probe_info(row: dict, amap: dict) -> dict:
    ag = amap.get(row.get("probe_agent_id")) if row.get("probe_agent_id") else None
    return {"probe": ag["name"] if ag else "", "probe_offline": bool(ag and (not ag["online"] or ag["status"] != "active"))}


def _monitor_dep(m: dict, assets: dict, deps: dict) -> str:
    if m["status"] == "online" or not m["asset_id"] or m["asset_id"] not in assets:
        return ""
    a = assets[m["asset_id"]]
    if a["enabled"] and (a["status"] == "offline" or a["fail_streak"] > 0):
        return a["label"] or a["ip"]
    return deps.get(a["id"], "")


def hosts_payload(org_id: int) -> list[dict]:
    beats = repo.asset_beats(org_id)
    maint = maintenance.active_targets(org_id)
    amap = _agent_map(org_id)
    assets = repo.list_assets(org_id)
    deps = dependency_map(assets)
    return [{
        **_probe_info(a, amap), **_device_info(a, amap), "unreachable_via": deps.get(a["id"], "") if a["status"] != "online" else "",
        "maintenance": maintenance.covers(maint, a["id"], None),
        "id": a["id"], "ip": a["ip"], "label": a["label"], "role": a["role"], "status": a["status"],
        "enabled": a["enabled"], "checking": bool(a["lease_owner"] or a["check_requested_at"]),
        "latency_ms": a["latency_ms"], "open_ports": a["open_ports"], "last_check": fmt_short(a["last_check_at"]),
        "beats": beats.get(a["id"], []), "confirming": is_confirming(a), "fail_streak": a["fail_streak"],
        "ok_streak": a["ok_streak"],
    } for a in assets]


def services_payload(org_id: int, asset_id: int | None = None) -> list[dict]:
    beats = repo.monitor_beats(org_id)
    maint = maintenance.active_targets(org_id)
    amap = _agent_map(org_id)
    alist = repo.list_assets(org_id)
    assets = {a["id"]: a for a in alist}
    deps = dependency_map(alist)
    return [{
        **_probe_info(m, amap), **_device_info(assets.get(m["asset_id"]), amap),
        "unreachable_via": _monitor_dep(m, assets, deps),
        "maintenance": maintenance.covers(maint, None, m["id"], m["asset_id"]),
        "id": m["id"], "name": m["name"], "kind": m["kind"], "target": m["target"], "status": m["status"],
        "enabled": m["enabled"], "checking": bool(m["lease_owner"] or m["check_requested_at"]),
        "confirming": is_confirming(m), "fail_streak": m["fail_streak"], "ok_streak": m["ok_streak"],
        "summary": m["summary"], "latency_ms": m["latency_ms"], "last_check": fmt_short(m["last_check_at"]),
        "beats": beats.get(m["id"], []), "host": (m["asset_label"] or m["asset_ip"] or "") if m["asset_id"] else "",
        "host_id": m["asset_id"],
    } for m in repo.list_monitors(org_id, asset_id)]


def event_api(e: dict) -> dict:
    return {
        "id": e["id"], "type": e["event_type"], "type_label": EVENT_LABELS.get(e["event_type"], e["event_type"]),
        "host": e["monitor_name"] or e["asset_label"] or e["asset_ip"] or (f"Agent {e['agent_name']}" if e.get("agent_name") else "–"), "message": e["message"],
        "time_short": fmt_short(e["created_at"]), "time": fmt_dt(e["created_at"]),
    }


def summary_payload(org_id: int) -> dict:
    return {"summary": repo.summary(org_id), "events": [event_api(e) for e in repo.recent_events(org_id, 14)]}


def problems_payload(org_id: int, ctx: Ctx | None = None) -> dict:
    from .. import alerts
    from .remote_views import launch_url
    plist = alerts.problem_list(org_id)
    for p in plist:
        p["remote_url"] = launch_url(ctx, org_id, p["remote_node"]) if ctx and p.get("remote_node") else ""
        p.pop("remote_node", None)
    return {"problems": plist, "counts": alerts.severity_counts(plist)}


@router.get("/o/{org_id}/api/problems")
async def api_problems(org_id: int, request: Request):
    ctx, _org = await org_ctx(request, org_id)
    return problems_payload(org_id, ctx)


def problems_card(ctx: Ctx, org: authz.OrgAccess) -> str:
    """0.9.7: Problemliste wie bei Zabbix – was genau nicht stimmt, wie lange schon, wer sich kümmert."""
    from .. import mesh
    b = f"/o/{org.org_id}"
    perms = {"ack": org.can(authz.ACK), "ticket": org.can(authz.TICKETS), "agents": org.can(authz.AGENTS),
             "remote": org.can(authz.REMOTE) and mesh.enabled(), "exclude": org.can(authz.AGENTS)}
    data = " ".join(f'data-can-{k}="{1 if v else 0}"' for k, v in perms.items())
    chips = "".join(f'<button type="button" class="sev-chip {cls}" data-sev="{key}"><b data-sev-count="{key}">–</b> {label}</button>'
                    for key, cls, label in (("all", "", "Alle"), ("critical", "crit", "Kritisch"), ("warning", "warn", "Warnung"),
                                            ("info", "info", "Info")))
    return f"""<section class="card problems-card" style="margin-bottom:20px">
  <div class="card-head"><div><span class="eyebrow">Jetzt</span><h2>Aktuelle Probleme</h2></div>
  <a class="btn sm ghost" href="{b}/alerts">Alle Alarme →</a></div>
  <div class="sev-bar">{chips}
    <label class="sev-opt"><input type="checkbox" data-hide-acked> Bestätigte ausblenden</label>
    <label class="sev-opt"><input type="checkbox" data-hide-quiet checked> Stille ausblenden <span class="muted">(Wartung, Abhängigkeit)</span></label>
  </div>
  <div class="table-wrap"><table class="problems"><thead><tr><th>Stufe</th><th>Gerät</th><th>Problem</th><th>Seit</th>
  <th class="num">Status / Aktion</th></tr></thead>
  <tbody data-problem-table data-base="{b}" data-csrf="{esc(ctx.csrf)}" {data}></tbody></table></div>
  <template id="prob-icons"><i data-i="ticket">{icon("ticket")}</i><i data-i="monitor">{icon("monitor")}</i><i data-i="pause">{icon("pause")}</i><i data-i="check">{icon("check")}</i></template>
</section>"""


@router.get("/o/{org_id}/api/hosts")
async def api_hosts(org_id: int, request: Request):
    await org_ctx(request, org_id)
    return hosts_payload(org_id)


@router.get("/o/{org_id}/api/services")
async def api_services(org_id: int, request: Request, host_id: int | None = None):
    await org_ctx(request, org_id)
    return services_payload(org_id, host_id)


@router.get("/o/{org_id}/api/summary")
async def api_summary(org_id: int, request: Request):
    await org_ctx(request, org_id)
    return summary_payload(org_id)


@router.get("/o/{org_id}/api/hosts/{asset_id}/series")
async def api_host_series(org_id: int, asset_id: int, request: Request):
    await org_ctx(request, org_id)
    if not repo.get_asset(org_id, asset_id):
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    return repo.asset_series(org_id, asset_id)


@router.get("/o/{org_id}/api/services/{monitor_id}/series")
async def api_service_series(org_id: int, monitor_id: int, request: Request):
    await org_ctx(request, org_id)
    if not repo.get_monitor(org_id, monitor_id):
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    return repo.monitor_series(org_id, monitor_id)


@router.get("/o/{org_id}/api/services/{monitor_id}/values")
async def api_service_values(org_id: int, monitor_id: int, request: Request, range: str = "24h"):
    """Zahlenwerte einer SNMP-Prüfung (Akku, Last, Toner, aktive Ports) für Graphen."""
    await org_ctx(request, org_id)
    if not repo.get_monitor(org_id, monitor_id):
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    from datetime import datetime, timedelta, timezone
    span = {"24h": 1, "7d": 7, "30d": 30}.get(range, 1)
    now = datetime.now(timezone.utc)
    rows = db.all_("""SELECT created_at, details->'values' AS v FROM monitor_results
                      WHERE monitor_id = %s AND organization_id = %s AND created_at >= %s AND details ? 'values'
                      ORDER BY created_at""", (monitor_id, org_id, now - timedelta(days=span)))
    return {"range": range, "level": "raw", "from": (now - timedelta(days=span)).timestamp(), "to": now.timestamp(),
            "points": [{"t": r["created_at"].timestamp(), "v": r["v"] or {}} for r in rows if r["v"]]}


# --------------------------------------------------------------------------- Dashboard

@router.get("/o/{org_id}/", response_class=HTMLResponse)
async def dashboard(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id)
    summ = summary_payload(org_id)
    b = f"/o/{org_id}"
    kpis = "".join(
        f'<div class="card kpi {cls}"><div class="num">{num}</div><div class="value" data-kpi="{key}">–</div><div class="label">{label}</div></div>'
        for num, key, label, cls in (("01", "online", "Online", "ok"), ("02", "offline", "Offline", "bad"),
                                     ("03", "unknown", "Unbekannt", "warn"), ("04", "availability_24h", "Verfügbarkeit 24 h", ""),
                                     ("05", "avg_latency_ms", "Ø Antwortzeit", ""))
    ) + '<div class="card kpi"><div class="num">06</div><div class="value" data-kpi-services>–</div><div class="label">Dienste OK</div></div>'
    actions = (f'<a class="btn" href="{b}/services#neu">{icon("services")} Dienst</a><a class="btn primary" href="{b}/hosts#neu">{icon("plus")} Host hinzufügen</a>'
               if org.can(authz.MANAGE) else "")
    empty = ""
    if summ["summary"]["total"] == 0 and summ["summary"]["services"]["total"] == 0:
        empty = f"""<section class="card"><span class="eyebrow gold">Erste Schritte</span><h2>{esc(org.org_name)} ist noch leer</h2>
<p>Lege Hosts und Dienste an{' oder importiere sie aus einer Neacon-Desktop-Sicherung unter <a href="' + b + '/members">Organisation</a>' if org.can(authz.IMPORT) else ''}.</p></section>"""
    body = f"""{page_head(f"{esc(org.org_name)} · Live-Status", "Dashboard", "Der Zustand dieser Organisation auf einen Blick.", actions)}
{flash(request)}
<div class="kpis">{kpis}</div>
{empty}
{problems_card(ctx, org)}
<div class="grid grid-main">
  <section class="card" style="margin:0">
    <div class="card-head"><div><span class="eyebrow">Inventar</span><h2>Hosts</h2></div><a class="btn sm ghost" href="{b}/hosts">Alle anzeigen →</a></div>
    <div class="table-wrap"><table><thead><tr><th>Status</th><th>Host</th><th>IP</th><th class="num">Antwort</th><th>Verlauf</th></tr></thead>
    <tbody data-host-table="compact"></tbody></table></div>
    <div class="card-head" style="margin-top:26px"><div><span class="eyebrow">Monitoring</span><h2>Dienste</h2></div><a class="btn sm ghost" href="{b}/services">Alle anzeigen →</a></div>
    <div class="table-wrap"><table><thead><tr><th>Status</th><th>Dienst</th><th>Art</th><th>Ergebnis</th><th>Verlauf</th></tr></thead>
    <tbody data-service-table="compact"></tbody></table></div>
  </section>
  <section class="terminal" style="align-self:start">
    <div class="bar"><i></i><i></i><i></i><span>neacon.log — {esc(org.org_name)}</span></div>
    <div class="body"><div class="ln"><span class="prompt">$</span><span class="msg">neacon events --tail --live</span></div><div data-event-log></div></div>
  </section>
</div>"""
    return _render(ctx, org, "Dashboard", body, active="dashboard", live=True,
                   initial={"hosts": hosts_payload(org_id), "services": services_payload(org_id), **summ,
                            **problems_payload(org_id, ctx)})


# --------------------------------------------------------------------------- Hosts

def probe_select(org_id: int, current: int | None) -> str:
    """Auswahl „Geprüft von“: Neacon Server oder ein Agent dieser Organisation (Standort-Probe)."""
    from .. import agents
    choices = agents.probe_choices(org_id)
    if not choices and not current:
        return ""
    opts = '<option value="">Neacon Server (zentral)</option>' + "".join(
        f'<option value="{c["id"]}"{" selected" if c["id"] == current else ""}>Agent: {esc(c["name"])}{"" if c["online"] else " (offline)"}</option>'
        for c in choices)
    return (f'<label class="field">Geprüft von<select name="probe">{opts}</select>'
            '<span class="hint">Agent = Prüfung direkt im Netz vor Ort (Standort-Probe)</span></label>')


def apply_probe(org_id: int, table: str, item_id: int, form, ip: str | None) -> None:
    from .. import agents
    raw = str(form.get("probe", "")) if "probe" in form else None
    if raw is None:
        return
    agent_id = int(raw) if raw.isdigit() else None
    try:
        agents.assign_check(org_id, agent_id, ip)
    except agents.AgentError as exc:
        raise CheckConfigError(str(exc)) from exc
    with db.tx() as con:
        con.execute(f"UPDATE {table} SET probe_agent_id = %s, lease_owner = NULL, lease_until = NULL WHERE id = %s AND organization_id = %s",
                    (agent_id, item_id, org_id))


def parent_select(org_id: int, a: dict | None) -> str:
    """„Hängt ab von“: übergeordneter Host (Router, Switch, Hypervisor)."""
    current = a.get("parent_asset_id") if a else None
    opts = '<option value="">— keiner —</option>' + "".join(
        f'<option value="{h["id"]}"{" selected" if h["id"] == current else ""}>{esc(h["label"] or h["ip"])} ({esc(h["ip"])})</option>'
        for h in repo.list_assets(org_id) if not a or h["id"] != a["id"])
    return (f'<label class="field">Hängt ab von<select name="parent">{opts}</select>'
            '<span class="hint">Fällt dieser Host aus, wird ein Ausfall hier nicht einzeln gemeldet</span></label>')


def apply_parent(org_id: int, asset_id: int, form) -> None:
    if "parent" not in form:
        return
    raw = str(form.get("parent", ""))
    parent = int(raw) if raw.isdigit() else None
    with db.tx() as con:
        if parent is not None:
            if parent == asset_id:
                raise CheckConfigError("Ein Host kann nicht von sich selbst abhängen.")
            seen, cur = set(), parent
            while cur is not None:
                row = con.execute("SELECT id, parent_asset_id FROM assets WHERE id = %s AND organization_id = %s",
                                  (cur, org_id)).fetchone()
                if not row:
                    raise CheckConfigError("Übergeordneter Host nicht gefunden.")
                if row["parent_asset_id"] == asset_id or cur in seen:
                    raise CheckConfigError("Diese Abhängigkeit ergäbe einen Kreis (A hängt von B ab, B von A).")
                seen.add(cur)
                cur = row["parent_asset_id"]
        con.execute("UPDATE assets SET parent_asset_id = %s WHERE id = %s AND organization_id = %s", (parent, asset_id, org_id))


def dependency_map(assets: list[dict]) -> dict[int, str]:
    """{asset_id: Name des gestörten übergeordneten Hosts} für Hosts, deren Kette gerade ein Problem hat."""
    by_id = {a["id"]: a for a in assets}
    out = {}
    for a in assets:
        cur, depth = a.get("parent_asset_id"), 0
        while cur and depth < 8:
            p = by_id.get(cur)
            if not p:
                break
            if p["enabled"] and (p["status"] == "offline" or p["fail_streak"] > 0):
                out[a["id"]] = p["label"] or p["ip"]
                break
            cur, depth = p.get("parent_asset_id"), depth + 1
    return out


def host_form(a: dict | None = None, org_id: int | None = None) -> str:
    def v(k, d=""):
        return esc(a[k]) if a is not None and a[k] is not None else esc(d)

    interval = a["interval_seconds"] if a else 300
    return f"""<div class="form-grid">
  <label class="field">IP-Adresse<input name="ip" class="mono" value="{v('ip')}" placeholder="10.0.0.52" required autocomplete="off"></label>
  <label class="field">Name / Label<input name="label" value="{v('label')}" placeholder="Jellyfin" maxlength="80"></label>
  <label class="field">Rolle<input name="role" value="{v('role')}" placeholder="Media-Server, Router, NAS …" maxlength="80"></label>
  <label class="field">Prüfintervall (Sekunden)<input name="interval" type="number" min="60" max="86400" value="{interval}"><span class="hint">Mindestens 60 s · Standard 300 s</span></label>
  {probe_select(org_id, a["probe_agent_id"] if a else None) if org_id else ""}
  {parent_select(org_id, a) if org_id else ""}
  <label class="field full">TCP-Ports<input name="ports" class="mono" value="{v('ports')}" placeholder="{DEFAULT_PORT_TEXT}"><span class="hint">Kommagetrennt, max. 32 · leer = Standardports</span></label>
  <label class="field full">Notizen<textarea name="notes" maxlength="4000" placeholder="Standort, VM/CT, Zweck …">{v('notes')}</textarea></label>
</div>"""


def _host_values(form) -> dict:
    try:
        ip = validate_ip(str(form.get("ip", "")))
        ports_raw = str(form.get("ports", ""))
        validate_ports(ports_to_checks(parse_port_list(ports_raw)))
        ports = ",".join(str(p) for p in parse_port_list(ports_raw)) if ports_raw.strip() else ""
        interval = int(str(form.get("interval") or 300))
    except (ValueError, ScanInputError) as exc:
        raise CheckConfigError(str(exc)) from exc
    if not 60 <= interval <= 86400:
        raise CheckConfigError("Das Prüfintervall muss zwischen 60 und 86400 Sekunden liegen.")
    return {"ip": ip, "label": str(form.get("label", "")).strip()[:80], "role": str(form.get("role", "")).strip()[:80],
            "notes": str(form.get("notes", "")).strip()[:4000], "ports": ports, "interval": interval}


@router.get("/o/{org_id}/hosts", response_class=HTMLResponse)
async def hosts_page(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id)
    manage = org.can(authz.MANAGE)
    dialog = f"""<dialog id="host-dialog"><form method="post" action="/o/{org_id}/hosts">{csrf_field(ctx)}
  <div class="dlg-head"><div><span class="eyebrow">{esc(org.org_name)}</span><h2>Host hinzufügen</h2></div><button class="btn ghost sm" type="button" data-close>✕</button></div>
  <div class="dlg-body"><div class="notice" style="margin-bottom:18px">{icon("shield")}<div>Überwache nur Geräte, die diese Organisation verwaltet oder die ihr ausdrücklich prüfen dürft. Geprüft wird vom Neacon-Server oder von einem Agenten vor Ort.</div></div>{host_form(None, org_id)}</div>
  <div class="dlg-foot"><button class="btn ghost" type="button" data-close>Abbrechen</button><button class="btn primary" type="submit">{icon("check")} Speichern</button></div>
</form></dialog>""" if manage else ""
    body = f"""{page_head(f"{esc(org.org_name)} · Inventar", "Hosts", "Geräte dieser Organisation. Ein Klick öffnet Verlauf, Notizen und Dienste.",
                     f'<button class="btn primary" type="button" data-open-dialog="host-dialog">{icon("plus")} Host hinzufügen</button>' if manage else "")}
{flash(request)}
<section class="card">
  <div class="card-head"><div class="toolbar">
    <div class="search">{icon("search")}<input id="host-search" type="search" placeholder="Suchen: IP, Name, Rolle, Port …" autocomplete="off"></div>
    <div class="chips"><button class="chip active" data-filter="all">Alle</button><button class="chip" data-filter="online">Online</button>
    <button class="chip" data-filter="offline">Offline</button><button class="chip" data-filter="unknown">Unbekannt</button><button class="chip" data-filter="paused">Pausiert</button></div>
  </div></div>
  <div class="table-wrap"><table><thead><tr><th>Status</th><th>Host</th><th>IP</th><th>Offene Ports</th><th class="num">Antwort</th><th>Verlauf</th><th>Letzte Prüfung</th></tr></thead>
  <tbody data-host-table="full"></tbody></table></div>
</section>
{dialog}"""
    return _render(ctx, org, "Hosts", body, active="hosts", live=True, initial={"hosts": hosts_payload(org_id)})


@router.post("/o/{org_id}/hosts")
async def create_host(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MANAGE)
    form = await request.form()
    try:
        v = _host_values(form)
        if form.get("probe"):
            from .. import agents
            try:
                agents.assign_check(org_id, int(str(form.get("probe"))) if str(form.get("probe")).isdigit() else None, v["ip"])
            except agents.AgentError as exc:
                raise CheckConfigError(str(exc)) from exc
        aid = repo.create_asset(org_id, ip=v["ip"], label=v["label"], role=v["role"], notes=v["notes"], ports=v["ports"],
                                interval=v["interval"], actor_label=ctx.user["email"])
        apply_probe(org_id, "assets", aid, form, v["ip"])
        apply_parent(org_id, aid, form)
    except (CheckConfigError, repo.Conflict) as exc:
        return redirect(f"/o/{org_id}/hosts", err=str(exc))
    audit.write("asset.created", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="asset", object_id=aid, details={"ip": v["ip"]})
    return redirect(f"/o/{org_id}/hosts/{aid}", msg="created")


def _get_asset_or_404(org_id: int, asset_id: int) -> dict:
    a = repo.get_asset(org_id, asset_id)
    if not a:
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    return a


@router.get("/o/{org_id}/hosts/{asset_id}", response_class=HTMLResponse)
async def host_detail(org_id: int, asset_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id)
    a = _get_asset_or_404(org_id, asset_id)
    b = f"/o/{org_id}"
    manage, check = org.can(authz.MANAGE), org.can(authz.CHECK)
    title = a["label"] or a["ip"]
    checks = repo.asset_checks(org_id, asset_id, 15)
    events = repo.recent_events(org_id, 30, asset_id=asset_id)
    rows = "".join(
        f"<tr><td>{fmt_dt(c['created_at'])}</td><td>{_pill(c['status'])}</td><td class='num'>{fmt_ms(c['latency_ms'])}</td>"
        f"<td>{_ports(c['open_ports'])}</td><td><span class='muted'>{esc(c['error']) or '–'}</span></td></tr>" for c in checks
    ) or "<tr><td colspan='5'><div class='empty'><div class='big'>$ neacon checks</div>Noch keine Prüfungen – der Worker prüft in wenigen Sekunden.</div></td></tr>"
    ev = "".join(f"<div class='ln {esc(e['event_type'])}'><span class='t'>{fmt_short(e['created_at'])}</span><span class='msg'><b>{esc(EVENT_LABELS.get(e['event_type'], e['event_type']))}</b> {esc(e['message'])}</span></div>" for e in events)
    toggle = f'{icon("pause")} Pausieren' if a["enabled"] else f'{icon("play")} Fortsetzen'
    actions = f'<a class="btn ghost" href="{b}/hosts">{icon("back")} Zurück</a>'
    if check:
        actions += f'<button class="btn primary" type="button" id="check-now" data-check-url="{b}/hosts/{asset_id}/check">{icon("refresh")} Jetzt prüfen</button>'
    if manage:
        actions += (f'<form class="inline-form" method="post" action="{b}/hosts/{asset_id}/toggle">{csrf_field(ctx)}<button class="btn" type="submit">{toggle}</button></form>'
                    + _quick_maint(ctx, org, f"a:{asset_id}", f"{b}/hosts/{asset_id}") +
                    f'<button class="btn" type="button" data-open-dialog="edit-dialog">{icon("edit")} Bearbeiten</button>'
                    f'<form class="inline-form" method="post" action="{b}/hosts/{asset_id}/delete" data-confirm="Host {esc(title)} ({esc(a["ip"])}) mit Verlauf endgültig löschen?" data-confirm-ok="Endgültig löschen">{csrf_field(ctx)}<button class="btn danger" type="submit">{icon("trash")} Löschen</button></form>')
    meta = "".join(f"<div><dt>{k}</dt><dd>{val}</dd></div>" for k, val in (
        ("IP-Adresse", f"<code>{esc(a['ip'])}</code>"), ("Hostname", esc(a["hostname"]) or "–"), ("Rolle", esc(a["role"]) or "–"),
        ("Geprüft von", _probe_label(org_id, a)),
        ("Gerät mit Agent", _device_label(org_id, a)),
        ("Hängt ab von", _parent_label(org_id, a)),
        ("Antwortzeit", fmt_ms(a["latency_ms"])), ("Letzte Prüfung", fmt_ago(a["last_check_at"])),
        ("Zuletzt online", fmt_ago(a["last_seen_at"]) if a["last_seen_at"] else "–"),
        ("Intervall", f"alle {fmt_interval(a['interval_seconds'])}" + ("" if a["enabled"] else " · pausiert")),
        ("Geprüfte Ports", f"<code>{esc(a['ports'] or 'Standard')}</code>")))
    svc_dialog = service_dialog(ctx, org_id, asset_id) if manage else ""
    body = f"""{page_head(f"Host · {esc(a['ip'])}", esc(title) + " " + _confirm_pill(a), esc(a["role"]), actions)}
{flash(request)}
<section class="card"><div class="card-head"><div><span class="eyebrow">Überblick</span><h2>Offene Ports</h2></div></div>{_ports(a['open_ports'])}<dl class="meta">{meta}</dl></section>
<div class="grid grid-main">
  <section class="card" style="margin:0"><div class="card-head"><div><span class="eyebrow">Antwortzeit</span><h2>Latenz-Verlauf</h2></div></div>
    <svg class="chart" id="latency-chart" data-host="{asset_id}" data-series-url="{b}/api/hosts/{asset_id}/series"></svg></section>
  <section class="card" style="margin:0"><div class="card-head"><div><span class="eyebrow">Dokumentation</span><h2>Notizen</h2></div></div>
    {f'<div class="notes">{esc(a["notes"])}</div>' if a['notes'] else '<p>Keine Notizen.</p>'}</section>
</div>
<section class="card" style="margin-top:20px">
  <div class="card-head"><div><span class="eyebrow">Monitoring</span><h2>Dienste dieses Hosts</h2></div>
  {f'<button class="btn sm" type="button" data-open-dialog="service-dialog">{icon("plus")} Dienst hinzufügen</button>' if manage else ''}</div>
  <div class="table-wrap"><table><thead><tr><th>Status</th><th>Dienst</th><th>Art</th><th>Ergebnis</th><th>Verlauf</th></tr></thead>
  <tbody data-service-table="compact" data-host-id="{asset_id}"></tbody></table></div>
</section>
<div class="grid grid-main" style="margin-top:20px">
  <section class="card" style="margin:0"><div class="card-head"><div><span class="eyebrow">Prüfungen</span><h2>Verlauf</h2></div></div>
    <div class="table-wrap"><table><thead><tr><th>Zeit</th><th>Status</th><th class="num">Antwort</th><th>Offene Ports</th><th>Hinweis</th></tr></thead><tbody>{rows}</tbody></table></div></section>
  <section class="terminal" style="align-self:start"><div class="bar"><i></i><i></i><i></i><span>events — {esc(a['ip'])}</span></div>
    <div class="body">{ev or "<div class='ln'><span class='msg muted'>Noch keine Ereignisse.</span></div>"}<div class="ln"><span class="prompt">$</span><span class="cursor-blink"></span></div></div></section>
</div>
{f'''<dialog id="edit-dialog"><form method="post" action="{b}/hosts/{asset_id}">{csrf_field(ctx)}
  <div class="dlg-head"><div><span class="eyebrow">Host bearbeiten</span><h2>{esc(title)}</h2></div><button class="btn ghost sm" type="button" data-close>✕</button></div>
  <div class="dlg-body">{host_form(a, org_id)}</div>
  <div class="dlg-foot"><button class="btn ghost" type="button" data-close>Abbrechen</button><button class="btn primary" type="submit">{icon("check")} Speichern</button></div>
</form></dialog>''' if manage else ''}
{svc_dialog}"""
    return _render(ctx, org, title, body, active="hosts", live=True, initial={"services": services_payload(org_id, asset_id)})


@router.post("/o/{org_id}/hosts/{asset_id}")
async def update_host(org_id: int, asset_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MANAGE)
    _get_asset_or_404(org_id, asset_id)
    form = await request.form()
    try:
        v = _host_values(form)
        if "probe" in form:
            from .. import agents
            try:
                agents.assign_check(org_id, int(str(form.get("probe"))) if str(form.get("probe")).isdigit() else None, v["ip"])
            except agents.AgentError as exc:
                raise CheckConfigError(str(exc)) from exc
        repo.update_asset(org_id, asset_id, ip=v["ip"], label=v["label"], role=v["role"], notes=v["notes"],
                          ports=v["ports"], interval=v["interval"])
        apply_probe(org_id, "assets", asset_id, form, v["ip"])
        apply_parent(org_id, asset_id, form)
    except (CheckConfigError, repo.Conflict) as exc:
        return redirect(f"/o/{org_id}/hosts/{asset_id}", err=str(exc))
    audit.write("asset.updated", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="asset", object_id=asset_id)
    return redirect(f"/o/{org_id}/hosts/{asset_id}", msg="saved")


@router.post("/o/{org_id}/hosts/{asset_id}/toggle")
async def toggle_host(org_id: int, asset_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MANAGE)
    a = _get_asset_or_404(org_id, asset_id)
    repo.set_asset_enabled(org_id, asset_id, not a["enabled"])
    audit.write("asset.toggled", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="asset", object_id=asset_id,
                details={"aktiv": not a["enabled"]})
    return redirect(f"/o/{org_id}/hosts/{asset_id}", msg="resumed" if not a["enabled"] else "paused")


@router.post("/o/{org_id}/hosts/{asset_id}/delete")
async def delete_host(org_id: int, asset_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MANAGE)
    row = repo.delete_asset(org_id, asset_id)
    if not row:
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    audit.write("asset.deleted", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="asset", object_id=asset_id,
                details={"ip": row["ip"], "label": row["label"]})
    return redirect(f"/o/{org_id}/hosts", msg="deleted")


@router.post("/o/{org_id}/hosts/{asset_id}/check")
async def check_host_now(org_id: int, asset_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.CHECK)
    if not repo.request_asset_check(org_id, asset_id):
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    if "application/json" in request.headers.get("accept", "") or request.headers.get("x-csrf-token"):
        return JSONResponse({"queued": True})
    return redirect(f"/o/{org_id}/hosts/{asset_id}", msg="queued")


# --------------------------------------------------------------------------- Dienste

def service_form(org_id: int, m: dict | None = None, asset_id: int | None = None) -> str:
    cfg = (m["config"] if m else {}) or {}
    kind = m["kind"] if m else "http"
    sel = m["asset_id"] if m else asset_id

    def v(k, d=""):
        val = cfg.get(k, d)
        return esc("" if val is None else val)

    def chk(k, d):
        return " checked" if cfg.get(k, d) else ""

    hosts = '<option value="">— keinem Host zugeordnet —</option>' + "".join(
        f'<option value="{a["id"]}"{" selected" if sel == a["id"] else ""}>{esc(a["label"] or a["ip"])} ({esc(a["ip"])})</option>'
        for a in repo.list_assets(org_id))
    radios = "".join(
        f'<label><input type="radio" name="kind" value="{k}"{" checked" if kind == k else ""}{" disabled" if m and kind != k else ""}><span>{label}</span></label>'
        for k, label in SKINDS.items()) + (f'<input type="hidden" name="kind" value="{esc(kind)}">' if m else "")
    dns_opts = "".join(f'<option{" selected" if cfg.get("record_type", "A") == t else ""}>{t}</option>' for t in DNS_TYPES)
    interval = m["interval_seconds"] if m else DEFAULT_INTERVAL["http"]
    snmp = _snmp_fields(cfg if kind == "snmp" else {})
    return f"""<div class="form-grid">
  <div class="field full">Prüfart<div class="seg" data-kind-switch>{radios}</div></div>
  <label class="field">Name<input name="name" value="{esc(m['name']) if m else ''}" maxlength="80" required placeholder="z. B. Nextcloud"></label>
  <label class="field">Zugehöriger Host<select name="host_id">{hosts}</select></label>
  <fieldset class="kind-fields" data-kind="http">
    <label class="field full">URL<input name="url" class="mono" value="{v('url')}" placeholder="https://cloud.example.lan/status.php"></label>
    <label class="field">Erwartete Statuscodes<input name="expected_status" class="mono" value="{v('expected_status', '200-399')}"></label>
    <label class="field">Suchtext (optional)<input name="keyword" value="{v('keyword')}" maxlength="200"></label>
    <label class="check full"><input type="checkbox" name="verify_tls" value="1"{chk('verify_tls', True)}><span><b>Zertifikat prüfen</b> – für selbst signierte Zertifikate deaktivieren</span></label>
  </fieldset>
  <fieldset class="kind-fields" data-kind="tls">
    <label class="field">Host / IP<input name="host" class="mono" value="{v('host')}"></label>
    <label class="field">Port<input name="port" type="number" min="1" max="65535" value="{v('port', 443)}"></label>
    <label class="field">Servername (SNI)<input name="server_name" class="mono" value="{v('server_name')}"></label>
    <label class="field">Warnen ab (Tage)<input name="warn_days" type="number" min="1" max="365" value="{v('warn_days', 21)}"></label>
    <label class="check full"><input type="checkbox" name="require_trusted" value="1"{chk('require_trusted', False)}><span><b>Vertrauenswürdige Kette verlangen</b></span></label>
  </fieldset>
  <fieldset class="kind-fields" data-kind="dns">
    <label class="field">Name<input name="dns_name" class="mono" value="{v('name')}"></label>
    <label class="field">Record-Typ<select name="record_type">{dns_opts}</select></label>
    <label class="field">DNS-Server (optional)<input name="server" class="mono" value="{v('server')}"></label>
    <label class="field">Erwartete Antwort (optional)<input name="expected" class="mono" value="{v('expected')}"></label>
  </fieldset>
  {snmp}
  <label class="field">Prüfintervall (Sekunden)<input name="interval" type="number" min="60" max="86400" value="{interval}"></label>
  {probe_select(org_id, m["probe_agent_id"] if m else None)}
</div>"""


def _snmp_fields(cfg: dict) -> str:
    from ...snmp_check import PROFILES

    def v(k, d=""):
        val = cfg.get(k, d)
        return esc("" if val is None else (", ".join(val) if isinstance(val, list) else val))

    def opt(name, options, current):
        return "".join(f'<option value="{k}"{" selected" if str(current) == k else ""}>{esc(label)}</option>' for k, label in options)

    saved = set(cfg.get("secret_set") or [])
    ph = lambda k, d: "gespeichert – leer lassen zum Beibehalten" if k in saved else d  # noqa: E731
    return f"""<fieldset class="kind-fields" data-kind="snmp">
    <label class="field">Host / IP<input name="snmp_host" class="mono" value="{v('host')}" placeholder="192.168.1.2"></label>
    <label class="field">Geräteprofil<select name="profile" data-dep-src="profile">{opt("profile", PROFILES.items(), cfg.get("profile", "generic"))}</select></label>
    <label class="field">SNMP-Version<select name="snmp_version" data-dep-src="snmp_version">{opt("v", [("2c", "v2c (Community)"), ("3", "v3 (Benutzer, empfohlen)")], cfg.get("version", "2c"))}</select></label>
    <label class="field">Port<input name="snmp_port" type="number" min="1" max="65535" value="{v('port', 161)}"></label>
    <label class="field full" data-dep="snmp_version=2c">Community<input name="community" type="password" autocomplete="new-password" placeholder="{ph('community', 'z. B. public')}"></label>
    <label class="field" data-dep="snmp_version=3">Benutzer<input name="snmp_user" class="mono" value="{v('user')}" autocomplete="off"></label>
    <label class="field" data-dep="snmp_version=3">Sicherheitsstufe<select name="level">{opt("l", [("authPriv", "Authentifiziert + verschlüsselt"), ("authNoPriv", "nur authentifiziert"), ("noAuthNoPriv", "ohne (nicht empfohlen)")], cfg.get("level", "authPriv"))}</select></label>
    <label class="field" data-dep="snmp_version=3">Authentifizierung<select name="auth_proto">{opt("a", [("SHA", "SHA-1"), ("SHA256", "SHA-256"), ("MD5", "MD5 (alt)")], cfg.get("auth_proto", "SHA"))}</select></label>
    <label class="field" data-dep="snmp_version=3">Auth-Passwort<input name="auth_pass" type="password" autocomplete="new-password" placeholder="{ph('auth_pass', 'mind. 8 Zeichen')}"></label>
    <label class="field" data-dep="snmp_version=3">Privacy-Passwort (AES)<input name="priv_pass" type="password" autocomplete="new-password" placeholder="{ph('priv_pass', 'mind. 8 Zeichen')}"></label>
    <label class="field" data-dep="profile=printer">Warnung bei Füllstand ≤ (%)<input name="toner_warn" type="number" min="1" max="90" value="{v('toner_warn', 15)}"></label>
    <label class="field" data-dep="profile=ups">Warnung bei Akkuladung &lt; (%)<input name="charge_warn" type="number" min="1" max="99" value="{v('charge_warn', 50)}"></label>
    <label class="field" data-dep="profile=ups">Warnung bei Last ≥ (%)<input name="load_warn" type="number" min="10" max="100" value="{v('load_warn', 90)}"></label>
    <label class="field full" data-dep="profile=switch">Überwachte Ports (optional)<input name="watch_ports" class="mono" value="{v('watch_ports')}" placeholder="z. B. 1, 24, Uplink, ge-0/0/1">
      <span class="hint">Nummer, Name oder Beschreibung. Ist einer davon nicht verbunden, gibt es eine Warnung.</span></label>
    <p class="hint full" style="margin:0">Neacon liest nur (GET) und ändert nichts am Gerät. Zugangsdaten werden verschlüsselt gespeichert.
      USV auf Batterie oder Akku schwach = Störung · Toner/Port/Last = Warnung.</p>
  </fieldset>"""


def snmp_details(org_id: int, m: dict) -> str:
    d = m.get("details") or {}
    if not d.get("sys"):
        return ""
    sysi = d["sys"]
    facts = [("Gerätename", sysi.get("name")), ("Standort", sysi.get("location")), ("Kontakt", sysi.get("contact")),
             ("Läuft seit", sysi.get("uptime")), ("Beschreibung", (sysi.get("descr") or "")[:160])]
    meta = "".join(f"<div><dt>{k}</dt><dd>{esc(v) or '–'}</dd></div>" for k, v in facts)
    body, chart, port_opts = "", "", ""
    prof = d.get("profile")
    if prof == "ups" and d.get("ups"):
        u = d["ups"]
        tiles = [("Betrieb", u.get("source_label")), ("Akku", f"{u['charge']} %" if u.get("charge") is not None else "–"),
                 ("Restlaufzeit", f"{u['runtime_min']} min" if u.get("runtime_min") is not None else "–"),
                 ("Last", f"{u['load']} %" if u.get("load") is not None else "–"),
                 ("Eingang", f"{u['input_v']} V" if u.get("input_v") is not None else "–"), ("Akkuzustand", u.get("battery_label"))]
        body = '<div class="mtiles">' + "".join(f'<div class="mtile"><span class="v">{esc(v)}</span><span class="l">{esc(k)}</span></div>' for k, v in tiles) + "</div>"
        chart = "ups"
    elif prof == "printer":
        rows = "".join(
            f"<tr><td>{esc(s['desc'])}</td><td style='min-width:180px'>"
            + (f"<div class='progress' style='height:8px'><span style='width:{s['pct']}%'></span></div>" if s.get("pct") is not None else "")
            + f"</td><td class='num'>{str(s['pct']) + ' %' if s.get('pct') is not None else esc(s.get('state') or '–')}</td></tr>"
            for s in d.get("supplies") or [])
        errs = ", ".join(d.get("errors") or []) or "keine"
        body = (f"<p><b>Status:</b> {esc(d.get('printer_status') or '–')} · <b>Meldungen:</b> {esc(errs)}</p>"
                f"<div class='table-wrap'><table><thead><tr><th>Verbrauchsmaterial</th><th>Füllstand</th><th class='num'></th></tr></thead>"
                f"<tbody>{rows or '<tr><td colspan=3>Keine Angaben vom Drucker</td></tr>'}</tbody></table></div>")
        chart = "printer"
    elif prof == "switch":
        ports = d.get("ports") or []
        watched = {w.lower() for w in (m["config"] or {}).get("watch_ports") or []}
        grid = "".join(
            f"<span class='port {('up' if p['oper'] == 'up' else 'down' if p['admin'] == 'up' else 'off')}{' watched' if watched & {p['idx'], p['name'].lower(), p['alias'].lower()} else ''}' "
            f"title='{esc(p['name'])}{(' · ' + esc(p['alias'])) if p['alias'] else ''} · {esc(p['oper'])}{(' · ' + str(p['speed']) + ' Mbit/s') if p['speed'] else ''}'>"
            f"{esc(p['idx'])}</span>" for p in ports if p.get("physical") or len(ports) < 64)
        rows = "".join(
            f"<tr><td class='mono'>{esc(p['idx'])}</td><td>{esc(p['name'])}</td><td>{esc(p['alias']) or '–'}</td>"
            f"<td><span class='pill {'online' if p['oper'] == 'up' else 'offline' if p['admin'] == 'up' else 'paused'}'>{esc(p['oper'])}</span></td>"
            f"<td class='num'>{(str(p['speed']) + ' Mbit/s') if p['speed'] else '–'}</td>"
            f"<td class='num'>{_bps(p.get('rx_bps'))}</td><td class='num'>{_bps(p.get('tx_bps'))}</td></tr>" for p in ports)
        body = (f"<div class='port-grid'>{grid}</div><p class='muted' style='font-size:.8rem'>grün = verbunden · rot = aktiviert, aber nicht verbunden · grau = deaktiviert · Rahmen = überwacht</p>"
                f"<details class='svc-edit'><summary>Alle Ports ({len(ports)})</summary><div class='table-wrap'><table><thead><tr><th>#</th><th>Port</th><th>Beschreibung</th><th>Status</th><th class='num'>Geschwindigkeit</th><th class='num'>Empfangen</th><th class='num'>Gesendet</th></tr></thead><tbody>{rows}</tbody></table></div></details>")
        chart = "switch"
        port_opts = "".join(f'<option value="{esc(p["idx"])}">{esc(p["alias"] or p["name"])}</option>' for p in ports if "rxc" in p)
    figure = (f"""<figure class="mchart" data-snmp-url="/o/{org_id}/api/services/{m['id']}/values" data-snmp-kind="{chart}" style="margin-top:16px">
<figcaption>Verlauf <span class="muted">24 Stunden</span>{(' <select data-snmp-port style="margin-left:10px;font-size:.8rem;width:auto;display:inline-block;padding:4px 30px 4px 10px"><option value="">Bandbreite gesamt</option>' + port_opts + '<option value="ports">Aktive Ports</option></select>') if chart == "switch" and port_opts else ""}</figcaption><div class="mlegend"></div><svg role="img" aria-label="SNMP-Werte"></svg></figure>""" if chart else "")
    from .. import traps
    tr = traps.recent(org_id, m["id"], 15)
    trap_html = ("<details class='svc-edit' style='margin-top:14px'" + (" open" if tr and (datetime.now(timezone.utc) - tr[0]["received_at"]).total_seconds() < 86400 else "")
                 + f"><summary>SNMP-Traps ({len(tr)})</summary><div class='table-wrap'><table><thead><tr><th>Zeit</th><th>Trap</th></tr></thead><tbody>"
                 + "".join(f"<tr><td>{fmt_dt(t['received_at'])}</td><td>{esc(t['summary'])}</td></tr>" for t in tr)
                 + "</tbody></table></div></details>") if tr else ""
    return f"""<section class="card"><div class="card-head"><div><span class="eyebrow">SNMP · {esc(prof or '')}</span><h2>Gerätedaten</h2></div></div>
<dl class="meta" style="margin-top:0">{meta}</dl>{body}{figure}{trap_html}</section>"""


def _bps(v) -> str:
    """Bit/s lesbar (0.9.4: Port-Bandbreite)."""
    if v is None:
        return "–"
    for unit, f in (("Gbit/s", 1e9), ("Mbit/s", 1e6), ("kbit/s", 1e3)):
        if v >= f:
            return f"{v / f:.1f} {unit}".replace(".", ",")
    return f"{int(v)} bit/s"


def service_dialog(ctx: Ctx, org_id: int, asset_id: int | None = None) -> str:
    return f"""<dialog id="service-dialog"><form method="post" action="/o/{org_id}/services">{csrf_field(ctx)}
  <div class="dlg-head"><div><span class="eyebrow">Dienste</span><h2>Dienstprüfung hinzufügen</h2></div><button class="btn ghost sm" type="button" data-close>✕</button></div>
  <div class="dlg-body">{service_form(org_id, None, asset_id)}</div>
  <div class="dlg-foot"><button class="btn ghost" type="button" data-close>Abbrechen</button><button class="btn primary" type="submit">{icon("check")} Speichern</button></div>
</form></dialog>"""


async def _service_values(org_id: int, request: Request, existing: dict | None = None) -> dict:
    form = await request.form()
    kind = str(form.get("kind", ""))
    if kind not in SKINDS:
        raise CheckConfigError("Bitte eine Prüfart wählen.")
    if kind == "snmp":
        from ...snmp_check import normalize_snmp
        from ..monitor_config import seal, unseal
        raw = {"host": form.get("snmp_host", ""), "port": form.get("snmp_port", ""), "version": form.get("snmp_version", "2c"),
               "user": form.get("snmp_user", ""), **{k: form.get(k, "") for k in (
                   "profile", "community", "level", "auth_proto", "auth_pass", "priv_pass", "toner_warn", "charge_warn",
                   "load_warn", "watch_ports")}}
        old = unseal("snmp", existing["config"]) if existing and existing["kind"] == "snmp" else {}
        target, cfg = normalize_snmp({k: str(v) for k, v in raw.items()}, old)
        cfg = seal("snmp", cfg)
        name = str(form.get("name", "")).strip()[:80] or target[:80]
        return {"kind": kind, "name": name, "target": target, "config": cfg, "interval": _interval(form, kind),
                "asset_id": _host_id(form)}
    raw = {k: str(form.get(k, "")) for k in ("url", "expected_status", "keyword", "host", "port", "server_name",
                                             "warn_days", "record_type", "server", "expected")}
    raw["name"] = str(form.get("dns_name", ""))
    raw["verify_tls"] = "1" if form.get("verify_tls") else "0"
    raw["require_trusted"] = "1" if form.get("require_trusted") else "0"
    target, cfg = normalize_config(kind, raw)
    name = str(form.get("name", "")).strip()[:80] or target[:80]
    try:
        interval = int(str(form.get("interval") or DEFAULT_INTERVAL[kind]))
    except ValueError as exc:
        raise CheckConfigError("Das Prüfintervall muss eine Zahl sein.") from exc
    if not 60 <= interval <= 86400:
        raise CheckConfigError("Das Prüfintervall muss zwischen 60 und 86400 Sekunden liegen.")
    host_raw = str(form.get("host_id", "")).strip()
    asset_id = int(host_raw) if host_raw.isdigit() else None
    if host_raw and asset_id is None:
        raise CheckConfigError("Ungültiger Host.")
    return {"kind": kind, "name": name, "target": target, "config": cfg, "interval": interval, "asset_id": asset_id}


def _interval(form, kind: str) -> int:
    try:
        interval = int(str(form.get("interval") or SDEFAULT_INTERVAL[kind]))
    except ValueError as exc:
        raise CheckConfigError("Das Prüfintervall muss eine Zahl sein.") from exc
    if not 60 <= interval <= 86400:
        raise CheckConfigError("Das Prüfintervall muss zwischen 60 und 86400 Sekunden liegen.")
    return interval


def _host_id(form) -> int | None:
    host_raw = str(form.get("host_id", "")).strip()
    if host_raw and not host_raw.isdigit():
        raise CheckConfigError("Ungültiger Host.")
    return int(host_raw) if host_raw else None


@router.get("/o/{org_id}/services", response_class=HTMLResponse)
async def services_page(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id)
    manage = org.can(authz.MANAGE)
    body = f"""{page_head(f"{esc(org.org_name)} · Monitoring", "Dienste", "Webseiten, Zertifikate, DNS und Netzwerkgeräte per SNMP gezielt prüfen.",
                     f'<button class="btn primary" type="button" data-open-dialog="service-dialog">{icon("plus")} Dienst hinzufügen</button>' if manage else "")}
{flash(request)}
<section class="card">
  <div class="card-head"><div class="toolbar">
    <div class="search">{icon("search")}<input id="host-search" type="search" placeholder="Suchen: Name, Ziel, Host …" autocomplete="off"></div>
    <div class="chips"><button class="chip active" data-filter="all">Alle</button><button class="chip" data-filter="online">OK</button>
    <button class="chip" data-filter="warning">Warnung</button><button class="chip" data-filter="offline">Störung</button><button class="chip" data-filter="paused">Pausiert</button></div>
  </div></div>
  <div class="table-wrap"><table><thead><tr><th>Status</th><th>Dienst</th><th>Art</th><th>Ergebnis</th><th class="num">Antwort</th><th>Verlauf</th><th>Letzte Prüfung</th></tr></thead>
  <tbody data-service-table="full"></tbody></table></div>
</section>
{service_dialog(ctx, org_id) if manage else ''}"""
    return _render(ctx, org, "Dienste", body, active="services", live=True, initial={"services": services_payload(org_id)})


@router.post("/o/{org_id}/services")
async def create_service(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MANAGE)
    try:
        v = await _service_values(org_id, request)
        mid = repo.create_monitor(org_id, name=v["name"], kind=v["kind"], target=v["target"], config=v["config"],
                                  interval=v["interval"], asset_id=v["asset_id"])
        try:
            apply_probe(org_id, "monitors", mid, await request.form(), None)
        except CheckConfigError:
            pass  # Dienst bleibt beim Server
    except (CheckConfigError, repo.Conflict) as exc:
        return redirect(f"/o/{org_id}/services", err=str(exc))
    audit.write("monitor.created", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="monitor", object_id=mid,
                details={"art": v["kind"], "ziel": v["target"]})
    return redirect(f"/o/{org_id}/services/{mid}", msg="created")


@router.get("/o/{org_id}/services/{monitor_id}", response_class=HTMLResponse)
async def service_detail(org_id: int, monitor_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id)
    m = repo.get_monitor(org_id, monitor_id)
    if not m:
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    b = f"/o/{org_id}"
    manage, check = org.can(authz.MANAGE), org.can(authz.CHECK)
    results = repo.monitor_results(org_id, monitor_id, 15)
    events = repo.recent_events(org_id, 30, monitor_id=monitor_id)
    rows = "".join(f"<tr><td>{fmt_dt(r['created_at'])}</td><td>{_pill(r['status'], True, STATUS_DE)}</td><td class='summary-text'>{esc(r['summary'])}</td><td class='num'>{fmt_ms(r['latency_ms'])}</td></tr>"
                   for r in results) or "<tr><td colspan='4'><div class='empty'><div class='big'>$ neacon services --history</div>Noch keine Prüfungen.</div></td></tr>"
    ev = "".join(f"<div class='ln {esc(e['event_type'])}'><span class='t'>{fmt_short(e['created_at'])}</span><span class='msg'><b>{esc(EVENT_LABELS.get(e['event_type'], e['event_type']))}</b> {esc(e['message'])}</span></div>" for e in events)
    toggle = f'{icon("pause")} Pausieren' if m["enabled"] else f'{icon("play")} Fortsetzen'
    actions = f'<a class="btn ghost" href="{b}/services">{icon("back")} Zurück</a>'
    if check:
        actions += f'<button class="btn primary" type="button" id="check-now" data-check-url="{b}/services/{monitor_id}/check">{icon("refresh")} Jetzt prüfen</button>'
    if manage:
        actions += (f'<form class="inline-form" method="post" action="{b}/services/{monitor_id}/toggle">{csrf_field(ctx)}<button class="btn" type="submit">{toggle}</button></form>'
                    + _quick_maint(ctx, org, f"m:{monitor_id}", f"{b}/services/{monitor_id}") +
                    f'<button class="btn" type="button" data-open-dialog="edit-service">{icon("edit")} Bearbeiten</button>'
                    f'<form class="inline-form" method="post" action="{b}/services/{monitor_id}/delete" data-confirm="Dienstprüfung „{esc(m["name"])}“ endgültig löschen?" data-confirm-ok="Endgültig löschen">{csrf_field(ctx)}<button class="btn danger" type="submit">{icon("trash")} Löschen</button></form>')
    host_link = f'<a href="{b}/hosts/{m["asset_id"]}">{esc(m["asset_label"] or m["asset_ip"])}</a>' if m["asset_id"] else "–"
    meta = "".join(f"<div><dt>{k}</dt><dd>{val}</dd></div>" for k, val in (
        ("Ergebnis", esc(m["summary"]) or "–"), ("Antwortzeit", fmt_ms(m["latency_ms"])), ("Letzte Prüfung", fmt_ago(m["last_check_at"])),
        ("Zuletzt OK", fmt_ago(m["last_ok_at"]) if m["last_ok_at"] else "–"),
        ("Intervall", f"alle {fmt_interval(m['interval_seconds'])}" + ("" if m["enabled"] else " · pausiert")), ("Host", host_link)))
    body = f"""{page_head(SKINDS[m['kind']] + " · " + esc(m['target']), esc(m['name']) + " " + _confirm_pill(m, STATUS_DE), "", actions)}
{flash(request)}
<section class="card"><dl class="meta" style="margin-top:0">{meta}</dl></section>
{snmp_details(org_id, m) if m['kind'] == 'snmp' else ''}
<div class="grid grid-main">
  <section class="card" style="margin:0"><div class="card-head"><div><span class="eyebrow">Antwortzeit</span><h2>Verlauf</h2></div></div>
    <svg class="chart" id="latency-chart" data-series-url="{b}/api/services/{monitor_id}/series"></svg></section>
  <section class="terminal" style="align-self:start"><div class="bar"><i></i><i></i><i></i><span>events — {esc(m['name'])}</span></div>
    <div class="body">{ev or "<div class='ln'><span class='msg muted'>Noch keine Ereignisse.</span></div>"}<div class="ln"><span class="prompt">$</span><span class="cursor-blink"></span></div></div></section>
</div>
<section class="card" style="margin-top:20px"><div class="card-head"><div><span class="eyebrow">Prüfungen</span><h2>Letzte Ergebnisse</h2></div></div>
  <div class="table-wrap"><table><thead><tr><th>Zeit</th><th>Status</th><th>Ergebnis</th><th class="num">Antwort</th></tr></thead><tbody>{rows}</tbody></table></div></section>
{f'''<dialog id="edit-service"><form method="post" action="{b}/services/{monitor_id}">{csrf_field(ctx)}
  <div class="dlg-head"><div><span class="eyebrow">Dienst bearbeiten</span><h2>{esc(m["name"])}</h2></div><button class="btn ghost sm" type="button" data-close>✕</button></div>
  <div class="dlg-body">{service_form(org_id, m)}</div>
  <div class="dlg-foot"><button class="btn ghost" type="button" data-close>Abbrechen</button><button class="btn primary" type="submit">{icon("check")} Speichern</button></div>
</form></dialog>''' if manage else ''}"""
    return _render(ctx, org, m["name"], body, active="services")


@router.post("/o/{org_id}/services/{monitor_id}")
async def update_service(org_id: int, monitor_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MANAGE)
    m = repo.get_monitor(org_id, monitor_id)
    if not m:
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    try:
        v = await _service_values(org_id, request, m)
        if v["kind"] != m["kind"]:
            raise CheckConfigError("Die Prüfart kann nachträglich nicht geändert werden.")
        repo.update_monitor(org_id, monitor_id, name=v["name"], target=v["target"], config=v["config"],
                            interval=v["interval"], asset_id=v["asset_id"])
        apply_probe(org_id, "monitors", monitor_id, await request.form(), None)
    except (CheckConfigError, repo.Conflict) as exc:
        return redirect(f"/o/{org_id}/services/{monitor_id}", err=str(exc))
    audit.write("monitor.updated", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="monitor", object_id=monitor_id)
    return redirect(f"/o/{org_id}/services/{monitor_id}", msg="saved")


@router.post("/o/{org_id}/services/{monitor_id}/toggle")
async def toggle_service(org_id: int, monitor_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MANAGE)
    m = repo.get_monitor(org_id, monitor_id)
    if not m:
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    repo.set_monitor_enabled(org_id, monitor_id, not m["enabled"])
    audit.write("monitor.toggled", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="monitor", object_id=monitor_id,
                details={"aktiv": not m["enabled"]})
    return redirect(f"/o/{org_id}/services/{monitor_id}", msg="resumed" if not m["enabled"] else "paused")


@router.post("/o/{org_id}/services/{monitor_id}/delete")
async def delete_service(org_id: int, monitor_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MANAGE)
    row = repo.delete_monitor(org_id, monitor_id)
    if not row:
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    audit.write("monitor.deleted", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="monitor", object_id=monitor_id,
                details={"name": row["name"]})
    return redirect(f"/o/{org_id}/services", msg="deleted")


@router.post("/o/{org_id}/services/{monitor_id}/check")
async def check_service_now(org_id: int, monitor_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.CHECK)
    if not repo.request_monitor_check(org_id, monitor_id):
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    if "application/json" in request.headers.get("accept", "") or request.headers.get("x-csrf-token"):
        return JSONResponse({"queued": True})
    return redirect(f"/o/{org_id}/services/{monitor_id}", msg="queued")


# --------------------------------------------------------------------------- Ereignisse

@router.get("/o/{org_id}/events", response_class=HTMLResponse)
async def events_page(org_id: int, request: Request, type: str = ""):
    ctx, org = await org_ctx(request, org_id)
    kind = type if type in EVENT_LABELS else ""
    b = f"/o/{org_id}"
    events = repo.recent_events(org_id, 300, kind or None)
    chips = "".join(f'<a class="chip{" active" if kind == k else ""}" href="{b}/events{("?type=" + k) if k else ""}">{label}</a>'
                    for k, label in [("", "Alle"), ("outage", "Ausfälle"), ("warning", "Warnungen"), ("recovered", "Wiederhergestellt"),
                                     ("metric_critical", "Schwelle kritisch"), ("metric_warning", "Schwelle Warnung"), ("agent_offline", "Agent offline"),
                                     ("status", "Statuswechsel"), ("created", "Angelegt"), ("updated", "Bearbeitet"), ("paused", "Pausiert")])
    pill_cls = {"outage": "offline", "recovered": "online", "status": "online", "warning": "warning", "metric_critical": "offline",
                "metric_warning": "warning", "metric_ok": "online", "agent_offline": "offline", "agent_online": "online"}
    agent_names = {g["id"]: g for g in db.all_("SELECT id, name, hostname FROM agents WHERE organization_id = %s", (org_id,))}
    show_agents = org.can(authz.AGENTS)
    rows = ""
    for e in events:
        if e["monitor_id"] and e["monitor_name"]:
            href, name, sub = f"{b}/services/{e['monitor_id']}", e["monitor_name"], "Dienst"
        elif e["asset_id"] and e["asset_ip"]:
            href, name, sub = f"{b}/hosts/{e['asset_id']}", e["asset_label"] or e["asset_ip"], e["asset_ip"]
        elif e.get("agent_id") and e["agent_id"] in agent_names:
            g = agent_names[e["agent_id"]]
            href, name, sub = (f"{b}/agents/{g['id']}" if show_agents else ""), f"Agent {g['name']}", g["hostname"] or "Agent"
        else:
            continue
        rows += (f"<tr{(' class=' + chr(39) + 'clickable' + chr(39) + ' data-href=' + chr(39) + href + chr(39)) if href else ''}><td>{fmt_dt(e['created_at'])}</td>"
                 f"<td><span class='pill {pill_cls.get(e['event_type'], 'unknown')}'>{esc(EVENT_LABELS.get(e['event_type'], e['event_type']))}</span></td>"
                 f"<td><span class='host-name'>{esc(name)}</span><span class='sub'><code>{esc(sub)}</code></span></td><td>{esc(e['message'])}</td></tr>")
    rows = rows or "<tr><td colspan='4'><div class='empty'><div class='big'>$ neacon events</div>Keine Ereignisse für diesen Filter.</div></td></tr>"
    body = f"""{page_head(f"{esc(org.org_name)} · Protokoll", "Ereignisse", "Ausfälle, Wiederherstellungen und Änderungen.")}
<section class="card"><div class="card-head"><div class="chips">{chips}</div><span class="muted mono" style="font-size:.75rem">max. 300 Einträge</span></div>
<div class="table-wrap"><table><thead><tr><th>Zeit</th><th>Typ</th><th>Host / Dienst</th><th>Meldung</th></tr></thead><tbody>{rows}</tbody></table></div></section>"""
    return _render(ctx, org, "Ereignisse", body, active="events")
