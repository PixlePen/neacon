"""Versionierte JSON-API (v1).

Authentifizierung: Sitzung (Browser; ändernde Aufrufe brauchen ``X-CSRF-Token``) oder persönliches
API-Token im Header ``Authorization: Bearer nct_…`` (Umfang „lesen“ bzw. „lesen + prüfen“).
Organisationsdaten sind nur für Mitglieder sichtbar.
"""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Request

from ..checks import CheckConfigError
from ..config import APP_VERSION
from ..state import is_confirming
from . import audit, authz, db, maintenance, repo
from .config import get_settings
from .tokens import SCOPE_PERMS
from .web.common import get_ctx
from .web.org_views import _host_values, event_api, hosts_payload, org_ctx, services_payload

router = APIRouter(prefix="/api/v1")


def _asset_json(a: dict) -> dict:
    return {k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in a.items()
            if k not in ("lease_owner", "lease_until", "check_requested_at")}


@router.get("/me")
async def me(request: Request):
    ctx = await get_ctx(request)
    u = ctx.user
    return {"id": u["id"], "email": u["email"], "display_name": u["display_name"], "platform_admin": u["is_platform_admin"],
            "mfa_enabled": u["mfa_enabled"], "organizations": [{"id": o["id"], "name": o["name"], "role": o["role"]} for o in ctx.orgs],
            "server_version": APP_VERSION}


@router.get("/organizations")
async def organizations(request: Request):
    ctx = await get_ctx(request)
    return [{"id": o["id"], "name": o["name"], "role": o["role"]} for o in ctx.orgs]


@router.get("/organizations/{org_id}/summary")
async def org_summary(org_id: int, request: Request):
    await org_ctx(request, org_id)
    return repo.summary(org_id)


@router.get("/organizations/{org_id}/assets")
async def list_assets(org_id: int, request: Request):
    await org_ctx(request, org_id)
    return hosts_payload(org_id)


@router.get("/organizations/{org_id}/assets/{asset_id}")
async def get_asset(org_id: int, asset_id: int, request: Request):
    await org_ctx(request, org_id)
    a = repo.get_asset(org_id, asset_id)
    if not a:
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    return _asset_json(a)


@router.post("/organizations/{org_id}/assets", status_code=201)
async def create_asset(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MANAGE)
    try:
        payload = await request.json()
        if not isinstance(payload, dict):
            raise CheckConfigError("JSON-Objekt erwartet.")
        v = _host_values({k: str(payload.get(k, "")) for k in ("ip", "label", "role", "notes", "ports", "interval")})
        aid = repo.create_asset(org_id, ip=v["ip"], label=v["label"], role=v["role"], notes=v["notes"], ports=v["ports"],
                                interval=v["interval"], actor_label=ctx.user["email"])
    except (CheckConfigError, repo.Conflict, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    audit.write("asset.created", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="asset", object_id=aid, details={"ip": v["ip"], "api": True})
    return _asset_json(repo.get_asset(org_id, aid))


@router.delete("/organizations/{org_id}/assets/{asset_id}", status_code=204)
async def delete_asset(org_id: int, asset_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MANAGE)
    row = repo.delete_asset(org_id, asset_id)
    if not row:
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    audit.write("asset.deleted", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="asset", object_id=asset_id, details={"api": True})


@router.get("/organizations/{org_id}/monitors")
async def list_monitors(org_id: int, request: Request):
    await org_ctx(request, org_id)
    return services_payload(org_id)


@router.get("/organizations/{org_id}/events")
async def list_events(org_id: int, request: Request, limit: int = 100):
    await org_ctx(request, org_id)
    return [event_api(e) for e in repo.recent_events(org_id, max(1, min(limit, 500)))]


# --------------------------------------------------------------------------- 0.8: Übersicht, Prüfen, Wartung

def _problems(org_id: int, maint: dict) -> list[dict]:
    """Bestätigte Probleme (offline/Warnung) und laufende Bestätigungen einer Organisation."""
    out = []
    from . import agents
    off = agents.offline_agent_ids(org_id)
    down = agents.shutdown_agent_ids(org_id)
    asset_dev = {}
    from .web.org_views import _monitor_dep, dependency_map
    alist = repo.list_assets(org_id)
    amap_ = {a["id"]: a for a in alist}
    deps = dependency_map(alist)
    for a in alist:
        asset_dev[a["id"]] = a.get("device_agent_id")
        if not a["enabled"]:
            continue
        confirming = is_confirming(a)
        if a["status"] == "offline" or confirming:
            out.append({"type": "asset", "id": a["id"], "name": a["label"] or a["ip"], "ip": a["ip"],
                        "status": a["status"], "confirming": confirming,
                        "maintenance": maintenance.covers(maint, a["id"], None),
                        "probe_offline": bool(a.get("probe_agent_id") and a["probe_agent_id"] in off),
                        "shutdown": bool(a.get("device_agent_id") and a["device_agent_id"] in down),
                        "unreachable_via": deps.get(a["id"], ""),
                        "since": a["last_seen_at"].isoformat() if a["last_seen_at"] else None})
    for ag in db.all_("SELECT id, name, hostname, last_seen_at FROM agents WHERE organization_id = %s AND status = 'active' AND NOT online AND shutdown_at IS NULL",
                      (org_id,)):
        out.append({"type": "agent", "id": ag["id"], "name": f"Agent {ag['name']}", "ip": None, "status": "offline",
                    "confirming": False, "maintenance": False, "summary": "meldet sich nicht",
                    "since": ag["last_seen_at"].isoformat() if ag["last_seen_at"] else None})
    from . import metrics
    for p in metrics.active_problems(org_id):
        if p["agent_status"] != "active":
            continue
        out.append({"type": "metric", "id": f"t{p['trigger_id']}-a{p['agent_id']}-{p['subject']}", "agent_id": p["agent_id"],
                    "name": f"{p['agent_name']} · {metrics.problem_label(p)}", "ip": None,
                    "status": "offline" if p["severity"] == "critical" else "warning", "severity": p["severity"],
                    "confirming": False, "summary": metrics.problem_summary(p),
                    "maintenance": maintenance.covers(maint, None, None, None, p["agent_id"]),
                    "shutdown": p["agent_id"] in down,
                    "since": p["since"].isoformat()})
    for m in repo.list_monitors(org_id):
        if not m["enabled"]:
            continue
        confirming = is_confirming(m)
        if m["status"] in ("offline", "warning") or confirming:
            out.append({"type": "monitor", "id": m["id"], "name": m["name"], "ip": m["asset_ip"],
                        "status": m["status"], "confirming": confirming, "summary": m["summary"],
                        "maintenance": maintenance.covers(maint, None, m["id"], m["asset_id"]),
                        "probe_offline": bool(m.get("probe_agent_id") and m["probe_agent_id"] in off),
                        "shutdown": bool(asset_dev.get(m["asset_id"]) and asset_dev.get(m["asset_id"]) in down),
                        "unreachable_via": _monitor_dep(m, amap_, deps),
                        "since": m["last_ok_at"].isoformat() if m["last_ok_at"] else None})
    from . import alerts
    open_ = alerts.open_by_key(org_id)
    # 0.9.7: Probleme aus der Problemerkennung (Dienste, Updates, Neustart, Virenschutz …) – Info zählt nicht als Störung
    for a in open_.values():
        if a["kind"] != "agent" or a["alert_key"].count(":") < 2 or a["severity"] not in ("warning", "critical"):
            continue
        out.append({"type": "problem", "id": a["id"], "agent_id": a["agent_id"], "name": a["title"], "ip": None,
                    "status": "offline" if a["severity"] == "critical" else "warning", "severity": a["severity"],
                    "confirming": False, "summary": a["last_message"].split(": ", 1)[-1],
                    "maintenance": bool(a["quiet"]), "shutdown": a["agent_id"] in down,
                    "since": a["opened_at"].isoformat()})
    for p in out:
        if p["type"] == "problem":
            a = next((x for x in open_.values() if x["id"] == p["id"]), None)
        else:
            key = (f"metric:{p['agent_id']}:{p['id'].split('-')[0][1:]}:{p['id'].split('-', 2)[2]}" if p["type"] == "metric"
                   else f"{p['type']}:{p['id']}")
            a = open_.get(key)
        p["alert_id"] = a["id"] if a else None
        p["acked_by"] = (a["acked_by"] or None) if a and a["acked_at"] else None
    return out


@router.get("/overview")
async def overview(request: Request):
    """Kompakte Gesamtübersicht über alle erreichbaren Organisationen (für Neacon Desktop und Skripte)."""
    ctx = await get_ctx(request)
    orgs = []
    totals = {"offline": 0, "warning": 0, "online": 0, "hosts": 0, "services": 0}
    for o in ctx.orgs:
        s = repo.summary(o["id"])
        maint = maintenance.active_targets(o["id"])
        problems = _problems(o["id"], maint)
        quiet = lambda p: p["maintenance"] or p.get("shutdown") or p.get("unreachable_via")  # noqa: E731
        offline = sum(1 for p in problems if p["status"] == "offline" and not quiet(p))
        warning = sum(1 for p in problems if p["status"] == "warning" and not quiet(p))
        totals["offline"] += offline
        totals["warning"] += warning
        totals["online"] += s["online"] + s["services"]["online"]
        totals["hosts"] += s["total"]
        totals["services"] += s["services"]["total"]
        role_ok = authz.ASSET_IMPORT in authz.PERMISSIONS.get(o["role"], frozenset())
        scope_ok = not ctx.token or authz.ASSET_IMPORT in SCOPE_PERMS[ctx.token["scope"]]
        orgs.append({"id": o["id"], "name": o["name"], "role": o["role"], "summary": s, "problems": problems,
                     "can_import": role_ok and scope_ok,
                     "maintenance": [{"id": w["id"], "title": w["title"]} for w in maint["windows"]],
                     "url": f"{get_settings().public_url}/o/{o['id']}/"})
    return {"server": {"name": get_settings().instance_name, "version": APP_VERSION, "url": get_settings().public_url},
            "user": {"email": ctx.user["email"], "display_name": ctx.user["display_name"]},
            "token": {"scope": ctx.token["scope"], "name": ctx.token["name"]} if ctx.token else None,
            "totals": totals, "organizations": orgs,
            "generated_at": datetime.now(timezone.utc).isoformat()}


@router.post("/organizations/{org_id}/assets/{asset_id}/check", status_code=202)
async def check_asset(org_id: int, asset_id: int, request: Request):
    await org_ctx(request, org_id, authz.CHECK)
    if not repo.request_asset_check(org_id, asset_id):
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    return {"queued": True}


@router.post("/organizations/{org_id}/monitors/{monitor_id}/check", status_code=202)
async def check_monitor(org_id: int, monitor_id: int, request: Request):
    await org_ctx(request, org_id, authz.CHECK)
    if not repo.request_monitor_check(org_id, monitor_id):
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    return {"queued": True}


@router.get("/organizations/{org_id}/siem/live")
async def siem_live(org_id: int, request: Request, since: int = 0, minutes: int = 60):
    """1.1: Daten der SIEM-Live-Zentrale (dieselben wie im Browser) – auch für die Neacon Desktop App."""
    import asyncio
    import json as _json
    from . import siem
    await org_ctx(request, org_id, authz.SIEM)
    return _json.loads(_json.dumps(await asyncio.to_thread(siem.live, org_id, since, minutes=minutes), default=str))


@router.get("/organizations/{org_id}/threats")
async def list_threats(org_id: int, request: Request):
    """0.9.11: Sicherheitslage – Treffer im eigenen Bestand und die neuesten ausgenutzten Lücken (Techniker, Org-Admin)."""
    from . import distro, threats
    await org_ctx(request, org_id, authz.THREATS)

    def program(p: dict) -> dict:
        ts = list(p["threats"].values())
        return {"software": p["software"], "fixed": p["fix"], "exploited": p["exploited"], "count": len(ts),
                "cves": [{"id": t["threat_id"], "cve": t["cve"] or t["ext_id"]} for t in ts[:5]],
                "devices": [{"agent_id": d["agent_id"], "name": d["agent_name"], "version": d["version"]} for d in p["devices"].values()][:200]}

    latest, _ = threats.listing(org_id, "exploited", "", 1, 15)
    st = threats.state()
    labels = {**threats.SOURCES, **{distro.state_key(*k): distro.title(*k) for k in distro.in_use()}}
    return {
        "enabled": threats.enabled(), "numbers": threats.numbers(org_id),
        "affected": [program(p) for p in threats.programs(org_id, "affected")],
        "possible": [program(p) for p in threats.programs(org_id, "possible")],
        "linux": [{"agent_id": d["id"], "name": d["name"], "system": d["system"], "state": d["state"], "error": d["error"], "exploited": d["hot"],
                   "count": len(d["packages"]), "command": distro.COMMAND[d["key"][0]] if d["key"] else "",
                   "packages": [{"name": f["source"], "installed": f["installed"], "fixed": f["fixed"], "exploited": bool(f["hot"]),
                                 "cves": list(dict.fromkeys([*f["hot"], *f["cves"]]))[:5]} for f in d["packages"][:100]]} for d in distro.devices(org_id)],
        "latest": [{"id": t["id"], "cve": t["cve"] or t["ext_id"], "title": t["title"], "severity": t["severity"], "score": t["score"],
                    "ransomware": t["ransomware"], "date": t["published_at"].date().isoformat(), "devices": t["hit"]} for t in latest],
        "sources": [{"name": label, "ok": datetime.fromtimestamp(float((st.get(k) or {})["ok"]), timezone.utc).isoformat() if (st.get(k) or {}).get("ok") else None,
                     "error": (st.get(k) or {}).get("error") or ""} for k, label in labels.items()],
    }


@router.get("/organizations/{org_id}/maintenance")
async def list_maintenance(org_id: int, request: Request):
    await org_ctx(request, org_id)
    out = []
    for w in db.all_("SELECT * FROM maintenance_windows WHERE organization_id = %s ORDER BY starts_at", (org_id,)):
        occ = maintenance.occurrence(w)
        out.append({"id": w["id"], "title": w["title"], "repeat_weekly": w["repeat_weekly"], "asset_id": w["asset_id"],
                    "monitor_id": w["monitor_id"], "active": maintenance.is_active(w),
                    "next_start": occ[0].isoformat() if occ else None, "next_end": occ[1].isoformat() if occ else None})
    return out


MAX_IMPORT = 1024


@router.post("/organizations/{org_id}/assets/import")
async def import_assets(org_id: int, request: Request):
    """Mehrere Hosts auf einmal anlegen (z. B. aus einem Netzwerkscan von Neacon Desktop).

    Vorhandene IPs werden übersprungen – bestehende Hosts werden nie verändert.
    Body: ``{"source": "…", "hosts": [{"ip": "192.168.1.10", "label": "NAS", "ports": "22,443"}, …]}``
    """
    ctx, org = await org_ctx(request, org_id, authz.ASSET_IMPORT)
    try:
        payload = await request.json()
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="JSON erwartet.") from exc
    hosts = payload.get("hosts") if isinstance(payload, dict) else None
    if not isinstance(hosts, list) or not hosts:
        raise HTTPException(status_code=422, detail="Liste „hosts“ fehlt oder ist leer.")
    if len(hosts) > MAX_IMPORT:
        raise HTTPException(status_code=422, detail=f"Höchstens {MAX_IMPORT} Hosts pro Aufruf.")
    source = str(payload.get("source", ""))[:120]
    created, skipped, errors = [], 0, []
    existing = {a["ip"] for a in repo.list_assets(org_id)}
    for h in hosts:
        if not isinstance(h, dict):
            errors.append({"ip": None, "fehler": "Eintrag ist kein Objekt."})
            continue
        try:
            v = _host_values({"ip": str(h.get("ip", "")), "label": str(h.get("label", ""))[:80], "role": "",
                              "notes": f"Übernommen aus {source}" if source else "", "ports": str(h.get("ports", "")), "interval": ""})
        except (CheckConfigError, ValueError) as exc:
            errors.append({"ip": str(h.get("ip", ""))[:64], "fehler": str(exc)})
            continue
        if v["ip"] in existing:
            skipped += 1
            continue
        try:
            aid = repo.create_asset(org_id, ip=v["ip"], label=v["label"], role=v["role"], notes=v["notes"], ports=v["ports"],
                                    interval=v["interval"], actor_label=ctx.user["email"])
        except repo.Conflict:
            skipped += 1
            continue
        existing.add(v["ip"])
        created.append({"id": aid, "ip": v["ip"]})
    audit.write("import.scan", actor=ctx.user, org_id=org_id, ip=ctx.ip, details={
        "quelle": source or "API", "angelegt": len(created), "uebersprungen": skipped, "fehler": len(errors),
        "token": bool(ctx.token)})
    return {"created": len(created), "skipped": skipped, "errors": errors[:20], "hosts": created}
