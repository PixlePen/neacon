"""API für Neacon Agents: ``/agent/v1/…`` – nur für Agenten, nie für Benutzer.

Authentifizierung: ``Authorization: Bearer nca_<id>.<geheimnis>`` (außer bei der Registrierung).
Es gibt bewusst keine Endpunkte, über die der Server dem Agenten Befehle geben könnte – der Agent
holt sich nur seine Prüfziele und liefert Heartbeat, Inventar und Ergebnisse.
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request

from ..config import APP_VERSION
from . import agent_jobs, agents, audit, metrics
from .web.auth_views import throttled
from .web.common import client_ip

router = APIRouter(prefix="/agent/v1")
MAX_BODY = 256 * 1024


async def _json(request: Request, limit: int = MAX_BODY) -> dict:
    body = await request.body()
    if len(body) > limit:
        raise HTTPException(status_code=413, detail="Anfrage zu groß.")
    try:
        import json
        data = json.loads(body or b"{}")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="JSON erwartet.") from exc
    if not isinstance(data, dict):
        raise HTTPException(status_code=422, detail="JSON-Objekt erwartet.")
    return data


def _agent(request: Request) -> dict:
    auth = request.headers.get("authorization", "")
    agent = agents.authenticate(auth[7:].strip()) if auth[:7].lower() == "bearer " else None
    if not agent:
        if throttled(f"agentauth:{client_ip(request)}", limit=120, window=900):
            raise HTTPException(status_code=429, detail="Zu viele fehlgeschlagene Anmeldungen.")
        raise HTTPException(status_code=401, detail="Agent unbekannt, deaktiviert oder entfernt.",
                            headers={"WWW-Authenticate": "Bearer"})
    return agent


@router.post("/enroll")
async def enroll(request: Request):
    ip = client_ip(request)
    if throttled(f"enroll:{ip}", limit=20, window=900):
        raise HTTPException(status_code=429, detail="Zu viele Registrierungsversuche. Bitte später erneut versuchen.")
    data = await _json(request)
    try:
        agent, credential = agents.enroll(str(data.get("code", "")), data, ip)
    except agents.AgentError as exc:
        audit.write("agent.enroll_failed", ip=ip, outcome="denied", details={"hostname": str(data.get("hostname", ""))[:80]})
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    audit.write("agent.enrolled", actor={"id": None, "email": f"agent:{agent['hostname'] or agent['id']}"},
                org_id=agent["organization_id"], ip=ip, object_type="agent", object_id=agent["id"],
                details={"name": agent["name"], "hostname": agent["hostname"], "plattform": agent["platform"]})
    return {"agent_id": agent["id"], "credential": credential, "name": agent["name"],
            "heartbeat_seconds": agents.HEARTBEAT_SECONDS, "server_version": APP_VERSION}


@router.post("/heartbeat")
async def heartbeat(request: Request):
    agent = _agent(request)
    return agents.heartbeat(agent, await _json(request), client_ip(request))


@router.get("/targets")
async def targets(request: Request):
    agent = _agent(request)
    t = agents.targets(agent)
    return {**t, "version": agents.targets_version(t)}


@router.post("/results")
async def results(request: Request):
    agent = _agent(request)
    return agents.record_results(agent, await _json(request))


@router.post("/shutdown")
async def post_shutdown(request: Request):
    """Gerät fährt herunter, geht in den Ruhezustand oder der Dienst wird beendet – bitte nicht alarmieren."""
    agent = _agent(request)
    data = await _json(request)
    return agents.shutdown(agent, str(data.get("reason", "shutdown")))


@router.post("/jobs/{job_id}")
async def post_job(job_id: int, request: Request):
    """Fortschritt bzw. Ergebnis eines Auftrags (nur Netzwerkscan)."""
    agent = _agent(request)
    try:
        res = agent_jobs.update(agent, job_id, await _json(request))
    except agent_jobs.JobError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if res.get("run_state"):
        audit.write("script.finished", actor={"id": None, "email": f"agent:{agent['hostname'] or agent['id']}"},
                    org_id=agent["organization_id"], ip=client_ip(request), object_type="agent_job", object_id=job_id,
                    details={"ergebnis": res["run_state"]})
    elif res.get("state") in ("done", "failed") and res.get("ok"):
        audit.write("agent.scan_finished", actor={"id": None, "email": f"agent:{agent['hostname'] or agent['id']}"},
                    org_id=agent["organization_id"], ip=client_ip(request), object_type="agent_job", object_id=job_id,
                    details={"zustand": res["state"], "treffer": res.get("hosts", 0)})
    return res


@router.post("/metrics")
async def post_metrics(request: Request):
    """Messwerte (CPU, RAM, Laufwerke, Netzwerk, überwachte Dienste) – etwa einmal pro Minute."""
    agent = _agent(request)
    return metrics.ingest(agent, await _json(request))


@router.post("/rotate")
async def rotate(request: Request):
    """Neue Zugangsdaten anfordern (der Agent ersetzt seine gespeicherten danach sofort)."""
    agent = _agent(request)
    credential = agents.rotate_secret(agent["id"])
    audit.write("agent.rotated", actor={"id": None, "email": f"agent:{agent['hostname'] or agent['id']}"},
                org_id=agent["organization_id"], ip=client_ip(request), object_type="agent", object_id=agent["id"])
    return {"credential": credential}


@router.post("/unenroll")
async def unenroll(request: Request):
    """Agent wird deinstalliert: Er meldet sich selbst ab (wird deaktiviert, Ziele zurück an den Server)."""
    agent = _agent(request)
    moved = agents.delete_agent(agent["organization_id"], agent["id"])
    audit.write("agent.deleted", actor={"id": None, "email": f"agent:{agent['hostname'] or agent['id']}"},
                org_id=agent["organization_id"], ip=client_ip(request), object_type="agent", object_id=agent["id"],
                details={"name": agent["name"], "durch": "Deinstallation", "ziele_zurueck": moved})
    return {"ok": True}


# --------------------------------------------------------------------------- Linux-Paket

download_router = APIRouter()
_APP = __import__("pathlib").Path(__file__).resolve().parent.parent
_AGENT_FILES = ("__init__.py", "config.py", "checks.py", "scanner.py", "models.py", "state.py", "snmp.py", "snmp_check.py",
                "snmp_trap.py")
_pkg_cache: dict[str, bytes] = {}


def linux_package() -> bytes:
    """Agent-Paket für Linux – direkt aus dem Code dieses Servers gebaut (Version passt immer)."""
    if APP_VERSION in _pkg_cache:
        return _pkg_cache[APP_VERSION]
    import io
    import tarfile
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        def add(path, arc, mode=0o644):
            info = tar.gettarinfo(str(path), arcname=arc)
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            info.mode = mode
            with open(path, "rb") as f:
                tar.addfile(info, f)
        for name in _AGENT_FILES:
            add(_APP / name, f"neacon-agent/app/{name}")
        for p in sorted((_APP / "agent").rglob("*")):
            if p.is_file() and "__pycache__" not in p.parts:
                rel = p.relative_to(_APP)
                add(p, f"neacon-agent/app/{rel.as_posix()}", 0o755 if p.suffix == ".sh" else 0o644)
        add(_APP / "agent" / "linux" / "install.sh", "neacon-agent/install.sh", 0o755)
    _pkg_cache[APP_VERSION] = buf.getvalue()
    return _pkg_cache[APP_VERSION]


@download_router.get("/agent/download/neacon-agent-linux.tar.gz")
def download_linux():
    from fastapi.responses import Response
    return Response(linux_package(), media_type="application/gzip", headers={
        "Content-Disposition": f'attachment; filename="neacon-agent-{APP_VERSION}-linux.tar.gz"',
        "Cache-Control": "public, max-age=300"})


# --------------------------------------------------------------------------- 0.9.4: Software, Updates, Selbstaktualisierung

@router.post("/software")
async def software_inventory(request: Request):
    from . import software
    agent = _agent(request)
    try:
        n = software.store_software(agent, await _json(request, 4 * 1024 * 1024))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"ok": True, "count": n}


@router.post("/updates")
async def update_status(request: Request):
    from . import software
    agent = _agent(request)
    try:
        software.store_updates(agent, await _json(request))
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=422, detail="Ungültiger Update-Status.") from exc
    return {"ok": True}


@router.post("/health")
async def health_report(request: Request):
    """0.9.7: Gesundheitsbericht – gestoppte Autostart-Dienste, Virenschutz/Firewall, Startzeit (nur Fakten)."""
    from . import health
    agent = _agent(request)
    try:
        return health.store_report(agent, await _json(request))
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=422, detail="Ungültiger Gesundheitsbericht.") from exc


@router.get("/self-update")
async def self_update_feed(request: Request):
    """Signierter Feed der aktuellen Agent-Version (Signatur mit dem Release-Schlüssel von Nolden.Tech)."""
    from . import agent_updates
    _agent(request)
    feed = agent_updates.feed()
    if not feed:
        raise HTTPException(status_code=404, detail="Kein Agent-Update auf diesem Server.")
    return feed


@router.get("/self-update/file")
async def self_update_file(request: Request, os: str = "windows"):
    from fastapi.responses import FileResponse
    from . import agent_updates
    agent = _agent(request)
    path = agent_updates.file_path(os)
    if not path:
        raise HTTPException(status_code=404, detail="Kein Paket für dieses System.")
    agent_updates.mark(agent, "lädt")
    return FileResponse(path, media_type="application/octet-stream", filename=path.name, headers={"Cache-Control": "no-store"})


@router.post("/self-update/status")
async def self_update_status(request: Request):
    from . import agent_updates
    agent = _agent(request)
    data = await _json(request)
    agent_updates.report(agent, str(data.get("state", ""))[:40], str(data.get("message", ""))[:300], str(data.get("version", ""))[:20])
    return {"ok": True}


# --------------------------------------------------------------------------- 0.9.3: Fernwartung mitinstallieren

@router.get("/remote/agent")
async def remote_agent(request: Request, os: str = "windows"):
    """MeshCentral-Agent für die Gruppe der eigenen Organisation – nur bei der Installation abgerufen
    (``neacon-agent remote-install``), der Server stößt das nie an."""
    import asyncio
    from fastapi.responses import Response
    from . import db, mesh
    agent = _agent(request)
    if throttled(f"remoteagent:{agent['id']}", limit=10, window=3600):
        raise HTTPException(status_code=429, detail="Zu viele Abrufe.")
    org = db.one("SELECT remote_enabled FROM organizations WHERE id = %s", (agent["organization_id"],))
    if not org or not org["remote_enabled"]:
        raise HTTPException(status_code=403, detail="Fernwartung ist für diese Organisation ausgeschaltet.")
    try:
        data, name = await asyncio.to_thread(mesh.fetch_agent, agent["organization_id"], os)
    except mesh.MeshError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    audit.write("agent.remote_installer", actor={"id": None, "email": f"agent:{agent['hostname'] or agent['id']}"},
                org_id=agent["organization_id"], ip=client_ip(request), object_type="agent", object_id=agent["id"],
                details={"system": os})
    return Response(data, media_type="application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})


@router.get("/remote/settings")
async def remote_settings(request: Request):
    import asyncio
    from fastapi.responses import PlainTextResponse
    from . import mesh
    agent = _agent(request)
    try:
        text = await asyncio.to_thread(mesh.fetch_settings, agent["organization_id"])
    except mesh.MeshError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return PlainTextResponse(text, headers={"Cache-Control": "no-store"})


# --------------------------------------------------------------------------- 0.9.4: SNMP-Traps über den Agenten

@router.post("/traps")
async def post_traps(request: Request):
    """Vom Agenten empfangene Traps (roh) – Zuordnung und Prüfung der Community macht der Server."""
    import asyncio
    from . import traps
    agent = _agent(request)
    data = await _json(request)
    if throttled(f"traps:{agent['id']}", limit=600, window=60):
        raise HTTPException(status_code=429, detail="Zu viele Traps.")
    items = data.get("traps") if isinstance(data.get("traps"), list) else []
    return {"ok": True, "accepted": await asyncio.to_thread(traps.from_agent, agent, items)}


# --------------------------------------------------------------------------- 1.1: SIEM

@router.post("/events")
async def post_events(request: Request):
    """Sicherheitsereignisse (roh) – vereinheitlicht und ausgewertet wird am Server."""
    import asyncio
    from . import siem
    agent = _agent(request)
    data = await _json(request, limit=2 * 1024 * 1024)
    if throttled(f"siem:{agent['id']}", limit=120, window=60):
        raise HTTPException(status_code=429, detail="Zu viele Ereignis-Lieferungen.")
    items = data.get("events") if isinstance(data.get("events"), list) else []
    return await asyncio.to_thread(siem.ingest, agent, items, data.get("status"), data.get("syslog"))


@router.get("/script-key")
async def script_key(request: Request):
    """Öffentlicher Schlüssel für Skriptaufträge – holt unter Linux der Root-Installer, um ihn fest zu hinterlegen."""
    from . import scripts
    _agent(request)
    return {"key": scripts.public_key()}
