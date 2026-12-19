"""Aufträge an Agenten (0.9.1): ``scan`` (Netzwerkscan) und ab 0.9.4 ``script`` (signierter Skriptlauf, siehe scripts.py).

Sicherheitsregeln
- Nur Techniker/Org-Admins, nur für Agenten mit Standort-Probe, nur in den für den Agenten freigegebenen Netzen.
- Höchstens 256 Adressen (z. B. /24) und 32 Ports – wie im Desktop. Ping + TCP-Verbindungsversuch, nichts anderes.
- Ein laufender Auftrag pro Agent, Ablauf nach 30 Minuten, alles im Audit-Log.
- Der Agent prüft Netz und Grenzen zusätzlich selbst und meldet nur Treffer innerhalb des Auftrags.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone

from psycopg.types.json import Jsonb

from ..models import DEFAULT_PORTS, parse_port_list, ports_to_checks
from ..scanner import ScanInputError, parse_network, validate_ports
from . import db
from .agents import parse_networks

JOB_MINUTES = 30
MAX_RESULTS = 256
MIN_AGENT_VERSION = (0, 9, 1)


class JobError(ValueError):
    pass


def _version(v: str) -> tuple:
    try:
        return tuple(int(x) for x in (v or "0").split(".")[:3])
    except ValueError:
        return (0,)


def suggested_network(agent: dict) -> str:
    """Vorschlag: /24 der ersten privaten IPv4 aus dem Inventar."""
    for n in (agent.get("inventory") or {}).get("network") or []:
        for ip in n.get("ipv4") or []:
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if addr.is_private and not addr.is_loopback and not addr.is_link_local:
                return str(ipaddress.ip_network(f"{ip}/24", strict=False))
    return ""


def create_scan(org_id: int, agent: dict, cidr: str, ports_text: str, actor: str) -> int:
    if agent["status"] != "active" or not agent["probe_enabled"]:
        raise JobError("Netzwerkscans sind nur mit aktiven Agenten möglich, die als Standort-Probe freigegeben sind.")
    if _version(agent["agent_version"]) < MIN_AGENT_VERSION:
        raise JobError(f"Der Agent ({agent['agent_version'] or 'alt'}) kann noch keine Scans – bitte auf 0.9.1 oder neuer aktualisieren.")
    try:
        net = parse_network(cidr)
        ports = parse_port_list(ports_text) if ports_text.strip() else tuple(p.port for p in DEFAULT_PORTS)
        validate_ports(ports_to_checks(ports))
    except (ScanInputError, ValueError) as exc:
        raise JobError(str(exc)) from exc
    allowed = parse_networks(agent["allowed_networks"])
    if not any(net.version == a.version and net.subnet_of(a) for a in allowed):
        raise JobError(f"{net} liegt nicht vollständig in den für „{agent['name']}“ freigegebenen Netzen ({agent['allowed_networks']}).")
    with db.tx() as con:
        expire_old(con)
        if con.execute("SELECT 1 FROM agent_jobs WHERE agent_id = %s AND kind = 'scan' AND state IN ('queued', 'running')",
                       (agent["id"],)).fetchone():
            raise JobError("Für diesen Agenten läuft bereits ein Scan.")
        return int(con.execute(
            """INSERT INTO agent_jobs (organization_id, agent_id, kind, payload, created_by, expires_at)
               VALUES (%s, %s, 'scan', %s, %s, now() + make_interval(mins => %s)) RETURNING id""",
            (org_id, agent["id"], Jsonb({"cidr": str(net), "ports": list(ports)}), actor, JOB_MINUTES)).fetchone()["id"])


def expire_old(con=None) -> int:
    sql = """UPDATE agent_jobs SET state = 'expired', finished_at = now(), error = 'Zeit abgelaufen – Agent hat den Auftrag nicht abgeschlossen.'
             WHERE state IN ('queued', 'running') AND expires_at < now()"""
    if con is not None:
        return con.execute(sql).rowcount
    with db.tx() as c:
        return c.execute(sql).rowcount


def pending_for(agent: dict) -> list[dict]:
    rows = db.all_("""SELECT id, kind, payload FROM agent_jobs WHERE agent_id = %s AND state = 'queued' AND expires_at > now()
                      AND (kind = 'script' OR %s) ORDER BY id LIMIT 5""", (agent["id"], bool(agent["probe_enabled"])))
    return [{"id": r["id"], "kind": r["kind"], **r["payload"]} for r in rows]


def update(agent: dict, job_id: int, data: dict) -> dict:
    """Agent meldet Fortschritt/Ergebnis. Erlaubt: queued→running→done|failed."""
    state = str(data.get("state", ""))
    if state not in ("running", "done", "failed"):
        raise JobError("Ungültiger Zustand.")
    with db.tx() as con:
        job = con.execute("SELECT * FROM agent_jobs WHERE id = %s AND agent_id = %s FOR UPDATE", (job_id, agent["id"])).fetchone()
        if not job:
            raise JobError("Auftrag unbekannt.")
        if job["state"] not in ("queued", "running"):
            return {"ok": False, "state": job["state"]}
        if job["kind"] == "script":
            from . import scripts
            return scripts.update_from_agent(con, job, data)
        progress = data.get("progress") if isinstance(data.get("progress"), dict) else {}
        progress = {k: int(v) for k, v in progress.items() if k in ("done", "total", "found") and isinstance(v, int)}
        if state == "running":
            con.execute("""UPDATE agent_jobs SET state = 'running', started_at = COALESCE(started_at, now()), progress = %s
                           WHERE id = %s""", (Jsonb(progress), job_id))
            return {"ok": True, "state": "running"}
        if state == "failed":
            con.execute("UPDATE agent_jobs SET state = 'failed', finished_at = now(), error = %s WHERE id = %s",
                        (str(data.get("error", "Scan fehlgeschlagen."))[:300], job_id))
            return {"ok": True, "state": "failed"}
        net = ipaddress.ip_network(job["payload"]["cidr"])
        hosts = []
        for h in (data.get("hosts") or [])[:MAX_RESULTS]:
            if not isinstance(h, dict):
                continue
            try:
                ip = ipaddress.ip_address(str(h.get("ip", "")))
            except ValueError:
                continue
            if ip not in net:
                continue                                    # nur Treffer innerhalb des Auftrags
            ports = [{"port": int(p.get("port")), "name": str(p.get("name", ""))[:24]} for p in (h.get("open_ports") or [])[:32]
                     if isinstance(p, dict) and isinstance(p.get("port"), int) and 0 < p["port"] < 65536]
            lat = h.get("latency_ms")
            hosts.append({"ip": str(ip), "hostname": str(h.get("hostname") or "")[:120], "open_ports": ports,
                          "latency_ms": float(lat) if isinstance(lat, (int, float)) and 0 <= lat < 60000 else None,
                          "status": "online" if h.get("status") == "online" else "unknown"})
        con.execute("""UPDATE agent_jobs SET state = 'done', finished_at = now(), progress = %s, result = %s WHERE id = %s""",
                    (Jsonb(progress), Jsonb({"hosts": hosts}), job_id))
        return {"ok": True, "state": "done", "hosts": len(hosts)}


def list_jobs(org_id: int, agent_id: int, limit: int = 10) -> list[dict]:
    return db.all_("""SELECT * FROM agent_jobs WHERE organization_id = %s AND agent_id = %s ORDER BY id DESC LIMIT %s""",
                   (org_id, agent_id, limit))


def get_job(org_id: int, agent_id: int, job_id: int) -> dict | None:
    return db.one("SELECT * FROM agent_jobs WHERE id = %s AND organization_id = %s AND agent_id = %s", (job_id, org_id, agent_id))


def cancel(org_id: int, agent_id: int, job_id: int) -> bool:
    with db.tx() as con:
        return con.execute("""UPDATE agent_jobs SET state = 'cancelled', finished_at = now() WHERE id = %s AND organization_id = %s
                              AND agent_id = %s AND state IN ('queued', 'running')""", (job_id, org_id, agent_id)).rowcount == 1


def now() -> datetime:
    return datetime.now(timezone.utc)
