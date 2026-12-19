"""Neacon Agent – Server-Seite: Registrierung, Identität, Heartbeat, Inventar, Standort-Probe.

Grundsätze
- Der Agent verbindet sich nur **ausgehend** per HTTPS; beim Kunden ist kein Port offen.
- Registrierung mit einmaligem Code (24 h, an eine Organisation gebunden). Danach hat jeder Agent eine
  eigene ID und ein eigenes Geheimnis – gespeichert wird nur dessen SHA-256. Deaktivieren/Entfernen
  sperrt den Agenten sofort.
- **Keine Fernbefehle.** Der Agent liefert Heartbeat, Inventar und Ergebnisse der ihm zugewiesenen
  Prüfungen (Ping/Ports, HTTP, TLS, DNS). Mehr kann er auf dem Server nicht anstoßen.
- Ein ausgefallener Agent erzeugt *eine* Meldung „Agent offline“ – seine Ziele werden nicht als
  ausgefallen gewertet (sie behalten ihren Zustand und sind als „Probe offline“ markiert).
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import secrets
from datetime import datetime, timezone

from psycopg import Connection

from ..checks import CheckResult
from ..models import HostResult, PortCheck
from . import db
from .events import add_event
from .monitor_config import unseal
from .monitoring import apply_asset_result, apply_monitor_result

HEARTBEAT_SECONDS = 30
OFFLINE_AFTER_SECONDS = 150          # 5 verpasste Heartbeats
CODE_HOURS = 24
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"   # ohne 0/O, 1/I/L
SECRET_PREFIX = "nca_"
MAX_INVENTORY = 64 * 1024
MIN_RESULT_SECONDS = 20              # Schutz vor Ergebnis-Flut
DEFAULT_NETWORKS = "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, fc00::/7"
SHUTDOWN_REASONS = {"shutdown": "heruntergefahren", "suspend": "in den Ruhezustand versetzt", "stop": "beendet"}
SHUTDOWN_PHRASES = {"shutdown": "Gerät wird heruntergefahren", "suspend": "Gerät geht in den Ruhezustand",
                    "stop": "Agent-Dienst wurde beendet"}
SHUTDOWN_LABELS = {"shutdown": "Heruntergefahren", "suspend": "Ruhezustand", "stop": "Dienst beendet"}


class AgentError(ValueError):
    pass


def _hash(value: str) -> bytes:
    return hashlib.sha256(value.encode("utf-8")).digest()


def normalize_code(code: str) -> str:
    raw = "".join(c for c in code.upper() if c.isalnum())
    if raw.startswith("NEAC"):
        raw = raw[4:]
    return raw


# --------------------------------------------------------------------------- Registrierung

def create_enrollment(org_id: int, created_by: str, note: str = "", probe_enabled: bool = True) -> tuple[int, str, datetime]:
    body = "".join(secrets.choice(CODE_ALPHABET) for _ in range(12))
    code = f"NEAC-{body[:4]}-{body[4:8]}-{body[8:]}"
    with db.tx() as con:
        row = con.execute(
            """INSERT INTO agent_enrollments (organization_id, code_hash, note, probe_enabled, created_by, expires_at)
               VALUES (%s, %s, %s, %s, %s, now() + make_interval(hours => %s)) RETURNING id, expires_at""",
            (org_id, _hash(normalize_code(code)), note.strip()[:120], probe_enabled, created_by, CODE_HOURS)).fetchone()
    return int(row["id"]), code, row["expires_at"]


def open_enrollments(org_id: int) -> list[dict]:
    return db.all_("""SELECT * FROM agent_enrollments WHERE organization_id = %s AND used_at IS NULL AND expires_at > now()
                      ORDER BY id DESC""", (org_id,))


def revoke_enrollment(org_id: int, enrollment_id: int) -> bool:
    with db.tx() as con:
        return con.execute("UPDATE agent_enrollments SET expires_at = now() WHERE id = %s AND organization_id = %s AND used_at IS NULL",
                           (enrollment_id, org_id)).rowcount == 1


def enroll(code: str, info: dict, ip: str) -> tuple[dict, str]:
    """Code einlösen → (Agent, Zugangsdaten). Der Code ist danach verbraucht."""
    norm = normalize_code(code)
    if len(norm) != 12:
        raise AgentError("Registrierungscode ungültig oder abgelaufen.")
    hostname = str(info.get("hostname", ""))[:120]
    platform = str(info.get("platform", ""))[:20].lower()
    secret = secrets.token_urlsafe(32)
    with db.tx() as con:
        enr = con.execute(
            """SELECT * FROM agent_enrollments WHERE code_hash = %s AND used_at IS NULL AND expires_at > now() FOR UPDATE""",
            (_hash(norm),)).fetchone()
        if not enr:
            raise AgentError("Registrierungscode ungültig oder abgelaufen.")
        name = (enr["note"] or hostname or "Agent")[:80]
        agent = con.execute(
            """INSERT INTO agents (organization_id, name, hostname, platform, os_name, agent_version, secret_hash,
                                   probe_enabled, enrolled_by, last_seen_at, last_ip, online)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, now(), %s, true) RETURNING *""",
            (enr["organization_id"], name, hostname, platform if platform in ("windows", "linux") else "",
             str(info.get("os", ""))[:120], str(info.get("version", ""))[:20], b"", enr["probe_enabled"],
             enr["created_by"], ip[:64])).fetchone()
        credential = f"{SECRET_PREFIX}{agent['id']}.{secret}"
        con.execute("UPDATE agents SET secret_hash = %s WHERE id = %s", (_hash(credential), agent["id"]))
        con.execute("UPDATE agent_enrollments SET used_at = now(), used_by_agent = %s WHERE id = %s", (agent["id"], enr["id"]))
    return agent, credential


def authenticate(credential: str) -> dict | None:
    if not credential.startswith(SECRET_PREFIX) or len(credential) > 200 or "." not in credential:
        return None
    ident = credential[len(SECRET_PREFIX):].split(".", 1)[0]
    if not ident.isdigit():
        return None
    row = db.one("""SELECT a.*, o.status AS org_status FROM agents a JOIN organizations o ON o.id = a.organization_id
                    WHERE a.id = %s""", (int(ident),))
    if not row or not secrets.compare_digest(bytes(row["secret_hash"]), _hash(credential)):
        return None
    if row["status"] != "active" or row["org_status"] != "active":
        return None
    return row


def rotate_secret(agent_id: int) -> str:
    credential = f"{SECRET_PREFIX}{agent_id}.{secrets.token_urlsafe(32)}"
    with db.tx() as con:
        con.execute("UPDATE agents SET secret_hash = %s, updated_at = now() WHERE id = %s", (_hash(credential), agent_id))
    return credential


# --------------------------------------------------------------------------- Netze

def parse_networks(text: str) -> list:
    nets = []
    for part in (text or "").replace(";", ",").replace("\n", ",").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            nets.append(ipaddress.ip_network(part, strict=False))
        except ValueError as exc:
            raise AgentError(f"Ungültiges Netz: {part}") from exc
    if len(nets) > 50:
        raise AgentError("Höchstens 50 Netze.")
    return nets


def ip_allowed(ip: str, networks_text: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in parse_networks(networks_text) if n.version == addr.version)


def assign_check(org_id: int, agent_id: int | None, ip: str | None = None) -> None:
    """Prüft, ob ein Ziel diesem Agenten zugewiesen werden darf (gleiche Organisation, Probe aktiv, Netz erlaubt)."""
    if agent_id is None:
        return
    a = db.one("SELECT * FROM agents WHERE id = %s AND organization_id = %s", (agent_id, org_id))
    if not a:
        raise AgentError("Agent nicht gefunden.")
    if not a["probe_enabled"]:
        raise AgentError(f"Agent „{a['name']}“ ist nicht als Standort-Probe freigegeben.")
    if ip is not None and not ip_allowed(ip, a["allowed_networks"]):
        raise AgentError(f"{ip} liegt außerhalb der für „{a['name']}“ freigegebenen Netze ({a['allowed_networks']}).")


# --------------------------------------------------------------------------- Heartbeat & Inventar

def _effective_interval(row: dict) -> int:
    from ..state import CONFIRM_INTERVAL_SECONDS
    confirming = (row["status"] in ("online", "warning") and row["fail_streak"] > 0) or (row["status"] == "offline" and row["ok_streak"] > 0)
    return min(row["interval_seconds"], CONFIRM_INTERVAL_SECONDS) if confirming else row["interval_seconds"]


def targets(agent: dict) -> dict:
    if not agent["probe_enabled"]:
        return {"assets": [], "monitors": [], "allowed_networks": agent["allowed_networks"]}
    assets = db.all_("""SELECT id, ip, ports, interval_seconds, status, fail_streak, ok_streak FROM assets
                        WHERE probe_agent_id = %s AND organization_id = %s AND enabled ORDER BY id""",
                     (agent["id"], agent["organization_id"]))
    monitors = db.all_("""SELECT id, kind, config, interval_seconds, status, fail_streak, ok_streak FROM monitors
                          WHERE probe_agent_id = %s AND organization_id = %s AND enabled ORDER BY id""",
                       (agent["id"], agent["organization_id"]))
    return {
        "assets": [{"id": a["id"], "ip": a["ip"], "ports": a["ports"], "interval": _effective_interval(a)}
                   for a in assets if ip_allowed(a["ip"], agent["allowed_networks"])],
        "monitors": [{"id": m["id"], "kind": m["kind"], "config": unseal(m["kind"], m["config"]), "interval": _effective_interval(m)}
                     for m in monitors],
        "allowed_networks": agent["allowed_networks"],
    }


def targets_version(t: dict) -> str:
    return hashlib.sha256(json.dumps(t, sort_keys=True, default=str).encode()).hexdigest()[:16]


def heartbeat(agent: dict, payload: dict, ip: str) -> dict:
    info = payload if isinstance(payload, dict) else {}
    inventory = info.get("inventory")
    inv_json = None
    if isinstance(inventory, dict):
        raw = json.dumps(inventory, default=str)
        if len(raw) <= MAX_INVENTORY:
            inv_json = raw
    with db.tx() as con:
        was_online = agent["online"]
        con.execute(
            """UPDATE agents SET last_seen_at = now(), last_ip = %s, online = true, shutdown_at = NULL, shutdown_reason = '',
                   online_since = CASE WHEN online AND online_since IS NOT NULL THEN online_since ELSE now() END,
                   version_changed_at = CASE WHEN NULLIF(%s, '') IS NOT NULL AND %s <> agent_version THEN now()
                                             ELSE version_changed_at END,
                   agent_version = COALESCE(NULLIF(%s, ''), agent_version), hostname = COALESCE(NULLIF(%s, ''), hostname),
                   os_name = COALESCE(NULLIF(%s, ''), os_name),
                   inventory = COALESCE(%s::jsonb, inventory),
                   inventory_at = CASE WHEN %s::text IS NULL THEN inventory_at ELSE now() END
               WHERE id = %s""",
            (ip[:64], str(info.get("version", ""))[:20], str(info.get("version", ""))[:20], str(info.get("version", ""))[:20],
             str(info.get("hostname", ""))[:120], str(info.get("os", ""))[:120],
             inv_json, inv_json, agent["id"]))
        if not was_online and agent.get("shutdown_at"):
            # war ordnungsgemäß heruntergefahren → nur protokollieren, keine Benachrichtigung
            add_event(con, org_id=agent["organization_id"], agent_id=agent["id"], event_type="agent_started",
                      message=f"„{agent['name']}“ ist wieder da (war {SHUTDOWN_REASONS.get(agent['shutdown_reason'], 'heruntergefahren')} "
                              f"seit {agent['shutdown_at'].astimezone(_tz()).strftime('%d.%m. %H:%M')}).")
        elif not was_online:
            add_event(con, org_id=agent["organization_id"], agent_id=agent["id"], event_type="agent_online",
                      message=f"Agent „{agent['name']}“ ist wieder verbunden.")
        if inv_json:
            link_device_assets(con, agent, inventory)
        req_assets = [r["id"] for r in con.execute(
            "SELECT id FROM assets WHERE probe_agent_id = %s AND check_requested_at IS NOT NULL", (agent["id"],))]
        req_monitors = [r["id"] for r in con.execute(
            "SELECT id FROM monitors WHERE probe_agent_id = %s AND check_requested_at IS NOT NULL", (agent["id"],))]
    if "scripts" in info:
        from .scripts import report_capability
        report_capability(agent, info.get("scripts"))
    t = targets(agent)
    inv_due = agent["inventory_at"] is None or (datetime.now(timezone.utc) - agent["inventory_at"]).total_seconds() > 6 * 3600
    from . import agent_updates
    return {"heartbeat_seconds": HEARTBEAT_SECONDS, "probe_enabled": agent["probe_enabled"],
            "metrics_seconds": 60, "services": _services(agent), "jobs": _jobs(agent),
            "software_hash": agent.get("software_hash") or "", "software_refresh": bool(agent.get("software_refresh")),
            "update": agent_updates.offer(agent, str(info.get("version", ""))),
            "script_key": _script_key(), "traps": _traps(agent), "siem": _siem(agent),
            "targets_version": targets_version(t), "inventory_due": inv_due and inv_json is None,
            "check_now": {"assets": req_assets if agent["probe_enabled"] else [],
                          "monitors": req_monitors if agent["probe_enabled"] else []}}


def _script_key() -> str:
    from .scripts import public_key
    return public_key()


def _traps(agent: dict) -> dict:
    """SNMP-Traps empfängt ein Agent, wenn er Standort-Probe ist und die Organisation es nicht abgeschaltet hat."""
    org = db.one("SELECT traps_enabled FROM organizations WHERE id = %s", (agent["organization_id"],))
    return {"enabled": bool(agent["probe_enabled"] and org and org["traps_enabled"]), "port": 162}


def _siem(agent: dict) -> dict:
    """1.1: Sicherheitsereignisse sammeln – nur wenn die Organisation das SIEM eingeschaltet hat."""
    from . import siem
    return siem.heartbeat_config(agent)


def _tz():
    from .maintenance import local_tz
    return local_tz()


def _jobs(agent: dict) -> list[dict]:
    from .agent_jobs import pending_for
    return pending_for(agent)


def _services(agent: dict) -> list[str]:
    from .metrics import effective_services
    with db.tx() as con:
        return effective_services(con, agent)


def device_ips(inventory: dict) -> list[str]:
    ips = []
    for n in (inventory or {}).get("network") or []:
        for ip in (n.get("ipv4") or []) if isinstance(n, dict) else []:
            if isinstance(ip, str) and not ip.startswith(("127.", "169.254.")) and ip not in ips:
                ips.append(ip)
    return ips[:20]


def link_device_assets(con: Connection, agent: dict, inventory: dict) -> int:
    """Hosts derselben Organisation mit einer IP dieses Geräts als „dasselbe Gerät“ verknüpfen (nur wenn noch frei)."""
    ips = device_ips(inventory)
    if not ips:
        return 0
    return con.execute("""UPDATE assets SET device_agent_id = %s WHERE organization_id = %s AND device_agent_id IS NULL
                          AND ip = ANY(%s)""", (agent["id"], agent["organization_id"], ips)).rowcount


def shutdown(agent: dict, reason: str) -> dict:
    """Gerät fährt herunter / geht in den Ruhezustand / Dienst wird beendet: offline ohne Alarm."""
    reason = reason if reason in SHUTDOWN_REASONS else "shutdown"
    with db.tx() as con:
        con.execute("""UPDATE agents SET online = false, shutdown_at = now(), shutdown_reason = %s WHERE id = %s""",
                    (reason, agent["id"]))
        add_event(con, org_id=agent["organization_id"], agent_id=agent["id"], event_type="agent_shutdown",
                  message=f"„{agent['name']}“: {SHUTDOWN_PHRASES[reason]} – keine Meldungen für dieses Gerät, bis es wieder da ist.")
    return {"ok": True, "reason": reason}


# --------------------------------------------------------------------------- Ergebnisse

VALID_STATUS = ("online", "offline", "unknown", "warning")


def _host_result(ip: str, r: dict) -> HostResult:
    status = r.get("status") if r.get("status") in ("online", "offline", "unknown") else "unknown"
    ports = []
    for p in (r.get("open_ports") or [])[:64]:
        try:
            ports.append(PortCheck(int(p.get("port")), str(p.get("name", "TCP"))[:24]))
        except (TypeError, ValueError, AttributeError):
            continue
    lat = r.get("latency_ms")
    return HostResult(ip=ip, hostname=(str(r.get("hostname") or "")[:120] or None), open_ports=tuple(ports), checked_ports=(),
                      status=status, latency_ms=float(lat) if isinstance(lat, (int, float)) and 0 <= lat < 600000 else None)


def record_results(agent: dict, payload: dict) -> dict:
    if not agent["probe_enabled"]:
        return {"accepted": 0, "rejected": 0}
    accepted = rejected = 0
    assets = (payload.get("assets") or [])[:500] if isinstance(payload, dict) else []
    monitors = (payload.get("monitors") or [])[:500] if isinstance(payload, dict) else []
    with db.tx() as con:
        for r in assets:
            if not isinstance(r, dict) or not isinstance(r.get("id"), int):
                rejected += 1
                continue
            a = con.execute("""SELECT * FROM assets WHERE id = %s AND probe_agent_id = %s AND organization_id = %s
                               FOR UPDATE""", (r["id"], agent["id"], agent["organization_id"])).fetchone()
            if not a or not _fresh_enough(a) or not ip_allowed(a["ip"], agent["allowed_networks"]):
                rejected += 1
                continue
            apply_asset_result(con, a, _host_result(a["ip"], r), str(r.get("error", ""))[:200])
            accepted += 1
        for r in monitors:
            if not isinstance(r, dict) or not isinstance(r.get("id"), int):
                rejected += 1
                continue
            m = con.execute("""SELECT * FROM monitors WHERE id = %s AND probe_agent_id = %s AND organization_id = %s
                               FOR UPDATE""", (r["id"], agent["id"], agent["organization_id"])).fetchone()
            if not m or not _fresh_enough(m):
                rejected += 1
                continue
            status = r.get("status") if r.get("status") in VALID_STATUS else "unknown"
            lat = r.get("latency_ms")
            details = r.get("details") if isinstance(r.get("details"), dict) else {}
            apply_monitor_result(con, m, CheckResult(status, str(r.get("summary", ""))[:300],
                                                     float(lat) if isinstance(lat, (int, float)) and 0 <= lat < 600000 else None,
                                                     details))
            accepted += 1
    return {"accepted": accepted, "rejected": rejected}


def _fresh_enough(row: dict) -> bool:
    if row["check_requested_at"] is not None or row["last_check_at"] is None:
        return True
    return (datetime.now(timezone.utc) - row["last_check_at"]).total_seconds() >= MIN_RESULT_SECONDS


# --------------------------------------------------------------------------- Überwachung der Agenten

def mark_offline() -> int:
    """Vom Worker aufgerufen: Agenten ohne Heartbeat als offline markieren (je eine Meldung)."""
    n = 0
    with db.tx() as con:
        rows = con.execute(
            """UPDATE agents SET online = false WHERE status = 'active' AND online
                 AND last_seen_at < now() - make_interval(secs => %s) RETURNING *""", (OFFLINE_AFTER_SECONDS,)).fetchall()
        for a in rows:
            add_event(con, org_id=a["organization_id"], agent_id=a["id"], event_type="agent_offline",
                      message=f"Agent „{a['name']}“ meldet sich seit über {OFFLINE_AFTER_SECONDS // 60} Minuten nicht. "
                              f"Seine {_count(con, a['id'])} Prüfziele werden bis zur Rückkehr nicht bewertet.")
            n += 1
    return n


def _count(con: Connection, agent_id: int) -> int:
    return int(con.execute("""SELECT (SELECT count(*) FROM assets WHERE probe_agent_id = %s)
                                   + (SELECT count(*) FROM monitors WHERE probe_agent_id = %s) AS n""",
                           (agent_id, agent_id)).fetchone()["n"])


# --------------------------------------------------------------------------- Verwaltung

def list_agents(org_id: int) -> list[dict]:
    return db.all_(
        """SELECT a.*, (SELECT count(*) FROM assets s WHERE s.probe_agent_id = a.id) AS asset_count,
                  (SELECT count(*) FROM monitors m WHERE m.probe_agent_id = a.id) AS monitor_count
           FROM agents a WHERE a.organization_id = %s ORDER BY lower(a.name), a.id""", (org_id,))


def get_agent(org_id: int, agent_id: int) -> dict | None:
    return db.one("SELECT * FROM agents WHERE id = %s AND organization_id = %s", (agent_id, org_id))


def probe_choices(org_id: int) -> list[dict]:
    return db.all_("SELECT id, name, online, status FROM agents WHERE organization_id = %s AND probe_enabled AND status = 'active' ORDER BY lower(name)",
                   (org_id,))


def shutdown_agent_ids(org_id: int) -> set[int]:
    return {r["id"] for r in db.all_("SELECT id FROM agents WHERE organization_id = %s AND NOT online AND shutdown_at IS NOT NULL", (org_id,))}


def offline_agent_ids(org_id: int) -> set[int]:
    return {r["id"] for r in db.all_("SELECT id FROM agents WHERE organization_id = %s AND (NOT online OR status <> 'active')", (org_id,))}


def update_agent(org_id: int, agent_id: int, *, name: str, probe_enabled: bool, networks: str) -> None:
    name = name.strip()[:80]
    if not name:
        raise AgentError("Bitte einen Namen angeben.")
    nets = parse_networks(networks)
    if not nets:
        raise AgentError("Bitte mindestens ein Netz freigeben (z. B. 192.168.1.0/24).")
    text = ", ".join(str(n) for n in nets)
    with db.tx() as con:
        con.execute("""UPDATE agents SET name = %s, probe_enabled = %s, allowed_networks = %s, updated_at = now()
                       WHERE id = %s AND organization_id = %s""", (name, probe_enabled, text, agent_id, org_id))
        if not probe_enabled:
            con.execute("UPDATE assets SET probe_agent_id = NULL WHERE probe_agent_id = %s", (agent_id,))
            con.execute("UPDATE monitors SET probe_agent_id = NULL WHERE probe_agent_id = %s", (agent_id,))


def set_status(org_id: int, agent_id: int, active: bool) -> bool:
    with db.tx() as con:
        return con.execute("UPDATE agents SET status = %s, updated_at = now() WHERE id = %s AND organization_id = %s",
                           ("active" if active else "disabled", agent_id, org_id)).rowcount == 1


def delete_agent(org_id: int, agent_id: int) -> int:
    """Entfernt den Agenten; seine Ziele werden wieder vom Server geprüft. → Anzahl umgestellter Ziele."""
    with db.tx() as con:
        a = con.execute("UPDATE assets SET probe_agent_id = NULL WHERE probe_agent_id = %s AND organization_id = %s",
                        (agent_id, org_id)).rowcount
        m = con.execute("UPDATE monitors SET probe_agent_id = NULL WHERE probe_agent_id = %s AND organization_id = %s",
                        (agent_id, org_id)).rowcount
        con.execute("DELETE FROM agents WHERE id = %s AND organization_id = %s", (agent_id, org_id))
    return a + m
