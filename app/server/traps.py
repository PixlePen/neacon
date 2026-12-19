"""0.9.4: SNMP-Traps (v1 und v2c, auch Inform) – empfangen vom **Agenten vor Ort** (UDP 162) und an den Server
weitergeleitet; optional auch direkt am Server (NEACON_TRAP_PORT, Standard aus).

Ein Trap wird nur angenommen, wenn er von der Adresse einer eingerichteten SNMP-Prüfung kommt **und** die Community
dieser Prüfung trägt (die Community dient als Schlüssel, auch zur Unterscheidung gleicher IPs in verschiedenen
Organisationen). Dann: Eintrag im Trap-Protokoll, Ereignis „SNMP-Trap“ (Benachrichtigung wie eine Warnung, höchstens
eine pro Gerät und Trap-Art in 5 Minuten) und sofortige Neuprüfung des Geräts. SNMPv3-Traps werden nicht unterstützt.
"""
from __future__ import annotations

import hmac
import logging
import os
import socket
import threading
import time

from ..snmp import text
from ..snmp_trap import SNMP_TRAP_OID, Receiver, TrapError, inform_response, parse  # noqa: F401 (Weitergabe)
from . import db
from .monitor_config import unseal

log = logging.getLogger("neacon.traps")
NAMES = {
    "1.3.6.1.6.3.1.1.5.1": "Neustart (coldStart)", "1.3.6.1.6.3.1.1.5.2": "Neustart (warmStart)",
    "1.3.6.1.6.3.1.1.5.3": "Port getrennt (linkDown)", "1.3.6.1.6.3.1.1.5.4": "Port verbunden (linkUp)",
    "1.3.6.1.6.3.1.1.5.5": "Falsche Community (authenticationFailure)",
    "1.3.6.1.2.1.33.2.1": "USV auf Batterie", "1.3.6.1.2.1.33.2.2": "USV-Selbsttest abgeschlossen",
    "1.3.6.1.2.1.33.2.3": "USV-Alarm", "1.3.6.1.2.1.33.2.4": "USV-Alarm behoben",
    "1.3.6.1.4.1.318.0.5": "APC: auf Batterie", "1.3.6.1.4.1.318.0.9": "APC: Netzspannung wieder da",
    "1.3.6.1.4.1.318.0.7": "APC: Akku schwach",
}
IF_NAME = ("1.3.6.1.2.1.31.1.1.1.1.", "1.3.6.1.2.1.2.2.1.2.", "1.3.6.1.2.1.31.1.1.1.18.")
MAX_PER_HOUR = 60
EVENT_GAP = 300


def describe(parsed: dict) -> str:
    oid = parsed.get("trap_oid", "")
    name = NAMES.get(oid, f"Trap {oid}" if oid else "Trap")
    port = ""
    for k, v in parsed["varbinds"].items():
        if k.startswith(IF_NAME) and text(v):
            port = text(v)
            break
    extra = [f"{k}: {text(v)}" for k, v in parsed["varbinds"].items()
             if not k.startswith(("1.3.6.1.2.1.1.3.0", SNMP_TRAP_OID)) and not k.startswith(IF_NAME)][:3]
    return (f"{name}" + (f" – {port}" if port else "") + (f" ({'; '.join(extra)})" if extra and not port else ""))[:400]


def handle(src_ip: str, parsed: dict, org_id: int | None = None, agent_id: int | None = None) -> list[int]:
    """Trap zuordnen und verarbeiten → IDs der betroffenen Prüfungen. Über einen Agenten nur innerhalb seiner Organisation."""
    from .events import add_event
    if parsed["version"] not in ("1", "2c"):
        return []
    hit = []
    with db.tx() as con:
        cands = con.execute(
            """SELECT m.*, a.ip AS asset_ip FROM monitors m LEFT JOIN assets a ON a.id = m.asset_id
               WHERE m.kind = 'snmp' AND m.enabled AND (m.config->>'host' = %s OR a.ip = %s)
                 AND (%s::bigint IS NULL OR m.organization_id = %s)""", (src_ip, src_ip, org_id, org_id)).fetchall()
        for m in cands:
            cfg = unseal("snmp", m["config"])
            if cfg.get("version") == "3" or not cfg.get("community"):
                continue
            if not hmac.compare_digest(str(cfg["community"]).encode(), parsed["community"]):
                continue
            hit.append(m)
        summary = describe(parsed)
        ids = []
        for m in hit:
            recent = con.execute("""SELECT count(*) AS n, max(received_at) FILTER (WHERE trap_oid = %s) AS last_same
                                    FROM snmp_traps WHERE monitor_id = %s AND received_at > now() - interval '1 hour'""",
                                 (parsed.get("trap_oid", ""), m["id"])).fetchone()
            con.execute("""INSERT INTO snmp_traps (organization_id, monitor_id, source_ip, trap_oid, summary, agent_id)
                           VALUES (%s, %s, %s, %s, %s, %s)""",
                        (m["organization_id"], m["id"], src_ip[:64], parsed.get("trap_oid", "")[:200], summary, agent_id))
            con.execute("UPDATE monitors SET check_requested_at = now() WHERE id = %s", (m["id"],))
            gap_ok = recent["last_same"] is None or (time.time() - recent["last_same"].timestamp()) > EVENT_GAP
            if recent["n"] < MAX_PER_HOUR and gap_ok:
                add_event(con, org_id=m["organization_id"], asset_id=m["asset_id"], monitor_id=m["id"], event_type="snmp_trap",
                          message=f"SNMP-Trap von {m['name']}: {summary}")
            ids.append(m["id"])
    if not hit:
        log.info("Trap von %s ignoriert (keine SNMP-Prüfung mit dieser Adresse und Community)", src_ip)
    return ids


def recent(org_id: int, monitor_id: int, limit: int = 20) -> list[dict]:
    return db.all_("SELECT * FROM snmp_traps WHERE organization_id = %s AND monitor_id = %s ORDER BY received_at DESC LIMIT %s",
                   (org_id, monitor_id, limit))


class Listener(Receiver):
    """Optionaler Empfang direkt am Server (NEACON_TRAP_PORT, Standard 0 = aus). Üblich ist der Empfang über Agenten."""

    def __init__(self, port: int | None = None, host: str = "0.0.0.0"):
        p = int(os.environ.get("NEACON_TRAP_PORT", "0") if port is None else port)
        super().__init__(p, lambda ip, parsed, raw: handle(ip, parsed), host=host, log=log)

    def run(self) -> None:
        if not self.port:
            return
        log.info("SNMP-Trap-Empfang am Server auf UDP %s", self.port)
        super().run()


def from_agent(agent: dict, items: list) -> int:
    """Vom Agenten weitergeleitete Traps (roh, Base64) – der Server liest und prüft sie selbst."""
    import base64
    n = 0
    for it in items[:100]:
        if not isinstance(it, dict):
            continue
        try:
            raw = base64.b64decode(str(it.get("data", "")), validate=True)
            ip = str(it.get("ip", ""))[:64]
            if not raw or len(raw) > 8192 or not ip:
                continue
            if handle(ip, parse(raw), org_id=agent["organization_id"], agent_id=agent["id"]):
                n += 1
        except (TrapError, ValueError):
            continue
    return n
