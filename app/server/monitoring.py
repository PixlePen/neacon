"""Prüfungen im Server: Aufträge sicher beanspruchen, ausführen, Ergebnisse entprellt speichern.

Mehrere Worker-Prozesse sind gefahrlos: Fällige Hosts/Dienste werden per
``FOR UPDATE SKIP LOCKED`` mit einer zeitlich begrenzten Lease beansprucht.
Ein abgestürzter Worker gibt seine Aufträge nach Ablauf der Lease automatisch frei.
"""
from __future__ import annotations

import json
import logging

from psycopg import Connection

from ..checks import CheckResult, run_check
from ..models import HostResult, parse_port_list, ports_to_checks
from ..scanner import check_host
from ..state import CONFIRM_INTERVAL_SECONDS, next_state
from . import db
from .events import add_event

log = logging.getLogger(__name__)
LEASE_SECONDS = 120

_DUE = f"""
    probe_agent_id IS NULL AND (lease_until IS NULL OR lease_until < now()) AND (
        check_requested_at IS NOT NULL OR (enabled AND last_check_at IS NULL) OR enabled AND
        last_check_at + make_interval(secs => CASE
            WHEN (status IN ('online','warning') AND fail_streak > 0) OR (status = 'offline' AND ok_streak > 0)
            THEN LEAST(interval_seconds, {CONFIRM_INTERVAL_SECONDS}) ELSE interval_seconds END) <= now())
"""


def claim(kind: str, owner: str, limit: int) -> list[dict]:
    table = {"asset": "assets", "monitor": "monitors"}[kind]
    if limit <= 0:
        return []
    with db.tx() as con:
        return con.execute(
            f"""UPDATE {table} t SET lease_owner = %s, lease_until = now() + make_interval(secs => %s)
                WHERE t.id IN (
                    SELECT id FROM {table} WHERE {_DUE}
                    ORDER BY check_requested_at NULLS LAST, last_check_at NULLS FIRST, id
                    LIMIT %s FOR UPDATE SKIP LOCKED)
                RETURNING t.*""",
            (owner, LEASE_SECONDS, limit),
        ).fetchall()


def release_all(owner: str) -> None:
    with db.tx() as con:
        con.execute("UPDATE assets SET lease_owner=NULL, lease_until=NULL WHERE lease_owner=%s", (owner,))
        con.execute("UPDATE monitors SET lease_owner=NULL, lease_until=NULL WHERE lease_owner=%s", (owner,))


def _thresholds(con: Connection) -> tuple[int, int]:
    rows = {r["key"]: r["value"] for r in con.execute(
        "SELECT key, value FROM platform_settings WHERE key IN ('failure_threshold','recovery_threshold')")}
    return int(rows.get("failure_threshold", 3)), int(rows.get("recovery_threshold", 2))


# --------------------------------------------------------------------------- Hosts

def probe_asset(asset: dict, probe=check_host) -> tuple[HostResult, str]:
    try:
        ports = ports_to_checks(parse_port_list(asset["ports"]))
        return probe(asset["ip"], ports), ""
    except Exception:
        log.exception("Host-Prüfung %s technisch fehlgeschlagen", asset["id"])
        return HostResult(ip=asset["ip"], hostname=None, open_ports=(), checked_ports=(), status="unknown"), \
            "Prüfung konnte technisch nicht ausgeführt werden."


def record_asset(asset_id: int, owner: str, result: HostResult, error: str = "") -> None:
    with db.tx() as con:
        a = con.execute("SELECT * FROM assets WHERE id=%s AND lease_owner=%s FOR UPDATE", (asset_id, owner)).fetchone()
        if not a:  # gelöscht oder Lease verloren → Ergebnis verwerfen
            return
        apply_asset_result(con, a, result, error)


def apply_asset_result(con: Connection, a: dict, result: HostResult, error: str = "") -> None:
    """Ergebnis entprellt übernehmen (vom Server-Worker oder von einem Agenten)."""
    asset_id = a["id"]
    open_ports = json.dumps([{"port": p.port, "name": p.name} for p in result.open_ports])
    if True:
        fail_thr, rec_thr = _thresholds(con)
        new, fs, oks = next_state(a["status"], a["fail_streak"], a["ok_streak"], result.status, fail_thr, rec_thr)
        con.execute(
            """UPDATE assets SET status=%s, last_raw_status=%s, fail_streak=%s, ok_streak=%s, latency_ms=%s,
                   open_ports = CASE WHEN %s = 'unknown' THEN open_ports ELSE %s::jsonb END,
                   hostname = COALESCE(NULLIF(%s, ''), hostname),
                   last_check_at=now(), last_seen_at = CASE WHEN %s = 'online' THEN now() ELSE last_seen_at END,
                   check_requested_at=NULL, lease_owner=NULL, lease_until=NULL
               WHERE id=%s""",
            (new, result.status, fs, oks, result.latency_ms, result.status, open_ports, result.hostname or "",
             result.status, asset_id),
        )
        con.execute(
            "INSERT INTO asset_checks (asset_id, organization_id, status, latency_ms, open_ports, error) VALUES (%s,%s,%s,%s,%s,%s)",
            (asset_id, a["organization_id"], result.status, result.latency_ms, open_ports, error),
        )
        if result.status == "offline" and fs == 1 and a.get("parent_asset_id"):
            # Abhängigkeit: übergeordneten Host sofort mitprüfen, damit ein Ausfall dort rechtzeitig erkannt wird
            con.execute("UPDATE assets SET check_requested_at = now() WHERE id = %s AND check_requested_at IS NULL",
                        (a["parent_asset_id"],))
        old = a["status"]
        if old != new:
            if old == "unknown":
                etype, msg = "status", f"Erstprüfung: {'online' if new == 'online' else 'offline'}"
            elif new == "offline":
                etype, msg = "outage", f"Ausfall bestätigt nach {fs} fehlgeschlagenen Prüfung{'en' if fs != 1 else ''}"
            else:
                etype, msg = "recovered", f"Wieder erreichbar nach {oks} erfolgreichen Prüfung{'en' if oks != 1 else ''}"
            add_event(con, org_id=a["organization_id"], asset_id=asset_id, event_type=etype, message=msg,
                      old_status=old, new_status=new)


# --------------------------------------------------------------------------- Dienste

STATUS_DE = {"online": "OK", "warning": "Warnung", "offline": "Störung", "unknown": "unbekannt"}


def probe_monitor(mon: dict, probe=run_check) -> CheckResult:
    try:
        from .monitor_config import unseal
        return probe(mon["kind"], unseal(mon["kind"], mon["config"]))
    except Exception:
        log.exception("Dienstprüfung %s technisch fehlgeschlagen", mon["id"])
        return CheckResult("unknown", "Prüfung konnte technisch nicht ausgeführt werden.")


def record_monitor(monitor_id: int, owner: str, result: CheckResult) -> None:
    with db.tx() as con:
        m = con.execute("SELECT * FROM monitors WHERE id=%s AND lease_owner=%s FOR UPDATE", (monitor_id, owner)).fetchone()
        if not m:
            return
        apply_monitor_result(con, m, result)


def apply_monitor_result(con: Connection, m: dict, result: CheckResult) -> None:
    monitor_id = m["id"]
    if True:
        fail_thr, rec_thr = _thresholds(con)
        new, fs, oks = next_state(m["status"], m["fail_streak"], m["ok_streak"], result.status, fail_thr, rec_thr)
        ok = result.status in ("online", "warning")
        con.execute(
            """UPDATE monitors SET status=%s, last_raw_status=%s, fail_streak=%s, ok_streak=%s, summary=%s, latency_ms=%s,
                   last_check_at=now(), last_ok_at = CASE WHEN %s THEN now() ELSE last_ok_at END,
                   check_requested_at=NULL, lease_owner=NULL, lease_until=NULL
               WHERE id=%s""",
            (new, result.status, fs, oks, result.summary[:300], result.latency_ms, ok, monitor_id),
        )
        if m["kind"] == "snmp" and result.details and result.details.get("ctr_at"):
            from ..snmp_check import add_rates
            add_rates(result.details, m.get("details") if isinstance(m.get("details"), dict) else None)
        full = json.dumps(result.details or {}, default=str)
        if len(full) <= 64 * 1024:
            con.execute("UPDATE monitors SET details = %s::jsonb WHERE id = %s", (full, monitor_id))
        # Verlauf: bei SNMP nur die Zahlenwerte (für Graphen), sonst die (kleinen) Details
        hist = {"values": result.details.get("values", {})} if m["kind"] == "snmp" else (result.details or {})
        hist_json = json.dumps(hist, default=str)
        con.execute(
            """INSERT INTO monitor_results (monitor_id, organization_id, status, latency_ms, summary, details)
               VALUES (%s,%s,%s,%s,%s,%s)""",
            (monitor_id, m["organization_id"], result.status, result.latency_ms, result.summary[:300],
             hist_json if len(hist_json) <= 12000 else "{}"),
        )
        old = m["status"]
        if old != new:
            if old == "unknown":
                etype, msg = "status", f"Erstprüfung: {STATUS_DE[new]} – {result.summary}"
            elif new == "offline":
                etype, msg = "outage", f"Störung bestätigt nach {fs} Fehlschlag/-schlägen: {result.summary}"
            elif new == "warning":
                etype, msg = "warning", f"Warnung: {result.summary}"
            elif old == "offline":
                etype, msg = "recovered", f"Wieder in Ordnung: {result.summary}"
            else:
                etype, msg = "recovered", f"Warnung aufgehoben: {result.summary}"
            add_event(con, org_id=m["organization_id"], asset_id=m["asset_id"], monitor_id=monitor_id,
                      event_type=etype, message=msg, old_status=old, new_status=new)
