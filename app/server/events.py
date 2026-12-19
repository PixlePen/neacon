"""Fachereignisse + Outbox in derselben Transaktion (Ereignis und Zustellung sind getrennt).

Während eines Wartungsfensters wird das Ereignis gespeichert und markiert, aber nicht zugestellt.
"""
from __future__ import annotations

from psycopg import Connection

from . import maintenance

ALERT_EVENTS = ("outage", "recovered", "warning", "agent_offline", "agent_online", "metric_critical", "metric_warning", "metric_ok",
                "updates_warning", "updates_ok", "snmp_trap",
                "problem_critical", "problem_warning", "problem_info", "problem_ok", "problem_info_ok")
SEVERITY = {"outage": "critical", "warning": "warning", "recovered": "info", "agent_offline": "critical", "agent_online": "info",
            "metric_critical": "critical", "metric_warning": "warning", "metric_ok": "info",
            "updates_warning": "warning", "updates_ok": "info", "snmp_trap": "warning",
            "problem_critical": "critical", "problem_warning": "warning", "problem_info": "info", "problem_ok": "info",
            "problem_info_ok": "info"}
CHANNEL_FLAG = {"outage": "on_outage", "warning": "on_warning", "recovered": "on_recovered",
                "agent_offline": "on_outage", "agent_online": "on_recovered",
                "metric_critical": "on_outage", "metric_warning": "on_warning", "metric_ok": "on_recovered",
                "updates_warning": "on_warning", "updates_ok": "on_recovered", "snmp_trap": "on_warning",
                # 0.9.7: Probleme aus der Problemerkennung; Info nur an Kanäle mit Häkchen „Info“
                "problem_critical": "on_outage", "problem_warning": "on_warning", "problem_info": "on_info",
                "problem_ok": "on_recovered", "problem_info_ok": "on_info AND on_recovered"}
INFO_EVENTS = ("problem_info", "problem_info_ok")


def device_down(con: Connection, asset_id: int | None, monitor_id: int | None) -> bool:
    """Gehört der Host (bzw. der Host des Dienstes) zu einem Gerät, dessen Agent ordnungsgemäß heruntergefahren wurde?"""
    if not asset_id and not monitor_id:
        return False
    row = con.execute(
        """SELECT 1 FROM assets a JOIN agents g ON g.id = a.device_agent_id
           WHERE g.shutdown_at IS NOT NULL AND NOT g.online
             AND a.id = COALESCE(%s, (SELECT asset_id FROM monitors WHERE id = %s))""", (asset_id, monitor_id)).fetchone()
    return row is not None


def dependency_down(con: Connection, asset_id: int | None, monitor_id: int | None) -> str:
    """Name des gestörten übergeordneten Hosts (bzw. des eigenen Hosts eines Dienstes) – sonst ''."""
    if monitor_id:
        row = con.execute("""SELECT a.id, a.label, a.ip, a.status, a.fail_streak, a.enabled FROM monitors m
                             JOIN assets a ON a.id = m.asset_id WHERE m.id = %s""", (monitor_id,)).fetchone()
        if not row:
            return ""
        if row["enabled"] and (row["status"] == "offline" or row["fail_streak"] > 0):
            return row["label"] or row["ip"]
        asset_id = row["id"]
    if not asset_id:
        return ""
    row = con.execute(
        """WITH RECURSIVE chain AS (
               SELECT p.id, p.label, p.ip, p.status, p.fail_streak, p.enabled, p.parent_asset_id, 1 AS depth
               FROM assets a JOIN assets p ON p.id = a.parent_asset_id WHERE a.id = %s
               UNION ALL
               SELECT p.id, p.label, p.ip, p.status, p.fail_streak, p.enabled, p.parent_asset_id, c.depth + 1
               FROM chain c JOIN assets p ON p.id = c.parent_asset_id WHERE c.depth < 8)
           SELECT label, ip FROM chain WHERE enabled AND (status = 'offline' OR fail_streak > 0) ORDER BY depth LIMIT 1""",
        (asset_id,)).fetchone()
    return (row["label"] or row["ip"]) if row else ""


def quiet_recovery(con: Connection, event_type: str, asset_id: int | None, monitor_id: int | None) -> bool:
    """„Wiederhergestellt“ nicht melden, wenn der Ausfall davor selbst nicht gemeldet wurde (Wartung, heruntergefahren)."""
    if event_type != "recovered" or (not asset_id and not monitor_id):
        return False
    row = con.execute(
        """SELECT in_maintenance FROM events WHERE event_type IN ('outage', 'warning')
             AND (%s::bigint IS NULL OR asset_id = %s) AND monitor_id IS NOT DISTINCT FROM %s::bigint
           ORDER BY id DESC LIMIT 1""", (asset_id, asset_id, monitor_id)).fetchone()
    return bool(row and row["in_maintenance"])


def add_event(con: Connection, *, org_id: int, event_type: str, message: str, asset_id: int | None = None,
              monitor_id: int | None = None, old_status: str | None = None, new_status: str | None = None,
              agent_id: int | None = None, alert_key: str = "", title: str = "") -> int:
    via = dependency_down(con, asset_id, monitor_id) if event_type in ("outage", "warning") else ""
    if via:
        message = f"{message} – nicht einzeln gemeldet, da „{via}“ gestört ist (Abhängigkeit)."
    quiet = event_type in ALERT_EVENTS and (bool(via) or maintenance.in_maintenance(con, org_id, asset_id, monitor_id, agent_id)
                                            or device_down(con, asset_id, monitor_id)
                                            or quiet_recovery(con, event_type, asset_id, monitor_id))
    eid = int(con.execute(
        """INSERT INTO events (organization_id, asset_id, monitor_id, event_type, severity, message, old_status, new_status,
                               in_maintenance, agent_id)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id""",
        (org_id, asset_id, monitor_id, event_type, SEVERITY.get(event_type, "info"), message, old_status, new_status, quiet,
         agent_id),
    ).fetchone()["id"])
    if event_type in ALERT_EVENTS and not quiet:
        con.execute(
            """INSERT INTO outbox (organization_id, event_id, channel)
               SELECT id, %s, 'email' FROM organizations WHERE id = %s AND notify_emails <> '' AND (%s OR notify_info)
               ON CONFLICT (event_id, channel) DO NOTHING""",
            (eid, org_id, event_type not in INFO_EVENTS),
        )
        flag = CHANNEL_FLAG[event_type]
        con.execute(
            f"""INSERT INTO outbox (organization_id, event_id, channel, channel_id)
                SELECT organization_id, %s, 'ch:' || id, id FROM notification_channels
                WHERE organization_id = %s AND enabled AND {flag} AND escalate_minutes = 0
                ON CONFLICT (event_id, channel) DO NOTHING""",
            (eid, org_id),
        )
    from . import alerts
    alerts.on_event(con, org_id=org_id, event_id=eid, event_type=event_type, message=message, quiet=quiet,
                    asset_id=asset_id, monitor_id=monitor_id, agent_id=agent_id, alert_key=alert_key, title=title,
                    new_status=new_status)
    return eid
