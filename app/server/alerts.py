"""Alarme: aus Ereignissen entstehende offene Probleme – bestätigen, eskalieren, schließen.

- Ein Alarm entsteht mit dem ersten Problem-Ereignis (Ausfall, Warnung, Agent offline, Schwellwert) und wird mit
  dem passenden „wieder in Ordnung“-Ereignis geschlossen. Pro Ziel gibt es höchstens einen offenen Alarm.
- **Bestätigen** (Techniker/Org-Admin) mit Kommentar: zeigt allen „jemand kümmert sich“ und stoppt die Eskalation.
- **Eskalation:** Kanäle mit „Eskalation nach X Minuten“ bekommen einen Alarm erst, wenn er so lange offen und
  unbestätigt ist – z. B. Push an den Bereitschafts-Techniker nach 15 Minuten. Still gestellte Alarme (Wartung,
  Abhängigkeit, heruntergefahren) eskalieren nie.
"""
from __future__ import annotations

from psycopg import Connection

from . import db

OPEN = {"outage": "critical", "warning": "warning", "agent_offline": "critical",
        "metric_critical": "critical", "metric_warning": "warning", "updates_warning": "warning",
        "problem_critical": "critical", "problem_warning": "warning", "problem_info": "info"}
CLOSE = {"recovered", "agent_online", "agent_started", "metric_ok", "paused", "updates_ok", "problem_ok", "problem_info_ok"}
SEVERITY_SQL = "CASE severity WHEN 'critical' THEN 3 WHEN 'warning' THEN 2 ELSE 1 END"


def default_key(event_type: str, asset_id, monitor_id, agent_id) -> str:
    if monitor_id:
        return f"monitor:{monitor_id}"
    if asset_id:
        return f"asset:{asset_id}"
    if agent_id and event_type.startswith("agent_"):
        return f"agent:{agent_id}"
    return ""


def _title(con: Connection, asset_id, monitor_id, agent_id) -> str:
    if monitor_id:
        r = con.execute("SELECT name FROM monitors WHERE id = %s", (monitor_id,)).fetchone()
        return r["name"] if r else "Dienst"
    if asset_id:
        r = con.execute("SELECT label, ip FROM assets WHERE id = %s", (asset_id,)).fetchone()
        return (r["label"] or r["ip"]) if r else "Host"
    if agent_id:
        r = con.execute("SELECT name FROM agents WHERE id = %s", (agent_id,)).fetchone()
        return f"Agent {r['name']}" if r else "Agent"
    return "Alarm"


def on_event(con: Connection, *, org_id: int, event_id: int, event_type: str, message: str, quiet: bool,
             asset_id=None, monitor_id=None, agent_id=None, alert_key: str = "", title: str = "",
             new_status: str | None = None) -> None:
    """Von events.add_event aufgerufen – in derselben Transaktion."""
    key = alert_key or default_key(event_type, asset_id, monitor_id, agent_id)
    if not key:
        return
    if event_type == "status" and new_status in ("offline", "warning"):
        # Erstprüfung mit Problem: offener Alarm (ohne Sofortmeldung, aber mit Eskalation)
        event_type = "outage" if new_status == "offline" else "warning"
    if event_type in OPEN:
        kind = key.split(":", 1)[0]
        row = con.execute(
            """INSERT INTO alerts (organization_id, alert_key, kind, asset_id, monitor_id, agent_id, title, severity, quiet,
                                   opened_event_id, last_message)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
               ON CONFLICT (organization_id, alert_key) WHERE closed_at IS NULL DO UPDATE
               SET severity = EXCLUDED.severity, last_message = EXCLUDED.last_message, updated_at = now(),
                   quiet = alerts.quiet AND EXCLUDED.quiet
               RETURNING *, (xmax = 0) AS inserted""",
            (org_id, key, kind, asset_id if kind in ("asset", "monitor") else None, monitor_id,
             agent_id if kind in ("agent", "metric") else None, (title or _title(con, asset_id, monitor_id, agent_id))[:200],
             OPEN[event_type], quiet, event_id, message[:500])).fetchone()
        a = con.execute("SELECT * FROM alerts WHERE id = %s", (row["id"],)).fetchone()
        if a["severity"] == "critical" and not a["quiet"] and not a["ticket_id"]:
            org = con.execute("SELECT auto_ticket_critical FROM organizations WHERE id = %s", (org_id,)).fetchone()
            if org and org["auto_ticket_critical"]:
                from . import tickets
                tickets.create_from_alert(con, a, "Automatik (kritischer Alarm)", auto=True)
    elif event_type in CLOSE:
        closed = con.execute(
            """UPDATE alerts SET closed_at = now(), updated_at = now(), last_message = %s
               WHERE organization_id = %s AND alert_key = %s AND closed_at IS NULL RETURNING id, quiet, ticket_id, title""",
            (message[:500], org_id, key)).fetchall()
        for a in closed:
            if a["ticket_id"]:
                from . import tickets
                tickets.system_note(con, a["ticket_id"], f"Alarm „{a['title']}“ ist behoben: {message[:300]} – das Ticket bleibt offen, "
                                                         "bis es bearbeitet ist.")
            if a["quiet"] or event_type == "paused":
                continue
            # Wer eine Eskalation bekommen hat, bekommt auch die Entwarnung
            con.execute(
                """INSERT INTO outbox (organization_id, event_id, channel, channel_id)
                   SELECT %s, %s, 'ch:' || c.id, c.id FROM alert_escalations e JOIN notification_channels c ON c.id = e.channel_id
                   WHERE e.alert_id = %s AND c.enabled AND c.on_recovered
                   ON CONFLICT (event_id, channel) DO NOTHING""", (org_id, event_id, a["id"]))


def escalate() -> int:
    """Vom Worker: unbestätigte, offene Alarme an Eskalationskanäle senden (je Alarm und Kanal einmal)."""
    from .events import add_event
    n = 0
    with db.tx() as con:
        rows = con.execute(
            """SELECT a.*, c.id AS channel_id, c.escalate_minutes FROM alerts a
               JOIN notification_channels c ON c.organization_id = a.organization_id
               WHERE a.closed_at IS NULL AND NOT a.quiet AND a.acked_at IS NULL AND c.enabled AND c.escalate_minutes > 0
                 AND a.opened_at <= now() - make_interval(mins => c.escalate_minutes)
                 AND ((a.severity = 'critical' AND c.on_outage) OR (a.severity = 'warning' AND c.on_warning))
                 AND NOT EXISTS (SELECT 1 FROM alert_escalations e WHERE e.alert_id = a.id AND e.channel_id = c.id)
               ORDER BY a.id LIMIT 200 FOR UPDATE OF a SKIP LOCKED""").fetchall()
        for a in rows:
            eid = add_event(con, org_id=a["organization_id"], asset_id=a["asset_id"], monitor_id=a["monitor_id"],
                            agent_id=a["agent_id"], event_type="escalated",
                            message=f"Seit {a['escalate_minutes']} min unbestätigt: {a['title']} – {a['last_message']}")
            con.execute("UPDATE events SET severity = %s WHERE id = %s", (a["severity"], eid))
            con.execute("""INSERT INTO outbox (organization_id, event_id, channel, channel_id) VALUES (%s, %s, %s, %s)
                           ON CONFLICT (event_id, channel) DO NOTHING""",
                        (a["organization_id"], eid, f"ch:{a['channel_id']}", a["channel_id"]))
            con.execute("INSERT INTO alert_escalations (alert_id, channel_id) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                        (a["id"], a["channel_id"]))
            n += 1
    return n


def ack(org_id: int, alert_id: int, user_label: str, comment: str) -> dict | None:
    from .events import add_event
    comment = comment.strip()[:500]
    with db.tx() as con:
        a = con.execute("""UPDATE alerts SET acked_at = now(), acked_by = %s, ack_comment = %s, updated_at = now()
                           WHERE id = %s AND organization_id = %s AND closed_at IS NULL AND acked_at IS NULL RETURNING *""",
                        (user_label[:200], comment, alert_id, org_id)).fetchone()
        if a:
            add_event(con, org_id=org_id, asset_id=a["asset_id"], monitor_id=a["monitor_id"], agent_id=a["agent_id"],
                      event_type="acknowledged",
                      message=f"„{a['title']}“ bestätigt von {user_label}" + (f": {comment}" if comment else "."))
    return a


def open_alerts(org_id: int) -> list[dict]:
    return db.all_("""SELECT * FROM alerts WHERE organization_id = %s AND closed_at IS NULL
                      ORDER BY quiet, (acked_at IS NOT NULL), """ + SEVERITY_SQL + """ DESC, opened_at""", (org_id,))


def recent_closed(org_id: int, limit: int = 50) -> list[dict]:
    return db.all_("""SELECT * FROM alerts WHERE organization_id = %s AND closed_at IS NOT NULL
                      ORDER BY closed_at DESC LIMIT %s""", (org_id, limit))


def open_by_key(org_id: int) -> dict[str, dict]:
    return {a["alert_key"]: a for a in open_alerts(org_id)}


def get(org_id: int, alert_id: int) -> dict | None:
    return db.one("SELECT * FROM alerts WHERE id = %s AND organization_id = %s", (alert_id, org_id))


def cleanup(con: Connection, days: int) -> int:
    return con.execute("DELETE FROM alerts WHERE closed_at < now() - make_interval(days => %s)", (days,)).rowcount


# --------------------------------------------------------------------------- 0.9.7: Problemliste (Dashboard)

SEVERITY_DE = {"critical": "Kritisch", "warning": "Warnung", "info": "Info"}


def _duration(sec: float) -> str:
    sec = int(max(0, sec))
    if sec < 60:
        return f"{sec} s"
    m = sec // 60
    if m < 60:
        return f"{m} min"
    h, m = divmod(m, 60)
    if h < 24:
        return f"{h} h {m} min" if m else f"{h} h"
    d, h = divmod(h, 24)
    return f"{d} T {h} h" if h else f"{d} T"


def problem_list(org_id: int, limit: int = 300) -> list[dict]:
    """Offene Alarme mit Gerät, Problemtext und Dauer – wie die Problemliste bei Zabbix."""
    from datetime import datetime, timezone

    from .maintenance import local_tz
    tz = local_tz()
    rows = db.all_(
        """SELECT a.*, g.name AS agent_name, g.platform AS agent_platform, s.label AS asset_label, s.ip AS asset_ip,
                  m.name AS monitor_name, ms.id AS m_asset_id, ms.label AS m_asset_label, ms.ip AS m_asset_ip,
                  t.number AS ticket_number, rn.node_id AS remote_node, rn.online AS remote_online
           FROM alerts a LEFT JOIN agents g ON g.id = a.agent_id LEFT JOIN assets s ON s.id = a.asset_id
           LEFT JOIN monitors m ON m.id = a.monitor_id LEFT JOIN assets ms ON ms.id = m.asset_id
           LEFT JOIN tickets t ON t.id = a.ticket_id
           LEFT JOIN remote_nodes rn ON rn.organization_id = a.organization_id
                AND rn.agent_id = COALESCE(a.agent_id, s.device_agent_id, ms.device_agent_id)
           WHERE a.organization_id = %s AND a.closed_at IS NULL
           ORDER BY a.quiet, (a.acked_at IS NOT NULL), """ + SEVERITY_SQL.replace("severity", "a.severity") + """ DESC,
                    a.opened_at DESC
           LIMIT %s""", (org_id, limit))
    now = datetime.now(timezone.utc)
    out = []
    for r in rows:
        if r["agent_id"]:
            device, href = r["agent_name"] or "Agent", f"/o/{org_id}/agents/{r['agent_id']}"
        elif r["monitor_id"]:
            device = r["m_asset_label"] or r["m_asset_ip"] or r["monitor_name"] or "Dienst"
            href = f"/o/{org_id}/services/{r['monitor_id']}"
        else:
            device, href = r["asset_label"] or r["asset_ip"] or r["title"], f"/o/{org_id}/hosts/{r['asset_id']}"
        text = r["last_message"] or r["title"]
        for prefix in (f"{device}: ", f"„{device}“: ", f"Agent „{device}“ "):
            if text.startswith(prefix):
                text = text[len(prefix):]
                text = text[:1].upper() + text[1:]
                break
        if r["monitor_id"] and r["monitor_name"] and r["monitor_name"] != device:
            text = f"{r['monitor_name']}: {text}"
        key = r["alert_key"].split(":", 2)
        out.append({
            "id": r["id"], "severity": r["severity"], "severity_label": SEVERITY_DE.get(r["severity"], r["severity"]),
            "device": device, "href": href, "title": r["title"], "problem": text[:300], "kind": r["kind"],
            "opened": r["opened_at"].astimezone(tz).strftime("%d.%m. %H:%M"), "duration": _duration((now - r["opened_at"]).total_seconds()),
            "acked": bool(r["acked_at"]), "acked_by": r["acked_by"] or "", "ack_comment": r["ack_comment"] or "", "quiet": r["quiet"],
            "ticket_id": r["ticket_id"], "ticket_number": r["ticket_number"] or "",
            "remote_node": r["remote_node"] if r["remote_online"] else "",
            "service": key[2][4:] if r["kind"] == "agent" and len(key) == 3 and key[2].startswith("svc:") else "",
        })
    return out


def severity_counts(problems: list[dict]) -> dict:
    c = {"critical": 0, "warning": 0, "info": 0, "acked": 0, "quiet": 0, "total": len(problems)}
    for p in problems:
        if p["quiet"]:
            c["quiet"] += 1
            continue
        c[p["severity"]] = c.get(p["severity"], 0) + 1
        if p["acked"]:
            c["acked"] += 1
    return c
