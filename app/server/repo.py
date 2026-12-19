"""Datenzugriff des Servers. Jede Funktion auf Organisationsdaten verlangt ``org_id``
und filtert damit – IDs allein reichen nie aus, um einen Datensatz zu finden."""
from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timedelta, timezone

from psycopg import Connection, errors

from . import db
from .events import add_event


class Conflict(ValueError):
    pass


def now() -> datetime:
    return datetime.now(timezone.utc)


def _ip_key(row) -> tuple:
    try:
        a = ipaddress.ip_address(row["ip"])
        return (a.version, int(a))
    except ValueError:
        return (9, 0)


# --------------------------------------------------------------------------- Organisationen

def list_organizations() -> list[dict]:
    return db.all_(
        """SELECT o.*, (SELECT count(*) FROM memberships m WHERE m.organization_id = o.id) AS members,
                  (SELECT count(*) FROM assets a WHERE a.organization_id = o.id) AS assets,
                  (SELECT count(*) FROM monitors x WHERE x.organization_id = o.id) AS monitors
           FROM organizations o ORDER BY lower(o.name)"""
    )


def get_organization(org_id: int) -> dict | None:
    return db.one("SELECT * FROM organizations WHERE id = %s", (org_id,))


def create_organization(name: str, notes: str = "", con: Connection | None = None) -> int:
    sql = "INSERT INTO organizations (name, notes) VALUES (%s, %s) RETURNING id"
    try:
        if con is not None:
            return int(con.execute(sql, (name, notes)).fetchone()["id"])
        with db.tx() as c:
            return int(c.execute(sql, (name, notes)).fetchone()["id"])
    except errors.UniqueViolation as exc:
        raise Conflict(f"Eine Organisation „{name}“ gibt es bereits.") from exc


def update_organization(org_id: int, *, name: str | None = None, status: str | None = None,
                        notify_emails: str | None = None, notes: str | None = None) -> None:
    fields, params = [], []
    for col, val in (("name", name), ("status", status), ("notify_emails", notify_emails), ("notes", notes)):
        if val is not None:
            fields.append(f"{col} = %s")
            params.append(val)
    if not fields:
        return
    try:
        with db.tx() as con:
            con.execute(f"UPDATE organizations SET {', '.join(fields)}, updated_at = now() WHERE id = %s", (*params, org_id))
    except errors.UniqueViolation as exc:
        raise Conflict("Eine Organisation mit diesem Namen gibt es bereits.") from exc


# --------------------------------------------------------------------------- Benutzer

def get_user(user_id: int) -> dict | None:
    return db.one("SELECT * FROM users WHERE id = %s", (user_id,))


def get_user_by_email(email: str) -> dict | None:
    return db.one("SELECT * FROM users WHERE lower(email) = lower(%s)", (email.strip(),))


def list_users() -> list[dict]:
    return db.all_(
        """SELECT u.*, COALESCE(json_agg(json_build_object('org', o.name, 'org_id', o.id, 'role', m.role)
                                         ORDER BY lower(o.name)) FILTER (WHERE m.id IS NOT NULL), '[]') AS orgs
           FROM users u LEFT JOIN memberships m ON m.user_id = u.id LEFT JOIN organizations o ON o.id = m.organization_id
           GROUP BY u.id ORDER BY lower(u.email)"""
    )


def create_user(email: str, display_name: str = "", *, is_platform_admin: bool = False,
                password_hash: str | None = None, con: Connection | None = None) -> int:
    sql = """INSERT INTO users (email, display_name, is_platform_admin, password_hash, password_changed_at)
             VALUES (%s, %s, %s, %s, CASE WHEN %s::text IS NULL THEN NULL ELSE now() END) RETURNING id"""
    params = (email.strip(), display_name.strip(), is_platform_admin, password_hash, password_hash)
    try:
        if con is not None:
            return int(con.execute(sql, params).fetchone()["id"])
        with db.tx() as c:
            return int(c.execute(sql, params).fetchone()["id"])
    except errors.UniqueViolation as exc:
        raise Conflict(f"Ein Benutzer mit der E-Mail {email} existiert bereits.") from exc


def org_members(org_id: int) -> list[dict]:
    return db.all_(
        """SELECT u.id, u.email, u.display_name, u.status, u.mfa_enabled, u.last_login_at, u.password_hash IS NOT NULL AS activated,
                  m.role, m.created_at AS member_since
           FROM memberships m JOIN users u ON u.id = m.user_id
           WHERE m.organization_id = %s ORDER BY lower(u.email)""",
        (org_id,),
    )


def set_membership(user_id: int, org_id: int, role: str, con: Connection | None = None) -> None:
    sql = """INSERT INTO memberships (user_id, organization_id, role) VALUES (%s, %s, %s)
             ON CONFLICT (user_id, organization_id) DO UPDATE SET role = excluded.role"""
    if con is not None:
        con.execute(sql, (user_id, org_id, role))
    else:
        with db.tx() as c:
            c.execute(sql, (user_id, org_id, role))


def remove_membership(user_id: int, org_id: int) -> bool:
    with db.tx() as con:
        return con.execute("DELETE FROM memberships WHERE user_id = %s AND organization_id = %s", (user_id, org_id)).rowcount > 0


def org_admin_count(org_id: int) -> int:
    row = db.one("SELECT count(*) AS n FROM memberships WHERE organization_id = %s AND role = 'org_admin'", (org_id,))
    return int(row["n"])


# --------------------------------------------------------------------------- Einstellungen

SETTINGS_DEFAULTS = {
    "failure_threshold": "3",
    "recovery_threshold": "2",
    "smtp_host": "",
    "smtp_port": "587",
    "smtp_security": "starttls",
    "smtp_user": "",
    "smtp_password_enc": "",
    "mail_from": "",
    "allow_private_targets": "0",
    "support_mail": "",          # JSON: IMAP/SMTP des Support-Postfachs (Passwort verschlüsselt)
    "threat_feeds": "1",         # 0.9.9: Sicherheitslage aus dem Internet abrufen
    "ticket_inbox_org": "",      # Organisation des Ticket-Eingangs (nicht zugeordnete Mails)
}


def get_settings() -> dict[str, str]:
    rows = db.all_("SELECT key, value FROM platform_settings")
    return {**SETTINGS_DEFAULTS, **{r["key"]: r["value"] for r in rows if r["key"] in SETTINGS_DEFAULTS}}


def set_settings(values: dict[str, str]) -> None:
    with db.tx() as con:
        for key, value in values.items():
            if key not in SETTINGS_DEFAULTS:
                raise ValueError(f"Unbekannte Einstellung: {key}")
            con.execute(
                "INSERT INTO platform_settings (key, value) VALUES (%s, %s) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                (key, value),
            )


def thresholds() -> tuple[int, int]:
    st = get_settings()
    return int(st["failure_threshold"]), int(st["recovery_threshold"])


# --------------------------------------------------------------------------- Hosts (Assets)

def list_assets(org_id: int) -> list[dict]:
    rows = db.all_("SELECT * FROM assets WHERE organization_id = %s", (org_id,))
    return sorted(rows, key=_ip_key)


def get_asset(org_id: int, asset_id: int) -> dict | None:
    return db.one("SELECT * FROM assets WHERE organization_id = %s AND id = %s", (org_id, asset_id))


def create_asset(org_id: int, *, ip: str, label: str, role: str, notes: str, ports: str, interval: int,
                 actor_label: str = "", con: Connection | None = None) -> int:
    def run(c: Connection) -> int:
        try:
            with c.transaction():
                row = c.execute(
                    """INSERT INTO assets (organization_id, ip, label, role, notes, ports, interval_seconds)
                       VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id""",
                    (org_id, ip, label, role, notes, ports, interval),
                ).fetchone()
        except errors.UniqueViolation as exc:
            raise Conflict(f"Die IP-Adresse {ip} ist in dieser Organisation bereits erfasst.") from exc
        aid = int(row["id"])
        add_event(c, org_id=org_id, asset_id=aid, event_type="created", message=f"Host {ip} wurde angelegt{(' von ' + actor_label) if actor_label else ''}.")
        return aid

    if con is not None:
        return run(con)
    with db.tx() as c:
        return run(c)


def update_asset(org_id: int, asset_id: int, *, ip: str, label: str, role: str, notes: str, ports: str,
                 interval: int) -> None:
    with db.tx() as con:
        old = con.execute("SELECT ip FROM assets WHERE organization_id = %s AND id = %s FOR UPDATE", (org_id, asset_id)).fetchone()
        if not old:
            raise KeyError(asset_id)
        try:
            with con.transaction():
                con.execute(
                    """UPDATE assets SET ip=%s, label=%s, role=%s, notes=%s, ports=%s, interval_seconds=%s, updated_at=now()
                       WHERE organization_id=%s AND id=%s""",
                    (ip, label, role, notes, ports, interval, org_id, asset_id),
                )
        except errors.UniqueViolation as exc:
            raise Conflict(f"Die IP-Adresse {ip} ist in dieser Organisation bereits einem anderen Host zugeordnet.") from exc
        if old["ip"] != ip:
            con.execute(
                """UPDATE assets SET status='unknown', last_raw_status='unknown', fail_streak=0, ok_streak=0,
                   last_check_at=NULL, latency_ms=NULL, open_ports='[]', hostname='' WHERE id=%s""",
                (asset_id,),
            )
        add_event(con, org_id=org_id, asset_id=asset_id, event_type="updated", message="Host-Einstellungen wurden bearbeitet.")


def set_asset_enabled(org_id: int, asset_id: int, enabled: bool) -> bool:
    with db.tx() as con:
        n = con.execute("UPDATE assets SET enabled=%s, updated_at=now() WHERE organization_id=%s AND id=%s",
                        (enabled, org_id, asset_id)).rowcount
        if n:
            add_event(con, org_id=org_id, asset_id=asset_id, event_type="resumed" if enabled else "paused",
                      message="Automatische Überwachung fortgesetzt." if enabled else "Automatische Überwachung pausiert.")
        return n > 0


def delete_asset(org_id: int, asset_id: int) -> dict | None:
    with db.tx() as con:
        return con.execute("DELETE FROM assets WHERE organization_id=%s AND id=%s RETURNING id, ip, label",
                           (org_id, asset_id)).fetchone()


def request_asset_check(org_id: int, asset_id: int) -> bool:
    with db.tx() as con:
        return con.execute("UPDATE assets SET check_requested_at = now() WHERE organization_id=%s AND id=%s",
                           (org_id, asset_id)).rowcount > 0


def asset_checks(org_id: int, asset_id: int, limit: int = 20) -> list[dict]:
    return db.all_("SELECT * FROM asset_checks WHERE organization_id=%s AND asset_id=%s ORDER BY id DESC LIMIT %s",
                   (org_id, asset_id, limit))


def asset_series(org_id: int, asset_id: int, limit: int = 96) -> list[dict]:
    rows = asset_checks(org_id, asset_id, limit)
    return [{"t": r["created_at"].timestamp(), "status": r["status"], "ms": r["latency_ms"]} for r in reversed(rows)]


def asset_beats(org_id: int, limit: int = 24) -> dict[int, list[str]]:
    rows = db.all_(
        """SELECT asset_id, status FROM (
               SELECT asset_id, status, id, row_number() OVER (PARTITION BY asset_id ORDER BY id DESC) AS rn
               FROM asset_checks WHERE organization_id = %s AND created_at > now() - interval '2 days'
           ) x WHERE rn <= %s ORDER BY asset_id, id""",
        (org_id, limit),
    )
    out: dict[int, list[str]] = {}
    for r in rows:
        out.setdefault(int(r["asset_id"]), []).append(r["status"])
    return out


# --------------------------------------------------------------------------- Dienste (Monitore)

def list_monitors(org_id: int, asset_id: int | None = None) -> list[dict]:
    sql = """SELECT m.*, a.ip AS asset_ip, a.label AS asset_label FROM monitors m
             LEFT JOIN assets a ON a.id = m.asset_id AND a.organization_id = m.organization_id
             WHERE m.organization_id = %s"""
    params: list = [org_id]
    if asset_id is not None:
        sql += " AND m.asset_id = %s"
        params.append(asset_id)
    sql += " ORDER BY lower(m.name), m.id"
    return db.all_(sql, tuple(params))


def get_monitor(org_id: int, monitor_id: int) -> dict | None:
    return db.one(
        """SELECT m.*, a.ip AS asset_ip, a.label AS asset_label FROM monitors m
           LEFT JOIN assets a ON a.id = m.asset_id AND a.organization_id = m.organization_id
           WHERE m.organization_id = %s AND m.id = %s""",
        (org_id, monitor_id),
    )


def _check_asset_in_org(con: Connection, org_id: int, asset_id: int | None) -> None:
    if asset_id is None:
        return
    if not con.execute("SELECT 1 FROM assets WHERE organization_id=%s AND id=%s", (org_id, asset_id)).fetchone():
        raise Conflict("Der gewählte Host gehört nicht zu dieser Organisation.")


def create_monitor(org_id: int, *, name: str, kind: str, target: str, config: dict, interval: int,
                   asset_id: int | None, con: Connection | None = None) -> int:
    def run(c: Connection) -> int:
        _check_asset_in_org(c, org_id, asset_id)
        mid = int(c.execute(
            """INSERT INTO monitors (organization_id, asset_id, name, kind, target, config, interval_seconds)
               VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id""",
            (org_id, asset_id, name, kind, target, json.dumps(config), interval),
        ).fetchone()["id"])
        add_event(c, org_id=org_id, asset_id=asset_id, monitor_id=mid, event_type="created",
                  message=f"Dienstprüfung „{name}“ angelegt.")
        return mid

    if con is not None:
        return run(con)
    with db.tx() as c:
        return run(c)


def update_monitor(org_id: int, monitor_id: int, *, name: str, target: str, config: dict, interval: int,
                   asset_id: int | None) -> None:
    with db.tx() as con:
        old = con.execute("SELECT config FROM monitors WHERE organization_id=%s AND id=%s FOR UPDATE",
                          (org_id, monitor_id)).fetchone()
        if not old:
            raise KeyError(monitor_id)
        _check_asset_in_org(con, org_id, asset_id)
        con.execute(
            """UPDATE monitors SET name=%s, target=%s, config=%s, interval_seconds=%s, asset_id=%s, updated_at=now()
               WHERE organization_id=%s AND id=%s""",
            (name, target, json.dumps(config), interval, asset_id, org_id, monitor_id),
        )
        if old["config"] != config:
            con.execute(
                """UPDATE monitors SET status='unknown', last_raw_status='unknown', fail_streak=0, ok_streak=0,
                   last_check_at=NULL, summary='' WHERE id=%s""", (monitor_id,))
        add_event(con, org_id=org_id, asset_id=asset_id, monitor_id=monitor_id, event_type="updated",
                  message="Dienstprüfung wurde bearbeitet.")


def set_monitor_enabled(org_id: int, monitor_id: int, enabled: bool) -> bool:
    with db.tx() as con:
        row = con.execute("UPDATE monitors SET enabled=%s, updated_at=now() WHERE organization_id=%s AND id=%s RETURNING asset_id",
                          (enabled, org_id, monitor_id)).fetchone()
        if row:
            add_event(con, org_id=org_id, asset_id=row["asset_id"], monitor_id=monitor_id,
                      event_type="resumed" if enabled else "paused",
                      message="Dienstprüfung fortgesetzt." if enabled else "Dienstprüfung pausiert.")
        return row is not None


def delete_monitor(org_id: int, monitor_id: int) -> dict | None:
    with db.tx() as con:
        return con.execute("DELETE FROM monitors WHERE organization_id=%s AND id=%s RETURNING id, name",
                           (org_id, monitor_id)).fetchone()


def request_monitor_check(org_id: int, monitor_id: int) -> bool:
    with db.tx() as con:
        return con.execute("UPDATE monitors SET check_requested_at = now() WHERE organization_id=%s AND id=%s",
                           (org_id, monitor_id)).rowcount > 0


def monitor_results(org_id: int, monitor_id: int, limit: int = 20) -> list[dict]:
    return db.all_("SELECT * FROM monitor_results WHERE organization_id=%s AND monitor_id=%s ORDER BY id DESC LIMIT %s",
                   (org_id, monitor_id, limit))


def monitor_series(org_id: int, monitor_id: int, limit: int = 96) -> list[dict]:
    rows = monitor_results(org_id, monitor_id, limit)
    return [{"t": r["created_at"].timestamp(), "status": r["status"], "ms": r["latency_ms"]} for r in reversed(rows)]


def monitor_beats(org_id: int, limit: int = 24) -> dict[int, list[str]]:
    rows = db.all_(
        """SELECT monitor_id, status FROM (
               SELECT monitor_id, status, id, row_number() OVER (PARTITION BY monitor_id ORDER BY id DESC) AS rn
               FROM monitor_results WHERE organization_id = %s AND created_at > now() - interval '7 days'
           ) x WHERE rn <= %s ORDER BY monitor_id, id""",
        (org_id, limit),
    )
    out: dict[int, list[str]] = {}
    for r in rows:
        out.setdefault(int(r["monitor_id"]), []).append(r["status"])
    return out


# --------------------------------------------------------------------------- Ereignisse & Kennzahlen

def recent_events(org_id: int, limit: int = 50, event_type: str | None = None, asset_id: int | None = None,
                  monitor_id: int | None = None) -> list[dict]:
    sql = """SELECT e.*, a.ip AS asset_ip, a.label AS asset_label, m.name AS monitor_name, ag.name AS agent_name
             FROM events e LEFT JOIN assets a ON a.id = e.asset_id LEFT JOIN monitors m ON m.id = e.monitor_id
             LEFT JOIN agents ag ON ag.id = e.agent_id
             WHERE e.organization_id = %s"""
    params: list = [org_id]
    if event_type:
        sql += " AND e.event_type = %s"
        params.append(event_type)
    if asset_id is not None:
        sql += " AND e.asset_id = %s"
        params.append(asset_id)
    if monitor_id is not None:
        sql += " AND e.monitor_id = %s"
        params.append(monitor_id)
    sql += " ORDER BY e.id DESC LIMIT %s"
    params.append(limit)
    return db.all_(sql, tuple(params))


def summary(org_id: int) -> dict:
    row = db.one(
        """SELECT
             count(*) FILTER (WHERE enabled AND status='online')  AS online,
             count(*) FILTER (WHERE enabled AND status='offline') AS offline,
             count(*) FILTER (WHERE enabled AND status NOT IN ('online','offline')) AS unknown,
             count(*) FILTER (WHERE NOT enabled) AS paused,
             count(*) AS total,
             avg(latency_ms) FILTER (WHERE enabled AND status='online') AS avg_latency
           FROM assets WHERE organization_id = %s""",
        (org_id,),
    )
    avail = db.one(
        """SELECT count(*) AS n, count(*) FILTER (WHERE status='online') AS ok FROM asset_checks
           WHERE organization_id = %s AND created_at > now() - interval '24 hours'""",
        (org_id,),
    )
    svc = db.one(
        """SELECT count(*) AS total,
             count(*) FILTER (WHERE enabled AND status='online')  AS online,
             count(*) FILTER (WHERE enabled AND status='warning') AS warning,
             count(*) FILTER (WHERE enabled AND status='offline') AS offline,
             count(*) FILTER (WHERE enabled AND status='unknown') AS unknown
           FROM monitors WHERE organization_id = %s""",
        (org_id,),
    )
    return {
        "online": row["online"], "offline": row["offline"], "unknown": row["unknown"], "paused": row["paused"],
        "total": row["total"],
        "avg_latency_ms": round(row["avg_latency"], 1) if row["avg_latency"] is not None else None,
        "availability_24h": round(100.0 * avail["ok"] / avail["n"], 1) if avail["n"] else None,
        "services": {k: int(v) for k, v in svc.items()},
    }


def platform_overview() -> dict:
    row = db.one(
        """SELECT (SELECT count(*) FROM organizations) AS orgs, (SELECT count(*) FROM users) AS users,
                  (SELECT count(*) FROM assets) AS assets, (SELECT count(*) FROM monitors) AS monitors,
                  (SELECT count(*) FROM asset_checks WHERE created_at > now() - interval '24 hours')
                + (SELECT count(*) FROM monitor_results WHERE created_at > now() - interval '24 hours') AS checks_24h"""
    )
    workers = db.all_("SELECT *, last_seen > now() - interval '60 seconds' AS alive FROM worker_heartbeats ORDER BY last_seen DESC")
    return {**row, "workers": workers}


def audit_entries(org_id: int | None, limit: int = 200) -> list[dict]:
    if org_id is None:
        return db.all_("""SELECT l.*, o.name AS org_name FROM audit_log l LEFT JOIN organizations o ON o.id = l.organization_id
                          ORDER BY l.id DESC LIMIT %s""", (limit,))
    return db.all_("SELECT l.*, NULL AS org_name FROM audit_log l WHERE organization_id = %s ORDER BY id DESC LIMIT %s",
                   (org_id, limit))


def cleanup(retention_days: int) -> dict:
    cutoff = now() - timedelta(days=retention_days)
    with db.tx() as con:
        a = con.execute("DELETE FROM asset_checks WHERE created_at < %s", (cutoff,)).rowcount
        m = con.execute("DELETE FROM monitor_results WHERE created_at < %s", (cutoff,)).rowcount
        s = con.execute("DELETE FROM sessions WHERE expires_at < now()").rowcount
        con.execute("DELETE FROM auth_throttle WHERE reset_at < now()")
        con.execute("DELETE FROM user_tokens WHERE expires_at < now() - interval '30 days'")
        con.execute("DELETE FROM outbox WHERE state <> 'pending' AND created_at < %s", (cutoff,))
        con.execute("DELETE FROM maintenance_windows WHERE NOT repeat_weekly AND ends_at < now() - interval '90 days'")
        con.execute("DELETE FROM alerts WHERE closed_at < now() - interval '180 days'")
        con.execute("DELETE FROM api_tokens WHERE (revoked_at IS NOT NULL AND revoked_at < now() - interval '90 days')"
                    " OR (expires_at IS NOT NULL AND expires_at < now() - interval '90 days')")
    return {"asset_checks": a, "monitor_results": m, "sessions": s}
