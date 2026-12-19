"""Wartungsfenster: Während einer Wartung werden Statuswechsel weiter erfasst, aber nicht gemeldet.

Ein Fenster gilt für die ganze Organisation, einen Host (inkl. der ihm zugeordneten Dienste) oder
einen einzelnen Dienst. Wöchentliche Fenster wiederholen sich zur gleichen *Ortszeit* (auch über die
Zeitumstellung hinweg).
"""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from psycopg import Connection

from . import db

WEEK = timedelta(days=7)
MAX_DURATION = timedelta(days=31)


class MaintenanceError(ValueError):
    pass


def local_tz():
    try:
        return ZoneInfo(os.environ.get("TZ") or "Europe/Berlin")
    except (ZoneInfoNotFoundError, ValueError):
        return timezone.utc


def occurrence(window: dict, at: datetime | None = None) -> tuple[datetime, datetime] | None:
    """Aktuelles oder nächstes Vorkommen (Beginn, Ende) – None, wenn das Fenster vorbei ist."""
    at = at or datetime.now(timezone.utc)
    start, end = window["starts_at"], window["ends_at"]
    if not window["repeat_weekly"]:
        return (start, end) if end > at else None
    tz = local_tz()
    s_loc = start.astimezone(tz).replace(tzinfo=None)
    duration = end - start
    now_loc = at.astimezone(tz).replace(tzinfo=None)
    if now_loc < s_loc:
        return start, end
    weeks = int((now_loc - s_loc) / WEEK)
    for k in (weeks - 1, weeks, weeks + 1):
        if k < 0:
            continue
        cand = (s_loc + k * WEEK).replace(tzinfo=tz).astimezone(timezone.utc)
        if cand + duration > at:
            return cand, cand + duration
    return None


def is_active(window: dict, at: datetime | None = None) -> bool:
    at = at or datetime.now(timezone.utc)
    occ = occurrence(window, at)
    return bool(occ and occ[0] <= at < occ[1])


def _windows(con_or_none, org_id: int) -> list[dict]:
    sql = "SELECT * FROM maintenance_windows WHERE organization_id = %s AND (repeat_weekly OR ends_at > now())"
    if con_or_none is not None:
        return con_or_none.execute(sql, (org_id,)).fetchall()
    return db.all_(sql, (org_id,))


def active_targets(org_id: int, con: Connection | None = None, at: datetime | None = None) -> dict:
    """Welche Ziele sind gerade in Wartung? {'org': bool, 'assets': set, 'monitors': set, 'windows': [...]}"""
    out = {"org": False, "assets": set(), "monitors": set(), "agents": set(), "windows": []}
    for w in _windows(con, org_id):
        if not is_active(w, at):
            continue
        out["windows"].append(w)
        if w["asset_id"]:
            out["assets"].add(w["asset_id"])
        elif w["monitor_id"]:
            out["monitors"].add(w["monitor_id"])
        elif w.get("agent_id"):
            out["agents"].add(w["agent_id"])
        else:
            out["org"] = True
    return out


def covers(targets: dict, asset_id: int | None, monitor_id: int | None, monitor_asset_id: int | None = None,
           agent_id: int | None = None) -> bool:
    if targets["org"]:
        return True
    if agent_id and agent_id in targets.get("agents", ()):
        return True
    if asset_id and asset_id in targets["assets"]:
        return True
    if monitor_id and (monitor_id in targets["monitors"] or (monitor_asset_id and monitor_asset_id in targets["assets"])):
        return True
    return False


def in_maintenance(con: Connection, org_id: int, asset_id: int | None, monitor_id: int | None,
                   agent_id: int | None = None) -> bool:
    targets = active_targets(org_id, con)
    if not (targets["org"] or targets["assets"] or targets["monitors"] or targets["agents"]):
        return False
    m_asset = None
    if monitor_id:
        row = con.execute("SELECT asset_id FROM monitors WHERE id = %s", (monitor_id,)).fetchone()
        m_asset = row["asset_id"] if row else None
    return covers(targets, asset_id, monitor_id, m_asset, agent_id)


def parse_local(value: str) -> datetime:
    """Wert aus <input type=datetime-local> (Ortszeit) → UTC."""
    try:
        naive = datetime.fromisoformat(value.strip())
    except ValueError as exc:
        raise MaintenanceError("Bitte Datum und Uhrzeit vollständig angeben.") from exc
    if naive.tzinfo is None:
        naive = naive.replace(tzinfo=local_tz())
    return naive.astimezone(timezone.utc)


def validate(title: str, starts: datetime, ends: datetime, repeat_weekly: bool) -> str:
    title = title.strip()[:120]
    if not title:
        raise MaintenanceError("Bitte einen Titel angeben (z. B. „Firmware-Update Switch“).")
    if ends <= starts:
        raise MaintenanceError("Das Ende muss nach dem Beginn liegen.")
    if ends - starts > MAX_DURATION:
        raise MaintenanceError("Ein Wartungsfenster darf höchstens 31 Tage dauern.")
    if repeat_weekly and ends - starts >= WEEK:
        raise MaintenanceError("Wöchentliche Wartungsfenster müssen kürzer als eine Woche sein.")
    if not repeat_weekly and ends <= datetime.now(timezone.utc):
        raise MaintenanceError("Das Wartungsfenster liegt vollständig in der Vergangenheit.")
    return title
