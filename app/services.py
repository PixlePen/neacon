"""Datenzugriff für Dienst-Monitore (HTTP, TLS, DNS)."""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

from .checks import KINDS, CheckResult
from .storage import DB_PATH, add_event, connect, get_settings, init_db, next_state

RESULTS_KEPT_PER_MONITOR = 2000
STATUS_DE = {"online": "OK", "warning": "Warnung", "offline": "Störung", "unknown": "unbekannt"}


def create_monitor(name: str, kind: str, target: str, config: dict, interval: int, host_id: int | None = None,
                   db_path: Path = DB_PATH) -> int:
    init_db(db_path)
    now = time.time()
    with connect(db_path) as con:
        cur = con.execute(
            """INSERT INTO monitors (host_id, name, kind, target, config_json, interval_seconds, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (host_id, name.strip(), kind, target, json.dumps(config), max(60, interval), now, now),
        )
        mid = int(cur.lastrowid)
        add_event(con, host_id=host_id, monitor_id=mid, event_type="created",
                  message=f"Dienstprüfung „{name.strip()}“ ({KINDS[kind]}) angelegt.", now=now)
        return mid


def update_monitor(monitor_id: int, name: str, target: str, config: dict, interval: int, host_id: int | None,
                   db_path: Path = DB_PATH) -> None:
    init_db(db_path)
    now = time.time()
    with connect(db_path) as con:
        old = con.execute("SELECT * FROM monitors WHERE id = ?", (monitor_id,)).fetchone()
        if not old:
            raise KeyError(monitor_id)
        changed_target = old["config_json"] != json.dumps(config)
        con.execute(
            """UPDATE monitors SET name=?, target=?, config_json=?, interval_seconds=?, host_id=?, updated_at=? WHERE id=?""",
            (name.strip(), target, json.dumps(config), max(60, interval), host_id, now, monitor_id),
        )
        if changed_target:  # neue Konfiguration → Zustand neu bestimmen
            con.execute(
                """UPDATE monitors SET status='unknown', last_raw_status='unknown', fail_streak=0, ok_streak=0,
                   last_check_at=NULL, summary='' WHERE id=?""",
                (monitor_id,),
            )
        add_event(con, host_id=host_id, monitor_id=monitor_id, event_type="updated",
                  message="Dienstprüfung wurde bearbeitet.", now=now)


def set_monitor_enabled(monitor_id: int, enabled: bool, db_path: Path = DB_PATH) -> None:
    init_db(db_path)
    with connect(db_path) as con:
        row = con.execute("SELECT host_id FROM monitors WHERE id = ?", (monitor_id,)).fetchone()
        if not row:
            return
        con.execute("UPDATE monitors SET enabled=?, updated_at=? WHERE id=?", (1 if enabled else 0, time.time(), monitor_id))
        add_event(con, host_id=row["host_id"], monitor_id=monitor_id, event_type="resumed" if enabled else "paused",
                  message="Dienstprüfung fortgesetzt." if enabled else "Dienstprüfung pausiert.")


def delete_monitor(monitor_id: int, db_path: Path = DB_PATH) -> bool:
    init_db(db_path)
    with connect(db_path) as con:
        con.execute("DELETE FROM monitor_results WHERE monitor_id = ?", (monitor_id,))
        con.execute("DELETE FROM events WHERE monitor_id = ?", (monitor_id,))
        return con.execute("DELETE FROM monitors WHERE id = ?", (monitor_id,)).rowcount > 0


def get_monitor(monitor_id: int, db_path: Path = DB_PATH) -> sqlite3.Row | None:
    init_db(db_path)
    with connect(db_path) as con:
        return con.execute(
            """SELECT m.*, h.ip AS host_ip, h.label AS host_label FROM monitors m
               LEFT JOIN hosts h ON h.id = m.host_id WHERE m.id = ?""",
            (monitor_id,),
        ).fetchone()


def list_monitors(host_id: int | None = None, db_path: Path = DB_PATH) -> list[sqlite3.Row]:
    init_db(db_path)
    sql = """SELECT m.*, h.ip AS host_ip, h.label AS host_label FROM monitors m
             LEFT JOIN hosts h ON h.id = m.host_id"""
    params: list = []
    if host_id is not None:
        sql += " WHERE m.host_id = ?"
        params.append(host_id)
    sql += " ORDER BY m.name COLLATE NOCASE, m.id"
    with connect(db_path) as con:
        return list(con.execute(sql, params))


def monitor_results(monitor_id: int, limit: int = 20, db_path: Path = DB_PATH) -> list[sqlite3.Row]:
    init_db(db_path)
    with connect(db_path) as con:
        return list(con.execute(
            "SELECT * FROM monitor_results WHERE monitor_id = ? ORDER BY id DESC LIMIT ?", (monitor_id, limit)))


def monitor_series(monitor_id: int, limit: int = 96, db_path: Path = DB_PATH) -> list[dict]:
    rows = monitor_results(monitor_id, limit, db_path)
    return [{"t": r["created_at"], "status": r["status"], "ms": r["latency_ms"]} for r in reversed(rows)]


def monitor_events(monitor_id: int, limit: int = 30, db_path: Path = DB_PATH) -> list[sqlite3.Row]:
    init_db(db_path)
    with connect(db_path) as con:
        return list(con.execute("SELECT * FROM events WHERE monitor_id = ? ORDER BY id DESC LIMIT ?", (monitor_id, limit)))


def recent_monitor_statuses(limit: int = 24, db_path: Path = DB_PATH) -> dict[int, list[str]]:
    init_db(db_path)
    with connect(db_path) as con:
        rows = con.execute(
            """SELECT monitor_id, status FROM (
                   SELECT monitor_id, status, id, ROW_NUMBER() OVER (PARTITION BY monitor_id ORDER BY id DESC) AS rn
                   FROM monitor_results) WHERE rn <= ? ORDER BY monitor_id, id""",
            (limit,),
        ).fetchall()
    out: dict[int, list[str]] = {}
    for r in rows:
        out.setdefault(int(r["monitor_id"]), []).append(r["status"])
    return out


def monitor_summary(db_path: Path = DB_PATH) -> dict:
    init_db(db_path)
    with connect(db_path) as con:
        counts = {r["status"]: r["n"] for r in con.execute(
            "SELECT status, COUNT(*) AS n FROM monitors WHERE enabled = 1 GROUP BY status")}
        total = con.execute("SELECT COUNT(*) FROM monitors").fetchone()[0]
    return {"total": total, "online": counts.get("online", 0), "warning": counts.get("warning", 0),
            "offline": counts.get("offline", 0), "unknown": counts.get("unknown", 0)}


def record_monitor_result(monitor_id: int, result: CheckResult, db_path: Path = DB_PATH) -> None:
    init_db(db_path)
    settings = get_settings(db_path)
    fail_thr, rec_thr = int(settings["failure_threshold"]), int(settings["recovery_threshold"])
    now = time.time()
    with connect(db_path) as con:
        m = con.execute("SELECT * FROM monitors WHERE id = ?", (monitor_id,)).fetchone()
        if not m:
            return
        old = m["status"]
        new, fail_streak, ok_streak = next_state(old, m["fail_streak"], m["ok_streak"], result.status, fail_thr, rec_thr)
        last_ok = now if result.status in ("online", "warning") else m["last_ok_at"]
        con.execute(
            """UPDATE monitors SET status=?, last_raw_status=?, fail_streak=?, ok_streak=?, summary=?, latency_ms=?,
               last_check_at=?, last_ok_at=?, updated_at=? WHERE id=?""",
            (new, result.status, fail_streak, ok_streak, result.summary[:300], result.latency_ms, now, last_ok, now, monitor_id),
        )
        con.execute(
            "INSERT INTO monitor_results (monitor_id, created_at, status, latency_ms, summary, details_json) VALUES (?, ?, ?, ?, ?, ?)",
            (monitor_id, now, result.status, result.latency_ms, result.summary[:300], json.dumps(result.details)[:4000]),
        )
        if old != new:
            if old == "unknown":
                etype, msg = "status", f"Erstprüfung: {STATUS_DE[new]} – {result.summary}"
            elif new == "offline":
                etype, msg = "outage", f"Störung bestätigt nach {fail_streak} Fehlschlag/-schlägen: {result.summary}"
            elif new == "warning":
                etype, msg = "warning", f"Warnung: {result.summary}"
            elif old == "offline":
                etype, msg = "recovered", f"Wieder in Ordnung: {result.summary}"
            else:  # warning → online
                etype, msg = "recovered", f"Warnung aufgehoben: {result.summary}"
            add_event(con, host_id=m["host_id"], monitor_id=monitor_id, event_type=etype, message=msg,
                      old_status=old, new_status=new, now=now)
        con.execute(
            """DELETE FROM monitor_results WHERE monitor_id = ? AND id NOT IN (
                   SELECT id FROM monitor_results WHERE monitor_id = ? ORDER BY id DESC LIMIT ?)""",
            (monitor_id, monitor_id, RESULTS_KEPT_PER_MONITOR),
        )
