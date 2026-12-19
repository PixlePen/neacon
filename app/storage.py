from __future__ import annotations

import csv
import io
import json
import re
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from .config import APP_NAME, db_path as _configured_db_path
from .models import HostResult
from .state import CONFIRM_INTERVAL_SECONDS, is_confirming, next_state  # noqa: F401  (Re-Export)

DB_PATH = _configured_db_path()
CHECKS_KEPT_PER_HOST = 2000

_init_lock = threading.Lock()
_initialized: set[str] = set()


class HostExistsError(ValueError):
    pass


@contextmanager
def connect(db_path: Path = DB_PATH):
    """SQLite-Verbindung inklusive Transaktion und garantiertem Close."""
    con = sqlite3.connect(db_path, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    try:
        with con:
            yield con
    finally:
        con.close()


def _columns(con: sqlite3.Connection, table: str) -> set[str]:
    return {row["name"] for row in con.execute(f"PRAGMA table_info({table})")}


def init_db(db_path: Path = DB_PATH) -> None:
    key = str(Path(db_path).resolve())
    if key in _initialized and Path(db_path).exists():
        return
    with _init_lock:
        with connect(db_path) as con:
            con.execute("PRAGMA journal_mode = WAL")
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS hosts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip TEXT NOT NULL UNIQUE,
                    label TEXT NOT NULL DEFAULT '',
                    role TEXT NOT NULL DEFAULT '',
                    notes TEXT NOT NULL DEFAULT '',
                    ports TEXT NOT NULL DEFAULT '',
                    check_interval_seconds INTEGER NOT NULL DEFAULT 300,
                    status TEXT NOT NULL DEFAULT 'unknown',
                    last_check_at REAL,
                    last_seen_at REAL,
                    latency_ms REAL,
                    open_ports_json TEXT NOT NULL DEFAULT '[]',
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    host_id INTEGER NOT NULL,
                    created_at REAL NOT NULL,
                    event_type TEXT NOT NULL,
                    message TEXT NOT NULL,
                    old_status TEXT,
                    new_status TEXT,
                    FOREIGN KEY(host_id) REFERENCES hosts(id)
                );
                CREATE TABLE IF NOT EXISTS checks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    host_id INTEGER NOT NULL,
                    created_at REAL NOT NULL,
                    status TEXT NOT NULL,
                    latency_ms REAL,
                    open_ports_json TEXT NOT NULL,
                    error TEXT NOT NULL DEFAULT '',
                    FOREIGN KEY(host_id) REFERENCES hosts(id)
                );
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at REAL NOT NULL,
                    cidr TEXT NOT NULL,
                    result_count INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS scan_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER NOT NULL,
                    ip TEXT NOT NULL,
                    hostname TEXT,
                    open_ports_json TEXT NOT NULL,
                    checked_ports_json TEXT NOT NULL,
                    latency_ms REAL,
                    status TEXT NOT NULL DEFAULT 'unknown',
                    FOREIGN KEY(scan_id) REFERENCES scans(id)
                );
                CREATE INDEX IF NOT EXISTS idx_checks_host ON checks(host_id, id);
                CREATE INDEX IF NOT EXISTS idx_events_host ON events(host_id, id);
                """
            )
            # Migrationen ab 0.3.0 – bestehende Datenbanken bleiben nutzbar.
            if "enabled" not in _columns(con, "hosts"):
                con.execute("ALTER TABLE hosts ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1")
            scan_cols = _columns(con, "scans")
            if "ports" not in scan_cols:
                con.execute("ALTER TABLE scans ADD COLUMN ports TEXT NOT NULL DEFAULT ''")
            if "duration_s" not in scan_cols:
                con.execute("ALTER TABLE scans ADD COLUMN duration_s REAL")
            # 0.4.0: Entprellung (bestätigter Zustand + Serien) und Einstellungen
            host_cols = _columns(con, "hosts")
            if "fail_streak" not in host_cols:
                con.execute("ALTER TABLE hosts ADD COLUMN fail_streak INTEGER NOT NULL DEFAULT 0")
            if "ok_streak" not in host_cols:
                con.execute("ALTER TABLE hosts ADD COLUMN ok_streak INTEGER NOT NULL DEFAULT 0")
            if "last_raw_status" not in host_cols:
                con.execute("ALTER TABLE hosts ADD COLUMN last_raw_status TEXT NOT NULL DEFAULT 'unknown'")
            con.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            _migrate_050(con)
        _initialized.add(key)


def _migrate_050(con: sqlite3.Connection) -> None:
    """0.5.0: Dienst-Monitore, Ergebnisse, Ereignisse ohne Pflicht-Host, Benachrichtigungs-Outbox."""
    con.executescript(
        """
        CREATE TABLE IF NOT EXISTS monitors (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            host_id INTEGER REFERENCES hosts(id) ON DELETE SET NULL,
            name TEXT NOT NULL,
            kind TEXT NOT NULL,
            target TEXT NOT NULL,
            config_json TEXT NOT NULL,
            interval_seconds INTEGER NOT NULL DEFAULT 300,
            enabled INTEGER NOT NULL DEFAULT 1,
            status TEXT NOT NULL DEFAULT 'unknown',
            last_raw_status TEXT NOT NULL DEFAULT 'unknown',
            fail_streak INTEGER NOT NULL DEFAULT 0,
            ok_streak INTEGER NOT NULL DEFAULT 0,
            summary TEXT NOT NULL DEFAULT '',
            latency_ms REAL,
            last_check_at REAL,
            last_ok_at REAL,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS monitor_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            monitor_id INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
            created_at REAL NOT NULL,
            status TEXT NOT NULL,
            latency_ms REAL,
            summary TEXT NOT NULL DEFAULT '',
            details_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE INDEX IF NOT EXISTS idx_monres_monitor ON monitor_results(monitor_id, id);
        CREATE TABLE IF NOT EXISTS outbox (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id INTEGER NOT NULL,
            channel TEXT NOT NULL,
            state TEXT NOT NULL DEFAULT 'pending',
            attempts INTEGER NOT NULL DEFAULT 0,
            next_attempt_at REAL NOT NULL,
            last_error TEXT NOT NULL DEFAULT '',
            created_at REAL NOT NULL,
            sent_at REAL
        );
        CREATE INDEX IF NOT EXISTS idx_outbox_state ON outbox(state, next_attempt_at);
        """
    )
    if "monitor_id" not in _columns(con, "events"):
        # Ereignisse können jetzt auch zu Diensten ohne Host gehören → host_id optional.
        con.executescript(
            """
            CREATE TABLE events_new (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host_id INTEGER,
                monitor_id INTEGER,
                created_at REAL NOT NULL,
                event_type TEXT NOT NULL,
                message TEXT NOT NULL,
                old_status TEXT,
                new_status TEXT
            );
            INSERT INTO events_new (id, host_id, created_at, event_type, message, old_status, new_status)
                SELECT id, host_id, created_at, event_type, message, old_status, new_status FROM events;
            DROP TABLE events;
            ALTER TABLE events_new RENAME TO events;
            CREATE INDEX IF NOT EXISTS idx_events_host ON events(host_id, id);
            CREATE INDEX IF NOT EXISTS idx_events_monitor ON events(monitor_id, id);
            """
        )


def add_event(con: sqlite3.Connection, *, host_id: int | None, monitor_id: int | None, event_type: str,
              message: str, old_status: str | None = None, new_status: str | None = None, now: float | None = None) -> int:
    """Schreibt ein Ereignis und – für alarmrelevante Typen – Outbox-Einträge (gleiche Transaktion)."""
    now = now or time.time()
    cur = con.execute(
        "INSERT INTO events (host_id, monitor_id, created_at, event_type, message, old_status, new_status) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (host_id, monitor_id, now, event_type, message, old_status, new_status),
    )
    event_id = int(cur.lastrowid)
    if event_type in ALERT_EVENTS:
        enabled = con.execute("SELECT value FROM settings WHERE key = 'email_enabled'").fetchone()
        if enabled and enabled["value"] == "1":
            con.execute(
                "INSERT INTO outbox (event_id, channel, next_attempt_at, created_at) VALUES (?, 'email', ?, ?)",
                (event_id, now, now),
            )
    return event_id


ALERT_EVENTS = ("outage", "recovered", "warning")


# --------------------------------------------------------------------------- Einstellungen

SETTINGS_DEFAULTS: dict[str, str] = {
    "failure_threshold": "3",   # Fehlschläge in Folge bis „offline“
    "recovery_threshold": "2",  # Erfolge in Folge bis wieder „online“
    "close_action": "tray",     # Fenster schließen: tray | quit
    "notify_desktop": "1",      # Windows-Benachrichtigung bei bestätigtem Ausfall/Wiederherstellung
    "email_enabled": "0",       # E-Mail-Benachrichtigungen (SMTP)
    "smtp_host": "",
    "smtp_port": "587",
    "smtp_security": "starttls",  # starttls | ssl | none
    "smtp_user": "",
    "mail_from": "",
    "mail_to": "",
    "backup_auto": "1",         # tägliche automatische Sicherung
    "backup_keep": "7",         # Anzahl aufbewahrter automatischer Sicherungen
    "update_auto": "0",         # täglich nach Updates suchen (Standard: nur manuell)
    "update_url": "",           # leer = Standard-Feed von Nolden.Tech
}
_EMAIL_RE = re.compile(r"^[^@\s<>,;]+@[^@\s<>,;]+\.[^@\s<>,;]+$")
SETTINGS_LIMITS = {"failure_threshold": (1, 10), "recovery_threshold": (1, 10), "backup_keep": (1, 60)}


def get_settings(db_path: Path = DB_PATH) -> dict[str, str]:
    from .config import UPDATE_URL_DEFAULT

    init_db(db_path)
    with connect(db_path) as con:
        stored = {row["key"]: row["value"] for row in con.execute("SELECT key, value FROM settings")}
    merged = {**SETTINGS_DEFAULTS, **{k: v for k, v in stored.items() if k in SETTINGS_DEFAULTS}}
    merged["update_url"] = merged["update_url"] or UPDATE_URL_DEFAULT
    return merged


def get_internal(key: str, db_path: Path = DB_PATH) -> str:
    """Interner Programmzustand (nicht über die Oberfläche änderbar)."""
    init_db(db_path)
    with connect(db_path) as con:
        row = con.execute("SELECT value FROM settings WHERE key = ?", ("state:" + key,)).fetchone()
    return row["value"] if row else ""


def set_internal(values: dict[str, str], db_path: Path = DB_PATH) -> None:
    init_db(db_path)
    with connect(db_path) as con:
        for key, value in values.items():
            con.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                ("state:" + key, str(value)),
            )


def set_settings(values: dict[str, str], db_path: Path = DB_PATH) -> None:
    """Speichert Einstellungen nach Validierung (ValueError bei ungültigen Werten)."""
    clean: dict[str, str] = {}
    for key, value in values.items():
        if key not in SETTINGS_DEFAULTS:
            raise ValueError(f"Unbekannte Einstellung: {key}")
        if key in SETTINGS_LIMITS:
            low, high = SETTINGS_LIMITS[key]
            try:
                number = int(str(value).strip())
            except ValueError as exc:
                raise ValueError(f"Bitte eine ganze Zahl zwischen {low} und {high} angeben.") from exc
            if not low <= number <= high:
                raise ValueError(f"Bitte eine ganze Zahl zwischen {low} und {high} angeben.")
            clean[key] = str(number)
        elif key == "update_url":
            url = str(value).strip()
            if url and not (url.startswith("https://") or url.startswith("http://127.0.0.1") or url.startswith("http://localhost")):
                raise ValueError("Die Update-Adresse muss mit https:// beginnen.")
            clean[key] = url[:300]
        elif key in ("notify_desktop", "email_enabled", "backup_auto", "update_auto"):
            clean[key] = "1" if str(value) in ("1", "on", "true") else "0"
        elif key == "smtp_port":
            try:
                port = int(str(value).strip())
            except ValueError as exc:
                raise ValueError("SMTP-Port: bitte eine Zahl angeben.") from exc
            if not 1 <= port <= 65535:
                raise ValueError("SMTP-Port muss zwischen 1 und 65535 liegen.")
            clean[key] = str(port)
        elif key == "smtp_security":
            if value not in ("starttls", "ssl", "none"):
                raise ValueError("Ungültige Verschlüsselung für SMTP.")
            clean[key] = value
        elif key == "smtp_host":
            host = str(value).strip()
            if host and not re.fullmatch(r"[A-Za-z0-9.\-:\[\]]{1,253}", host):
                raise ValueError("Ungültiger SMTP-Server.")
            clean[key] = host
        elif key == "smtp_user":
            clean[key] = str(value).strip()[:200]
        elif key == "mail_from":
            addr = str(value).strip()
            if addr and not _EMAIL_RE.match(addr):
                raise ValueError("Ungültige Absenderadresse.")
            clean[key] = addr
        elif key == "mail_to":
            addrs = [a.strip() for a in str(value).replace(";", ",").split(",") if a.strip()]
            bad = [a for a in addrs if not _EMAIL_RE.match(a)]
            if bad:
                raise ValueError(f"Ungültige Empfängeradresse: {bad[0]}")
            if len(addrs) > 10:
                raise ValueError("Maximal 10 Empfänger.")
            clean[key] = ", ".join(addrs)
        elif key == "close_action":
            if value not in ("tray", "quit"):
                raise ValueError("Ungültiges Verhalten beim Schließen.")
            clean[key] = value
    init_db(db_path)
    with connect(db_path) as con:
        for key, value in clean.items():
            con.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )


# --------------------------------------------------------------------------- Hosts


def add_or_update_host(
    ip: str,
    label: str = "",
    role: str = "",
    notes: str = "",
    ports: str = "",
    interval: int = 300,
    db_path: Path = DB_PATH,
) -> int:
    init_db(db_path)
    now = time.time()
    with connect(db_path) as con:
        existing = con.execute("SELECT id FROM hosts WHERE ip = ?", (ip,)).fetchone()
        if existing:
            con.execute(
                "UPDATE hosts SET label=?, role=?, notes=?, ports=?, check_interval_seconds=?, updated_at=? WHERE ip=?",
                (label.strip(), role.strip(), notes.strip(), ports.strip(), max(60, interval), now, ip),
            )
            return int(existing["id"])
        cur = con.execute(
            """
            INSERT INTO hosts (ip, label, role, notes, ports, check_interval_seconds, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ip, label.strip(), role.strip(), notes.strip(), ports.strip(), max(60, interval), now, now),
        )
        host_id = int(cur.lastrowid)
        con.execute(
            "INSERT INTO events (host_id, created_at, event_type, message, new_status) VALUES (?, ?, ?, ?, ?)",
            (host_id, now, "created", f"Host {ip} wurde angelegt.", "unknown"),
        )
        return host_id


def add_discovered_host(ip: str, hostname: str, ports: str, db_path: Path = DB_PATH) -> tuple[int, bool]:
    """Legt einen per Scan gefundenen Host an, ohne bestehende Angaben zu überschreiben.

    Rückgabe: (host_id, neu_angelegt)
    """
    init_db(db_path)
    with connect(db_path) as con:
        existing = con.execute("SELECT id FROM hosts WHERE ip = ?", (ip,)).fetchone()
        if existing:
            return int(existing["id"]), False
    return add_or_update_host(ip, hostname or "", "", "", ports, 300, db_path), True


def update_host(
    host_id: int,
    ip: str,
    label: str,
    role: str,
    notes: str,
    ports: str,
    interval: int,
    db_path: Path = DB_PATH,
) -> None:
    init_db(db_path)
    now = time.time()
    with connect(db_path) as con:
        clash = con.execute("SELECT id FROM hosts WHERE ip = ? AND id != ?", (ip, host_id)).fetchone()
        if clash:
            raise HostExistsError(f"Die IP-Adresse {ip} ist bereits einem anderen Host zugeordnet.")
        old = con.execute("SELECT ip FROM hosts WHERE id = ?", (host_id,)).fetchone()
        if not old:
            raise KeyError(host_id)
        con.execute(
            """
            UPDATE hosts SET ip=?, label=?, role=?, notes=?, ports=?, check_interval_seconds=?, updated_at=?
            WHERE id=?
            """,
            (ip, label.strip(), role.strip(), notes.strip(), ports.strip(), max(60, interval), now, host_id),
        )
        if old["ip"] != ip:
            # Neue Adresse → alter Status ist nicht mehr aussagekräftig.
            con.execute(
                "UPDATE hosts SET status='unknown', last_raw_status='unknown', fail_streak=0, ok_streak=0, last_check_at=NULL, latency_ms=NULL, open_ports_json='[]' WHERE id=?",
                (host_id,),
            )
        con.execute(
            "INSERT INTO events (host_id, created_at, event_type, message) VALUES (?, ?, ?, ?)",
            (host_id, now, "updated", "Host-Einstellungen wurden bearbeitet."),
        )


def set_host_enabled(host_id: int, enabled: bool, db_path: Path = DB_PATH) -> None:
    init_db(db_path)
    now = time.time()
    with connect(db_path) as con:
        con.execute("UPDATE hosts SET enabled=?, updated_at=? WHERE id=?", (1 if enabled else 0, now, host_id))
        con.execute(
            "INSERT INTO events (host_id, created_at, event_type, message) VALUES (?, ?, ?, ?)",
            (
                host_id,
                now,
                "resumed" if enabled else "paused",
                "Automatische Überwachung fortgesetzt." if enabled else "Automatische Überwachung pausiert.",
            ),
        )


def delete_host(host_id: int, db_path: Path = DB_PATH) -> bool:
    init_db(db_path)
    with connect(db_path) as con:
        con.execute("DELETE FROM checks WHERE host_id = ?", (host_id,))
        con.execute("DELETE FROM events WHERE host_id = ?", (host_id,))
        cur = con.execute("DELETE FROM hosts WHERE id = ?", (host_id,))
        return cur.rowcount > 0


def list_hosts(db_path: Path = DB_PATH) -> list[sqlite3.Row]:
    init_db(db_path)
    with connect(db_path) as con:
        rows = list(con.execute("SELECT * FROM hosts"))
    return sorted(rows, key=_row_ip_key)


def _row_ip_key(row) -> tuple:
    import ipaddress

    try:
        addr = ipaddress.ip_address(row["ip"])
        return (addr.version, int(addr))
    except ValueError:
        return (9, 0)


def get_host(host_id: int, db_path: Path = DB_PATH) -> sqlite3.Row | None:
    init_db(db_path)
    with connect(db_path) as con:
        return con.execute("SELECT * FROM hosts WHERE id = ?", (host_id,)).fetchone()


def host_events(host_id: int, limit: int = 20, db_path: Path = DB_PATH) -> list[sqlite3.Row]:
    init_db(db_path)
    with connect(db_path) as con:
        return list(con.execute("SELECT * FROM events WHERE host_id = ? ORDER BY id DESC LIMIT ?", (host_id, limit)))


def host_checks(host_id: int, limit: int = 20, db_path: Path = DB_PATH) -> list[sqlite3.Row]:
    init_db(db_path)
    with connect(db_path) as con:
        return list(con.execute("SELECT * FROM checks WHERE host_id = ? ORDER BY id DESC LIMIT ?", (host_id, limit)))


def recent_statuses(limit: int = 24, db_path: Path = DB_PATH) -> dict[int, list[str]]:
    """Die letzten ``limit`` Prüfstatus je Host, älteste zuerst (für Heartbeat-Leisten)."""
    init_db(db_path)
    with connect(db_path) as con:
        rows = con.execute(
            """
            SELECT host_id, status FROM (
                SELECT host_id, status, id,
                       ROW_NUMBER() OVER (PARTITION BY host_id ORDER BY id DESC) AS rn
                FROM checks
            ) WHERE rn <= ? ORDER BY host_id, id
            """,
            (limit,),
        ).fetchall()
    result: dict[int, list[str]] = {}
    for row in rows:
        result.setdefault(int(row["host_id"]), []).append(row["status"])
    return result


def latency_series(host_id: int, limit: int = 96, db_path: Path = DB_PATH) -> list[dict]:
    init_db(db_path)
    with connect(db_path) as con:
        rows = con.execute(
            "SELECT created_at, status, latency_ms FROM checks WHERE host_id = ? ORDER BY id DESC LIMIT ?",
            (host_id, limit),
        ).fetchall()
    return [{"t": r["created_at"], "status": r["status"], "ms": r["latency_ms"]} for r in reversed(rows)]


def availability(host_id: int | None = None, since_seconds: float = 86400, db_path: Path = DB_PATH) -> float | None:
    """Anteil erfolgreicher Prüfungen (0–100) im Zeitraum; None ohne Daten."""
    init_db(db_path)
    since = time.time() - since_seconds
    sql = "SELECT COUNT(*) AS n, SUM(status = 'online') AS ok FROM checks WHERE created_at >= ?"
    params: list = [since]
    if host_id is not None:
        sql += " AND host_id = ?"
        params.append(host_id)
    with connect(db_path) as con:
        row = con.execute(sql, params).fetchone()
    if not row or not row["n"]:
        return None
    return round(100.0 * (row["ok"] or 0) / row["n"], 1)


def summary(db_path: Path = DB_PATH) -> dict:
    init_db(db_path)
    with connect(db_path) as con:
        counts = {
            row["status"]: row["n"]
            for row in con.execute("SELECT status, COUNT(*) AS n FROM hosts WHERE enabled = 1 GROUP BY status")
        }
        paused = con.execute("SELECT COUNT(*) FROM hosts WHERE enabled = 0").fetchone()[0]
        avg = con.execute(
            "SELECT AVG(latency_ms) FROM hosts WHERE enabled = 1 AND status = 'online' AND latency_ms IS NOT NULL"
        ).fetchone()[0]
        incidents = con.execute(
            "SELECT COUNT(*) FROM events WHERE event_type = 'outage' AND created_at >= ?", (time.time() - 86400,)
        ).fetchone()[0]
        checks_24h = con.execute("SELECT COUNT(*) FROM checks WHERE created_at >= ?", (time.time() - 86400,)).fetchone()[0]
    online = counts.get("online", 0)
    offline = counts.get("offline", 0)
    unknown = counts.get("unknown", 0)
    return {
        "total": online + offline + unknown + paused,
        "online": online,
        "offline": offline,
        "unknown": unknown,
        "paused": paused,
        "avg_latency_ms": round(avg, 1) if avg is not None else None,
        "incidents_24h": incidents,
        "checks_24h": checks_24h,
        "availability_24h": availability(None, db_path=db_path),
    }


def recent_events(limit: int = 50, event_type: str | None = None, db_path: Path = DB_PATH) -> list[sqlite3.Row]:
    init_db(db_path)
    sql = """
        SELECT e.*, h.ip AS host_ip, h.label AS host_label, m.name AS monitor_name, m.kind AS monitor_kind
        FROM events e LEFT JOIN hosts h ON h.id = e.host_id LEFT JOIN monitors m ON m.id = e.monitor_id
    """
    params: list = []
    if event_type:
        sql += " WHERE e.event_type = ?"
        params.append(event_type)
    sql += " ORDER BY e.id DESC LIMIT ?"
    params.append(limit)
    with connect(db_path) as con:
        return list(con.execute(sql, params))


def record_check(host_id: int, result: HostResult, db_path: Path = DB_PATH, *, error: str = "") -> None:
    init_db(db_path)
    now = time.time()
    open_ports_json = json.dumps([{"port": p.port, "name": p.name} for p in result.open_ports])
    settings = get_settings(db_path)
    fail_thr = int(settings["failure_threshold"])
    rec_thr = int(settings["recovery_threshold"])
    with connect(db_path) as con:
        host = con.execute("SELECT * FROM hosts WHERE id = ?", (host_id,)).fetchone()
        if not host:
            return
        old_status = host["status"]
        new_status, fail_streak, ok_streak = next_state(
            old_status, int(host["fail_streak"]), int(host["ok_streak"]), result.status, fail_thr, rec_thr
        )
        last_seen = now if result.status == "online" else host["last_seen_at"]
        con.execute(
            """
            UPDATE hosts
            SET status=?, last_raw_status=?, fail_streak=?, ok_streak=?, last_check_at=?, last_seen_at=?,
                latency_ms=?, open_ports_json=?, updated_at=?
            WHERE id=?
            """,
            (new_status, result.status, fail_streak, ok_streak, now, last_seen, result.latency_ms,
             open_ports_json if result.status != "unknown" else host["open_ports_json"], now, host_id),
        )
        con.execute(
            """
            INSERT INTO checks (host_id, created_at, status, latency_ms, open_ports_json, error)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (host_id, now, result.status, result.latency_ms, open_ports_json, error),
        )
        if old_status != new_status:
            if old_status == "unknown":
                event_type = "status"
                message = f"Erstprüfung: {'online' if new_status == 'online' else 'offline'}"
            elif new_status == "offline":
                event_type = "outage"
                message = f"Ausfall bestätigt nach {fail_streak} fehlgeschlagenen Prüfung{'en' if fail_streak != 1 else ''}"
            else:
                event_type = "recovered"
                message = f"Wieder erreichbar nach {ok_streak} erfolgreichen Prüfung{'en' if ok_streak != 1 else ''}"
            add_event(con, host_id=host_id, monitor_id=None, event_type=event_type, message=message,
                      old_status=old_status, new_status=new_status, now=now)
        # Verlauf begrenzen, damit die Datenbank nicht unbegrenzt wächst.
        con.execute(
            """
            DELETE FROM checks WHERE host_id = ? AND id NOT IN (
                SELECT id FROM checks WHERE host_id = ? ORDER BY id DESC LIMIT ?
            )
            """,
            (host_id, host_id, CHECKS_KEPT_PER_HOST),
        )


# --------------------------------------------------------------------------- Scans


def save_scan(
    cidr: str,
    results: list[HostResult],
    db_path: Path = DB_PATH,
    *,
    ports: str = "",
    duration_s: float | None = None,
) -> int:
    init_db(db_path)
    with connect(db_path) as con:
        cur = con.execute(
            "INSERT INTO scans (created_at, cidr, result_count, ports, duration_s) VALUES (?, ?, ?, ?, ?)",
            (time.time(), cidr, len(results), ports, duration_s),
        )
        scan_id = int(cur.lastrowid)
        for result in results:
            con.execute(
                """
                INSERT INTO scan_results (scan_id, ip, hostname, open_ports_json, checked_ports_json, latency_ms, status)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    result.ip,
                    result.hostname,
                    json.dumps([{"port": p.port, "name": p.name} for p in result.open_ports]),
                    json.dumps(list(result.checked_ports)),
                    result.latency_ms,
                    result.status,
                ),
            )
        return scan_id


def get_scan(scan_id: int, db_path: Path = DB_PATH) -> sqlite3.Row | None:
    init_db(db_path)
    with connect(db_path) as con:
        return con.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()


def recent_scans(limit: int = 10, db_path: Path = DB_PATH) -> list[sqlite3.Row]:
    init_db(db_path)
    with connect(db_path) as con:
        return list(con.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)))


def scan_results(scan_id: int, db_path: Path = DB_PATH) -> list[sqlite3.Row]:
    init_db(db_path)
    with connect(db_path) as con:
        rows = list(con.execute("SELECT * FROM scan_results WHERE scan_id = ?", (scan_id,)))
    return sorted(rows, key=_row_ip_key)


# --------------------------------------------------------------------------- Exporte


def _fmt(ts: float | None) -> str:
    return datetime.fromtimestamp(ts).strftime("%d.%m.%Y %H:%M:%S") if ts else "-"


def markdown_export(scan_id: int, db_path: Path = DB_PATH) -> str:
    rows = scan_results(scan_id, db_path)
    scan = get_scan(scan_id, db_path)
    if not scan:
        return "# Scan nicht gefunden\n"
    lines = [
        f"# {APP_NAME} — Scan {scan_id}",
        "",
        f"Netzwerk: `{scan['cidr']}`  ",
        f"Zeitpunkt: {_fmt(scan['created_at'])}  ",
        f"Gefundene Hosts: **{scan['result_count']}**",
        "",
        "| IP | Hostname | Status | Offene Ports | Latenz |",
        "|---|---|---|---|---:|",
    ]
    for row in rows:
        ports = json.loads(row["open_ports_json"])
        port_text = ", ".join(f"{p['port']} {p['name']}" for p in ports) or "-"
        lines.append(
            f"| `{row['ip']}` | {row['hostname'] or '-'} | {row['status']} | {port_text} | {row['latency_ms'] or '-'} ms |"
        )
    lines += ["", "_Erstellt mit Neacon · Nolden.Tech_", ""]
    return "\n".join(lines)


def hosts_markdown(db_path: Path = DB_PATH) -> str:
    lines = [
        f"# {APP_NAME} — Netzwerk-Inventar",
        "",
        f"Stand: {_fmt(time.time())}",
        "",
        "| IP | Name | Rolle | Status | Offene Ports | Letzte Prüfung | Notizen |",
        "|---|---|---|---|---|---|---|",
    ]
    for h in list_hosts(db_path):
        ports = json.loads(h["open_ports_json"] or "[]")
        port_text = ", ".join(f"{p['port']} {p['name']}" for p in ports) or "-"
        notes = (h["notes"] or "-").replace("\n", " ").replace("|", "/")
        lines.append(
            f"| `{h['ip']}` | {h['label'] or '-'} | {h['role'] or '-'} | {h['status']} | {port_text} | {_fmt(h['last_check_at'])} | {notes} |"
        )
    lines += ["", "_Erstellt mit Neacon · Nolden.Tech_", ""]
    return "\n".join(lines)


def _csv_safe(value: object) -> str:
    """Schutz gegen CSV-/Formel-Injection beim Öffnen in Excel."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@") else text


def hosts_csv(db_path: Path = DB_PATH) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=";")
    writer.writerow(
        ["IP", "Name", "Rolle", "Status", "Überwachung", "Antwortzeit ms", "Offene Ports", "Geprüfte Ports",
         "Intervall s", "Letzte Prüfung", "Zuletzt online", "Notizen"]
    )
    for h in list_hosts(db_path):
        ports = json.loads(h["open_ports_json"] or "[]")
        writer.writerow(
            [_csv_safe(v) for v in (
                h["ip"], h["label"], h["role"], h["status"], "aktiv" if h["enabled"] else "pausiert",
                h["latency_ms"] if h["latency_ms"] is not None else "",
                ", ".join(f"{p['port']} {p['name']}" for p in ports),
                h["ports"], h["check_interval_seconds"], _fmt(h["last_check_at"]), _fmt(h["last_seen_at"]),
                h["notes"],
            )]
        )
    return "﻿" + buf.getvalue()  # BOM, damit Excel Umlaute korrekt erkennt
