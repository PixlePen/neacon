"""Neacon 0.9.5: Selbstüberwachung des Servers.

Der Worker prüft alle 5 Minuten, ob Neacon selbst gesund ist – Worker, Speicherplatz, Sicherung, Sicherungstest,
Fernwartung, Support-Postfach und Benachrichtigungen. Das Ergebnis steht unter Plattform → Verwaltung und in
``neacon status``. Wechselt eine Prüfung auf Warnung/Kritisch (oder zurück), bekommen die Plattform-Admins eine E-Mail.
"""
from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone

from . import db

log = logging.getLogger("neacon.selfcheck")

INTERVAL = 300
ORDER = {"ok": 0, "info": 1, "warn": 2, "crit": 3}
LABEL = {"ok": "ok", "info": "Hinweis", "warn": "Warnung", "crit": "kritisch"}

DISK_WARN = 15.0          # % frei
DISK_CRIT = 5.0
BACKUP_WARN_H = 26        # tägliche Sicherung + Puffer
BACKUP_CRIT_H = 72
TEST_REMIND_DAYS = 35     # Sicherungstest einmal im Monat


def _setting(key: str) -> dict:
    row = db.one("SELECT value FROM platform_settings WHERE key = %s", (key,))
    if not row or not row["value"]:
        return {}
    try:
        v = json.loads(row["value"])
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {}


def _put(key: str, value: dict, con=None) -> None:
    sql = """INSERT INTO platform_settings (key, value) VALUES (%s, %s)
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"""
    if con is not None:
        con.execute(sql, (key, json.dumps(value, default=str)))
        return
    with db.tx() as c:
        c.execute(sql, (key, json.dumps(value, default=str)))


def _age_h(iso: str | None, now: datetime) -> float | None:
    if not iso:
        return None
    try:
        t = datetime.fromisoformat(iso)
    except ValueError:
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return (now - t).total_seconds() / 3600


def _ago(hours: float) -> str:
    if hours < 1:
        return f"vor {max(1, round(hours * 60))} min"
    if hours < 48:
        return f"vor {hours:.0f} h"
    return f"vor {hours / 24:.0f} Tagen"


# --------------------------------------------------------------------------- Meldungen der Shell-Skripte

def record_backup(filename: str, size: int) -> None:
    """Von ``backup.sh`` aufgerufen (neacon-admin backup-done)."""
    _put("backup_last", {"at": datetime.now(timezone.utc).isoformat(), "file": filename[:200], "bytes": int(size)})


def record_backup_test(ok: bool, details: str, filename: str = "") -> None:
    """Von ``backup-test.sh`` aufgerufen (neacon-admin backup-tested)."""
    _put("backup_test_last", {"at": datetime.now(timezone.utc).isoformat(), "ok": bool(ok), "details": details[:1500],
                              "file": filename[:200]})


# --------------------------------------------------------------------------- Prüfungen

def _r(key: str, label: str, state: str, message: str) -> dict:
    return {"key": key, "label": label, "state": state, "message": message}


def check_workers(now: datetime) -> dict:
    rows = db.all_("SELECT name, last_seen, last_seen > now() - interval '60 seconds' AS alive FROM worker_heartbeats")
    alive = [r for r in rows if r["alive"]]
    if alive:
        return _r("worker", "Monitoring-Worker", "ok", f"{len(alive)} aktiv")
    if rows:
        last = max(r["last_seen"] for r in rows)
        return _r("worker", "Monitoring-Worker", "crit",
                  f"keine Meldung seit {_ago((now - last).total_seconds() / 3600)} – es wird nichts geprüft (neacon logs worker)")
    return _r("worker", "Monitoring-Worker", "crit", "noch nie gemeldet – läuft der Container worker?")


def check_disk(path: str = "/") -> dict:
    try:
        st = os.statvfs(path)
    except OSError as exc:
        return _r("disk", "Speicherplatz", "info", f"nicht ermittelbar ({exc})")
    total = st.f_blocks * st.f_frsize
    free = st.f_bavail * st.f_frsize
    if not total:
        return _r("disk", "Speicherplatz", "info", "nicht ermittelbar")
    pct = free / total * 100
    size = db.one("SELECT pg_database_size(current_database()) AS b")
    dbtxt = f" · Datenbank {size['b'] / 1024 ** 3:.2f} GB" if size else ""
    msg = f"{free / 1024 ** 3:.1f} GB frei ({pct:.0f} %){dbtxt}"
    state = "crit" if pct < DISK_CRIT else "warn" if pct < DISK_WARN else "ok"
    return _r("disk", "Speicherplatz", state, msg + ("" if state == "ok" else " – alte Sicherungen/Docker-Images aufräumen oder Platte vergrößern"))


def check_backup(now: datetime) -> dict:
    b = _setting("backup_last")
    age = _age_h(b.get("at"), now)
    if age is None:
        return _r("backup", "Sicherung", "warn", "noch keine Sicherung gemeldet – neacon backup-cron einrichten")
    msg = f"letzte {_ago(age)} ({b.get('file', '')}, {int(b.get('bytes', 0)) / 1024 ** 2:.1f} MB)"
    if age > BACKUP_CRIT_H:
        return _r("backup", "Sicherung", "crit", msg + " – läuft die tägliche Sicherung noch?")
    if age > BACKUP_WARN_H:
        return _r("backup", "Sicherung", "warn", msg + " – älter als ein Tag")
    return _r("backup", "Sicherung", "ok", msg)


def check_backup_test(now: datetime) -> dict:
    t = _setting("backup_test_last")
    age = _age_h(t.get("at"), now)
    if age is None:
        return _r("backup_test", "Sicherungstest", "info", "noch nie getestet – neacon backup-test spielt die letzte Sicherung probeweise ein")
    first = (t.get("details") or "").split("\n")[0][:160]
    if not t.get("ok"):
        return _r("backup_test", "Sicherungstest", "crit", f"FEHLGESCHLAGEN {_ago(age)}: {first}")
    if age > TEST_REMIND_DAYS * 24:
        return _r("backup_test", "Sicherungstest", "info", f"zuletzt erfolgreich {_ago(age)} – wieder einmal testen")
    return _r("backup_test", "Sicherungstest", "ok", f"erfolgreich {_ago(age)}" + (f" · {first}" if first else ""))


def check_mesh() -> dict | None:
    from . import mesh
    if not mesh.enabled():
        return None
    st = mesh.status()
    return _r("mesh", "Fernwartung", "ok" if st["ok"] else "warn", st["message"][:200])


def check_rdp() -> dict | None:
    from . import rdp
    if not rdp.enabled():
        return None
    if rdp.guacd_reachable():
        return _r("rdp", "Bildschirm über RDP", "ok", "guacd erreichbar")
    return _r("rdp", "Bildschirm über RDP", "warn", "guacd nicht erreichbar – neacon logs guacd")


def check_mailbox(now: datetime) -> dict | None:
    from . import mailbox
    if not mailbox.ready():
        return None
    st = mailbox.status()
    age = _age_h(st.get("at"), now)
    if age is None:
        return _r("mailbox", "Support-Postfach", "info", "noch kein Abruf")
    if not st.get("ok"):
        return _r("mailbox", "Support-Postfach", "warn", (st.get("message") or "Fehler")[:200])
    if age > 0.25:
        return _r("mailbox", "Support-Postfach", "warn", f"letzter Abruf {_ago(age)} – Worker prüfen")
    return _r("mailbox", "Support-Postfach", "ok", f"Abruf {_ago(age)}")


def check_threats(now: datetime) -> dict | None:
    from . import threats
    if not threats.enabled():
        return None
    st = threats.state()
    if not any((st.get(k) or {}).get("tried") for k in threats.SOURCES):
        return None
    bad = []
    for key, label in threats.SOURCES.items():
        s = st.get(key) or {}
        ok = float(s.get("ok") or 0)
        age = (now.timestamp() - (ok or float(s.get("since") or now.timestamp()))) / 3600
        if age > 48:
            bad.append(f"{label} ({'noch nie' if not ok else 'zuletzt ' + _ago(age)}: {(st.get(key) or {}).get('error') or 'kein Abruf'})")
    for distro, rel in threats.distro.in_use():
        s = st.get(threats.distro.state_key(distro, rel)) or {}
        age = (now.timestamp() - float(s.get("ok") or s.get("since") or now.timestamp())) / 3600
        if age > 48:
            bad.append(f"{threats.distro.title(distro, rel)} ({s.get('error') or 'kein Abruf'})")
    if not bad:
        return _r("threats", "Sicherheitslage", "ok", "alle Quellen aktuell")
    return _r("threats", "Sicherheitslage", "warn", "nicht aktuell: " + "; ".join(bad)[:400])


def check_delivery() -> dict:
    row = db.one("""SELECT count(*) FILTER (WHERE state = 'failed') AS failed,
                           count(*) FILTER (WHERE state = 'pending' AND created_at < now() - interval '15 minutes') AS stuck
                    FROM outbox WHERE created_at > now() - interval '24 hours'""")
    failed, stuck = (row["failed"], row["stuck"]) if row else (0, 0)
    if not failed and not stuck:
        return _r("delivery", "Benachrichtigungen", "ok", "alle zugestellt (24 h)")
    err = db.one("SELECT last_error FROM outbox WHERE last_error <> '' AND state = 'failed' ORDER BY id DESC LIMIT 1")
    msg = f"{failed} fehlgeschlagen, {stuck} hängen (24 h)" + (f" – zuletzt: {err['last_error'][:140]}" if err else "")
    return _r("delivery", "Benachrichtigungen", "warn", msg)


def run(now: datetime | None = None, disk_path: str = "/") -> list[dict]:
    now = now or datetime.now(timezone.utc)
    out: list[dict] = []
    checks = (("worker", "Monitoring-Worker", lambda: check_workers(now)), ("disk", "Speicherplatz", lambda: check_disk(disk_path)),
              ("backup", "Sicherung", lambda: check_backup(now)), ("backup_test", "Sicherungstest", lambda: check_backup_test(now)),
              ("mesh", "Fernwartung", check_mesh), ("rdp", "Bildschirm über RDP", check_rdp), ("mailbox", "Support-Postfach", lambda: check_mailbox(now)),
              ("threats", "Sicherheitslage", lambda: check_threats(now)), ("delivery", "Benachrichtigungen", check_delivery))
    for key, label, fn in checks:
        try:
            r = fn()
        except Exception as exc:          # eine kaputte Prüfung darf die anderen nicht verhindern
            log.warning("Selbstprüfung %s fehlgeschlagen: %s", key, exc, exc_info=log.isEnabledFor(logging.DEBUG))
            r = _r(key, label, "warn", f"Prüfung fehlgeschlagen: {type(exc).__name__}: {str(exc)[:120]}")
        if r:
            out.append(r)
    return out


def overall(results: list[dict]) -> str:
    return max((r["state"] for r in results), key=lambda s: ORDER[s], default="ok")


def last() -> dict:
    """Zuletzt gespeichertes Ergebnis des Workers: {at, results}."""
    return _setting("selfcheck")


# --------------------------------------------------------------------------- Worker-Lauf + Benachrichtigung

def _admins() -> list[str]:
    return [r["email"] for r in db.all_("SELECT email FROM users WHERE is_platform_admin AND status = 'active' ORDER BY id")]


def changes(prev: list[dict], cur: list[dict]) -> list[tuple[dict, str]]:
    """Prüfungen, die auf Warnung/Kritisch gewechselt sind oder sich davon erholt haben. → [(Ergebnis, alter Zustand)]"""
    before = {r["key"]: r["state"] for r in prev}
    out = []
    for r in cur:
        old = before.get(r["key"], "ok")
        bad_now, bad_before = ORDER[r["state"]] >= ORDER["warn"], ORDER[old] >= ORDER["warn"]
        if (bad_now and r["state"] != old) or (bad_before and not bad_now):
            out.append((r, old))
    return out


def tick(sender=None) -> list[dict]:
    """Ein Lauf im Worker: prüfen, speichern, bei Zustandswechsel Plattform-Admins benachrichtigen."""
    from . import mailer
    from .config import get_settings
    prev = (last() or {}).get("results") or []
    cur = run()
    _put("selfcheck", {"at": datetime.now(timezone.utc).isoformat(), "results": cur})
    diff = changes(prev, cur)
    if diff:
        for r, old in diff:
            log.warning("Selbstüberwachung: %s %s → %s: %s", r["label"], old, r["state"], r["message"])
        to = _admins()
        send = sender or mailer.send
        if to and (sender or mailer.smtp_configured()):
            lines = [f"{'Wieder ok' if ORDER[r['state']] < ORDER['warn'] else LABEL[r['state']].capitalize()}: {r['label']} – {r['message']}"
                     for r, _old in diff]
            worst = overall([r for r, _ in diff])
            subject = (f"[Neacon] Server: {diff[0][0]['label']} – {LABEL[worst]}" if len(diff) == 1
                       else f"[Neacon] Server: {len(diff)} Änderungen der Selbstüberwachung")
            body = ("Die Selbstüberwachung des Neacon-Servers meldet:\n\n" + "\n".join(lines)
                    + f"\n\nÜbersicht: {get_settings().public_url}/admin\n")
            try:
                send(subject, body, to)
            except Exception as exc:
                log.warning("Selbstüberwachung: E-Mail an die Plattform-Admins fehlgeschlagen: %s", exc)
    return cur
