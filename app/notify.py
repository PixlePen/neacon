"""E-Mail-Benachrichtigungen über SMTP – zuverlässig über eine Outbox.

Ereignis und Zustellung sind getrennt: Ereignisse schreiben in derselben
Transaktion einen Outbox-Eintrag; dieser Worker versendet ihn mit Wiederholung.
Fehler beim Versand löschen nie fachliche Ereignisse.

Das SMTP-Passwort wird unter Windows mit DPAPI (an das Benutzerkonto gebunden)
verschlüsselt gespeichert, anderswo nur über ``NEACON_SMTP_PASSWORD`` gelesen.
"""
from __future__ import annotations

import base64
import logging
import os
import smtplib
import socket
import ssl
import sys
import threading
import time
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path

from .config import APP_NAME, APP_VERSION, BRAND
from .storage import DB_PATH, connect, get_settings, init_db

log = logging.getLogger(__name__)

BACKOFF = (60, 300, 900, 3600)  # Sekunden bis zum nächsten Versuch
MAX_ATTEMPTS = 5
TYPE_DE = {"outage": "Ausfall", "recovered": "Wieder in Ordnung", "warning": "Warnung"}


class MailError(Exception):
    pass


# --------------------------------------------------------------------------- Geheimnis (DPAPI)


def _dpapi(data: bytes, protect: bool, entropy_raw: bytes = b"NoldenTech.Neacon.SMTP") -> bytes:
    import ctypes
    from ctypes import wintypes

    class BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = BLOB()
    ebuf = ctypes.create_string_buffer(entropy_raw, len(entropy_raw))
    entropy = BLOB(len(entropy_raw), ctypes.cast(ebuf, ctypes.POINTER(ctypes.c_char)))
    crypt32 = ctypes.windll.crypt32
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    ok = fn(ctypes.byref(blob_in), None, ctypes.byref(entropy), None, None, 0x1, ctypes.byref(blob_out))
    if not ok:
        raise MailError("Passwort konnte nicht geschützt gespeichert/gelesen werden.")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)


def can_store_password() -> bool:
    return sys.platform == "win32"


def store_password(password: str, db_path: Path = DB_PATH) -> None:
    init_db(db_path)
    with connect(db_path) as con:
        if not password:
            con.execute("DELETE FROM settings WHERE key = 'smtp_password_enc'")
            return
        if not can_store_password():
            raise MailError("Passwörter werden nur unter Windows verschlüsselt gespeichert. Nutze NEACON_SMTP_PASSWORD.")
        enc = base64.b64encode(_dpapi(password.encode("utf-8"), True)).decode("ascii")
        con.execute(
            "INSERT INTO settings (key, value) VALUES ('smtp_password_enc', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (enc,),
        )


def has_password(db_path: Path = DB_PATH) -> bool:
    init_db(db_path)
    with connect(db_path) as con:
        return con.execute("SELECT 1 FROM settings WHERE key = 'smtp_password_enc'").fetchone() is not None


def load_password(db_path: Path = DB_PATH) -> str:
    env = os.environ.get("NEACON_SMTP_PASSWORD")
    if env:
        return env
    init_db(db_path)
    with connect(db_path) as con:
        row = con.execute("SELECT value FROM settings WHERE key = 'smtp_password_enc'").fetchone()
    if not row or not can_store_password():
        return ""
    return _dpapi(base64.b64decode(row["value"]), False).decode("utf-8")


# --------------------------------------------------------------------------- Versand


def recipients(settings: dict) -> list[str]:
    return [a.strip() for a in settings.get("mail_to", "").replace(";", ",").split(",") if a.strip()]


def send_mail(subject: str, body: str, settings: dict | None = None, db_path: Path = DB_PATH) -> None:
    st = settings or get_settings(db_path)
    host = st.get("smtp_host", "").strip()
    to = recipients(st)
    if not host or not to or not st.get("mail_from"):
        raise MailError("SMTP-Server, Absender und mindestens ein Empfänger müssen eingetragen sein.")
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = st["mail_from"]
    msg["To"] = ", ".join(to)
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain="neacon.local")
    msg["X-Mailer"] = f"{APP_NAME} {APP_VERSION}"
    msg.set_content(body)
    port = int(st.get("smtp_port") or 587)
    security = st.get("smtp_security", "starttls")
    ctx = ssl.create_default_context()
    try:
        if security == "ssl":
            server = smtplib.SMTP_SSL(host, port, timeout=20, context=ctx)
        else:
            server = smtplib.SMTP(host, port, timeout=20)
        with server:
            server.ehlo()
            if security == "starttls":
                server.starttls(context=ctx)
                server.ehlo()
            user = st.get("smtp_user", "").strip()
            if user:
                server.login(user, load_password(db_path))
            server.send_message(msg)
    except smtplib.SMTPAuthenticationError as exc:
        raise MailError("Anmeldung am SMTP-Server fehlgeschlagen (Benutzername/Passwort prüfen).") from exc
    except smtplib.SMTPException as exc:
        raise MailError(f"SMTP-Fehler: {exc.__class__.__name__}") from exc
    except ssl.SSLError as exc:
        raise MailError("TLS-Fehler bei der Verbindung zum SMTP-Server.") from exc
    except (socket.timeout, TimeoutError) as exc:
        raise MailError("Zeitüberschreitung beim SMTP-Server.") from exc
    except OSError as exc:
        raise MailError("SMTP-Server nicht erreichbar.") from exc


def compose(events: list) -> tuple[str, str]:
    def name(e):
        return e["monitor_name"] or e["host_label"] or e["host_ip"] or "Unbekannt"

    if len(events) == 1:
        e = events[0]
        subject = f"[Neacon] {TYPE_DE.get(e['event_type'], e['event_type'])}: {name(e)}"
    else:
        outages = sum(1 for e in events if e["event_type"] == "outage")
        subject = f"[Neacon] {len(events)} Statuswechsel" + (f", davon {outages} Ausfälle" if outages else "")
    lines = ["Neacon hat folgende bestätigte Statuswechsel festgestellt:", ""]
    for e in events:
        when = time.strftime("%d.%m.%Y %H:%M:%S", time.localtime(e["created_at"]))
        where = f" ({e['host_ip']})" if e["host_ip"] else ""
        lines.append(f"• {when}  {TYPE_DE.get(e['event_type'], e['event_type']).upper()}  {name(e)}{where}")
        lines.append(f"  {e['message']}")
    lines += ["", "—", f"{APP_NAME} {APP_VERSION} · ein Werkzeug von {BRAND} · https://www.nolden.tech",
              "Diese Nachricht wurde automatisch von deiner lokalen Neacon-Installation versendet."]
    return subject, "\n".join(lines)


# --------------------------------------------------------------------------- Worker


class Notifier:
    def __init__(self, db_path: Path = DB_PATH, poll_seconds: float = 10.0, sender=send_mail) -> None:
        self.db_path = db_path
        self.poll_seconds = poll_seconds
        self.sender = sender
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="neacon-notify", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=25)
            self._thread = None

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.process(time.time())
            except Exception:
                log.exception("Benachrichtigungen konnten nicht verarbeitet werden")
            self._stop.wait(self.poll_seconds)

    def process(self, now: float) -> int:
        """Versendet fällige Outbox-Einträge gebündelt. Rückgabe: Anzahl versendeter Ereignisse."""
        init_db(self.db_path)
        with connect(self.db_path) as con:
            rows = con.execute(
                """SELECT o.id AS outbox_id, o.attempts, e.*, h.ip AS host_ip, h.label AS host_label, m.name AS monitor_name
                   FROM outbox o JOIN events e ON e.id = o.event_id
                   LEFT JOIN hosts h ON h.id = e.host_id LEFT JOIN monitors m ON m.id = e.monitor_id
                   WHERE o.state = 'pending' AND o.channel = 'email' AND o.next_attempt_at <= ?
                   ORDER BY o.id LIMIT 50""",
                (now,),
            ).fetchall()
        if not rows:
            return 0
        settings = get_settings(self.db_path)
        ids = [r["outbox_id"] for r in rows]
        marks = ",".join("?" * len(ids))
        if settings.get("email_enabled") != "1":
            with connect(self.db_path) as con:
                con.execute(f"UPDATE outbox SET state='skipped' WHERE id IN ({marks})", ids)
            return 0
        subject, body = compose(rows)
        try:
            self.sender(subject, body, settings, self.db_path)
        except Exception as exc:
            reason = str(exc) if isinstance(exc, MailError) else "Versand fehlgeschlagen."
            log.warning("E-Mail-Versand fehlgeschlagen: %s", reason)
            with connect(self.db_path) as con:
                for r in rows:
                    attempts = r["attempts"] + 1
                    if attempts >= MAX_ATTEMPTS:
                        con.execute("UPDATE outbox SET state='failed', attempts=?, last_error=? WHERE id=?",
                                    (attempts, reason, r["outbox_id"]))
                    else:
                        delay = BACKOFF[min(attempts - 1, len(BACKOFF) - 1)]
                        con.execute("UPDATE outbox SET attempts=?, last_error=?, next_attempt_at=? WHERE id=?",
                                    (attempts, reason, now + delay, r["outbox_id"]))
            return 0
        with connect(self.db_path) as con:
            con.execute(f"UPDATE outbox SET state='sent', sent_at=?, attempts=attempts+1, last_error='' WHERE id IN ({marks})",
                        [now, *ids])
        return len(rows)


def outbox_status(db_path: Path = DB_PATH) -> dict:
    init_db(db_path)
    with connect(db_path) as con:
        counts = {r["state"]: r["n"] for r in con.execute("SELECT state, COUNT(*) AS n FROM outbox GROUP BY state")}
        last_err = con.execute(
            "SELECT last_error FROM outbox WHERE last_error != '' ORDER BY id DESC LIMIT 1").fetchone()
        last_sent = con.execute("SELECT MAX(sent_at) FROM outbox").fetchone()[0]
    return {"pending": counts.get("pending", 0), "sent": counts.get("sent", 0), "failed": counts.get("failed", 0),
            "last_error": last_err["last_error"] if last_err else "", "last_sent": last_sent}
