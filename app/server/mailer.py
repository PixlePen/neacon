"""E-Mail-Versand des Servers über die Outbox (gebündelt pro Organisation, mit Wiederholung)."""
from __future__ import annotations

import logging
import smtplib
import socket
import ssl
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from ..config import APP_VERSION, BRAND
from . import db, repo
from .config import get_settings as server_settings
from .security import decrypt

log = logging.getLogger(__name__)
BACKOFF = (60, 300, 900, 3600)
MAX_ATTEMPTS = 5
TYPE_DE = {"outage": "Ausfall", "recovered": "Wieder in Ordnung", "warning": "Warnung",
           "agent_offline": "Agent offline", "agent_online": "Agent wieder verbunden",
           "metric_critical": "Kritisch", "metric_warning": "Warnung", "metric_ok": "Wieder normal",
           "problem_critical": "Kritisch", "problem_warning": "Warnung", "problem_info": "Info", "problem_ok": "Behoben",
           "problem_info_ok": "Info erledigt", "updates_warning": "Updates", "updates_ok": "Updates erledigt"}


class MailError(Exception):
    pass


def smtp_configured(st: dict | None = None) -> bool:
    st = st or repo.get_settings()
    return bool(st["smtp_host"] and st["mail_from"])


def send(subject: str, body: str, to: list[str], st: dict | None = None) -> None:
    st = st or repo.get_settings()
    if not smtp_configured(st) or not to:
        raise MailError("SMTP-Server, Absender und mindestens ein Empfänger müssen eingetragen sein.")
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = st["mail_from"]
    msg["To"] = ", ".join(to)
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain="neacon.local")
    msg["X-Mailer"] = f"Neacon Server {APP_VERSION}"
    msg.set_content(body)
    port = int(st.get("smtp_port") or 587)
    ctx = ssl.create_default_context()
    try:
        server = (smtplib.SMTP_SSL(st["smtp_host"], port, timeout=20, context=ctx) if st["smtp_security"] == "ssl"
                  else smtplib.SMTP(st["smtp_host"], port, timeout=20))
        with server:
            server.ehlo()
            if st["smtp_security"] == "starttls":
                server.starttls(context=ctx)
                server.ehlo()
            if st.get("smtp_user"):
                server.login(st["smtp_user"], decrypt(st["smtp_password_enc"]) if st.get("smtp_password_enc") else "")
            server.send_message(msg)
    except smtplib.SMTPAuthenticationError as exc:
        raise MailError("Anmeldung am SMTP-Server fehlgeschlagen.") from exc
    except smtplib.SMTPException as exc:
        raise MailError(f"SMTP-Fehler: {exc.__class__.__name__}") from exc
    except ssl.SSLError as exc:
        raise MailError("TLS-Fehler bei der Verbindung zum SMTP-Server.") from exc
    except (socket.timeout, TimeoutError) as exc:
        raise MailError("Zeitüberschreitung beim SMTP-Server.") from exc
    except OSError as exc:
        raise MailError("SMTP-Server nicht erreichbar.") from exc
    except ValueError as exc:
        raise MailError(str(exc)) from exc


def recipients(org: dict) -> list[str]:
    return [a.strip() for a in (org.get("notify_emails") or "").replace(";", ",").split(",") if a.strip()]


def compose(org: dict, events: list[dict]) -> tuple[str, str]:
    def name(e):
        return e["monitor_name"] or e["asset_label"] or e["asset_ip"] or (f"Agent {e['agent_name']}" if e.get("agent_name") else "Unbekannt")

    if len(events) == 1:
        e = events[0]
        subject = f"[Neacon · {org['name']}] {TYPE_DE.get(e['event_type'], e['event_type'])}: {name(e)}"
    else:
        outages = sum(1 for e in events if e["event_type"] == "outage")
        subject = f"[Neacon · {org['name']}] {len(events)} Statuswechsel" + (f", davon {outages} Ausfälle" if outages else "")
    lines = [f"Neacon hat für {org['name']} folgende bestätigte Statuswechsel festgestellt:", ""]
    for e in events:
        when = e["created_at"].astimezone().strftime("%d.%m.%Y %H:%M:%S")
        where = f" ({e['asset_ip']})" if e["asset_ip"] else ""
        lines.append(f"• {when}  {TYPE_DE.get(e['event_type'], e['event_type']).upper()}  {name(e)}{where}")
        lines.append(f"  {e['message']}")
    lines += ["", f"Zur Übersicht: {server_settings().public_url}/o/{org['id']}/", "",
              "—", f"Neacon Server {APP_VERSION} · ein Werkzeug von {BRAND} · https://www.nolden.tech"]
    return subject, "\n".join(lines)


def process_outbox(sender=send) -> int:
    """Versendet fällige Einträge, gebündelt pro Organisation. Mehrere Worker blockieren sich nicht."""
    st = repo.get_settings()
    sent = 0
    with db.tx() as con:
        rows = con.execute(
            """SELECT o.id AS outbox_id, o.attempts, o.organization_id, e.*, a.ip AS asset_ip, a.label AS asset_label,
                      m.name AS monitor_name, ag.name AS agent_name
               FROM outbox o JOIN events e ON e.id = o.event_id
               LEFT JOIN assets a ON a.id = e.asset_id LEFT JOIN monitors m ON m.id = e.monitor_id
               LEFT JOIN agents ag ON ag.id = e.agent_id
               WHERE o.state = 'pending' AND o.next_attempt_at <= now() AND o.channel = 'email'
               ORDER BY o.id LIMIT 100 FOR UPDATE OF o SKIP LOCKED"""
        ).fetchall()
        by_org: dict[int, list[dict]] = {}
        for r in rows:
            by_org.setdefault(r["organization_id"], []).append(r)
        for org_id, items in by_org.items():
            org = con.execute("SELECT * FROM organizations WHERE id = %s", (org_id,)).fetchone()
            ids = [r["outbox_id"] for r in items]
            to = recipients(org) if org else []
            if not to or not smtp_configured(st):
                con.execute("UPDATE outbox SET state='skipped', last_error=%s WHERE id = ANY(%s)",
                            ("Kein SMTP-Server oder keine Empfänger konfiguriert.", ids))
                continue
            subject, body = compose(org, items)
            try:
                sender(subject, body, to, st)
            except Exception as exc:
                reason = str(exc) if isinstance(exc, MailError) else "Versand fehlgeschlagen."
                log.warning("E-Mail für Organisation %s fehlgeschlagen: %s", org_id, reason)
                for r in items:
                    attempts = r["attempts"] + 1
                    if attempts >= MAX_ATTEMPTS:
                        con.execute("UPDATE outbox SET state='failed', attempts=%s, last_error=%s WHERE id=%s",
                                    (attempts, reason, r["outbox_id"]))
                    else:
                        delay = BACKOFF[min(attempts - 1, len(BACKOFF) - 1)]
                        con.execute("""UPDATE outbox SET attempts=%s, last_error=%s,
                                       next_attempt_at = now() + make_interval(secs => %s) WHERE id=%s""",
                                    (attempts, reason, delay, r["outbox_id"]))
                continue
            con.execute("UPDATE outbox SET state='sent', sent_at=now(), attempts=attempts+1, last_error='' WHERE id = ANY(%s)", (ids,))
            sent += len(items)
    return sent


def outbox_status() -> dict:
    rows = {r["state"]: r["n"] for r in db.all_("SELECT state, count(*) AS n FROM outbox WHERE channel = 'email' GROUP BY state")}
    err = db.one("SELECT last_error FROM outbox WHERE channel = 'email' AND last_error <> '' AND state <> 'skipped' ORDER BY id DESC LIMIT 1")
    return {"pending": rows.get("pending", 0), "sent": rows.get("sent", 0), "failed": rows.get("failed", 0),
            "skipped": rows.get("skipped", 0), "last_error": err["last_error"] if err else ""}
