"""Support-Postfach (0.9.2): Mails werden zu Tickets, Antworten der Techniker gehen als Mail raus.

Eingang (IMAP, im Worker jede Minute)
- Neacon merkt sich die zuletzt verarbeitete UID und liest **nur neue** Nachrichten. Gelesen-/Ungelesen-Status im
  Postfach wird nicht verändert – das Postfach kann parallel in Outlook/Thunderbird genutzt werden.
- Zuordnung: Ticketnummer im Betreff oder Antwort-Header → bestehendes Ticket. Sonst neues Ticket: bekannter Absender
  → Organisation, Domain der Organisation → Organisation, sonst **Ticket-Eingang**.
- Schutz: Abwesenheitsnotizen, Rückläufer, Newsletter, als Spam markierte Mails und eigene Mails werden verworfen;
  höchstens 10 neue Tickets und 5 automatische Bestätigungen je Absender und Tag; Mails über 25 MB nicht.

Ausgang (SMTP)
- Öffentliche Antworten, „gelöst“ und die Eingangsbestätigung. Betreff immer mit ``[NT-JJJJ-NNNNN]``.
- Warteschlange mit Wiederholung (1, 5, 15, 60 min …). Ohne eingerichtetes Postfach funktionieren Tickets weiter –
  dann eben nur im Portal.
"""
from __future__ import annotations

import email
import hashlib
import html
import imaplib
import json
import logging
import re
import smtplib
import ssl
import time
from datetime import datetime, timedelta, timezone
from email import policy
from email.message import EmailMessage
from email.utils import formataddr, make_msgid, parseaddr

from psycopg import Connection

from . import db, repo, tickets
from .config import get_settings as server_settings
from .security import decrypt, encrypt

log = logging.getLogger(__name__)
NUMBER_RE = re.compile(r"\bNT-\d{4}-\d{5}\b")
MAX_MAIL = 25 * 1024 * 1024
MAX_NEW_PER_DAY = 10
MAX_AUTO_PER_DAY = 5
BACKOFF = (60, 300, 900, 3600, 3600)
MAX_ATTEMPTS = 6
_LOCK = 7_340_092
DEFAULT = {"enabled": False, "address": "", "from_name": "Support", "username": "", "password_enc": "",
           "imap_host": "", "imap_port": 993, "imap_security": "ssl", "smtp_host": "", "smtp_port": 587,
           "smtp_security": "starttls", "folder": "INBOX", "auto_reply": True}
BOUNCE_LOCALPARTS = ("mailer-daemon", "postmaster", "noreply", "no-reply", "donotreply", "do-not-reply", "bounce", "bounces")


class MailError(Exception):
    pass


# --------------------------------------------------------------------------- Einstellungen

def config() -> dict:
    raw = repo.get_settings().get("support_mail") or ""
    try:
        cfg = {**DEFAULT, **json.loads(raw)} if raw else dict(DEFAULT)
    except ValueError:
        cfg = dict(DEFAULT)
    return cfg


def ready(cfg: dict | None = None) -> bool:
    cfg = cfg or config()
    return bool(cfg["enabled"] and cfg["address"] and cfg["smtp_host"])


def save_config(form: dict) -> dict:
    old = config()
    address = str(form.get("address", "")).strip().lower()
    if address and ("@" not in address or len(address) > 200):
        raise MailError("Bitte eine gültige Absenderadresse angeben (z. B. support@nolden.tech).")

    def port(name, default):
        try:
            p = int(str(form.get(name) or default))
        except ValueError as exc:
            raise MailError("Ports bitte als Zahl angeben.") from exc
        if not 1 <= p <= 65535:
            raise MailError("Ungültiger Port.")
        return p

    cfg = {
        "enabled": str(form.get("enabled", "")) in ("1", "on", "true"),
        "address": address,
        "from_name": str(form.get("from_name", "") or "Support").strip()[:80],
        "username": str(form.get("username", "")).strip()[:200] or address,
        "password_enc": encrypt(str(form["password"])) if form.get("password") else old["password_enc"],
        "imap_host": str(form.get("imap_host", "")).strip()[:200],
        "imap_port": port("imap_port", 993),
        "imap_security": str(form.get("imap_security") or "ssl") if str(form.get("imap_security")) in ("ssl", "starttls") else "ssl",
        "smtp_host": str(form.get("smtp_host", "")).strip()[:200],
        "smtp_port": port("smtp_port", 587),
        "smtp_security": str(form.get("smtp_security") or "starttls") if str(form.get("smtp_security")) in ("ssl", "starttls") else "starttls",
        "folder": str(form.get("folder", "") or "INBOX").strip()[:100],
        "auto_reply": str(form.get("auto_reply", "")) in ("1", "on", "true"),
    }
    if cfg["enabled"] and not (cfg["address"] and cfg["imap_host"] and cfg["smtp_host"] and cfg["password_enc"]):
        raise MailError("Zum Aktivieren bitte Adresse, IMAP-Server, SMTP-Server und Passwort angeben.")
    changed = cfg["imap_host"] != old["imap_host"] or cfg["username"] != old["username"] or cfg["folder"] != old["folder"]
    cfg["activated_at"] = old.get("activated_at") or ""
    if cfg["enabled"] and (changed or not old["enabled"] or not cfg["activated_at"]):
        # Startpunkt: Mails ab diesem Moment werden Tickets – auch wenn der erste Abruf erst später läuft
        cfg["activated_at"] = datetime.now(timezone.utc).isoformat()
    if changed:
        _set_state({})          # anderes Postfach → wieder beim Startpunkt beginnen
    repo.set_settings({"support_mail": json.dumps(cfg)})
    return cfg


def _state() -> dict:
    row = db.one("SELECT value FROM platform_settings WHERE key = 'support_mail_state'")
    try:
        return json.loads(row["value"]) if row else {}
    except ValueError:
        return {}


def _set_state(st: dict, con: Connection | None = None) -> None:
    sql = """INSERT INTO platform_settings (key, value) VALUES ('support_mail_state', %s)
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"""
    if con is not None:
        con.execute(sql, (json.dumps(st),))
        return
    with db.tx() as c:
        c.execute(sql, (json.dumps(st),))


def set_status(ok: bool, message: str = "") -> None:
    """Letzter Abruf/Versand für die Anzeige in den Einstellungen."""
    from datetime import datetime, timezone
    st = {"ok": ok, "message": message[:300], "at": datetime.now(timezone.utc).isoformat()}
    with db.tx() as c:
        c.execute("""INSERT INTO platform_settings (key, value) VALUES ('support_mail_status', %s)
                     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value""", (json.dumps(st),))


def status() -> dict:
    row = db.one("SELECT value FROM platform_settings WHERE key = 'support_mail_status'")
    try:
        return json.loads(row["value"]) if row else {}
    except ValueError:
        return {}


def _ctx() -> ssl.SSLContext:
    return ssl.create_default_context()


# --------------------------------------------------------------------------- Verbindung

def imap_connect(cfg: dict) -> imaplib.IMAP4:
    try:
        if cfg["imap_security"] == "ssl":
            m = imaplib.IMAP4_SSL(cfg["imap_host"], int(cfg["imap_port"]), ssl_context=_ctx(), timeout=30)
        else:
            m = imaplib.IMAP4(cfg["imap_host"], int(cfg["imap_port"]), timeout=30)
            m.starttls(ssl_context=_ctx())
        m.login(cfg["username"], decrypt(cfg["password_enc"]) if cfg["password_enc"] else "")
        return m
    except imaplib.IMAP4.error as exc:
        raise MailError(f"IMAP-Anmeldung fehlgeschlagen: {exc}") from exc
    except (OSError, ssl.SSLError) as exc:
        raise MailError(f"IMAP-Server nicht erreichbar: {exc}") from exc


def smtp_connect(cfg: dict) -> smtplib.SMTP:
    try:
        if cfg["smtp_security"] == "ssl":
            s = smtplib.SMTP_SSL(cfg["smtp_host"], int(cfg["smtp_port"]), timeout=30, context=_ctx())
        else:
            s = smtplib.SMTP(cfg["smtp_host"], int(cfg["smtp_port"]), timeout=30)
            s.starttls(context=_ctx())
        s.login(cfg["username"], decrypt(cfg["password_enc"]) if cfg["password_enc"] else "")
        return s
    except smtplib.SMTPAuthenticationError as exc:
        raise MailError("SMTP-Anmeldung fehlgeschlagen (Benutzer/Passwort).") from exc
    except (smtplib.SMTPException, OSError, ssl.SSLError) as exc:
        raise MailError(f"SMTP-Server nicht erreichbar: {exc}") from exc


def test_connection(cfg: dict | None = None) -> list[tuple[str, bool, str]]:
    cfg = cfg or config()
    out = []
    try:
        m = imap_connect(cfg)
        typ, data = m.select(cfg["folder"], readonly=True)
        m.logout()
        out.append(("IMAP", typ == "OK", f"angemeldet, Ordner „{cfg['folder']}“ mit {data[0].decode() if data and data[0] else '?'} Nachrichten"
                    if typ == "OK" else f"Ordner „{cfg['folder']}“ nicht gefunden"))
    except MailError as exc:
        out.append(("IMAP", False, str(exc)))
    try:
        s = smtp_connect(cfg)
        s.quit()
        out.append(("SMTP", True, "angemeldet"))
    except MailError as exc:
        out.append(("SMTP", False, str(exc)))
    return out


# --------------------------------------------------------------------------- Ausgang

def _domain(cfg: dict) -> str:
    return cfg["address"].rsplit("@", 1)[-1] if "@" in cfg["address"] else "neacon.local"


def _footer(ticket: dict, portal: bool) -> str:
    lines = ["", "—", f"Ticket {ticket['number']} · Status: {tickets.STATUSES.get(ticket['status'], ticket['status'])}",
             "Antworten Sie einfach auf diese E-Mail – Ihre Antwort landet automatisch im Ticket."]
    if portal:
        lines.append(f"Online ansehen: {server_settings().public_url}/o/{ticket['organization_id']}/tickets/{ticket['id']}")
    return "\n".join(lines)


def _queue(con: Connection, ticket: dict, to: str, subject: str, body: str, auto: bool = False) -> None:
    cfg = config()
    if not ready(cfg) or not to or "@" not in to or to.lower() == cfg["address"]:
        return
    msgid = make_msgid(idstring=f"neacon.{ticket['number']}", domain=_domain(cfg))
    con.execute("""INSERT INTO ticket_mail_outbox (ticket_id, to_addr, subject, body, message_id, in_reply_to, auto)
                   VALUES (%s, %s, %s, %s, %s, %s, %s)""",
                (ticket["id"], to, subject[:250], body, msgid, ticket.get("thread_message_id") or "", auto))


def _subject(ticket: dict, prefix: str = "") -> str:
    return f"[{ticket['number']}] {prefix}{ticket['title']}"


def queue_reply(con: Connection, ticket: dict, comment: dict) -> None:
    t = con.execute("SELECT * FROM tickets WHERE id = %s", (ticket["id"],)).fetchone()
    if not t["requester_email"]:
        return
    cfg = config()
    body = f"{comment['body']}\n\n{comment['author_name']} · {cfg['from_name']}" + _footer(t, bool(t["requester_user_id"]))
    _queue(con, t, t["requester_email"], _subject(t, "Re: "), body)


def queue_status(con: Connection, ticket: dict, status: str) -> None:
    t = con.execute("SELECT * FROM tickets WHERE id = %s", (ticket["id"],)).fetchone()
    if not t["requester_email"] or status != "geloest":
        return
    body = ("Guten Tag,\n\nwir haben Ihr Anliegen als gelöst markiert. Falls das Problem weiterhin besteht, antworten Sie "
            "einfach auf diese E-Mail – das Ticket wird dann wieder geöffnet. Ohne Rückmeldung wird es in "
            f"{tickets.AUTO_CLOSE_DAYS} Tagen geschlossen.\n\nViele Grüße\n{config()['from_name']}") + _footer(t, bool(t["requester_user_id"]))
    _queue(con, t, t["requester_email"], _subject(t, "Gelöst: "), body)


def queue_confirmation(con: Connection, ticket: dict) -> None:
    cfg = config()
    if not cfg["auto_reply"] or not ticket["requester_email"]:
        return
    n = con.execute("""SELECT count(*) AS n FROM ticket_mail_outbox WHERE auto AND lower(to_addr) = %s
                       AND created_at > now() - interval '1 day'""", (ticket["requester_email"],)).fetchone()["n"]
    if n >= MAX_AUTO_PER_DAY:
        return
    body = (f"Guten Tag{(' ' + ticket['requester_name']) if ticket['requester_name'] else ''},\n\n"
            f"vielen Dank für Ihre Nachricht. Wir haben daraus das Ticket {ticket['number']} angelegt und melden uns "
            "so schnell wie möglich.\n\nWeitere Informationen oder Bilder? Antworten Sie einfach auf diese E-Mail.\n\n"
            f"Viele Grüße\n{cfg['from_name']}") + _footer(ticket, bool(ticket["requester_user_id"]))
    _queue(con, ticket, ticket["requester_email"], _subject(ticket, "Eingegangen: "), body, auto=True)


def build_message(cfg: dict, row: dict) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = formataddr((cfg["from_name"], cfg["address"]))
    msg["To"] = row["to_addr"]
    msg["Reply-To"] = cfg["address"]
    msg["Subject"] = row["subject"]
    msg["Message-ID"] = row["message_id"]
    if row["in_reply_to"]:
        msg["In-Reply-To"] = row["in_reply_to"]
        msg["References"] = row["in_reply_to"]
    msg["X-Neacon-Ticket"] = NUMBER_RE.search(row["subject"]).group(0) if NUMBER_RE.search(row["subject"]) else ""
    if row["auto"]:
        msg["Auto-Submitted"] = "auto-replied"
        msg["X-Auto-Response-Suppress"] = "All"
    else:
        msg["Auto-Submitted"] = "no"
    msg.set_content(row["body"])
    return msg


def process_outbox(smtp_factory=None) -> int:
    cfg = config()
    if not ready(cfg):
        return 0
    sent = 0
    with db.tx() as con:
        rows = con.execute("""SELECT * FROM ticket_mail_outbox WHERE state = 'pending' AND next_attempt_at <= now()
                              ORDER BY id LIMIT 50 FOR UPDATE SKIP LOCKED""").fetchall()
        if not rows:
            return 0
        try:
            server = (smtp_factory or smtp_connect)(cfg)
        except MailError as exc:
            for r in rows:
                _fail(con, r, str(exc))
            return 0
        try:
            for r in rows:
                try:
                    server.send_message(build_message(cfg, r))
                    con.execute("UPDATE ticket_mail_outbox SET state = 'sent', sent_at = now(), attempts = attempts + 1 WHERE id = %s",
                                (r["id"],))
                    sent += 1
                except (smtplib.SMTPException, OSError) as exc:
                    _fail(con, r, f"Versand fehlgeschlagen: {exc}")
        finally:
            try:
                server.quit()
            except Exception:
                pass
    return sent


def _fail(con: Connection, r: dict, reason: str) -> None:
    attempts = r["attempts"] + 1
    if attempts >= MAX_ATTEMPTS:
        con.execute("UPDATE ticket_mail_outbox SET state = 'failed', attempts = %s, last_error = %s WHERE id = %s",
                    (attempts, reason[:300], r["id"]))
    else:
        con.execute("""UPDATE ticket_mail_outbox SET attempts = %s, last_error = %s,
                       next_attempt_at = now() + make_interval(secs => %s) WHERE id = %s""",
                    (attempts, reason[:300], BACKOFF[min(attempts - 1, len(BACKOFF) - 1)], r["id"]))


# --------------------------------------------------------------------------- Eingang: Nachricht verarbeiten

_QUOTE_START = [re.compile(p, re.IGNORECASE) for p in (
    r"^\s*Am .{4,120}(schrieb|geschrieben).{0,80}:\s*$", r"^\s*On .{4,160} wrote:\s*$", r"^\s*-{2,}\s*(Original|Ursprüngliche) ?(Message|Nachricht)\s*-{2,}",
    r"^\s*_{10,}\s*$", r"^\s*(Von|From):\s.+$", r"^\s*—\s*$")]


def strip_quote(text: str) -> str:
    """Zitierten Verlauf einer Antwort entfernen (Outlook, Thunderbird, Gmail, Apple Mail)."""
    out = []
    for line in text.splitlines():
        if any(p.match(line) for p in _QUOTE_START):
            break
        if line.lstrip().startswith(">"):
            continue
        out.append(line)
    cleaned = "\n".join(out).strip()
    return cleaned or text.strip()


def html_to_text(s: str) -> str:
    s = re.sub(r"(?is)<(script|style|head).*?</\1>", " ", s)
    s = re.sub(r"(?i)<br\s*/?>", "\n", s)
    s = re.sub(r"(?i)</(p|div|tr|li|h\d)>", "\n", s)
    s = re.sub(r"(?s)<[^>]+>", "", s)
    s = html.unescape(s).replace("\xa0", " ")
    return re.sub(r"\n{3,}", "\n\n", "\n".join(line.strip() for line in s.splitlines())).strip()


def _body(msg: email.message.EmailMessage) -> str:
    part = msg.get_body(preferencelist=("plain", "html"))
    if part is None:
        return ""
    try:
        content = part.get_content()
    except (LookupError, ValueError):
        content = part.get_payload(decode=True).decode("utf-8", "replace") if part.get_payload(decode=True) else ""
    return html_to_text(content) if part.get_content_type() == "text/html" else content


def _files(msg: email.message.EmailMessage) -> list[tuple[str, str, bytes]]:
    files = []
    for part in msg.iter_attachments():
        disp = (part.get_content_disposition() or "").lower()
        if disp == "inline" and part.get("Content-ID"):
            continue                                  # Logos in Signaturen
        data = part.get_payload(decode=True) or b""
        if not data or len(data) > tickets.MAX_FILE:
            continue
        files.append((part.get_filename() or "anhang", part.get_content_type(), data))
        if len(files) >= tickets.MAX_FILES:
            break
    return files


def classify(msg: email.message.EmailMessage, own: str) -> str:
    """'' = verarbeiten, sonst Grund fürs Verwerfen."""
    sender = parseaddr(str(msg.get("From", "")))[1].lower()
    if not sender or "@" not in sender:
        return "no_sender"
    if sender == own.lower():
        return "own"
    local = sender.split("@", 1)[0]
    if local in BOUNCE_LOCALPARTS or "mailer-daemon" in local:
        return "bounce"
    if msg.get_content_type() == "multipart/report":
        return "bounce"
    auto = str(msg.get("Auto-Submitted", "")).strip().lower()
    if auto and auto != "no":
        return "auto"
    if str(msg.get("Precedence", "")).strip().lower() in ("bulk", "junk", "list", "auto_reply"):
        return "auto"
    if msg.get("X-Autoreply") or msg.get("X-Autorespond") or msg.get("X-Auto-Response-Suppress", "").lower() in ("all", "oof"):
        return "auto"
    if msg.get("List-Id") or msg.get("List-Unsubscribe"):
        return "list"
    if str(msg.get("X-Spam-Flag", "")).strip().upper() == "YES" or str(msg.get("X-Spam-Status", "")).strip().lower().startswith("yes") \
            or str(msg.get("X-Spam", "")).strip().lower() in ("yes", "true"):
        return "spam"
    return ""


def _find_ticket(con: Connection, msg: email.message.EmailMessage, subject: str) -> dict | None:
    m = NUMBER_RE.search(subject or "")
    if m:
        t = con.execute("SELECT * FROM tickets WHERE number = %s", (m.group(0),)).fetchone()
        if t:
            return t
    refs = " ".join(str(msg.get(h, "")) for h in ("In-Reply-To", "References"))
    for mid in re.findall(r"<[^<>\s]+>", refs):
        row = con.execute("""SELECT ticket_id FROM ticket_mail_outbox WHERE message_id = %s
                             UNION SELECT ticket_id FROM ticket_comments WHERE message_id = %s
                             UNION SELECT id FROM tickets WHERE thread_message_id = %s LIMIT 1""", (mid, mid, mid)).fetchone()
        if row and row["ticket_id"]:
            return con.execute("SELECT * FROM tickets WHERE id = %s", (row["ticket_id"],)).fetchone()
    return None


def _priority(subject: str, body: str) -> str:
    s = f"{subject}\n{body[:500]}".lower()
    return "hoch" if any(w in s for w in ("dringend", "eilt", "urgent", "notfall", "geht gar nichts")) else "normal"


def process_message(con: Connection, raw: bytes, cfg: dict) -> tuple[str, int | None]:
    """Eine Mail verarbeiten → (Ergebnis, Ticket-ID). Ergebnis 'retry' = später noch einmal versuchen."""
    msg = email.message_from_bytes(raw, policy=policy.default)
    message_id = str(msg.get("Message-ID", "")).strip()[:300] or f"<sha256.{hashlib.sha256(raw).hexdigest()[:40]}@neacon>"
    if con.execute("SELECT 1 FROM mail_processed WHERE message_id = %s", (message_id,)).fetchone():
        return "duplicate", None
    name, sender = parseaddr(str(msg.get("From", "")))
    sender = sender.lower()[:200]
    reason = classify(msg, cfg["address"])
    subject = " ".join(str(msg.get("Subject", "") or "").split())

    def done(outcome: str, ticket_id: int | None = None):
        con.execute("INSERT INTO mail_processed (message_id, sender, ticket_id, outcome) VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING",
                    (message_id, sender, ticket_id, outcome))
        return outcome, ticket_id

    if reason:
        return done(reason)
    body = _body(msg)
    files = _files(msg)
    t = _find_ticket(con, msg, subject)
    if t and t["status"] != "geschlossen":
        staff_user = con.execute("""SELECT u.* FROM users u JOIN memberships m ON m.user_id = u.id
                                    WHERE lower(u.email) = %s AND m.organization_id = %s AND m.role IN ('org_admin', 'technician')
                                      AND u.status = 'active'""", (sender, t["organization_id"])).fetchone()
        known = sender == t["requester_email"] or tickets.org_for_email(con, sender) == t["organization_id"]
        tickets.add_comment(con, t, body=strip_quote(body), visibility="public", author_user=staff_user,
                            author_name=name or sender, author_email=sender, staff=bool(staff_user), source="email",
                            message_id=message_id, files=files)
        if not staff_user and not known:
            tickets.system_note(con, t["id"], f"Hinweis: Diese Antwort kam von {sender} – nicht vom Melder ({t['requester_email'] or '–'}).")
        return done("reply", t["id"])
    recent = con.execute("""SELECT count(*) AS n FROM mail_processed WHERE sender = %s AND outcome IN ('new', 'reopen_new')
                            AND received_at > now() - interval '1 day'""", (sender,)).fetchone()["n"]
    if recent >= MAX_NEW_PER_DAY:
        return done("rate_limited")
    org_id = tickets.org_for_email(con, sender)
    triage = org_id is None
    if triage:
        org_id = tickets.inbox_org_id(con)
        if org_id is None:
            log.warning("Mail von %s: kein Ticket-Eingang eingestellt – wird später erneut versucht", sender)
            return "retry", None
    text = body.strip()
    if t:                                             # Antwort auf geschlossenes Ticket → neues Ticket mit Bezug
        text = f"(Bezug: {t['number']} – {t['title']})\n\n{strip_quote(body)}"
        org_id, triage = t["organization_id"], False
    new = tickets.create(con, org_id=org_id, title=re.sub(r"^\s*((re|aw|wg|fw|fwd)\s*:\s*)+", "", subject, flags=re.I) or "(ohne Betreff)",
                         body=text or "(kein Text)", source="email", priority=_priority(subject, body),
                         requester_email=sender, requester_name=name, triage=triage, message_id=message_id,
                         files=files, created_by=sender)
    queue_confirmation(con, new)
    return done("reopen_new" if t else "new", new["id"])


# --------------------------------------------------------------------------- Eingang: Postfach abrufen

def fetch_inbox(imap_factory=None, limit: int = 50) -> dict:
    """Neue Nachrichten seit dem letzten Abruf verarbeiten (UID-basiert, ändert keine Flags)."""
    cfg = config()
    out = {"new": 0, "reply": 0, "skipped": 0}
    if not ready(cfg) or not cfg["imap_host"]:
        return out
    with db.tx() as con:
        if not con.execute("SELECT pg_try_advisory_xact_lock(%s) AS ok", (_LOCK,)).fetchone()["ok"]:
            return out
        m = (imap_factory or imap_connect)(cfg)
        try:
            typ, _ = m.select(cfg["folder"], readonly=True)
            if typ != "OK":
                raise MailError(f"Ordner „{cfg['folder']}“ nicht gefunden.")
            validity = (m.untagged_responses.get("UIDVALIDITY") or [b"0"])[0]
            validity = validity.decode() if isinstance(validity, bytes) else str(validity)
            st = _state()
            if st.get("uidvalidity") != validity:
                # Erster Abruf (oder Postfach neu angelegt): Mails ab dem Aktivieren werden Tickets, ältere nicht
                try:
                    since = datetime.fromisoformat(cfg.get("activated_at") or "")
                except ValueError:
                    since = datetime.now(timezone.utc)
                last = _last_uid_before(m, since - timedelta(minutes=2))
                out["baseline"] = True
            else:
                last = int(st.get("last_uid") or 0)
            typ, data = m.uid("SEARCH", None, f"UID {last + 1}:*")
            uids = sorted(u for u in ([int(x) for x in (data[0] or b"").split()] if typ == "OK" else []) if u > last)[:limit]
            for uid in uids:
                typ, sz = m.uid("FETCH", str(uid), "(RFC822.SIZE)")
                size = int(re.search(rb"RFC822\.SIZE (\d+)", sz[0] if sz and isinstance(sz[0], bytes) else b"RFC822.SIZE 0").group(1)) \
                    if typ == "OK" and sz and sz[0] else 0
                if size > MAX_MAIL:
                    log.warning("Mail UID %s ist zu groß (%d Bytes) – übersprungen", uid, size)
                    out["skipped"] += 1
                    last = uid
                    continue
                typ, parts = m.uid("FETCH", str(uid), "(BODY.PEEK[])")
                raw = next((p[1] for p in parts if isinstance(p, tuple) and len(p) > 1), None) if typ == "OK" else None
                if raw is None:
                    last = uid
                    continue
                try:
                    with con.transaction():
                        outcome, _tid = process_message(con, raw, cfg)
                except Exception:
                    log.exception("Mail UID %s konnte nicht verarbeitet werden", uid)
                    outcome = "error"
                if outcome == "retry":
                    out["waiting"] = True
                    break
                out["new" if outcome in ("new", "reopen_new") else "reply" if outcome == "reply" else "skipped"] += 1
                last = uid
            _set_state({"uidvalidity": validity, "last_uid": last}, con)
        finally:
            try:
                m.logout()
            except Exception:
                pass
    return out


def _uid_dates(m, uids: list[int]) -> dict[int, datetime]:
    """INTERNALDATE (Eingang im Postfach) je UID."""
    out: dict[int, datetime] = {}
    for i in range(0, len(uids), 200):
        chunk = ",".join(str(u) for u in uids[i:i + 200])
        typ, data = m.uid("FETCH", chunk, "(INTERNALDATE)")
        if typ != "OK":
            continue
        for item in data or []:
            line = item[0] if isinstance(item, tuple) else item
            if not isinstance(line, bytes):
                continue
            mu = re.search(rb"UID (\d+)", line)
            tt = imaplib.Internaldate2tuple(line)
            if mu and tt:
                out[int(mu.group(1))] = datetime.fromtimestamp(time.mktime(tt), timezone.utc)
    return out


def _last_uid_before(m, when: datetime) -> int:
    """Höchste UID, die vor `when` im Postfach eingegangen ist (Startpunkt für den Abruf)."""
    typ, data = m.uid("SEARCH", None, "ALL")
    uids = sorted(int(x) for x in (data[0] or b"").split()) if typ == "OK" else []
    if not uids:
        return 0
    recent = uids[-500:]                    # nur die jüngsten Mails ansehen
    dates = _uid_dates(m, recent)
    older = [u for u in recent if u in dates and dates[u] < when]
    if older:
        return max(older)
    return (recent[0] - 1) if len(uids) > len(recent) or dates else max(uids)


def catch_up(hours: int, imap_factory=None) -> int:
    """Abruf so zurücksetzen, dass Mails der letzten `hours` Stunden (erneut) geprüft werden.
    Bereits verarbeitete Mails erkennt Neacon an der Message-ID und legt sie nicht doppelt an."""
    cfg = config()
    m = (imap_factory or imap_connect)(cfg)
    try:
        typ, _ = m.select(cfg["folder"], readonly=True)
        if typ != "OK":
            raise MailError(f"Ordner „{cfg['folder']}“ nicht gefunden.")
        validity = (m.untagged_responses.get("UIDVALIDITY") or [b"0"])[0]
        validity = validity.decode() if isinstance(validity, bytes) else str(validity)
        last = _last_uid_before(m, datetime.now(timezone.utc) - timedelta(hours=hours))
        typ, data = m.uid("SEARCH", None, f"UID {last + 1}:*")
        n = len([u for u in (data[0] or b"").split() if int(u) > last]) if typ == "OK" else 0
    finally:
        try:
            m.logout()
        except Exception:
            pass
    with db.tx() as con:
        con.execute("SELECT pg_advisory_xact_lock(%s)", (_LOCK,))
        _set_state({"uidvalidity": validity, "last_uid": last}, con)
    return n


def recent_log(limit: int = 30) -> list[dict]:
    return db.all_("""SELECT p.*, t.number, t.organization_id FROM mail_processed p LEFT JOIN tickets t ON t.id = p.ticket_id
                      ORDER BY p.received_at DESC LIMIT %s""", (limit,))


def outbox_log(limit: int = 15) -> list[dict]:
    return db.all_("""SELECT o.*, t.number FROM ticket_mail_outbox o LEFT JOIN tickets t ON t.id = o.ticket_id
                      ORDER BY o.id DESC LIMIT %s""", (limit,))

