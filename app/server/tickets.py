"""Tickets (0.9.2): Störungen melden, bearbeiten, beantworten – im Portal, durch Techniker oder per E-Mail.

Grundsätze
- Jedes Ticket gehört zu genau einer Organisation. Mails von unbekannten Absendern landen in der Organisation des
  **Ticket-Eingangs** (Plattform-Einstellung) mit ``triage = true`` und werden von dort dem richtigen Kunden zugeordnet.
- Kommentare sind **öffentlich** (Kunde sieht sie, geht per Mail raus) oder **intern** (nur Techniker). Die
  Sichtbarkeit wird serverseitig erzwungen – das Portal liefert interne Notizen nie aus.
- Nummern ``NT-JJJJ-NNNNN`` – fortlaufend pro Jahr, stehen in jedem Betreff, damit Antworten richtig zugeordnet werden.
- SLA: Reaktions- und Lösungszeit je Priorität pro Organisation (Stunden, rund um die Uhr).
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

from psycopg import Connection

from . import db

STATUSES = {"neu": "Neu", "offen": "Offen", "in_bearbeitung": "In Bearbeitung", "wartet_auf_kunde": "Wartet auf Kunde",
            "geloest": "Gelöst", "geschlossen": "Geschlossen"}
OPEN = ("neu", "offen", "in_bearbeitung", "wartet_auf_kunde")
PRIORITIES = {"niedrig": "Niedrig", "normal": "Normal", "hoch": "Hoch", "kritisch": "Kritisch"}
SOURCES = {"portal": "Portal", "email": "E-Mail", "technician": "Techniker", "alert": "Alarm"}
DEFAULT_SLA = {"kritisch": [1, 8], "hoch": [4, 24], "normal": [8, 72], "niedrig": [24, 168]}
MAX_FILE = 10 * 1024 * 1024
MAX_FILES = 5
MAX_TICKET_BYTES = 50 * 1024 * 1024
MAX_BODY = 50_000
AUTO_CLOSE_DAYS = 7
FREEMAIL = {"gmail.com", "googlemail.com", "gmx.de", "gmx.net", "gmx.at", "gmx.ch", "web.de", "t-online.de", "outlook.com",
            "outlook.de", "hotmail.com", "hotmail.de", "live.com", "live.de", "msn.com", "yahoo.com", "yahoo.de", "icloud.com",
            "me.com", "mac.com", "freenet.de", "posteo.de", "posteo.net", "mailbox.org", "aol.com", "aol.de", "arcor.de",
            "vodafone.de", "online.de", "email.de", "proton.me", "protonmail.com", "tutanota.com", "tuta.io", "1und1.de"}


class TicketError(ValueError):
    pass


def now() -> datetime:
    return datetime.now(timezone.utc)


# --------------------------------------------------------------------------- Hilfen

def next_number(con: Connection, at: datetime | None = None) -> str:
    year = (at or now()).year
    n = con.execute("""INSERT INTO ticket_counters (year, last) VALUES (%s, 1)
                       ON CONFLICT (year) DO UPDATE SET last = ticket_counters.last + 1 RETURNING last""",
                    (year,)).fetchone()["last"]
    return f"NT-{year}-{n:05d}"


def sla_for(org: dict, priority: str) -> tuple[int, int]:
    sla = {**DEFAULT_SLA, **(org.get("ticket_sla") or {})}
    resp, resolve = sla.get(priority) or DEFAULT_SLA["normal"]
    return int(resp), int(resolve)


def parse_domains(text: str) -> list[str]:
    out = []
    for d in (text or "").replace(";", ",").replace("\n", ",").replace(" ", ",").split(","):
        d = d.strip().lower().lstrip("@")
        if not d:
            continue
        if "." not in d or len(d) > 120 or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789.-" for c in d):
            raise TicketError(f"Ungültige Domain: {d}")
        if d in FREEMAIL:
            raise TicketError(f"„{d}“ ist ein Freemail-Anbieter und kann keiner Organisation gehören – "
                              "private Adressen bitte einzeln als bekannte Absender zuordnen.")
        if d not in out:
            out.append(d)
    return out[:30]


def org_for_email(con: Connection, email: str) -> int | None:
    """Bekannter Absender → Organisation; sonst Domain → Organisation; sonst None (Ticket-Eingang)."""
    email = (email or "").strip().lower()
    if not email or "@" not in email:
        return None
    row = con.execute("SELECT organization_id FROM mail_contacts WHERE email = %s", (email,)).fetchone()
    if row:
        return row["organization_id"]
    domain = email.rsplit("@", 1)[1]
    for o in con.execute("SELECT id, mail_domains FROM organizations WHERE status = 'active' AND mail_domains <> ''"):
        for d in [x.strip() for x in o["mail_domains"].split(",") if x.strip()]:
            if domain == d or domain.endswith("." + d):
                return o["id"]
    row = con.execute("""SELECT m.organization_id FROM users u JOIN memberships m ON m.user_id = u.id
                         WHERE lower(u.email) = %s AND u.status = 'active' ORDER BY m.organization_id LIMIT 1""",
                      (email,)).fetchone()
    return row["organization_id"] if row else None


def inbox_org_id(con: Connection | None = None) -> int | None:
    sql = "SELECT value FROM platform_settings WHERE key = 'ticket_inbox_org'"
    row = con.execute(sql).fetchone() if con is not None else db.one(sql)
    v = (row or {}).get("value") or ""
    return int(v) if v.isdigit() else None


def _user_by_email(con: Connection, org_id: int, email: str) -> dict | None:
    return con.execute("""SELECT u.* FROM users u JOIN memberships m ON m.user_id = u.id
                          WHERE lower(u.email) = %s AND m.organization_id = %s AND u.status = 'active'""",
                       ((email or "").lower(), org_id)).fetchone()


def is_staff(con: Connection, user_id: int | None, org_id: int) -> bool:
    if not user_id:
        return False
    from .authz import PERMISSIONS, TICKETS
    row = con.execute("SELECT role FROM memberships WHERE user_id = %s AND organization_id = %s", (user_id, org_id)).fetchone()
    return bool(row and TICKETS in PERMISSIONS.get(row["role"], frozenset()))


def clean_title(title: str) -> str:
    title = " ".join((title or "").split())[:200]
    return title or "(ohne Betreff)"


def clean_body(body: str) -> str:
    body = (body or "").replace("\r\n", "\n").strip()
    if len(body) > MAX_BODY:
        body = body[:MAX_BODY] + "\n\n[… gekürzt]"
    return body


# --------------------------------------------------------------------------- Ereignisse / Benachrichtigung

def notify(con: Connection, ticket: dict, event_type: str, message: str) -> int:
    """Ticket-Ereignis ins Protokoll und an Kanäle mit „Tickets“ (ntfy, Teams, Webhook)."""
    sev = "warning" if event_type == "ticket_sla" or ticket["priority"] in ("hoch", "kritisch") else "info"
    eid = int(con.execute("""INSERT INTO events (organization_id, event_type, severity, message, ticket_id)
                             VALUES (%s, %s, %s, %s, %s) RETURNING id""",
                          (ticket["organization_id"], event_type, sev, message[:500], ticket["id"])).fetchone()["id"])
    con.execute("""INSERT INTO outbox (organization_id, event_id, channel, channel_id)
                   SELECT organization_id, %s, 'ch:' || id, id FROM notification_channels
                   WHERE organization_id = %s AND enabled AND on_ticket AND escalate_minutes = 0
                   ON CONFLICT (event_id, channel) DO NOTHING""", (eid, ticket["organization_id"]))
    return eid


# --------------------------------------------------------------------------- Anlegen

def _attach(con: Connection, ticket_id: int, comment_id: int | None, files: list[tuple[str, str, bytes]]) -> int:
    if len(files) > MAX_FILES:
        raise TicketError(f"Höchstens {MAX_FILES} Dateien auf einmal.")
    used = con.execute("SELECT COALESCE(sum(size), 0) AS n FROM ticket_attachments WHERE ticket_id = %s",
                       (ticket_id,)).fetchone()["n"]
    n = 0
    for name, ctype, data in files:
        if not data:
            continue
        if len(data) > MAX_FILE:
            raise TicketError(f"„{name}“ ist größer als {MAX_FILE // 1024 // 1024} MB.")
        used += len(data)
        if used > MAX_TICKET_BYTES:
            raise TicketError("Ein Ticket darf höchstens 50 MB Anhänge haben.")
        safe = "".join(c for c in (name or "datei").replace("\\", "/").split("/")[-1] if c.isprintable() and c not in '<>:"|?*')[:120] or "datei"
        con.execute("""INSERT INTO ticket_attachments (ticket_id, comment_id, filename, content_type, size, sha256, data)
                       VALUES (%s, %s, %s, %s, %s, %s, %s)""",
                    (ticket_id, comment_id, safe, (ctype or "application/octet-stream")[:100], len(data),
                     hashlib.sha256(data).hexdigest(), data))
        n += 1
    return n


def create(con: Connection, *, org_id: int, title: str, body: str, source: str, priority: str = "normal",
           requester_user: dict | None = None, requester_email: str = "", requester_name: str = "",
           author_user: dict | None = None, author_staff: bool = False, created_by: str = "",
           asset_id: int | None = None, alert_id: int | None = None, triage: bool = False, message_id: str = "",
           files: list | None = None, notify_staff: bool = True) -> dict:
    if source not in SOURCES:
        raise TicketError("Unbekannte Quelle.")
    if priority not in PRIORITIES:
        priority = "normal"
    body = clean_body(body)
    if not body and source != "alert":
        raise TicketError("Bitte beschreiben Sie kurz das Problem.")
    org = con.execute("SELECT * FROM organizations WHERE id = %s", (org_id,)).fetchone()
    if not org:
        raise TicketError("Organisation nicht gefunden.")
    if asset_id is not None and not con.execute("SELECT 1 FROM assets WHERE id = %s AND organization_id = %s",
                                                (asset_id, org_id)).fetchone():
        asset_id = None
    if requester_user is None and requester_email:
        requester_user = _user_by_email(con, org_id, requester_email)
    if requester_user:
        requester_email = requester_email or requester_user["email"]
        requester_name = requester_name or requester_user.get("display_name") or ""
    resp_h, res_h = sla_for(org, priority)
    t0 = now()
    ticket = con.execute(
        """INSERT INTO tickets (organization_id, number, title, priority, source, triage, requester_user_id, requester_email,
                                requester_name, asset_id, alert_id, created_by, due_response_at, due_resolve_at, thread_message_id)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING *""",
        (org_id, next_number(con, t0), clean_title(title), priority, source, triage,
         requester_user["id"] if requester_user else None, (requester_email or "").strip().lower()[:200],
         (requester_name or "")[:120], asset_id, alert_id, created_by[:200],
         t0 + timedelta(hours=resp_h), t0 + timedelta(hours=res_h), message_id[:300])).fetchone()
    author_user = author_user or requester_user
    comment = con.execute(
        """INSERT INTO ticket_comments (ticket_id, author_user_id, author_name, author_email, author_staff, body, visibility,
                                        kind, source, message_id)
           VALUES (%s, %s, %s, %s, %s, %s, 'public', %s, %s, %s) RETURNING id""",
        (ticket["id"], author_user["id"] if author_user else None,
         (author_user.get("display_name") if author_user else requester_name) or requester_email or "System",
         (author_user["email"] if author_user else requester_email) or "", author_staff, body or title,
         "system" if source == "alert" else "comment", "email" if source == "email" else "system" if source == "alert" else "web",
         message_id[:300])).fetchone()
    if files:
        _attach(con, ticket["id"], comment["id"], files)
    if notify_staff and source != "technician":
        who = requester_name or requester_email or (author_user or {}).get("email") or SOURCES[source]
        notify(con, ticket, "ticket_new", f"{ticket['number']} von {who}: {ticket['title']}"
               + (" (Ticket-Eingang – Kunde zuordnen)" if triage else ""))
    return ticket


def create_from_alert(con: Connection, alert: dict, actor: str, auto: bool = False) -> dict:
    if alert.get("ticket_id"):
        t = con.execute("SELECT * FROM tickets WHERE id = %s", (alert["ticket_id"],)).fetchone()
        if t:
            return t
    prio = "kritisch" if alert["severity"] == "critical" else "normal"
    body = (f"{'Automatisch erstellt' if auto else 'Erstellt'} aus Alarm „{alert['title']}“ "
            f"(seit {alert['opened_at'].astimezone().strftime('%d.%m.%Y %H:%M')}).\n\n{alert['last_message']}")
    t = create(con, org_id=alert["organization_id"], title=f"Alarm: {alert['title']}", body=body, source="alert",
               priority=prio, created_by=actor, asset_id=alert["asset_id"], alert_id=alert["id"],
               notify_staff=False)
    con.execute("UPDATE alerts SET ticket_id = %s WHERE id = %s", (t["id"], alert["id"]))
    return t


# --------------------------------------------------------------------------- Kommentare & Änderungen

def system_note(con: Connection, ticket_id: int, text: str, visibility: str = "internal") -> None:
    con.execute("""INSERT INTO ticket_comments (ticket_id, author_name, body, visibility, kind, source)
                   VALUES (%s, 'Neacon', %s, %s, 'system', 'system')""", (ticket_id, text[:1000], visibility))


def add_comment(con: Connection, ticket: dict, *, body: str, visibility: str = "public", author_user: dict | None = None,
                author_name: str = "", author_email: str = "", staff: bool = False, source: str = "web",
                message_id: str = "", files: list | None = None, new_status: str | None = None) -> dict:
    body = clean_body(body)
    if not body and not files:
        raise TicketError("Bitte einen Text eingeben.")
    if visibility not in ("public", "internal") or (visibility == "internal" and not staff):
        raise TicketError("Interne Notizen sind nur für Techniker.")
    c = con.execute(
        """INSERT INTO ticket_comments (ticket_id, author_user_id, author_name, author_email, author_staff, body, visibility,
                                        source, message_id)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING *""",
        (ticket["id"], author_user["id"] if author_user else None,
         ((author_user or {}).get("display_name") or author_name or (author_user or {}).get("email") or author_email or "")[:120],
         ((author_user or {}).get("email") or author_email or "")[:200], staff, body or "(Anhang)", visibility, source,
         message_id[:300])).fetchone()
    if files:
        _attach(con, ticket["id"], c["id"], files)
    sets = ["updated_at = now()"]
    if staff and visibility == "public" and not ticket["first_response_at"]:
        sets.append("first_response_at = now()")
    con.execute(f"UPDATE tickets SET {', '.join(sets)} WHERE id = %s", (ticket["id"],))
    if not staff:
        if ticket["status"] in ("geloest", "wartet_auf_kunde"):
            _set_status(con, ticket, "offen", "Kunde hat geantwortet")
        notify(con, ticket, "ticket_reply", f"{ticket['number']}: neue Antwort von "
               f"{c['author_name'] or c['author_email']} – {ticket['title']}")
    elif visibility == "public":
        from . import mailbox
        mailbox.queue_reply(con, ticket, c)
    if new_status and staff:
        set_fields(con, con.execute("SELECT * FROM tickets WHERE id = %s", (ticket["id"],)).fetchone(),
                   actor=c["author_name"], status=new_status, notify_requester=False)
    return c


def _set_status(con: Connection, ticket: dict, status: str, reason: str) -> None:
    if status == ticket["status"]:
        return
    extra = ""
    if status == "geloest":
        extra = ", resolved_at = now()"
    elif status == "geschlossen":
        extra = ", closed_at = now(), resolved_at = COALESCE(resolved_at, now())"
    elif status in OPEN:
        extra = ", resolved_at = NULL, closed_at = NULL"
    con.execute(f"UPDATE tickets SET status = %s, updated_at = now(){extra} WHERE id = %s", (status, ticket["id"]))
    system_note(con, ticket["id"], f"Status: {STATUSES[ticket['status']]} → {STATUSES[status]} ({reason})", "public")
    ticket["status"] = status


def set_fields(con: Connection, ticket: dict, *, actor: str, status: str | None = None, priority: str | None = None,
               assignee_id: int | None | str = "keep", asset_id: int | None | str = "keep", title: str | None = None,
               notify_requester: bool = True) -> list[str]:
    changes = []
    if title is not None and clean_title(title) != ticket["title"]:
        con.execute("UPDATE tickets SET title = %s WHERE id = %s", (clean_title(title), ticket["id"]))
        changes.append("Titel geändert")
    if priority and priority in PRIORITIES and priority != ticket["priority"]:
        org = con.execute("SELECT * FROM organizations WHERE id = %s", (ticket["organization_id"],)).fetchone()
        resp_h, res_h = sla_for(org, priority)
        con.execute("""UPDATE tickets SET priority = %s, due_response_at = created_at + make_interval(hours => %s),
                       due_resolve_at = created_at + make_interval(hours => %s), sla_notified = false WHERE id = %s""",
                    (priority, resp_h, res_h, ticket["id"]))
        changes.append(f"Priorität: {PRIORITIES[ticket['priority']]} → {PRIORITIES[priority]}")
    if assignee_id != "keep" and assignee_id != ticket["assignee_user_id"]:
        if assignee_id is not None and not is_staff(con, assignee_id, ticket["organization_id"]):
            raise TicketError("Zuweisen nur an Techniker oder Org-Admins dieser Organisation.")
        name = con.execute("SELECT display_name, email FROM users WHERE id = %s", (assignee_id,)).fetchone() if assignee_id else None
        con.execute("UPDATE tickets SET assignee_user_id = %s WHERE id = %s", (assignee_id, ticket["id"]))
        who = (name['display_name'] or name['email']) if name else ""
        changes.append(f"Übernommen von {who}" if who and who == actor else f"Zugewiesen an {who or 'niemanden'}")
    if asset_id != "keep" and asset_id != ticket["asset_id"]:
        if asset_id is not None and not con.execute("SELECT 1 FROM assets WHERE id = %s AND organization_id = %s",
                                                    (asset_id, ticket["organization_id"])).fetchone():
            raise TicketError("Gerät nicht gefunden.")
        con.execute("UPDATE tickets SET asset_id = %s WHERE id = %s", (asset_id, ticket["id"]))
        changes.append("Betroffenes Gerät geändert")
    for ch in changes:
        system_note(con, ticket["id"], ch if ch.endswith(actor) else f"{ch} – {actor}")
    if status and status in STATUSES and status != ticket["status"]:
        old = ticket["status"]
        _set_status(con, ticket, status, actor)
        changes.append(f"Status: {STATUSES[old]} → {STATUSES[status]}")
        if status == "geloest" and notify_requester:
            from . import mailbox
            mailbox.queue_status(con, ticket, "geloest")
    if changes:
        con.execute("UPDATE tickets SET updated_at = now() WHERE id = %s", (ticket["id"],))
    return changes


def move_org(con: Connection, ticket: dict, new_org_id: int, actor: str, remember_sender: bool) -> None:
    org = con.execute("SELECT * FROM organizations WHERE id = %s", (new_org_id,)).fetchone()
    if not org:
        raise TicketError("Organisation nicht gefunden.")
    resp_h, res_h = sla_for(org, ticket["priority"])
    req_user = _user_by_email(con, new_org_id, ticket["requester_email"]) if ticket["requester_email"] else None
    con.execute("""UPDATE tickets SET organization_id = %s, triage = false, asset_id = NULL, assignee_user_id = NULL,
                   requester_user_id = %s, due_response_at = created_at + make_interval(hours => %s),
                   due_resolve_at = created_at + make_interval(hours => %s), updated_at = now() WHERE id = %s""",
                (new_org_id, req_user["id"] if req_user else None, resp_h, res_h, ticket["id"]))
    con.execute("UPDATE events SET organization_id = %s WHERE ticket_id = %s", (new_org_id, ticket["id"]))
    note = f"Organisation zugeordnet: {org['name']} – {actor}"
    if remember_sender and ticket["requester_email"]:
        con.execute("""INSERT INTO mail_contacts (email, organization_id, name, created_by) VALUES (%s, %s, %s, %s)
                       ON CONFLICT (email) DO UPDATE SET organization_id = EXCLUDED.organization_id""",
                    (ticket["requester_email"], new_org_id, ticket["requester_name"], actor))
        note += f" · Absender {ticket['requester_email']} gemerkt"
    system_note(con, ticket["id"], note)


# --------------------------------------------------------------------------- Lesen

def visible_filter(staff: bool, user: dict) -> tuple[str, tuple]:
    if staff:
        return "TRUE", ()
    return "(t.requester_user_id = %s OR (t.requester_email <> '' AND t.requester_email = lower(%s)))", (user["id"], user["email"])


def list_tickets(org_id: int, *, staff: bool, user: dict, view: str = "open", q: str = "") -> list[dict]:
    vis, params = visible_filter(staff, user)
    where = [f"t.organization_id = %s", vis]
    args: list = [org_id, *params]
    if view == "open":
        where.append("t.status IN ('neu', 'offen', 'in_bearbeitung', 'wartet_auf_kunde')")
    elif view == "mine":
        where.append("t.assignee_user_id = %s AND t.status IN ('neu', 'offen', 'in_bearbeitung', 'wartet_auf_kunde')")
        args.append(user["id"])
    elif view == "triage":
        where.append("t.triage")
    elif view == "done":
        where.append("t.status IN ('geloest', 'geschlossen')")
    if q:
        where.append("(t.number ILIKE %s OR t.title ILIKE %s OR t.requester_email ILIKE %s OR t.requester_name ILIKE %s)")
        args += [f"%{q}%"] * 4
    return db.all_(
        f"""SELECT t.*, u.display_name AS assignee_name, u.email AS assignee_email, a.label AS asset_label, a.ip AS asset_ip,
                   (SELECT count(*) FROM ticket_comments c WHERE c.ticket_id = t.id AND c.kind = 'comment'
                      {'' if staff else "AND c.visibility = 'public'"}) AS comment_count
            FROM tickets t LEFT JOIN users u ON u.id = t.assignee_user_id LEFT JOIN assets a ON a.id = t.asset_id
            WHERE {' AND '.join(where)}
            ORDER BY (t.status IN ('geloest', 'geschlossen')),
                     array_position(ARRAY['kritisch', 'hoch', 'normal', 'niedrig'], t.priority), t.updated_at DESC
            LIMIT 500""", tuple(args))


def get(org_id: int, ticket_id: int, *, staff: bool, user: dict) -> dict | None:
    vis, params = visible_filter(staff, user)
    return db.one(f"""SELECT t.*, u.display_name AS assignee_name, u.email AS assignee_email, o.name AS org_name
                      FROM tickets t LEFT JOIN users u ON u.id = t.assignee_user_id JOIN organizations o ON o.id = t.organization_id
                      WHERE t.id = %s AND t.organization_id = %s AND {vis}""", (ticket_id, org_id, *params))


def comments(ticket_id: int, staff: bool) -> list[dict]:
    return db.all_(f"""SELECT * FROM ticket_comments WHERE ticket_id = %s {'' if staff else "AND visibility = 'public'"}
                       ORDER BY id""", (ticket_id,))


def attachments(ticket_id: int, staff: bool) -> list[dict]:
    return db.all_(f"""SELECT a.id, a.comment_id, a.filename, a.content_type, a.size, a.created_at FROM ticket_attachments a
                       LEFT JOIN ticket_comments c ON c.id = a.comment_id
                       WHERE a.ticket_id = %s {'' if staff else "AND (c.visibility = 'public' OR a.comment_id IS NULL)"}
                       ORDER BY a.id""", (ticket_id,))


def attachment(ticket_id: int, att_id: int, staff: bool) -> dict | None:
    return db.one(f"""SELECT a.* FROM ticket_attachments a LEFT JOIN ticket_comments c ON c.id = a.comment_id
                      WHERE a.id = %s AND a.ticket_id = %s {'' if staff else "AND (c.visibility = 'public' OR a.comment_id IS NULL)"}""",
                  (att_id, ticket_id))


def staff_users(org_id: int) -> list[dict]:
    return db.all_("""SELECT u.id, u.email, u.display_name FROM users u JOIN memberships m ON m.user_id = u.id
                      WHERE m.organization_id = %s AND m.role IN ('org_admin', 'technician') AND u.status = 'active'
                      ORDER BY lower(COALESCE(NULLIF(u.display_name, ''), u.email))""", (org_id,))


def counts(org_id: int) -> dict:
    row = db.one("""SELECT count(*) FILTER (WHERE status IN ('neu', 'offen', 'in_bearbeitung', 'wartet_auf_kunde')) AS open,
                           count(*) FILTER (WHERE status = 'neu') AS new,
                           count(*) FILTER (WHERE triage AND status <> 'geschlossen') AS triage,
                           count(*) FILTER (WHERE status IN ('neu', 'offen', 'in_bearbeitung') AND
                                            ((first_response_at IS NULL AND due_response_at < now()) OR due_resolve_at < now())) AS overdue
                    FROM tickets WHERE organization_id = %s""", (org_id,))
    return dict(row or {})


# --------------------------------------------------------------------------- Worker

def housekeeping() -> dict:
    """SLA-Überschreitung melden (einmal je Ticket), gelöste Tickets nach 7 Tagen schließen."""
    out = {"sla": 0, "closed": 0}
    with db.tx() as con:
        for t in con.execute("""SELECT * FROM tickets WHERE status IN ('neu', 'offen') AND first_response_at IS NULL
                                AND due_response_at < now() AND NOT sla_notified FOR UPDATE SKIP LOCKED""").fetchall():
            con.execute("UPDATE tickets SET sla_notified = true WHERE id = %s", (t["id"],))
            notify(con, t, "ticket_sla", f"{t['number']}: Reaktionszeit überschritten ({PRIORITIES[t['priority']]}) – {t['title']}")
            out["sla"] += 1
        for t in con.execute("""SELECT * FROM tickets WHERE status = 'geloest' AND resolved_at < now() - make_interval(days => %s)
                                FOR UPDATE SKIP LOCKED""", (AUTO_CLOSE_DAYS,)).fetchall():
            _set_status(con, t, "geschlossen", f"automatisch nach {AUTO_CLOSE_DAYS} Tagen ohne Rückmeldung")
            out["closed"] += 1
    return out
