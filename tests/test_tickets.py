"""Neacon 0.9.2: Tickets, Support-Postfach (Eingang/Ausgang), Portal-Sichtbarkeit, Ticket aus Alarm."""
import json
import unittest
from email.message import EmailMessage
from email.utils import make_msgid

try:
    from test_server import TEST_DB, Client, enable_mfa, make_user, reset_db
except ImportError:
    from tests.test_server import TEST_DB, Client, enable_mfa, make_user, reset_db

from app.server import mailbox as MB


def mail(frm, subject, body, *, to="support@nolden.tech", headers=None, reply_to_id=None, attach=None, html=False):
    m = EmailMessage()
    m["From"] = frm
    m["To"] = to
    m["Subject"] = subject
    m["Message-ID"] = make_msgid(domain="kunde.example")
    if reply_to_id:
        m["In-Reply-To"] = reply_to_id
    for k, v in (headers or {}).items():
        m[k] = v
    if html:
        m.set_content(body, subtype="html")
    else:
        m.set_content(body)
    if attach:
        m.add_attachment(attach[1], maintype="application", subtype="octet-stream", filename=attach[0])
    return m.as_bytes()


class MailParsingTests(unittest.TestCase):
    def test_strip_quote(self):
        txt = "Danke, klappt wieder!\n\nAm 10.10.2026 um 14:00 schrieb Support <support@nolden.tech>:\n> alte Nachricht\n> mehr"
        self.assertEqual(MB.strip_quote(txt), "Danke, klappt wieder!")
        self.assertEqual(MB.strip_quote("Hallo\n\n-----Original Message-----\nFrom: x"), "Hallo")
        self.assertEqual(MB.strip_quote("> nur Zitat"), "> nur Zitat", "nichts übrig → Original behalten")

    def test_html_to_text(self):
        self.assertEqual(MB.html_to_text("<p>Hallo&nbsp;Welt</p><script>x</script><br>Zeile 2"), "Hallo Welt\n\nZeile 2")

    def test_classify(self):
        import email
        from email import policy

        def c(raw):
            return MB.classify(email.message_from_bytes(raw, policy=policy.default), "support@nolden.tech")
        self.assertEqual(c(mail("a@kunde.de", "Hilfe", "x")), "")
        self.assertEqual(c(mail("a@kunde.de", "Abwesend", "x", headers={"Auto-Submitted": "auto-replied"})), "auto")
        self.assertEqual(c(mail("MAILER-DAEMON@mx.de", "Undelivered", "x")), "bounce")
        self.assertEqual(c(mail("a@kunde.de", "Win", "x", headers={"X-Spam-Flag": "YES"})), "spam")
        self.assertEqual(c(mail("news@shop.de", "Angebot", "x", headers={"List-Unsubscribe": "<mailto:u@shop.de>"})), "list")
        self.assertEqual(c(mail("support@nolden.tech", "loop", "x")), "own")
        self.assertEqual(c(mail("a@kunde.de", "x", "x", headers={"Precedence": "bulk"})), "auto")


if TEST_DB:
    from datetime import timedelta

    from app.server import alerts, db, repo, tickets as T
    from app.server.security import encrypt


def configure_mail(inbox_org):
    repo.set_settings({"support_mail": json.dumps({**MB.DEFAULT, "enabled": True, "address": "support@nolden.tech",
                                                   "from_name": "Nolden.Tech Support", "username": "support@nolden.tech",
                                                   "password_enc": encrypt("x"), "imap_host": "imap.test", "smtp_host": "smtp.test"}),
                       "ticket_inbox_org": str(inbox_org)})


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class TicketCoreTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        self.home = repo.create_organization("Nolden.Tech")
        self.org = repo.create_organization("Kunde A")
        with db.tx() as con:
            con.execute("UPDATE organizations SET mail_domains = 'kunde-a.de' WHERE id = %s", (self.org,))
            self.ch = con.execute("""INSERT INTO notification_channels (organization_id, kind, name, config)
                                     VALUES (%s, 'ntfy', 'Push', '{}') RETURNING id""", (self.org,)).fetchone()["id"]
        configure_mail(self.home)
        self.tech = make_user("tech@nolden.tech", org=self.org, role="technician")
        self.user = make_user("anna@kunde-a.de", org=self.org, role="member")
        self.other = make_user("bob@kunde-a.de", org=self.org, role="member")

    def _process(self, raw):
        with db.tx() as con:
            return MB.process_message(con, raw, MB.config())

    def _outbox(self):
        return db.all_("SELECT * FROM ticket_mail_outbox ORDER BY id")

    def test_numbering_and_portal_visibility(self):
        u = db.one("SELECT * FROM users WHERE id = %s", (self.user,))
        with db.tx() as con:
            t1 = T.create(con, org_id=self.org, title="Drucker druckt nicht", body="Seit heute", source="portal", requester_user=u)
            t2 = T.create(con, org_id=self.org, title="2", body="x", source="portal", requester_user=u)
            T.add_comment(con, t1, body="Toner geprüft", visibility="internal", author_user=db.one("SELECT * FROM users WHERE id=%s", (self.tech,)), staff=True)
        self.assertRegex(t1["number"], r"^NT-\d{4}-00001$")
        self.assertTrue(t2["number"].endswith("00002"))
        bob = db.one("SELECT * FROM users WHERE id = %s", (self.other,))
        self.assertIsNone(T.get(self.org, t1["id"], staff=False, user=bob), "fremde Anwender sehen das Ticket nicht")
        self.assertIsNotNone(T.get(self.org, t1["id"], staff=False, user=u))
        self.assertEqual([c["body"] for c in T.comments(t1["id"], staff=False)], ["Seit heute"], "interne Notiz bleibt verborgen")
        self.assertEqual(len(T.comments(t1["id"], staff=True)), 2)
        self.assertEqual(len(T.list_tickets(self.org, staff=False, user=bob)), 0)
        ev = db.all_("SELECT event_type FROM events WHERE ticket_id = %s", (t1["id"],))
        self.assertEqual([e["event_type"] for e in ev], ["ticket_new"])
        self.assertTrue(db.one("SELECT 1 FROM outbox WHERE channel_id = %s", (self.ch,)), "ntfy bekommt neues Ticket")

    def test_staff_reply_mail_and_customer_reopen(self):
        raw = mail("Anna <anna@kunde-a.de>", "Mein PC startet nicht", "Er piept dreimal.")
        outcome, tid = self._process(raw)
        self.assertEqual(outcome, "new")
        t = db.one("SELECT * FROM tickets WHERE id = %s", (tid,))
        self.assertEqual((t["organization_id"], t["triage"], t["requester_user_id"]), (self.org, False, self.user))
        conf = self._outbox()
        self.assertEqual(len(conf), 1)
        self.assertTrue(conf[0]["auto"])
        self.assertIn(t["number"], conf[0]["subject"])
        tech = db.one("SELECT * FROM users WHERE id = %s", (self.tech,))
        with db.tx() as con:
            T.add_comment(con, t, body="Bitte RAM neu stecken.", visibility="public", author_user=tech, staff=True,
                          new_status="wartet_auf_kunde")
        t = db.one("SELECT * FROM tickets WHERE id = %s", (tid,))
        self.assertEqual(t["status"], "wartet_auf_kunde")
        self.assertIsNotNone(t["first_response_at"])
        out = self._outbox()[-1]
        self.assertEqual(out["to_addr"], "anna@kunde-a.de")
        self.assertIn("Bitte RAM neu stecken.", out["body"])
        self.assertEqual(out["in_reply_to"], t["thread_message_id"])
        # Antwort der Kundin per Mail (mit Zitat, ohne Nummer im Betreff – über In-Reply-To)
        reply = mail("anna@kunde-a.de", "AW: Mein PC", "Hat geklappt!\n\nAm Samstag schrieb Support:\n> Bitte RAM", reply_to_id=out["message_id"])
        outcome, tid2 = self._process(reply)
        self.assertEqual((outcome, tid2), ("reply", tid))
        self.assertEqual(T.comments(tid, staff=False)[-1]["body"] if T.comments(tid, staff=False)[-1]["kind"] == "comment"
                         else [c for c in T.comments(tid, staff=False) if c["kind"] == "comment"][-1]["body"], "Hat geklappt!")
        self.assertEqual(db.one("SELECT status FROM tickets WHERE id = %s", (tid,))["status"], "offen")
        self.assertEqual(self._process(reply)[0], "duplicate")

    def test_private_address_goes_to_inbox_and_remember(self):
        outcome, tid = self._process(mail("Anna privat <anna.mueller@gmx.de>", "Internet geht nicht", "Hilfe!"))
        t = db.one("SELECT * FROM tickets WHERE id = %s", (tid,))
        self.assertEqual((t["organization_id"], t["triage"]), (self.home, True))
        with db.tx() as con:
            T.move_org(con, t, self.org, "Dennis", remember_sender=True)
        t = db.one("SELECT * FROM tickets WHERE id = %s", (tid,))
        self.assertEqual((t["organization_id"], t["triage"]), (self.org, False))
        self.assertEqual(db.one("SELECT organization_id FROM events WHERE ticket_id = %s", (tid,))["organization_id"], self.org)
        _, tid2 = self._process(mail("anna.mueller@gmx.de", "Nochmal was", "Drucker"))
        self.assertEqual(db.one("SELECT organization_id, triage FROM tickets WHERE id = %s", (tid2,)),
                         {"organization_id": self.org, "triage": False})

    def test_guards_and_rate_limit(self):
        self.assertEqual(self._process(mail("x@kunde-a.de", "Abwesend", "x", headers={"Auto-Submitted": "auto-replied"}))[0], "auto")
        for i in range(10):
            self.assertEqual(self._process(mail("spammy@fremd.de", f"Ticket {i}", "x"))[0], "new")
        self.assertEqual(self._process(mail("spammy@fremd.de", "Nr 11", "x"))[0], "rate_limited")
        self.assertEqual(len([o for o in self._outbox() if o["to_addr"] == "spammy@fremd.de"]), MB.MAX_AUTO_PER_DAY)

    def test_closed_ticket_reply_creates_new_and_staff_mail_reply(self):
        _, tid = self._process(mail("anna@kunde-a.de", "Alt", "x"))
        t = db.one("SELECT * FROM tickets WHERE id = %s", (tid,))
        with db.tx() as con:
            T.set_fields(con, t, actor="Dennis", status="geschlossen")
        outcome, new = self._process(mail("anna@kunde-a.de", f"Re: [{t['number']}] Alt", "Wieder kaputt"))
        self.assertEqual(outcome, "reopen_new")
        self.assertIn(t["number"], T.comments(new, staff=True)[0]["body"])
        # Techniker antwortet vom Handy per Mail → öffentliche Antwort, geht an die Kundin
        n = len(self._outbox())
        t2 = db.one("SELECT * FROM tickets WHERE id = %s", (new,))
        self._process(mail("tech@nolden.tech", f"Re: [{t2['number']}] Alt", "Bin unterwegs"))
        c = [c for c in T.comments(new, staff=True) if c["kind"] == "comment"][-1]
        self.assertTrue(c["author_staff"])
        self.assertEqual(self._outbox()[-1]["to_addr"], "anna@kunde-a.de")
        self.assertGreater(len(self._outbox()), n)

    def test_html_and_attachment(self):
        _, tid = self._process(mail("anna@kunde-a.de", "Bild", "<p>Siehe <b>Anhang</b></p>", html=True, attach=("fehler.png", b"\x89PNG..")))
        self.assertIn("Anhang", T.comments(tid, staff=False)[0]["body"])
        att = T.attachments(tid, staff=False)
        self.assertEqual((att[0]["filename"], att[0]["size"]), ("fehler.png", 6))

    def test_freemail_domain_rejected(self):
        with self.assertRaises(T.TicketError):
            T.parse_domains("kunde-a.de, gmx.de")
        self.assertEqual(T.parse_domains("Kunde-A.de; @firma.example"), ["kunde-a.de", "firma.example"])

    def test_alert_ticket_auto_and_manual(self):
        a = repo.create_asset(self.org, ip="10.9.9.9", label="Server", role="", notes="", ports="", interval=60)
        from app.models import HostResult
        from app.server import monitoring

        def res(status):
            with db.tx() as con:
                row = con.execute("SELECT * FROM assets WHERE id = %s FOR UPDATE", (a,)).fetchone()
                monitoring.apply_asset_result(con, row, HostResult(ip="10.9.9.9", hostname=None, open_ports=(), checked_ports=(),
                                                                   status=status, latency_ms=None), "")
        res("online")
        for _ in range(3):
            res("offline")
        self.assertIsNone(db.one("SELECT 1 FROM tickets WHERE source = 'alert'"), "Automatik ist aus")
        [al] = alerts.open_alerts(self.org)
        with db.tx() as con:
            t = T.create_from_alert(con, al, "Dennis")
            self.assertEqual(T.create_from_alert(con, {**al, "ticket_id": t["id"]}, "Dennis")["id"], t["id"])
        self.assertEqual((t["priority"], t["asset_id"]), ("kritisch", a))
        res("online"); res("online")
        self.assertIn("behoben", T.comments(t["id"], staff=True)[-1]["body"])
        self.assertEqual(db.one("SELECT status FROM tickets WHERE id = %s", (t["id"],))["status"], "neu", "Ticket bleibt offen")
        with db.tx() as con:
            con.execute("UPDATE organizations SET auto_ticket_critical = true WHERE id = %s", (self.org,))
        for _ in range(3):
            res("offline")
        self.assertEqual(db.one("SELECT count(*) AS n FROM tickets WHERE source = 'alert'")["n"], 2)

    def test_housekeeping_sla_and_autoclose(self):
        u = db.one("SELECT * FROM users WHERE id = %s", (self.user,))
        with db.tx() as con:
            t = T.create(con, org_id=self.org, title="x", body="y", source="portal", requester_user=u, priority="kritisch")
            con.execute("UPDATE tickets SET due_response_at = now() - interval '1 minute' WHERE id = %s", (t["id"],))
            t2 = T.create(con, org_id=self.org, title="alt", body="y", source="portal", requester_user=u)
            con.execute("UPDATE tickets SET status = 'geloest', resolved_at = now() - interval '8 days' WHERE id = %s", (t2["id"],))
        r = T.housekeeping()
        self.assertEqual(r, {"sla": 1, "closed": 1})
        self.assertEqual(T.housekeeping(), {"sla": 0, "closed": 0})
        self.assertEqual(db.one("SELECT status FROM tickets WHERE id = %s", (t2["id"],))["status"], "geschlossen")

    def test_smtp_outbox_with_retry(self):
        self._process(mail("anna@kunde-a.de", "Hallo", "x"))
        sent = []

        class FakeSMTP:
            def send_message(self, m):
                sent.append(m)

            def quit(self):
                pass
        self.assertEqual(MB.process_outbox(lambda cfg: FakeSMTP()), 1)
        self.assertEqual(sent[0]["Auto-Submitted"], "auto-replied")
        self.assertIn("[NT-", sent[0]["Subject"])
        self._process(mail("anna@kunde-a.de", "Zweite", "x"))

        def broken(cfg):
            raise MB.MailError("SMTP-Server nicht erreichbar")
        self.assertEqual(MB.process_outbox(broken), 0)
        row = db.one("SELECT * FROM ticket_mail_outbox ORDER BY id DESC LIMIT 1")
        self.assertEqual((row["state"], row["attempts"]), ("pending", 1))


class FakeIMAP:
    def __init__(self, messages, validity=b"42", dates=None):
        import time as _t
        self.messages = messages                      # {uid: raw}
        self.dates = dates if dates is not None else {u: _t.time() - 86400 * 3 for u in messages}   # {uid: epoch}
        self.untagged_responses = {"UIDVALIDITY": [validity]}

    def add(self, uid, raw, when=None):
        import time as _t
        self.messages[uid] = raw
        self.dates[uid] = when if when is not None else _t.time()

    def select(self, folder, readonly=False):
        return "OK", [str(len(self.messages)).encode()]

    def uid(self, cmd, *args):
        import imaplib
        if cmd == "SEARCH":
            crit = args[-1]
            if crit == "ALL":
                return "OK", [" ".join(str(u) for u in sorted(self.messages)).encode()]
            low = int(crit.split()[1].split(":")[0])
            uids = [u for u in sorted(self.messages) if u >= low] or ([max(self.messages)] if self.messages else [])
            return "OK", [" ".join(str(u) for u in uids).encode()]
        if args[1] == "(INTERNALDATE)":
            out = []
            for u in (int(x) for x in args[0].split(",")):
                if u in self.messages:
                    out.append(f"{u} (UID {u} INTERNALDATE {imaplib.Time2Internaldate(self.dates[u])})".encode())
            return "OK", out
        uid = int(args[0])
        if "RFC822.SIZE" in args[1]:
            return "OK", [f"{uid} (UID {uid} RFC822.SIZE {len(self.messages[uid])})".encode()]
        return "OK", [(f"{uid} (UID {uid} BODY[] {{{len(self.messages[uid])}}}".encode(), self.messages[uid]), b")"]

    def logout(self):
        pass


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class FetchInboxTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        self.home = repo.create_organization("Nolden.Tech")
        configure_mail(self.home)

    def activate(self, minutes_ago=5):
        from datetime import datetime, timezone
        cfg = MB.config()
        cfg["activated_at"] = (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).isoformat()
        repo.set_settings({"support_mail": json.dumps(cfg)})

    def test_baseline_then_new_only(self):
        import time
        self.activate(5)
        box = FakeIMAP({1: mail("alt@x.de", "Alte Mail", "x"), 2: mail("alt2@x.de", "Alte Mail 2", "x")})
        # Testmail kam NACH dem Aktivieren, aber VOR dem ersten Abruf an → muss ein Ticket werden
        box.add(3, mail("frueh@x.de", "Testmail direkt nach dem Aktivieren", "Hallo"), time.time() - 60)
        r = MB.fetch_inbox(lambda cfg: box)
        self.assertEqual((r["new"], r.get("baseline")), (1, True))
        self.assertEqual(db.one("SELECT count(*) AS n FROM tickets")["n"], 1, "ältere Mails werden nicht importiert")
        box.add(4, mail("neu@x.de", "Neue Störung", "Bitte helfen"))
        self.assertEqual(MB.fetch_inbox(lambda cfg: box)["new"], 1)
        self.assertEqual(MB.fetch_inbox(lambda cfg: box)["new"], 0, "nicht doppelt")
        t = db.one("SELECT * FROM tickets ORDER BY id DESC LIMIT 1")
        self.assertEqual((t["title"], t["triage"]), ("Neue Störung", True))

    def test_catch_up_last_24h_without_duplicates(self):
        import time
        self.activate(1)
        box = FakeIMAP({1: mail("uralt@x.de", "Uralt", "x")}, dates={1: time.time() - 86400 * 5})
        box.add(2, mail("vorhin@x.de", "Vor dem Aktivieren geschickt", "x"), time.time() - 3600)
        self.assertEqual(MB.fetch_inbox(lambda cfg: box)["new"], 0)
        box.add(3, mail("neu@x.de", "Neu", "x"))
        self.assertEqual(MB.fetch_inbox(lambda cfg: box)["new"], 1)
        self.assertEqual(MB.catch_up(24, lambda cfg: box), 2, "Mails 2 und 3 werden noch einmal angesehen")
        r = MB.fetch_inbox(lambda cfg: box)
        self.assertEqual((r["new"], r["skipped"]), (1, 1), "Mail 2 neu, Mail 3 als doppelt erkannt")
        self.assertEqual(sorted(x["title"] for x in db.all_("SELECT title FROM tickets")), ["Neu", "Vor dem Aktivieren geschickt"])

    def test_waiting_without_inbox_org(self):
        self.activate(5)
        repo.set_settings({"ticket_inbox_org": ""})
        box = FakeIMAP({})
        MB.fetch_inbox(lambda cfg: box)
        box.add(1, mail("unbekannt@x.de", "Hilfe", "x"))
        self.assertTrue(MB.fetch_inbox(lambda cfg: box).get("waiting"))
        repo.set_settings({"ticket_inbox_org": str(self.home)})
        self.assertEqual(MB.fetch_inbox(lambda cfg: box)["new"], 1, "nichts geht verloren")

    def test_save_sets_activation_time(self):
        repo.set_settings({"support_mail": ""})
        cfg = MB.save_config({"enabled": "1", "address": "support@nolden.tech", "password": "x", "imap_host": "imap.test",
                              "smtp_host": "smtp.test"})
        self.assertTrue(cfg["activated_at"])
        again = MB.save_config({"enabled": "1", "address": "support@nolden.tech", "imap_host": "imap.test", "smtp_host": "smtp.test"})
        self.assertEqual(again["activated_at"], cfg["activated_at"], "erneutes Speichern verschiebt den Startpunkt nicht")


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class TicketWebTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        self.home = repo.create_organization("Nolden.Tech")
        self.org = repo.create_organization("Kunde A")
        self.other = repo.create_organization("Kunde B")
        configure_mail(self.home)
        make_user("tech@nolden.tech", org=self.home, role="technician")
        with db.tx() as con:
            uid = con.execute("SELECT id FROM users WHERE email = 'tech@nolden.tech'").fetchone()["id"]
            con.execute("INSERT INTO memberships (user_id, organization_id, role) VALUES (%s, %s, 'org_admin')", (uid, self.org))
        make_user("anna@kunde-a.de", org=self.org, role="member")
        make_user("bob@kunde-a.de", org=self.org, role="member")
        make_user("eve@kunde-b.de", org=self.other, role="member")
        self.tech = Client()
        self.addCleanup(self.tech.close)
        self.tech.login("tech@nolden.tech")
        enable_mfa(self.tech)

    def user(self, email):
        c = Client()
        self.addCleanup(c.close)
        c.login(email)
        return c

    def test_portal_flow_and_visibility(self):
        anna = self.user("anna@kunde-a.de")
        r = anna.post(f"/o/{self.org}/tickets", {"title": "Drucker druckt nicht", "body": "Seit heute früh", "priority": "kritisch",
                                                 "asset": ""}, files={"files": ("fehler.txt", b"Fehler 0x1", "text/plain")})
        self.assertEqual(r.status_code, 303, r.text[:300])
        t = db.one("SELECT * FROM tickets")
        self.assertEqual((t["priority"], t["source"], t["status"]), ("normal", "portal", "neu"), "Kunde kann nicht 'kritisch' wählen")
        page = anna.get(f"/o/{self.org}/tickets/{t['id']}")
        self.assertIn("Drucker druckt nicht", page.text)
        self.assertNotIn("Interne Notiz", page.text)
        # Techniker: interne Notiz + Antwort
        self.assertEqual(self.tech.post(f"/o/{self.org}/tickets/{t['id']}/comment", {"body": "Toner prüfen", "visibility": "internal"}).status_code, 303)
        self.assertEqual(self.tech.post(f"/o/{self.org}/tickets/{t['id']}/comment", {"body": "Bitte neu starten", "visibility": "public",
                                                                                      "status_after": "wartet_auf_kunde"}).status_code, 303)
        page = anna.get(f"/o/{self.org}/tickets/{t['id']}").text
        self.assertIn("Bitte neu starten", page)
        self.assertNotIn("Toner prüfen", page, "interne Notiz bleibt intern")
        self.assertIn("Toner prüfen", self.tech.get(f"/o/{self.org}/tickets/{t['id']}").text)
        # Anhang: Kunde darf laden, als Download
        att = db.one("SELECT id FROM ticket_attachments")
        f = anna.get(f"/o/{self.org}/tickets/{t['id']}/files/{att['id']}")
        self.assertEqual((f.status_code, f.content), (200, b"Fehler 0x1"))
        self.assertIn("attachment", f.headers["content-disposition"])
        # Anderer Anwender derselben Org sieht fremdes Ticket nicht; andere Org schon gar nicht
        self.assertEqual(self.user("bob@kunde-a.de").get(f"/o/{self.org}/tickets/{t['id']}").status_code, 404)
        self.assertIn(self.user("eve@kunde-b.de").get(f"/o/{self.org}/tickets/{t['id']}").status_code, (403, 404))
        # Kunde: gelöst → wieder öffnen
        anna.post(f"/o/{self.org}/tickets/{t['id']}/customer-status", {"status": "geloest"})
        self.assertEqual(db.one("SELECT status FROM tickets")["status"], "geloest")
        anna.post(f"/o/{self.org}/tickets/{t['id']}/customer-status", {"status": "offen"})
        self.assertEqual(db.one("SELECT status FROM tickets")["status"], "offen")
        # Kunde darf nicht bearbeiten
        self.assertIn(anna.post(f"/o/{self.org}/tickets/{t['id']}/update", {"status": "geschlossen"}).status_code, (403, 404))
        self.assertEqual(db.one("SELECT status FROM tickets")["status"], "offen")

    def test_staff_pages_update_and_lists(self):
        r = self.tech.post(f"/o/{self.org}/tickets", {"title": "Server langsam", "body": "Telefonisch gemeldet", "priority": "hoch",
                                                     "requester_email": "chef@kunde-a.de", "asset": ""})
        self.assertEqual(r.status_code, 303, r.text[:300])
        t = db.one("SELECT * FROM tickets")
        self.assertEqual((t["source"], t["requester_email"]), ("technician", "chef@kunde-a.de"))
        r = self.tech.post(f"/o/{self.org}/tickets/{t['id']}/update", {"status": "in_bearbeitung", "priority": "kritisch",
                                                                        "assign_me": "1", "asset": ""})
        self.assertEqual(r.status_code, 303)
        t = db.one("SELECT * FROM tickets")
        self.assertEqual((t["status"], t["priority"]), ("in_bearbeitung", "kritisch"))
        self.assertIsNotNone(t["assignee_user_id"])
        for url in (f"/o/{self.org}/tickets", f"/o/{self.org}/tickets?view=mine", f"/o/{self.org}/tickets?view=all&q=langsam",
                    "/tickets", f"/o/{self.org}/tickets/new", f"/o/{self.org}/tickets/{t['id']}", f"/o/{self.org}/tickets/settings"):
            r = self.tech.get(url)
            self.assertEqual(r.status_code, 200, url)
        self.assertIn("NT-", self.tech.get("/tickets?view=mine").text)
        self.assertIn("Server langsam", self.tech.get(f"/o/{self.org}/tickets?view=all&q=langsam").text)

    def test_triage_move_and_settings(self):
        with db.tx() as con:
            MB.process_message(con, mail("Oma Erna <erna@gmx.de>", "PC geht nicht", "Hilfe"), MB.config())
        t = db.one("SELECT * FROM tickets")
        self.assertEqual((t["organization_id"], t["triage"]), (self.home, True))
        page = self.tech.get(f"/o/{self.home}/tickets/{t['id']}").text
        self.assertIn("Kunde zuordnen", page)
        r = self.tech.post(f"/o/{self.home}/tickets/{t['id']}/move", {"org": str(self.other), "remember": "1"})
        self.assertIn("err=", r.headers["location"], "Kunde B betreut der Techniker nicht")
        r = self.tech.post(f"/o/{self.home}/tickets/{t['id']}/move", {"org": str(self.org), "remember": "1"})
        self.assertEqual(r.headers["location"].split("?")[0], f"/o/{self.org}/tickets/{t['id']}")
        self.assertEqual(db.one("SELECT organization_id FROM tickets")["organization_id"], self.org)
        self.assertTrue(db.one("SELECT 1 FROM mail_contacts WHERE email = 'erna@gmx.de' AND organization_id = %s", (self.org,)))
        self.assertIn("erna@gmx.de", self.tech.get(f"/o/{self.org}/tickets/settings").text)
        # Einstellungen
        r = self.tech.post(f"/o/{self.org}/tickets/settings", {"mail_domains": "kunde-a.de, gmx.de"})
        self.assertIn("err=", r.headers["location"], "Freemail abgelehnt")
        sla = {f"sla_{k}_{x}": v for k, (a, b) in T.DEFAULT_SLA.items() for x, v in (("r", a), ("s", b))}
        r = self.tech.post(f"/o/{self.org}/tickets/settings", {"mail_domains": "kunde-a.de", "auto_ticket_critical": "1", **sla})
        self.assertNotIn("err=", r.headers["location"])
        o = repo.get_organization(self.org)
        self.assertEqual((o["mail_domains"], o["auto_ticket_critical"]), ("kunde-a.de", True))
        # gleiche Domain bei anderer Org nicht erlaubt
        with db.tx() as con:
            uid = con.execute("SELECT id FROM users WHERE email = 'tech@nolden.tech'").fetchone()["id"]
            con.execute("INSERT INTO memberships (user_id, organization_id, role) VALUES (%s, %s, 'org_admin')", (uid, self.other))
        r = self.tech.post(f"/o/{self.other}/tickets/settings", {"mail_domains": "kunde-a.de", **sla})
        self.assertIn("err=", r.headers["location"])
        self.tech.post(f"/o/{self.org}/tickets/settings/contacts/delete", {"email": "erna@gmx.de"})
        self.assertIsNone(db.one("SELECT 1 FROM mail_contacts"))

    def test_alert_ticket_button(self):
        from app.server.events import add_event
        aid = repo.create_asset(self.org, ip="10.0.0.5", label="Server", role="", notes="", ports="", interval=60)
        aid = aid["id"] if isinstance(aid, dict) else aid
        with db.tx() as con:
            add_event(con, org_id=self.org, asset_id=aid, event_type="outage", message="Server nicht erreichbar")
        a = db.one("SELECT * FROM alerts")
        self.assertIn("Ticket", self.tech.get(f"/o/{self.org}/alerts").text)
        r = self.tech.post(f"/o/{self.org}/alerts/{a['id']}/ticket")
        self.assertEqual(r.status_code, 303)
        t = db.one("SELECT * FROM tickets")
        self.assertEqual((t["source"], t["priority"]), ("alert", "kritisch"))
        self.tech.post(f"/o/{self.org}/alerts/{a['id']}/ticket")
        self.assertEqual(db.one("SELECT count(*) AS n FROM tickets")["n"], 1, "kein zweites Ticket")
        self.assertIn(t["number"], self.tech.get(f"/o/{self.org}/alerts").text)
        anna = self.user("anna@kunde-a.de")
        self.assertIn(anna.post(f"/o/{self.org}/alerts/{a['id']}/ticket").status_code, (403, 404))

    def test_admin_support_page(self):
        make_user("admin@nolden.tech", admin=True)
        c = Client()
        self.addCleanup(c.close)
        c.login("admin@nolden.tech")
        enable_mfa(c)
        self.assertEqual(c.get("/admin/support").status_code, 200)
        r = c.post("/admin/support", {"enabled": "1", "address": "support@nolden.tech", "from_name": "Nolden.Tech Support",
                                      "username": "support@nolden.tech", "password": "geheim", "imap_host": "mail.nolden.tech",
                                      "imap_port": "993", "imap_security": "ssl", "smtp_host": "mail.nolden.tech", "smtp_port": "587",
                                      "smtp_security": "starttls", "folder": "INBOX", "inbox_org": str(self.home), "auto_reply": "1"})
        self.assertNotIn("err=", r.headers["location"])
        cfg = MB.config()
        self.assertEqual((cfg["smtp_port"], cfg["imap_security"]), (587, "ssl"))
        self.assertNotIn("geheim", json.dumps(cfg), "Passwort nur verschlüsselt")
        page = c.get("/admin/support").text
        self.assertNotIn("geheim", page)
        self.assertIn("(gespeichert)", page)
        # Techniker kommt nicht auf die Seite
        self.assertEqual(self.tech.get("/admin/support").status_code, 404)

    def test_channel_on_ticket_flag(self):
        from app.server import notifier
        cid = notifier.save_channel(self.org, "ntfy", {"name": "Handy", "server": "https://ntfy.sh", "topic": "neacon-test-abc",
                                                       "on_outage": "1"})
        self.assertFalse(db.one("SELECT on_ticket FROM notification_channels")["on_ticket"])
        notifier.save_channel(self.org, "ntfy", {"name": "Handy", "server": "https://ntfy.sh", "topic": "neacon-test-abc",
                                                 "on_ticket": "1"}, cid)
        self.assertTrue(db.one("SELECT on_ticket FROM notification_channels")["on_ticket"], "nur Tickets reicht als Ereignisart")
        self.assertIn('name="on_ticket"', self.tech.get(f"/o/{self.org}/notifications").text)


if __name__ == "__main__":
    unittest.main()
