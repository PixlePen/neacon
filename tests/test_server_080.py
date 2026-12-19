"""Tests für Neacon Server 0.8.0: Kanäle, Wartungsfenster, API-Tokens, Statusseite.

Benötigt wie tests/test_server.py eine PostgreSQL-Testdatenbank (NEACON_TEST_DATABASE_URL).
"""
import hashlib
import hmac
import json
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

try:
    from test_server import TEST_DB, Client, enable_mfa, make_user, reset_db
except ImportError:  # Aufruf als tests.test_server_080
    from tests.test_server import TEST_DB, Client, enable_mfa, make_user, reset_db

if TEST_DB:
    from app.server import db, events, maintenance, notifier, repo, statuspage, tokens


def _event_row(org_id, etype="outage", name="NAS"):
    return {"id": 7, "event_type": etype, "severity": "critical", "message": "Ausfall bestätigt", "created_at": datetime.now(timezone.utc),
            "monitor_name": None, "asset_label": name, "asset_ip": "10.0.0.5", "asset_id": 1, "monitor_id": None,
            "old_status": "online", "new_status": "offline"}


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class MaintenanceLogicTests(unittest.TestCase):
    def test_weekly_occurrence_keeps_local_time_across_dst(self):
        tz = maintenance.local_tz()
        start = datetime(2026, 10, 18, 2, 0, tzinfo=tz)        # Sonntag 02:00, Sommerzeit
        w = {"starts_at": start.astimezone(timezone.utc), "ends_at": (start + timedelta(hours=1)).astimezone(timezone.utc),
             "repeat_weekly": True}
        after_dst = datetime(2026, 11, 1, 2, 30, tzinfo=tz)    # zwei Wochen später, Winterzeit
        self.assertTrue(maintenance.is_active(w, after_dst.astimezone(timezone.utc)))
        self.assertFalse(maintenance.is_active(w, (after_dst + timedelta(hours=1)).astimezone(timezone.utc)))
        occ = maintenance.occurrence(w, datetime(2026, 11, 2, 12, 0, tzinfo=tz).astimezone(timezone.utc))
        self.assertEqual(occ[0].astimezone(tz).strftime("%a %H:%M"), "Sun 02:00")

    def test_one_off_and_validation(self):
        now = datetime.now(timezone.utc)
        w = {"starts_at": now - timedelta(minutes=5), "ends_at": now + timedelta(minutes=5), "repeat_weekly": False}
        self.assertTrue(maintenance.is_active(w))
        w["ends_at"] = now - timedelta(minutes=1)
        self.assertIsNone(maintenance.occurrence(w))
        with self.assertRaises(maintenance.MaintenanceError):
            maintenance.validate("x", now, now - timedelta(hours=1), False)
        with self.assertRaises(maintenance.MaintenanceError):
            maintenance.validate("x", now, now + timedelta(days=8), True)
        with self.assertRaises(maintenance.MaintenanceError):
            maintenance.validate(" ", now, now + timedelta(hours=1), False)


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class ChannelTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        self.org = repo.create_organization("Kunde")
        repo.update_organization(self.org, notify_emails="it@kunde.de")
        self.asset = repo.create_asset(self.org, ip="10.0.0.5", label="NAS", role="", notes="", ports="", interval=300, actor_label="t")

    def _outbox(self):
        return db.all_("SELECT channel, channel_id, state FROM outbox ORDER BY id")

    def test_validation_and_secret_storage(self):
        with self.assertRaises(notifier.ChannelConfigError):
            notifier.save_channel(self.org, "webhook", {"url": "http://example.com/hook", "on_outage": "1"})
        with self.assertRaises(notifier.ChannelConfigError):
            notifier.save_channel(self.org, "ntfy", {"topic": "a b", "on_outage": "1"})
        with self.assertRaises(notifier.ChannelConfigError):
            notifier.save_channel(self.org, "teams", {"url": "https://x.example/wf"})  # keine Ereignisart
        cid = notifier.save_channel(self.org, "webhook", {"name": "HA", "url": "https://ha.example/api/webhook/geheim123",
                                                          "secret": "s3cr3t", "format": "neacon", "on_outage": "1"})
        raw = db.one("SELECT * FROM notification_channels WHERE id=%s", (cid,))
        self.assertNotIn("geheim123", raw["secret_enc"])
        self.assertNotIn("geheim123", json.dumps(raw["config"]))
        # Bearbeiten ohne neue URL behält die alte
        notifier.save_channel(self.org, "", {"name": "HA2", "on_outage": "1", "on_recovered": "1"}, cid)
        self.assertEqual(notifier.channel_secret(notifier.get_channel(self.org, cid))["url"], "https://ha.example/api/webhook/geheim123")

    def test_outbox_respects_flags_and_maintenance(self):
        c_all = notifier.save_channel(self.org, "ntfy", {"topic": "neacon-test", "on_outage": "1", "on_recovered": "1", "on_warning": "1"})
        notifier.save_channel(self.org, "ntfy", {"topic": "nur-wieder-ok", "on_recovered": "1"})
        with db.tx() as con:
            events.add_event(con, org_id=self.org, event_type="outage", message="x", asset_id=self.asset)
        chans = {r["channel"] for r in self._outbox()}
        self.assertEqual(chans, {"email", f"ch:{c_all}"})
        # Wartung → Ereignis markiert, keine Zustellung
        now = datetime.now(timezone.utc)
        with db.tx() as con:
            con.execute("INSERT INTO maintenance_windows (organization_id, title, starts_at, ends_at, asset_id) VALUES (%s,'W',%s,%s,%s)",
                        (self.org, now - timedelta(minutes=1), now + timedelta(hours=1), self.asset))
        before = len(self._outbox())
        with db.tx() as con:
            eid = events.add_event(con, org_id=self.org, event_type="recovered", message="y", asset_id=self.asset)
        self.assertEqual(len(self._outbox()), before)
        self.assertTrue(db.one("SELECT in_maintenance FROM events WHERE id=%s", (eid,))["in_maintenance"])

    def test_process_outbox_success_and_retry(self):
        cid = notifier.save_channel(self.org, "teams", {"url": "https://wf.example/hook", "on_outage": "1"})
        with db.tx() as con:
            events.add_event(con, org_id=self.org, event_type="outage", message="a", asset_id=self.asset)
            events.add_event(con, org_id=self.org, event_type="outage", message="b", asset_id=self.asset)
        calls = []
        self.assertEqual(notifier.process_outbox(lambda u, p, h, priv: calls.append((u, p))), 2)
        self.assertEqual(len(calls), 1, "zwei Ereignisse werden gebündelt")
        self.assertEqual(calls[0][1]["attachments"][0]["contentType"], "application/vnd.microsoft.card.adaptive")
        with db.tx() as con:
            events.add_event(con, org_id=self.org, event_type="outage", message="c", asset_id=self.asset)

        def boom(*a):
            raise notifier.NotifyError("Ziel antwortet mit HTTP 500")
        self.assertEqual(notifier.process_outbox(boom), 0)
        row = db.one("SELECT * FROM outbox WHERE channel=%s AND state='pending'", (f"ch:{cid}",))
        self.assertEqual(row["attempts"], 1)
        self.assertGreater(row["next_attempt_at"], datetime.now(timezone.utc))
        self.assertIn("HTTP 500", notifier.get_channel(self.org, cid)["last_error"])

    def test_payload_formats(self):
        org = repo.get_organization(self.org)
        cid = notifier.save_channel(self.org, "webhook", {"url": "https://h.example/x", "secret": "k", "on_outage": "1"})
        url, payload, headers = notifier.build_request(notifier.get_channel(self.org, cid), org, [_event_row(self.org)])
        body = json.dumps(payload, ensure_ascii=False).encode()
        expected = hmac.new(b"k", headers["X-Neacon-Timestamp"].encode() + b"." + body, hashlib.sha256).hexdigest()
        self.assertEqual(headers["X-Neacon-Signature"], f"sha256={expected}")
        self.assertEqual(payload["events"][0]["target"]["name"], "NAS")
        nid = notifier.save_channel(self.org, "ntfy", {"server": "https://ntfy.sh", "topic": "abc", "token": "tk", "on_outage": "1"})
        url, payload, headers = notifier.build_request(notifier.get_channel(self.org, nid), org, [_event_row(self.org)])
        self.assertEqual(url, "https://ntfy.sh/")
        self.assertEqual((payload["topic"], payload["priority"]), ("abc", 5))
        self.assertEqual(headers["Authorization"], "Bearer tk")
        sid = notifier.save_channel(self.org, "webhook", {"url": "https://hooks.slack.example/x", "format": "slack", "on_outage": "1"})
        _, payload, _ = notifier.build_request(notifier.get_channel(self.org, sid), org, [_event_row(self.org)])
        self.assertIn("Ausfall: NAS", payload["text"])

    def test_ssrf_guard(self):
        for target, private_ok in (("https://127.0.0.1/x", True), ("https://169.254.169.254/latest", True),
                                   ("https://10.0.0.5/x", False), ("https://192.168.1.2/x", False)):
            with self.subTest(target=target), self.assertRaises(notifier.NotifyError):
                notifier.post_json(target, {}, private_ok=private_ok)
        with self.assertRaises(notifier.ChannelConfigError):
            notifier.validate_url("https://user:pw@example.com/", True)
        with self.assertRaises(notifier.ChannelConfigError):
            notifier.validate_url("ftp://example.com/", True)


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class TokenAndPageTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        self.a = repo.create_organization("Org A")
        self.b = repo.create_organization("Org B")
        self.uid = make_user("chef@a.de", org=self.a, role="org_admin", admin=True)
        repo.set_membership(self.uid, self.b, "readonly")
        self.asset_a = repo.create_asset(self.a, ip="10.1.1.1", label="Router A", role="", notes="", ports="", interval=300, actor_label="t")
        self.asset_b = repo.create_asset(self.b, ip="10.2.2.2", label="Router B", role="", notes="", ports="", interval=300, actor_label="t")
        self.cl = Client()
        self.cl.login("chef@a.de")
        self.secret = enable_mfa(self.cl)

    def tearDown(self):
        self.cl.close()

    def _bearer(self, raw):
        return {"Authorization": f"Bearer {raw}"}

    def test_token_scope_and_org_restriction(self):
        _, read_all = tokens.create(self.uid, "Desktop", None, "read", 30)
        r = self.cl.c.get("/api/v1/overview", headers=self._bearer(read_all))
        self.assertEqual(r.status_code, 200, r.text)
        data = r.json()
        self.assertEqual({o["name"] for o in data["organizations"]}, {"Org A", "Org B"})
        self.assertEqual(data["token"]["scope"], "read")
        # Nur lesen → Prüfen verboten
        r = self.cl.c.post(f"/api/v1/organizations/{self.a}/assets/{self.asset_a}/check", headers=self._bearer(read_all))
        self.assertEqual(r.status_code, 403)
        # Token auf Org A beschränkt, Umfang prüfen
        _, check_a = tokens.create(self.uid, "Skript", self.a, "check", None)
        self.assertEqual(self.cl.c.post(f"/api/v1/organizations/{self.a}/assets/{self.asset_a}/check", headers=self._bearer(check_a)).status_code, 202)
        self.assertEqual(self.cl.c.get(f"/api/v1/organizations/{self.b}/assets", headers=self._bearer(check_a)).status_code, 404)
        self.assertEqual([o["name"] for o in self.cl.c.get("/api/v1/organizations", headers=self._bearer(check_a)).json()], ["Org A"])
        # Schreiben (Host anlegen) geht mit Tokens nie
        r = self.cl.c.post(f"/api/v1/organizations/{self.a}/assets", json={"ip": "10.1.1.9"}, headers=self._bearer(check_a))
        self.assertEqual(r.status_code, 403)
        # Readonly-Mitgliedschaft in B: auch ein check-Token darf dort nicht prüfen
        _, check_all = tokens.create(self.uid, "Alles", None, "check", None)
        self.assertEqual(self.cl.c.post(f"/api/v1/organizations/{self.b}/assets/{self.asset_b}/check", headers=self._bearer(check_all)).status_code, 403)

    def test_token_not_valid_for_web_or_admin_and_revocable(self):
        tid, raw = tokens.create(self.uid, "Desktop", None, "read", 30)
        fresh = Client()
        try:
            self.assertEqual(fresh.c.get("/admin", headers=self._bearer(raw), follow_redirects=False).status_code, 401)
            self.assertEqual(fresh.c.get(f"/o/{self.a}/", headers=self._bearer(raw), follow_redirects=False).status_code, 401)
            me = fresh.c.get("/api/v1/me", headers=self._bearer(raw)).json()
            self.assertFalse(me["platform_admin"], "Tokens tragen keine Plattform-Rechte")
            tokens.revoke(self.uid, tid)
            self.assertEqual(fresh.c.get("/api/v1/me", headers=self._bearer(raw)).status_code, 401)
            self.assertEqual(fresh.c.get("/api/v1/me", headers=self._bearer("nct_falsch")).status_code, 401)
        finally:
            fresh.close()
        stored = db.one("SELECT token_hash, prefix FROM api_tokens WHERE id=%s", (tid,))
        self.assertNotEqual(stored["token_hash"], raw)
        self.assertEqual(len(stored["prefix"]), 10)

    def test_token_ui_requires_password_and_shows_once(self):
        r = self.cl.post("/account/tokens", {"name": "PC", "scope": "read", "days": "90", "org": "", "password": "falsch"})
        self.assertEqual(r.status_code, 303)
        self.assertEqual(db.one("SELECT count(*) AS n FROM api_tokens")["n"], 0)
        r = self.cl.post("/account/tokens", {"name": "PC", "scope": "read", "days": "90", "org": "", "password": "Sehr-sicheres-Passwort-42"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("nct_", r.text)
        page = self.cl.get("/account/tokens").text
        self.assertIn("PC", page)
        self.assertNotIn(r.text.split('id="new-token" class="mono token-once" readonly value="')[1].split('"')[0], page)

    def test_status_page_public_and_minimal(self):
        self.assertEqual(self.cl.get(f"/status/{'x' * 20}").status_code, 404)
        r = self.cl.post(f"/o/{self.a}/statuspage", {"enabled": "1", "title": "Status Kunde A", "asset": str(self.asset_a)})
        self.assertEqual(r.status_code, 303)
        token = repo.get_organization(self.a)["status_token"]
        anon = Client()
        try:
            r = anon.get(f"/status/{token}")
            self.assertEqual(r.status_code, 200)
            self.assertIn("Router A", r.text)
            self.assertNotIn("10.1.1.1", r.text, "keine IP-Adressen auf der Statusseite")
            self.assertNotIn("Router B", r.text)
            j = anon.get(f"/status/{token}.json").json()
            self.assertEqual(j["title"], "Status Kunde A")
            self.assertNotIn("10.1.1.1", json.dumps(j))
            self.cl.post(f"/o/{self.a}/statuspage/rotate")
            statuspage.invalidate()
            self.assertEqual(anon.get(f"/status/{token}").status_code, 404)
        finally:
            anon.close()

    def test_pages_render_and_permissions(self):
        for url in (f"/o/{self.a}/notifications", f"/o/{self.a}/maintenance", f"/o/{self.a}/statuspage", "/account/tokens", "/admin/settings"):
            with self.subTest(url=url):
                r = self.cl.get(url)
                self.assertEqual(r.status_code, 200, r.text[:300])
        # Readonly in B: Wartung ansehen ja, anlegen nein; Benachrichtigungen gar nicht
        self.assertEqual(self.cl.get(f"/o/{self.b}/maintenance").status_code, 200)
        now = datetime.now(maintenance.local_tz())
        r = self.cl.post(f"/o/{self.b}/maintenance", {"title": "x", "starts": now.strftime("%Y-%m-%dT%H:%M"),
                                                        "ends": (now + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M"), "target": ""})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(self.cl.get(f"/o/{self.b}/notifications").status_code, 403)

    def test_maintenance_ui_flow(self):
        now = datetime.now(maintenance.local_tz())
        r = self.cl.post(f"/o/{self.a}/maintenance", {"title": "Switch-Update", "starts": (now - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M"),
                                                        "ends": (now + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M"), "target": f"a:{self.asset_a}"})
        self.assertEqual(r.status_code, 303)
        self.assertIn("maint_saved", r.headers["location"])
        hosts = self.cl.get(f"/o/{self.a}/api/hosts").json()
        self.assertTrue(next(h for h in hosts if h["id"] == self.asset_a)["maintenance"])
        # Fremdes Ziel (Host aus Org B) wird abgelehnt
        r = self.cl.post(f"/o/{self.a}/maintenance", {"title": "x", "starts": now.strftime("%Y-%m-%dT%H:%M"),
                                                        "ends": (now + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M"), "target": f"a:{self.asset_b}"})
        self.assertIn("err=", r.headers["location"])
        wid = db.one("SELECT id FROM maintenance_windows WHERE organization_id=%s", (self.a,))["id"]
        self.cl.post(f"/o/{self.a}/maintenance/{wid}/end")
        hosts = self.cl.get(f"/o/{self.a}/api/hosts").json()
        self.assertFalse(next(h for h in hosts if h["id"] == self.asset_a)["maintenance"])
        # Schnell-Wartung von der Detailseite
        r = self.cl.post(f"/o/{self.a}/maintenance/quick", {"target": f"a:{self.asset_a}", "back": f"/o/{self.a}/hosts/{self.asset_a}", "minutes": "60"})
        self.assertTrue(r.headers["location"].startswith(f"/o/{self.a}/hosts/{self.asset_a}"))
        self.assertEqual(db.one("SELECT count(*) AS n FROM maintenance_windows")["n"], 2)

    def test_channel_ui_and_test_button(self):
        r = self.cl.post(f"/o/{self.a}/notifications/channels", {"kind": "ntfy", "name": "Handy", "server": "https://ntfy.sh",
                                                                 "topic": "neacon-xyz", "on_outage": "1"})
        self.assertIn("channel_saved", r.headers["location"])
        cid = db.one("SELECT id FROM notification_channels")["id"]
        sent = []
        with mock.patch.object(notifier, "post_json", lambda u, p, h=None, private_ok=None: sent.append(p) or 200):
            r = self.cl.post(f"/o/{self.a}/notifications/channels/{cid}/test")
        self.assertIn("channel_test", r.headers["location"])
        self.assertEqual(sent[0]["topic"], "neacon-xyz")
        page = self.cl.get(f"/o/{self.a}/notifications").text
        self.assertIn("Handy", page)
        self.assertNotIn("neacon-xyz", page, "Thema wird nicht angezeigt")
        # Kanal einer fremden Organisation ist nicht erreichbar
        self.assertIn("err=", self.cl.post(f"/o/{self.b}/notifications/channels/{cid}/test").headers.get("location", "err="))


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class ScanImportTests(unittest.TestCase):
    """0.8.1: Token-Umfang „import“ und Sammel-Import aus Netzwerkscans."""

    def setUp(self):
        reset_db()
        from fastapi.testclient import TestClient
        from app.server.app import app
        self.org = repo.create_organization("Umzug")
        self.other = repo.create_organization("Fremd")
        self.tech = make_user("tech@a.de", org=self.org, role="technician")
        repo.set_membership(self.tech, self.other, "readonly")
        repo.create_asset(self.org, ip="192.168.1.1", label="Router", role="", notes="alt", ports="", interval=300, actor_label="t")
        self.c = TestClient(app, base_url="http://localhost")

    def _post(self, org, raw, hosts, source="Scan 192.168.1.0/24"):
        return self.c.post(f"/api/v1/organizations/{org}/assets/import", json={"source": source, "hosts": hosts},
                           headers={"Authorization": f"Bearer {raw}"})

    def test_import_scope_creates_new_and_skips_existing(self):
        _, raw = tokens.create(self.tech, "Desktop", None, "import", 30)
        r = self._post(self.org, raw, [{"ip": "192.168.1.1", "label": "Neu?"}, {"ip": "192.168.1.20", "label": "nas", "ports": "22,445"},
                                      {"ip": "kaputt"}, {"ip": "192.168.1.20"}])
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual((r.json()["created"], r.json()["skipped"], len(r.json()["errors"])), (1, 2, 1))
        router = db.one("SELECT * FROM assets WHERE organization_id=%s AND ip='192.168.1.1'", (self.org,))
        self.assertEqual((router["label"], router["notes"]), ("Router", "alt"), "Vorhandene Hosts bleiben unverändert")
        nas = db.one("SELECT * FROM assets WHERE organization_id=%s AND ip='192.168.1.20'", (self.org,))
        self.assertEqual((nas["label"], nas["ports"]), ("nas", "22,445"))
        self.assertIn("Scan 192.168.1.0/24", nas["notes"])
        ov = self.c.get("/api/v1/overview", headers={"Authorization": f"Bearer {raw}"}).json()
        self.assertEqual({o["name"]: o["can_import"] for o in ov["organizations"]}, {"Umzug": True, "Fremd": False})

    def test_import_denied_without_scope_or_role(self):
        _, check = tokens.create(self.tech, "Nur prüfen", None, "check", 30)
        self.assertEqual(self._post(self.org, check, [{"ip": "192.168.1.30"}]).status_code, 403)
        _, imp = tokens.create(self.tech, "Import", None, "import", 30)
        self.assertEqual(self._post(self.other, imp, [{"ip": "192.168.1.30"}]).status_code, 403, "readonly-Rolle darf nicht importieren")
        # Import-Umfang erlaubt kein Löschen/Anlegen einzelner Hosts über die normale API
        aid = db.one("SELECT id FROM assets WHERE organization_id=%s", (self.org,))["id"]
        self.assertEqual(self.c.delete(f"/api/v1/organizations/{self.org}/assets/{aid}", headers={"Authorization": f"Bearer {imp}"}).status_code, 403)
        self.assertEqual(self._post(self.org, imp, []).status_code, 422)
