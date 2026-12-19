"""1.1: SIEM – Seiten im Server, API für Neacon Desktop und Seite der App."""
import io
import json
import os
import tempfile
import unittest
import urllib.error
from unittest import mock

os.environ.setdefault("NEACON_DATA_DIR", tempfile.mkdtemp(prefix="neacon-remote-"))
os.environ.setdefault("NEACON_ALLOWED_HOSTS", "testserver")
os.environ.setdefault("NEACON_DISABLE_MONITOR", "1")
os.environ.setdefault("NEACON_CSRF", "test-token")

from fastapi.testclient import TestClient  # noqa: E402

try:
    from test_remote import OVERVIEW
    from test_server import TEST_DB, Client, enable_mfa, make_user, reset_db
    from test_v097 import enroll
except ImportError:
    from tests.test_remote import OVERVIEW
    from tests.test_server import TEST_DB, Client, enable_mfa, make_user, reset_db
    from tests.test_v097 import enroll

from app import main, remote  # noqa: E402

if TEST_DB:
    from app.server import db, repo, siem

LIVE = {"enabled": True, "minutes": 60, "last_id": 5, "now": "2026-12-18T10:00:00+00:00", "state": "warning",
        "kpi": {"events": 5, "per_min": 1.0, "fails": 3, "logons": 1, "bad": 1, "alerts": 1, "critical": 0, "warning": 1, "devices": 1, "devices_total": 2},
        "events": [], "devices": [{"id": 1, "name": "PC <x>"}], "network": [], "timeline": [], "top": {"addr": [], "user": []}, "alerts": []}


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class WebTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        self.org = repo.create_organization("Kunde A")
        self.tc, self.aid, self.h = enroll(self.org, "PC-ANNA", version="1.1.0")
        make_user("t@a.de", org=self.org, role="technician")
        make_user("m@a.de", org=self.org, role="member")
        self.c = Client()
        self.addCleanup(self.c.close)
        self.c.login("t@a.de")
        enable_mfa(self.c)

    def test_switch_on_and_live(self):
        b = f"/o/{self.org}"
        html = self.c.get(f"{b}/siem").text
        self.assertIn(f'href="{b}/siem"', html)
        self.assertIn("SIEM einschalten", html)
        self.assertNotIn("data-siem-map", html)
        self.c.post(f"{b}/siem/settings", data={"quick": "1"})
        self.assertTrue(siem.settings(self.org)["enabled"])
        self.assertEqual(self.tc.post("/agent/v1/heartbeat", headers=self.h, json={"version": "1.1.0"}).json()["siem"]["enabled"], True)
        ev = [{"src": "win", "log": "Security", "id": 4625, "at": "", "data": {"TargetUserName": "<script>", "IpAddress": "1.2.3.4"}}] * 10
        self.tc.post("/agent/v1/events", headers=self.h, json={"events": ev})
        html = self.c.get(f"{b}/siem").text
        for s in ("data-siem-map", f'data-src="{b}/siem/data"', "/static/siem.js", "Großbild"):
            self.assertIn(s, html)
        self.assertIn('<span class="count" title="Offene SIEM-Probleme">1</span>', html)
        d = self.c.get(f"{b}/siem/data?minutes=60").json()
        self.assertEqual((d["state"], d["kpi"]["fails"]), ("warning", 10))
        self.assertEqual(d["events"][0]["user"], "<script>")          # Rohdaten im JSON, das Skript setzt nur textContent
        self.assertEqual(self.c.get(f"{b}/siem/data?since={d['last_id']}").json()["events"], [])
        page = self.c.get(f"{b}/siem/events?q=1.2.3.4&kind=auth&severity=notice").text
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("<script>\"", page)
        self.assertEqual(page.count("<tr><td class=\"nowrap mono\""), 10)
        self.assertIn("Keine Ereignisse", self.c.get(f"{b}/siem/events?kind=malware").text)
        self.assertIn("PC-ANNA", self.c.get(f"{b}/siem/settings").text)

    def test_settings_saved_and_limits(self):
        b = f"/o/{self.org}"
        self.c.post(f"{b}/siem/settings", data={"enabled": "1", "retention_days": "9999", "brute_count": "5", "brute_minutes": "x",
                                                 "syslog": "1", "syslog_port": "5514", "rule_brute": "1", "rule_night": "1"})
        s = siem.settings(self.org)
        self.assertEqual((s["enabled"], s["retention_days"], s["brute_count"], s["brute_minutes"], s["syslog_port"]), (True, 365, 5, 5, 5514))
        self.assertEqual((s["rules"]["brute"], s["rules"]["night"], s["rules"]["malware"]), (True, True, False))
        row = db.one("SELECT details FROM audit_log WHERE action = 'siem.settings' ORDER BY id DESC LIMIT 1")
        self.assertTrue(row and row["details"].get("eingeschaltet"))

    def test_member_and_other_org(self):
        u = Client()
        self.addCleanup(u.close)
        u.login("m@a.de")
        self.assertEqual(u.get(f"/o/{self.org}/siem").status_code, 403)
        self.assertEqual(u.get(f"/o/{self.org}/siem/data").status_code, 403)
        self.assertNotIn(f"/o/{self.org}/siem", u.get(f"/o/{self.org}/").text)
        other = repo.create_organization("B")
        self.assertEqual(self.c.get(f"/o/{other}/siem/data").status_code, 404)


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class TokenTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        self.a, self.b = repo.create_organization("A"), repo.create_organization("B")
        self.c = Client()
        self.addCleanup(self.c.close)

    def fetch(self, token, org):
        def urlopen(req, timeout=0, context=None):
            r = self.c.c.request(req.get_method(), req.full_url.replace("https://neacon.example", ""), headers=dict(req.header_items()))
            if r.status_code >= 400:
                raise urllib.error.HTTPError(req.full_url, r.status_code, "x", {}, io.BytesIO(r.content))
            return io.BytesIO(r.content)
        cfg = {"url": "https://neacon.example", "token": token, "ca_pem": ""}
        with mock.patch.object(remote.urllib.request, "urlopen", urlopen), mock.patch.object(remote, "config", lambda: cfg):
            return remote.fetch_siem(org, 0, 360)

    def test_scopes(self):
        from app.server import tokens
        uid = make_user("t@a.de", org=self.a, role="technician")
        for scope in tokens.SCOPES:
            _, raw = tokens.create(uid, "Desktop", None, scope, 30)
            d = self.fetch(raw, self.a)
            self.assertEqual((d["enabled"], d["minutes"]), (False, 360), scope)
        with self.assertRaises(remote.RemoteError):
            self.fetch(raw, self.b)
        _, member = tokens.create(make_user("m@a.de", org=self.a, role="member"), "x", None, "read", 30)
        with self.assertRaisesRegex(remote.RemoteError, "Berechtigung"):
            self.fetch(member, self.a)


class DesktopTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(main.app)
        cls.client.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)
        remote.forget()

    def setUp(self):
        remote.save("server", "https://neacon.example", "nct_abc", "")
        p = mock.patch.object(remote, "fetch_overview", lambda cfg=None: OVERVIEW)
        p.start()
        self.addCleanup(p.stop)

    def get(self, path, data=LIVE):
        f = mock.Mock(side_effect=data) if isinstance(data, Exception) else mock.Mock(return_value=data)
        with mock.patch.object(remote, "request", f):
            return self.client.get(path), f

    def test_page_and_data(self):
        r, f = self.get("/server/siem")
        self.assertEqual(r.status_code, 200)
        f.assert_called_once_with("/api/v1/organizations/1/siem/live?since=0&minutes=60")
        for s in ('data-src="/server/siem/data?org=1"', 'data-base=""', "/static/siem.js", 'href="/server/siem" class="active"',
                  'data-server-open="/o/1/alerts"'):
            self.assertIn(s, r.text)
        self.assertNotIn("Die lokale Überwachung auf diesem PC pausiert", r.text)
        r, f = self.get("/server/siem/data?org=1&since=5&minutes=1440")
        f.assert_called_once_with("/api/v1/organizations/1/siem/live?since=5&minutes=1440")
        self.assertEqual(r.json()["kpi"]["fails"], 3)

    def test_disabled_old_server_errors(self):
        self.assertIn("ausgeschaltet", self.get("/server/siem", LIVE | {"enabled": False})[0].text)
        self.assertIn("1.1 oder neuer", self.get("/server/siem", remote.RemoteError("Nicht gefunden – x"))[0].text)
        r, _ = self.get("/server/siem/data?org=1", remote.RemoteError("Server nicht erreichbar"))
        self.assertEqual((r.status_code, r.json()["error"]), (502, "Server nicht erreichbar"))

    def test_local_mode(self):
        remote.save("local", "", "", "")
        self.assertEqual(self.client.get("/server/siem", follow_redirects=False).status_code, 303)
        self.assertEqual(self.client.get("/server/siem/data?org=1").status_code, 409)


if __name__ == "__main__":
    unittest.main()
