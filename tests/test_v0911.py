"""Neacon 0.9.11: Sicherheitslage in Neacon Desktop – API des Servers und Seite der App."""
import copy
import os
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("NEACON_DATA_DIR", tempfile.mkdtemp(prefix="neacon-remote-"))
os.environ.setdefault("NEACON_ALLOWED_HOSTS", "testserver")
os.environ.setdefault("NEACON_DISABLE_MONITOR", "1")
os.environ.setdefault("NEACON_CSRF", "test-token")

from fastapi.testclient import TestClient  # noqa: E402

try:
    from test_remote import OVERVIEW
    from test_server import TEST_DB, Client, enable_mfa, make_user, reset_db
    from test_v0910 import LinuxNet, LinuxServerTests
    from test_v097 import enroll
except ImportError:
    from tests.test_remote import OVERVIEW
    from tests.test_server import TEST_DB, Client, enable_mfa, make_user, reset_db
    from tests.test_v0910 import LinuxNet, LinuxServerTests
    from tests.test_v097 import enroll

from app import main, remote  # noqa: E402

if TEST_DB:
    from app.server import repo, threats

DATA = {
    "enabled": True, "numbers": {"devices": 2, "exploited": 3, "critical": 4, "bsi": 5, "compared": 1, "updates": 0},
    "affected": [{"software": "WinRAR 7.01 <b>", "fixed": "7.13", "exploited": 1, "count": 1, "cves": [{"id": 7, "cve": "CVE-2025-8088"}],
                  "devices": [{"agent_id": 1, "name": "PC-WS01", "version": "7.01.0"}]}],
    "possible": [{"software": "VLC", "fixed": "", "exploited": 0, "count": 1, "cves": [{"id": 8, "cve": "WID-SEC-1"}], "devices": []}],
    "linux": [{"agent_id": 2, "name": "NB-LINUX01", "system": "Fedora Linux 44", "state": "ok", "error": "", "exploited": 1, "count": 1,
               "command": "sudo dnf upgrade --refresh", "packages": [{"name": "openssl", "installed": "1-1", "fixed": "1-2", "exploited": True, "cves": ["CVE-2026-1"]}]},
              {"agent_id": 3, "name": "NTPI", "system": "Arch", "state": "unsupported", "error": "", "exploited": 0, "count": 0, "command": "", "packages": []}],
    "latest": [{"id": 9, "cve": "CVE-2026-9", "title": "Neue Lücke", "severity": "critical", "score": 9.8, "ransomware": True, "date": "2026-12-16", "devices": 2}],
    "sources": [{"name": "CISA KEV", "ok": "2026-12-17T18:00:00+00:00", "error": ""}, {"name": "Fedora 44", "ok": None, "error": "HTTP 503"}]}


class DesktopPageTests(unittest.TestCase):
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

    def page(self, data=DATA, path="/server/threats"):
        f = mock.Mock(side_effect=data) if isinstance(data, Exception) else mock.Mock(return_value=data)
        with mock.patch.object(remote, "request", f):
            r = self.client.get(path)
        self.assertEqual(r.status_code, 200)
        return r.text, f

    def test_shows_findings(self):
        html, f = self.page()
        f.assert_called_once_with("/api/v1/organizations/1/threats")
        for s in ("Sicherheitslage", "WinRAR 7.01 &lt;b&gt;", "Aktualisieren auf <b>7.13</b>", "PC-WS01", "CVE-2025-8088", 'data-server-open="/o/1/threats/7"', "NB-LINUX01",
                  "1-1 → 1-2", "sudo dnf upgrade --refresh", "nicht unterstützt", "Möglicherweise betroffen: 1 Programm", "16.12.2026", "2 Geräte", "Fedora 44: Fehler"):
            self.assertIn(s, html)
        self.assertNotIn("<b></span>", html)
        self.assertIn('href="/server/threats" class="active"', html)

    def test_old_server_and_missing_role(self):
        self.assertIn("0.9.11 oder neuer", self.page(remote.RemoteError("Nicht gefunden – ist das …"))[0])
        ov = copy.deepcopy(OVERVIEW)
        ov["organizations"][0]["role"] = "member"
        with mock.patch.object(remote, "fetch_overview", lambda cfg=None: ov):
            remote.STATE.reset()
            self.assertIn("Rolle Techniker oder Org-Admin", self.page()[0])

    def test_empty_answer_does_not_break(self):
        self.assertIn("Noch keine Daten", self.page({"affected": []})[0])

    def test_local_mode(self):
        remote.save("local", "", "", "")
        r = self.client.get("/server/threats", follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        self.assertNotIn("/server/threats", self.client.get("/").text)


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class ApiTests(unittest.TestCase):
    def test_api_matches_desktop(self):
        reset_db()
        x = LinuxServerTests()
        x.org = org = repo.create_organization("Kunde A")
        with mock.patch.object(threats, "fetch", LinuxNet()), mock.patch.object(threats.time, "sleep"):
            x.device("ntnb0001", "fedora", ("openssl", "3.5.4-1.fc44", "Fedora Project"))
            tc, _, h = enroll(org, "PC-ANNA", version="0.9.8")
            tc.post("/agent/v1/software", headers=h, json={"hash": "1", "items": [{"name": "Google Chrome", "version": "149.0", "publisher": "Google LLC"}]})
            threats.run_once()
        make_user("t@a.de", org=org, role="technician")
        make_user("m@a.de", org=org, role="member")
        c, u = Client(), Client()
        self.addCleanup(c.close)
        self.addCleanup(u.close)
        c.login("t@a.de")
        enable_mfa(c)
        u.login("m@a.de")
        d = c.get(f"/api/v1/organizations/{org}/threats").json()
        self.assertEqual(set(d), set(DATA), "Seite und Schnittstelle kennen dieselben Felder")
        for k in ("affected", "linux", "latest", "sources"):
            self.assertEqual(set(d[k][0]), set((DATA[k])[0]), k)
        self.assertEqual((d["affected"][0]["software"], d["linux"][0]["packages"][0]["name"]), ("Google Chrome", "openssl"))
        self.assertEqual(d["latest"][0]["devices"], 2)
        self.assertEqual(u.get(f"/api/v1/organizations/{org}/threats").status_code, 403)
        self.assertEqual(c.get(f"/api/v1/organizations/{repo.create_organization('B')}/threats").status_code, 404)
        from app.web_server import _threat_org
        self.assertIn("Google Chrome", _threat_org({"id": org, "name": "Kunde A"}, d))


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class TokenTests(unittest.TestCase):
    """Wie Neacon Desktop: echter Token, echter Abruf-Code (remote.request), nur die Leitung ist ersetzt."""

    def setUp(self):
        reset_db()
        self.a, self.b = repo.create_organization("A"), repo.create_organization("B")
        self.c = Client()
        self.addCleanup(self.c.close)

    def fetch(self, token, org):
        import io
        import urllib.error

        def urlopen(req, timeout=0, context=None):
            r = self.c.c.request(req.get_method(), req.full_url.replace("https://neacon.example", ""), headers=dict(req.header_items()))
            if r.status_code >= 400:
                raise urllib.error.HTTPError(req.full_url, r.status_code, "x", {}, io.BytesIO(r.content))
            return io.BytesIO(r.content)
        cfg = {"url": "https://neacon.example", "token": token, "ca_pem": ""}
        with mock.patch.object(remote.urllib.request, "urlopen", urlopen), mock.patch.object(remote, "config", lambda: cfg):
            return remote.fetch_threats(org)

    def test_every_token_scope_can_read(self):
        from app.server import tokens
        for role in ("org_admin", "technician"):
            uid = make_user(f"{role}@a.de", org=self.a, role=role)
            for scope in tokens.SCOPES:
                for org in (None, self.a):
                    _, raw = tokens.create(uid, "Desktop", org, scope, 30)
                    self.assertIn("affected", self.fetch(raw, self.a), (role, scope))

    def test_limits_stay(self):
        from app.server import tokens
        _, member = tokens.create(make_user("m@a.de", org=self.a, role="member"), "x", None, "import", 30)
        with self.assertRaisesRegex(remote.RemoteError, "Berechtigung"):
            self.fetch(member, self.a)
        uid = make_user("t@a.de", org=self.a, role="technician")
        _, raw = tokens.create(uid, "x", None, "import", 30)
        with self.assertRaises(remote.RemoteError):
            self.fetch(raw, self.b)
        h = {"Authorization": f"Bearer {raw}"}
        for path in (f"/o/{self.a}/threats", f"/o/{self.a}/agents"):
            self.assertNotEqual(self.c.c.get(path, headers=h, follow_redirects=False).status_code, 200, "Token gilt nicht für die Oberfläche")


if __name__ == "__main__":
    unittest.main()
