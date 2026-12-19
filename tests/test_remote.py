"""Neacon Desktop 0.8: Betriebsart „Mit Neacon Server verbinden“."""
import os
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("NEACON_DATA_DIR", tempfile.mkdtemp(prefix="neacon-remote-"))
os.environ.setdefault("NEACON_ALLOWED_HOSTS", "testserver")
os.environ.setdefault("NEACON_DISABLE_MONITOR", "1")
os.environ.setdefault("NEACON_CSRF", "test-token")

from fastapi.testclient import TestClient  # noqa: E402

from app import main, remote  # noqa: E402

OVERVIEW = {
    "server": {"name": "Neacon", "version": "0.8.0", "url": "https://neacon.example"},
    "user": {"email": "a@b.de", "display_name": "A"}, "token": {"scope": "check", "name": "PC"},
    "totals": {"offline": 1, "warning": 0, "online": 3, "hosts": 3, "services": 1},
    "organizations": [{"id": 1, "name": "Homelab", "role": "org_admin", "url": "https://neacon.example/o/1/",
                       "summary": {"online": 2, "offline": 1, "unknown": 0, "paused": 0, "total": 3, "avg_latency_ms": 1.0,
                                   "availability_24h": 99.1, "services": {"total": 1, "online": 1, "warning": 0, "offline": 0, "unknown": 0}},
                       "problems": [{"type": "asset", "id": 5, "name": "NAS", "ip": "10.0.0.5", "status": "offline",
                                     "confirming": False, "maintenance": False, "since": None}],
                       "maintenance": []}],
}


class TransitionTests(unittest.TestCase):
    def test_first_poll_is_silent_then_changes_are_reported(self):
        new = remote.problem_map(OVERVIEW)
        self.assertEqual(remote.transitions(None, new), [])
        self.assertEqual(remote.transitions({}, new)[0][0], "Störung: NAS")
        self.assertEqual(remote.transitions(new, {})[0][0], "Wieder in Ordnung: NAS")
        self.assertEqual(remote.transitions(new, new), [])

    def test_maintenance_and_confirming_are_not_problems(self):
        ov = {"organizations": [{"id": 1, "name": "X", "problems": [
            {"type": "asset", "id": 1, "name": "a", "status": "offline", "maintenance": True},
            {"type": "asset", "id": 2, "name": "b", "status": "online", "confirming": True, "maintenance": False}]}]}
        self.assertEqual(remote.problem_map(ov), {})

    def test_state_notifies_loss_and_recovery(self):
        st = remote.RemoteState()
        msgs = []
        st.poll_once(lambda t, m: msgs.append(t), fetch=lambda: OVERVIEW)
        self.assertEqual(msgs, [])

        def fail():
            raise remote.RemoteError("weg")
        for _ in range(4):
            st.poll_once(lambda t, m: msgs.append(t), fetch=fail)
        self.assertEqual(msgs, ["Neacon Server nicht erreichbar"])
        self.assertEqual(st.snapshot()["error"], "weg")
        st.poll_once(lambda t, m: msgs.append(t), fetch=lambda: {**OVERVIEW, "organizations": []})
        self.assertIn("Neacon Server wieder erreichbar", msgs)
        self.assertIn("Wieder in Ordnung: NAS", msgs)


class ConfigTests(unittest.TestCase):
    def tearDown(self):
        remote.forget()

    def test_url_and_token_validation(self):
        with self.assertRaises(remote.RemoteError):
            remote.normalize_url("http://neacon.example")
        with self.assertRaises(remote.RemoteError):
            remote.normalize_url("https://user:pw@neacon.example")
        self.assertEqual(remote.normalize_url("https://neacon.example/ "), "https://neacon.example")
        with self.assertRaises(remote.RemoteError):
            remote.save("server", "https://neacon.example", "kein-token", "")
        with self.assertRaises(remote.RemoteError):
            remote.save("server", "https://neacon.example", "", "")
        with self.assertRaises(remote.RemoteError):
            remote.normalize_ca("kein zertifikat")

    def test_save_keeps_token_and_switches_mode(self):
        remote.save("server", "https://neacon.example", "nct_abc", "")
        cfg = remote.config()
        self.assertEqual((cfg["mode"], cfg["url"], cfg["token"]), ("server", "https://neacon.example", "nct_abc"))
        remote.save("local", "https://neacon.example", "", "")
        self.assertEqual(remote.config()["token"], "nct_abc", "leeres Token-Feld behält das gespeicherte")
        self.assertEqual(remote.mode(), "local")


class PageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(main.app)
        cls.client.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)
        remote.forget()

    def post(self, url, data=None):
        data = dict(data or {})
        data.setdefault("csrf", "test-token")
        return self.client.post(url, data=data, follow_redirects=False)

    def test_local_mode_page_and_nav(self):
        remote.forget()
        r = self.client.get("/server")
        self.assertEqual(r.status_code, 200)
        self.assertIn("Neacon Server verbinden", r.text)
        self.assertIn('href="/server"', self.client.get("/").text)

    def test_connect_shows_overview_and_banner(self):
        with mock.patch.object(remote, "fetch_overview", lambda cfg=None: OVERVIEW):
            r = self.post("/server/settings", {"mode": "server", "url": "https://neacon.example", "token": "nct_test", "ca_pem": ""})
            self.assertEqual(r.status_code, 303)
            self.assertIn("remote_saved", r.headers["location"])
        page = self.client.get("/server").text
        self.assertIn("Homelab", page)
        self.assertIn("NAS", page)
        self.assertIn("/server/check/1/asset/5", page)
        self.assertIn("Neacon ist mit einem Neacon Server verbunden", self.client.get("/hosts").text)
        with mock.patch.object(remote, "request", lambda path, method="GET", cfg=None: {"queued": True}) as _:
            r = self.post("/server/check/1/asset/5")
            self.assertIn("remote_queued", r.headers["location"])
        r = self.post("/server/check/1/evil/5")
        self.assertEqual(r.status_code, 404)
        r = self.client.post("/server/open", json={"path": "//evil.example"}, headers={"X-CSRF-Token": "test-token"})
        self.assertEqual(r.status_code, 400)
        r = self.post("/server/settings", {"mode": "local", "url": "https://neacon.example", "token": "", "ca_pem": ""})
        self.assertIn("remote_local", r.headers["location"])
        self.assertNotIn("mit einem Neacon Server verbunden", self.client.get("/hosts").text)

    def test_csrf_required(self):
        r = self.client.post("/server/forget", data={}, follow_redirects=False)
        self.assertEqual(r.status_code, 403)


class ServerModeNavAndScanTests(unittest.TestCase):
    """0.8.1: Im verbundenen Modus nur Server-Übersicht, Server-Oberfläche, Netzwerkscan und System."""

    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(main.app)
        cls.client.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)
        remote.forget()

    def setUp(self):
        from app import storage
        from app.models import HostResult, PortCheck
        remote.save("server", "https://neacon.example", "nct_test", "")
        ov = {**OVERVIEW, "organizations": [{**OVERVIEW["organizations"][0], "can_import": True},
                                             {**OVERVIEW["organizations"][0], "id": 2, "name": "Nur lesen", "can_import": False}]}
        remote.STATE.poll_once(None, fetch=lambda: ov)
        res = [HostResult(ip="192.168.50.7", hostname="drucker", open_ports=(PortCheck(9100, "JetDirect"),), checked_ports=(9100,), status="online", latency_ms=1.0)]
        self.scan_id = storage.save_scan("192.168.50.0/24", res, ports="9100")

    def test_nav_is_reduced_and_root_redirects(self):
        page = self.client.get("/server").text
        nav = page.split('<nav class="nav">')[1].split("</nav>")[0]
        for href in ('href="/server"', 'href="/server/web"', 'href="/scans"', 'href="/about"'):
            self.assertIn(href, nav)
        for href in ('href="/hosts"', 'href="/services"', 'href="/events"'):
            self.assertNotIn(href, nav)
        r = self.client.get("/", follow_redirects=False)
        self.assertEqual((r.status_code, r.headers["location"]), (303, "/server"))
        self.assertNotIn("Die lokale Überwachung auf diesem PC pausiert", self.client.get("/scans").text)

    def test_scan_push_to_server(self):
        page = self.client.get(f"/scans/{self.scan_id}").text
        self.assertIn("Treffer an den Server übertragen", page)
        self.assertIn('<option value="1">Homelab</option>', page)
        self.assertNotIn("Nur lesen</option>", page, "Organisationen ohne Import-Recht werden nicht angeboten")
        sent = {}

        def fake_request(path, method="GET", cfg=None, body=None):
            sent.update(path=path, body=body)
            return {"created": 1, "skipped": 0, "errors": []}
        with mock.patch.object(remote, "request", fake_request):
            r = self.client.post(f"/scans/{self.scan_id}/push", data={"csrf": "test-token", "org": "1", "ports": "9100,80", "ip": "192.168.50.7"},
                                 follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        self.assertIn("msg=pushed", r.headers["location"])
        self.assertEqual(sent["path"], "/api/v1/organizations/1/assets/import")
        self.assertEqual(sent["body"]["hosts"], [{"ip": "192.168.50.7", "label": "drucker", "ports": "9100,80"}])
        self.assertIn("192.168.50.0/24", sent["body"]["source"])

    def test_open_server_window_uses_runtime(self):
        from app import runtime
        opened = []
        with mock.patch.object(runtime, "open_remote", opened.append):
            r = self.client.post("/server/open", json={"path": "/o/1/"}, headers={"X-CSRF-Token": "test-token"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(opened, ["https://neacon.example/o/1/"])
