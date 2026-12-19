import os
import tempfile
import time
import unittest
from pathlib import Path

_tmp = tempfile.mkdtemp(prefix="neacon-web-")
os.environ["NEACON_DATA_DIR"] = _tmp
os.environ["NEACON_ALLOWED_HOSTS"] = "testserver"
os.environ["NEACON_DISABLE_MONITOR"] = "1"
os.environ["NEACON_CSRF"] = "test-token"

from fastapi.testclient import TestClient  # noqa: E402

from app import main, storage  # noqa: E402
from app.models import HostResult  # noqa: E402
from app.scanjobs import ScanManager  # noqa: E402


class WebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(main.app)
        cls.client.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)

    def post(self, url, data=None, **kw):
        data = dict(data or {})
        data.setdefault("csrf", "test-token")
        return self.client.post(url, data=data, follow_redirects=False, **kw)

    def test_all_pages_render(self):
        for url in ["/", "/hosts", "/scans", "/events", "/about", "/health", "/api/hosts", "/api/summary", "/exports/hosts.csv"]:
            self.assertEqual(self.client.get(url).status_code, 200, url)

    def test_static_assets_and_brand(self):
        self.assertEqual(self.client.get("/static/neacon.css").status_code, 200)
        self.assertEqual(self.client.get("/static/logo.png").status_code, 200)
        self.assertIn("Nolden.Tech", self.client.get("/").text)

    def test_post_without_csrf_is_rejected(self):
        res = self.client.post("/hosts", data={"ip": "10.9.9.9"}, follow_redirects=False)
        self.assertEqual(res.status_code, 403)
        self.assertFalse(any(h["ip"] == "10.9.9.9" for h in storage.list_hosts()))

    def test_foreign_host_header_is_rejected(self):
        res = self.client.get("/", headers={"host": "evil.example"})
        self.assertEqual(res.status_code, 400)

    def test_foreign_origin_is_rejected(self):
        res = self.post("/hosts", {"ip": "10.9.9.8"}, headers={"origin": "https://evil.example"})
        self.assertEqual(res.status_code, 403)

    def test_host_lifecycle(self):
        res = self.post("/hosts", {"ip": "10.1.2.3", "label": "NAS", "role": "Storage", "ports": "22, 445", "interval": "120"})
        self.assertEqual(res.status_code, 303)
        host = next(h for h in storage.list_hosts() if h["ip"] == "10.1.2.3")
        self.assertEqual(host["ports"], "22,445")
        hid = host["id"]
        self.assertEqual(self.client.get(f"/hosts/{hid}").status_code, 200)

        # Duplikat → Fehlermeldung statt Überschreiben
        res = self.post("/hosts", {"ip": "10.1.2.3", "label": "Anders"})
        self.assertIn("err=", res.headers["location"])
        self.assertEqual(storage.get_host(hid)["label"], "NAS")

        res = self.post(f"/hosts/{hid}", {"ip": "10.1.2.4", "label": "NAS 2", "role": "", "notes": "Keller", "ports": "", "interval": "300"})
        self.assertIn("msg=updated", res.headers["location"])
        self.assertEqual(storage.get_host(hid)["ip"], "10.1.2.4")

        self.post(f"/hosts/{hid}/toggle")
        self.assertEqual(storage.get_host(hid)["enabled"], 0)
        self.post(f"/hosts/{hid}/toggle")
        self.assertEqual(storage.get_host(hid)["enabled"], 1)

        self.assertEqual(self.client.get(f"/api/hosts/{hid}/series").status_code, 200)
        res = self.post(f"/hosts/{hid}/delete")
        self.assertEqual(res.status_code, 303)
        self.assertIsNone(storage.get_host(hid))

    def test_invalid_host_input(self):
        for data in ({"ip": "999.1.1.1"}, {"ip": "10.0.0.9", "ports": "abc"}, {"ip": "10.0.0.9", "interval": "5"},
                     {"ip": "10.0.0.9", "ports": ",".join(str(p) for p in range(1, 40))}):
            res = self.post("/hosts", data)
            self.assertIn("err=", res.headers["location"], data)

    def test_scan_requires_authorization(self):
        res = self.post("/scans", {"cidr": "10.0.0.0/30", "ports": "22"})
        self.assertIn("err=", res.headers["location"])
        res = self.post("/scans", {"cidr": "10.0.0.0/16", "ports": "22", "authorized": "1"})
        self.assertIn("err=", res.headers["location"])

    def test_csv_is_injection_safe(self):
        storage.add_or_update_host("10.7.7.7", "=CMD()", "", "", "", 300)
        self.assertIn("'=CMD()", self.client.get("/exports/hosts.csv").text)


class ScanJobTests(unittest.TestCase):
    def test_scan_job_adds_hosts_without_overwriting(self):
        db = Path(tempfile.mkdtemp()) / "scan.sqlite3"
        storage.add_or_update_host("10.5.0.1", "Router", "Gateway", "wichtig", "", 300, db)

        def probe(ip, ports):
            status = "online" if ip in ("10.5.0.1", "10.5.0.2") else "offline"
            return HostResult(ip=ip, hostname=f"h{ip[-1]}", open_ports=(), checked_ports=(22,), latency_ms=1.0, status=status)

        mgr = ScanManager(db, probe=probe)
        job = mgr.start("10.5.0.0/29", "22")
        deadline = time.time() + 5
        while job.state == "running" and time.time() < deadline:
            time.sleep(0.02)
        self.assertEqual(job.state, "done")
        self.assertEqual(job.found, 2)
        self.assertEqual(job.new_hosts, 1)
        hosts = {h["ip"]: h for h in storage.list_hosts(db)}
        self.assertEqual(hosts["10.5.0.1"]["label"], "Router")
        self.assertEqual(hosts["10.5.0.1"]["notes"], "wichtig")
        self.assertIn("10.5.0.2", hosts)


if __name__ == "__main__":
    unittest.main()


class SettingsAndSystemTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(main.app)
        cls.client.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)

    def post(self, url, data=None, **kw):
        data = dict(data or {})
        data.setdefault("csrf", "test-token")
        return self.client.post(url, data=data, follow_redirects=False, **kw)

    def test_settings_roundtrip(self):
        res = self.post("/settings", {"failure_threshold": "4", "recovery_threshold": "1", "close_action": "quit"})
        self.assertIn("msg=settings", res.headers["location"])
        st = storage.get_settings()
        self.assertEqual((st["failure_threshold"], st["recovery_threshold"], st["close_action"], st["notify_desktop"]), ("4", "1", "quit", "0"))
        res = self.post("/settings", {"failure_threshold": "99"})
        self.assertIn("err=", res.headers["location"])
        self.post("/settings", {"failure_threshold": "3", "recovery_threshold": "2", "close_action": "tray", "notify_desktop": "1"})
        self.assertIn("Monitoring &amp; Verhalten", self.client.get("/about").text)

    def test_ipc_endpoints_require_instance_key(self):
        from app import runtime

        called = []
        runtime.show_window = lambda: called.append("show")
        runtime.request_quit = lambda: called.append("quit")
        try:
            self.assertEqual(self.client.post("/system/show-window").status_code, 403)
            self.assertEqual(self.client.post("/system/quit-ipc", headers={"x-instance-key": "falsch"}).status_code, 403)
            ok = self.client.post("/system/show-window", headers={"x-instance-key": runtime.instance_key})
            self.assertEqual(ok.status_code, 200)
            self.assertEqual(called, ["show"])
            # Beenden über die Oberfläche braucht das CSRF-Token
            self.assertEqual(self.client.post("/system/quit", follow_redirects=False).status_code, 403)
        finally:
            runtime.show_window = None
            runtime.request_quit = None

    def test_sub_millisecond_display(self):
        self.assertEqual(main.fmt_ms(0.5), "&lt; 1 ms")
        self.assertEqual(main.fmt_ms(2.345), "2.3 ms")
        self.assertEqual(main.fmt_ms(None), "–")


class ServicesWebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(main.app)
        cls.client.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)

    def post(self, url, data=None):
        data = dict(data or {})
        data.setdefault("csrf", "test-token")
        return self.client.post(url, data=data, follow_redirects=False)

    def test_service_lifecycle(self):
        from app import services

        res = self.post("/services", {"kind": "http", "name": "Nextcloud", "url": "https://cloud.lan/status.php",
                                      "expected_status": "200", "verify_tls": "1", "interval": "300"})
        self.assertEqual(res.status_code, 303, res.text)
        mid = int(res.headers["location"].split("/services/")[1].split("?")[0])
        self.assertEqual(self.client.get(f"/services/{mid}").status_code, 200)
        self.assertEqual(self.client.get("/services").status_code, 200)
        self.assertTrue(any(x["id"] == mid for x in self.client.get("/api/services").json()))
        res = self.post(f"/services/{mid}", {"kind": "http", "name": "Cloud", "url": "https://cloud.lan/", "expected_status": "200-399", "interval": "120"})
        self.assertIn("msg=updated", res.headers["location"])
        self.assertEqual(services.get_monitor(mid)["name"], "Cloud")
        self.post(f"/services/{mid}/toggle")
        self.assertEqual(services.get_monitor(mid)["enabled"], 0)
        self.assertEqual(self.post(f"/services/{mid}/delete").status_code, 303)
        self.assertIsNone(services.get_monitor(mid))

    def test_service_validation(self):
        for data in ({"kind": "http", "url": "ftp://x"}, {"kind": "tls", "host": "", "port": "443"},
                     {"kind": "dns", "dns_name": "nas.lan", "server": "kein-ip"}, {"kind": "quatsch"},
                     {"kind": "http", "url": "https://ok.lan", "interval": "10"}):
            res = self.post("/services", data)
            self.assertIn("err=", res.headers["location"], data)

    def test_email_settings(self):
        res = self.post("/settings/email", {"email_enabled": "1", "smtp_host": "", "mail_from": "", "mail_to": ""})
        self.assertIn("err=", res.headers["location"])
        res = self.post("/settings/email", {"email_enabled": "1", "smtp_host": "mail.lan", "smtp_port": "587", "smtp_security": "starttls",
                                            "mail_from": "n@lan.de", "mail_to": "a@lan.de, b@lan.de"})
        self.assertIn("msg=settings", res.headers["location"])
        self.assertEqual(storage.get_settings()["mail_to"], "a@lan.de, b@lan.de")
        self.post("/settings/email", {"email_enabled": "0"})
