"""Tests für Neacon Server (0.7.0). Benötigen eine PostgreSQL-Testdatenbank:

    NEACON_TEST_DATABASE_URL=postgresql://neacon:neacon@127.0.0.1:5432/neacon_test python -m unittest tests.test_server

Die Datenbank wird dabei vollständig geleert!
"""
import os
import re
import secrets
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

TEST_DB = os.environ.get("NEACON_TEST_DATABASE_URL")

if TEST_DB:
    os.environ["NEACON_DATABASE_URL"] = TEST_DB
    os.environ["NEACON_SECRET_KEY"] = "test-" + "k" * 60
    os.environ["NEACON_PUBLIC_URL"] = "http://localhost"
    os.environ.setdefault("NEACON_DATA_DIR", tempfile.mkdtemp(prefix="neacon-srvtest-"))
    import psycopg
    from fastapi.testclient import TestClient

    from app.checks import CheckResult
    from app.models import HostResult
    from app.server import accounts, db, mailer, monitoring, repo, security
    from app.server.app import app
    from app.server.config import get_settings
    from app.server.worker import Worker


def reset_db():
    db.close_pool()
    with psycopg.connect(TEST_DB, autocommit=True) as con:
        con.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
    db.migrate()


ADMIN = {"id": None, "email": "test"}
PW = "Sehr-sicheres-Passwort-42"


def make_user(email, *, admin=False, org=None, role=None):
    uid, link = accounts.invite_user(email, email.split("@")[0], actor=ADMIN, ip="t", org_id=org, role=role, platform_admin=admin)
    with db.tx() as con:
        con.execute("UPDATE users SET password_hash=%s WHERE id=%s", (security.hash_password(PW), uid))
    return uid


def csrf_of(html: str) -> str:
    m = re.search(r'name="csrf" content="([^"]+)"', html) or re.search(r'name="csrf" value="([^"]+)"', html)
    return m.group(1) if m else ""


class Client:
    """TestClient mit Anmeldung (inkl. MFA) und CSRF-Token."""

    def __init__(self):
        self.c = TestClient(app, base_url="http://localhost")
        self.c.__enter__()
        self.csrf = ""

    def close(self):
        self.c.__exit__(None, None, None)

    def login(self, email, password=PW, mfa_secret=None):
        r = self.c.post("/login", data={"email": email, "password": password}, follow_redirects=False)
        if r.status_code != 303:
            return r
        loc = r.headers["location"]
        if loc.startswith("/login/mfa") and mfa_secret:
            page = self.c.get("/login/mfa")
            self.csrf = csrf_of(page.text)
            r = self.c.post("/login/mfa", data={"code": security.totp_now(mfa_secret, time.time() + 30), "csrf": self.csrf}, follow_redirects=False)
        self.refresh_csrf()
        return r

    def refresh_csrf(self):
        r = self.c.get("/account", follow_redirects=True)
        self.csrf = csrf_of(r.text) or self.csrf

    def post(self, url, data=None, **kw):
        data = dict(data or {})
        data.setdefault("csrf", self.csrf)
        return self.c.post(url, data=data, follow_redirects=False, **kw)

    def get(self, url, **kw):
        return self.c.get(url, follow_redirects=False, **kw)


def enable_mfa(client: Client) -> str:
    page = client.get("/account/mfa/setup")
    assert page.status_code == 200, page.text[:300]
    client.csrf = csrf_of(page.text)
    secret = re.search(r'<code class="secret">([A-Z2-7 ]+)</code>', page.text).group(1).replace(" ", "")
    r = client.post("/account/mfa/setup", {"code": security.totp_now(secret)})
    assert r.status_code == 200 and "Wiederherstellungscodes" in r.text, r.text[:300]
    client.refresh_csrf()
    return secret


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class AuthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        reset_db()

    def setUp(self):
        self.cl = Client()

    def tearDown(self):
        self.cl.close()

    def test_setup_link_sets_password_once(self):
        uid, link = accounts.invite_user("neu@test.de", "Neu", actor=ADMIN, ip="t")
        path = link.replace("http://localhost", "")
        self.assertEqual(self.cl.get(path).status_code, 200)
        r = self.cl.c.post(path, data={"password": "kurz", "password2": "kurz"})
        self.assertEqual(r.status_code, 400)
        r = self.cl.c.post(path, data={"password": PW, "password2": PW}, follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        self.assertEqual(self.cl.get(path).status_code, 404)  # nur einmal nutzbar
        self.assertTrue(security.verify_password(repo.get_user(uid)["password_hash"], PW)[0])

    def test_admin_must_enroll_mfa_then_login_needs_code(self):
        make_user("admin@test.de", admin=True)
        r = self.cl.login("admin@test.de")
        self.assertEqual(r.headers["location"], "/account/mfa/setup")
        self.assertEqual(self.cl.get("/admin").headers["location"], "/account/mfa/setup")  # ohne MFA kein Zugriff
        secret = enable_mfa(self.cl)
        self.assertEqual(self.cl.get("/admin").status_code, 200)
        self.cl.post("/logout")
        # Neue Anmeldung: Code erforderlich, falscher Code abgelehnt, alter Code nicht wiederverwendbar
        r = self.cl.c.post("/login", data={"email": "admin@test.de", "password": PW}, follow_redirects=False)
        self.assertTrue(r.headers["location"].startswith("/login/mfa"))
        self.assertEqual(self.cl.get("/admin").status_code, 303)
        csrf = csrf_of(self.cl.get("/login/mfa").text)
        self.assertEqual(self.cl.c.post("/login/mfa", data={"code": "000000", "csrf": csrf}).status_code, 401)
        # Der Code aus der Einrichtung ist verbraucht (Replay-Schutz) → nächster Zeitschritt
        self.assertEqual(self.cl.c.post("/login/mfa", data={"code": security.totp_now(secret), "csrf": csrf}).status_code, 401)
        code = security.totp_now(secret, time.time() + 30)
        self.assertEqual(self.cl.c.post("/login/mfa", data={"code": code, "csrf": csrf}, follow_redirects=False).status_code, 303)
        self.assertEqual(self.cl.get("/admin").status_code, 200)
        self.assertIsNone(security.verify_totp(secret, code, repo.get_user_by_email("admin@test.de")["mfa_last_step"]))

    def test_recovery_code_works_once(self):
        make_user("rec@test.de", admin=True)
        self.cl.login("rec@test.de")
        page = self.cl.get("/account/mfa/setup")
        self.cl.csrf = csrf_of(page.text)
        secret = re.search(r'<code class="secret">([A-Z2-7 ]+)</code>', page.text).group(1).replace(" ", "")
        r = self.cl.post("/account/mfa/setup", {"code": security.totp_now(secret)})
        codes = re.findall(r"<li class='mono'>([a-z0-9]{5}-[a-z0-9]{5})</li>", r.text)
        self.assertEqual(len(codes), 10)
        for attempt, expected in ((1, 303), (2, 401)):
            other = Client()
            other.c.post("/login", data={"email": "rec@test.de", "password": PW})
            csrf = csrf_of(other.get("/login/mfa").text)
            res = other.c.post("/login/mfa", data={"code": codes[0], "csrf": csrf}, follow_redirects=False)
            self.assertEqual(res.status_code, expected, f"Versuch {attempt}")
            other.close()

    def test_lockout_after_failed_attempts(self):
        make_user("lock@test.de", org=repo.create_organization("Lock GmbH"), role="readonly")
        for _ in range(5):
            self.assertEqual(self.cl.c.post("/login", data={"email": "lock@test.de", "password": "falsch-falsch-falsch"}).status_code, 401)
        r = self.cl.c.post("/login", data={"email": "lock@test.de", "password": PW}, follow_redirects=False)
        self.assertEqual(r.status_code, 401)  # trotz richtigem Passwort gesperrt
        with db.tx() as con:
            con.execute("UPDATE users SET locked_until = now() - interval '1 second' WHERE lower(email)='lock@test.de'")
        self.assertEqual(self.cl.c.post("/login", data={"email": "lock@test.de", "password": PW}, follow_redirects=False).status_code, 303)

    def test_csrf_and_host_header(self):
        oid = repo.create_organization("CSRF AG")
        make_user("csrf@test.de", org=oid, role="readonly")
        self.cl.login("csrf@test.de")
        self.assertEqual(self.cl.c.post("/account/sessions/end-others", data={}).status_code, 403)
        self.assertEqual(self.cl.c.get("/healthz", headers={"host": "evil.example"}).status_code, 200)
        self.assertEqual(self.cl.c.get("/login", headers={"host": "evil.example"}).status_code, 400)
        r = self.cl.c.post("/logout", data={"csrf": self.cl.csrf}, headers={"origin": "https://evil.example"})
        self.assertEqual(r.status_code, 403)

    def test_password_change_ends_other_sessions_and_disable_kills_session(self):
        oid = repo.create_organization("Session KG")
        uid = make_user("sess@test.de", org=oid, role="readonly")
        other = Client()
        other.login("sess@test.de")
        self.cl.login("sess@test.de")
        new = "Noch-sichereres-Passwort-43"
        r = self.cl.post("/account/password", {"current": PW, "password": new, "password2": new})
        self.assertIn("msg=pw_changed", r.headers["location"])
        self.assertEqual(other.get(f"/o/{oid}/").status_code, 303)  # andere Sitzung beendet
        self.assertEqual(self.cl.get(f"/o/{oid}/").status_code, 200)
        accounts.set_status(uid, "disabled", ADMIN, "t")
        self.assertEqual(self.cl.get(f"/o/{oid}/").status_code, 303)
        other.close()


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class TenantIsolationTests(unittest.TestCase):
    """Akzeptanzkriterium: Kunde A sieht und ändert nichts von Kunde B – auch nicht per direktem Aufruf."""

    @classmethod
    def setUpClass(cls):
        reset_db()
        cls.a = repo.create_organization("Kunde A")
        cls.b = repo.create_organization("Kunde B")
        cls.asset_a = repo.create_asset(cls.a, ip="10.0.0.5", label="NAS A", role="", notes="geheim A", ports="", interval=300)
        cls.asset_b = repo.create_asset(cls.b, ip="10.0.0.5", label="NAS B", role="", notes="geheim B", ports="", interval=300)
        cls.mon_b = repo.create_monitor(cls.b, name="Web B", kind="http", target="https://b.lan", config={"url": "https://b.lan"},
                                        interval=300, asset_id=cls.asset_b)
        make_user("leser@a.de", org=cls.a, role="readonly")
        make_user("tech@a.de", org=cls.a, role="technician")
        make_user("plattform@test.de", admin=True)

    def setUp(self):
        self.cl = Client()

    def tearDown(self):
        self.cl.close()

    def test_same_ip_in_two_orgs_is_allowed(self):
        self.assertNotEqual(self.asset_a, self.asset_b)

    def test_reader_sees_only_own_org(self):
        self.cl.login("leser@a.de")
        self.assertEqual(self.cl.get(f"/o/{self.a}/hosts").status_code, 200)
        hosts = self.cl.get(f"/o/{self.a}/api/hosts").json()
        self.assertEqual([h["label"] for h in hosts], ["NAS A"])
        for url in (f"/o/{self.b}/", f"/o/{self.b}/hosts", f"/o/{self.b}/hosts/{self.asset_b}", f"/o/{self.b}/api/hosts",
                    f"/o/{self.a}/hosts/{self.asset_b}", f"/o/{self.a}/services/{self.mon_b}", f"/o/{self.a}/api/hosts/{self.asset_b}/series",
                    f"/api/v1/organizations/{self.b}/assets", f"/api/v1/organizations/{self.a}/assets/{self.asset_b}",
                    f"/o/{self.b}/members", "/admin", "/admin/users"):
            r = self.cl.get(url)
            self.assertEqual(r.status_code, 404, url)
            self.assertNotIn("geheim B", r.text)
            self.assertNotIn("NAS B", r.text)
        me = self.cl.get("/api/v1/me").json()
        self.assertEqual([o["id"] for o in me["organizations"]], [self.a])

    def test_reader_cannot_modify(self):
        self.cl.login("leser@a.de")
        r = self.cl.post(f"/o/{self.a}/hosts", {"ip": "10.0.0.99"})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(self.cl.post(f"/o/{self.a}/hosts/{self.asset_a}/delete").status_code, 403)
        self.assertIsNotNone(repo.get_asset(self.a, self.asset_a))

    def test_technician_cannot_touch_other_org_objects(self):
        self.cl.login("tech@a.de")
        enable_mfa(self.cl)
        # Fremde Objekt-ID über die eigene Organisation → nicht gefunden, nichts verändert
        self.assertEqual(self.cl.post(f"/o/{self.a}/hosts/{self.asset_b}/delete").status_code, 404)
        self.assertEqual(self.cl.post(f"/o/{self.a}/services/{self.mon_b}/toggle").status_code, 404)
        self.assertEqual(self.cl.post(f"/o/{self.b}/hosts/{self.asset_b}/delete").status_code, 404)
        self.assertIsNotNone(repo.get_asset(self.b, self.asset_b))
        self.assertTrue(repo.get_monitor(self.b, self.mon_b)["enabled"])
        # Dienst in A an Host aus B hängen → abgewiesen
        r = self.cl.post(f"/o/{self.a}/services", {"kind": "http", "name": "x", "url": "https://x.lan", "host_id": str(self.asset_b)})
        self.assertIn("err=", r.headers["location"])
        # Eigene Organisation: anlegen klappt
        r = self.cl.post(f"/o/{self.a}/hosts", {"ip": "10.0.0.6", "label": "Neu"})
        self.assertEqual(r.status_code, 303)
        self.assertIn("msg=created", r.headers["location"])
        r = self.cl.c.post(f"/api/v1/organizations/{self.a}/assets", json={"ip": "10.0.0.7"}, headers={"x-csrf-token": self.cl.csrf})
        self.assertEqual(r.status_code, 201, r.text)
        r = self.cl.c.post(f"/api/v1/organizations/{self.b}/assets", json={"ip": "10.0.0.7"}, headers={"x-csrf-token": self.cl.csrf})
        self.assertEqual(r.status_code, 404)

    def test_platform_admin_needs_membership_for_customer_data(self):
        self.cl.login("plattform@test.de")
        enable_mfa(self.cl)
        self.assertEqual(self.cl.get("/admin").status_code, 200)
        self.assertEqual(self.cl.get(f"/o/{self.b}/hosts").status_code, 404)
        denied = db.one("SELECT count(*) AS n FROM audit_log WHERE action='access.denied' AND actor_label='plattform@test.de'")
        self.assertGreater(denied["n"], 0)

    def test_removed_member_loses_access_immediately(self):
        oid = repo.create_organization("Kurzzeit GmbH")
        uid = make_user("weg@test.de", org=oid, role="readonly")
        self.cl.login("weg@test.de")
        self.assertEqual(self.cl.get(f"/o/{oid}/").status_code, 200)
        repo.remove_membership(uid, oid)
        self.assertEqual(self.cl.get(f"/o/{oid}/").status_code, 404)


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class WorkerTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        self.org = repo.create_organization("Worker AG")
        repo.update_organization(self.org, notify_emails="it@worker.de")
        repo.set_settings({"smtp_host": "mail.lan", "mail_from": "n@worker.de"})

    def test_two_workers_never_check_the_same_target_twice(self):
        for i in range(12):
            repo.create_asset(self.org, ip=f"10.1.0.{i + 1}", label="", role="", notes="", ports="22", interval=300)
        calls, lock = [], threading.Lock()

        def probe(ip, ports):
            with lock:
                calls.append(ip)
            time.sleep(0.05)
            return HostResult(ip=ip, hostname=None, open_ports=(), checked_ports=(22,), latency_ms=1.0, status="online")

        w1, w2 = Worker(concurrency=4, name="w1", asset_probe=probe), Worker(concurrency=4, name="w2", asset_probe=probe)
        deadline = time.time() + 10
        while time.time() < deadline and db.one("SELECT count(*) AS n FROM assets WHERE last_check_at IS NULL")["n"]:
            t1, t2 = threading.Thread(target=w1.tick), threading.Thread(target=w2.tick)
            t1.start(); t2.start(); t1.join(); t2.join()
            time.sleep(0.05)
        w1.shutdown(); w2.shutdown()
        self.assertEqual(len(calls), 12)
        self.assertEqual(len(set(calls)), 12)
        self.assertEqual(db.one("SELECT count(*) AS n FROM asset_checks")["n"], 12)

    def test_debounced_outage_creates_one_event_and_one_mail(self):
        aid = repo.create_asset(self.org, ip="10.2.0.1", label="Router", role="", notes="", ports="", interval=60)
        seq = ["online", "offline", "offline", "offline", "offline"]
        sent = []
        for st in seq:
            with db.tx() as con:
                con.execute("UPDATE assets SET check_requested_at = now() WHERE id = %s", (aid,))
            [a] = monitoring.claim("asset", "t", 1)
            monitoring.record_asset(a["id"], "t", HostResult(ip=a["ip"], hostname=None, open_ports=(), checked_ports=(),
                                                             latency_ms=1.0 if st == "online" else None, status=st))
        self.assertEqual(repo.get_asset(self.org, aid)["status"], "offline")
        types = [e["event_type"] for e in repo.recent_events(self.org, asset_id=aid)]
        self.assertEqual(types.count("outage"), 1)
        mailer.process_outbox(sender=lambda s, b, to, st: sent.append((s, to)))
        mailer.process_outbox(sender=lambda s, b, to, st: sent.append((s, to)))
        self.assertEqual(len(sent), 1)
        self.assertIn("Ausfall: Router", sent[0][0])
        self.assertEqual(sent[0][1], ["it@worker.de"])

    def test_lease_expiry_frees_crashed_worker_jobs(self):
        repo.create_asset(self.org, ip="10.3.0.1", label="", role="", notes="", ports="", interval=300)
        self.assertEqual(len(monitoring.claim("asset", "abgestuerzt", 5)), 1)
        self.assertEqual(len(monitoring.claim("asset", "andere", 5)), 0)  # Lease aktiv
        with db.tx() as con:
            con.execute("UPDATE assets SET lease_until = now() - interval '1 second'")
        self.assertEqual(len(monitoring.claim("asset", "andere", 5)), 1)

    def test_monitor_warning_and_recovery(self):
        mid = repo.create_monitor(self.org, name="Zertifikat", kind="tls", target="pve:8006", config={"host": "pve", "port": 8006},
                                  interval=3600, asset_id=None)
        for res in (CheckResult("online", "ok", 5.0), CheckResult("warning", "Läuft in 5 Tagen ab", 5.0), CheckResult("online", "ok", 5.0)):
            with db.tx() as con:
                con.execute("UPDATE monitors SET check_requested_at = now() WHERE id = %s", (mid,))
            [m] = monitoring.claim("monitor", "t", 1)
            monitoring.record_monitor(m["id"], "t", res)
        types = [e["event_type"] for e in repo.recent_events(self.org, monitor_id=mid)]
        self.assertIn("warning", types)
        self.assertIn("recovered", types)


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class ImportTests(unittest.TestCase):
    def test_import_desktop_backup(self):
        reset_db()
        org = repo.create_organization("Import GmbH")
        from app import backup, services, storage
        tmp = Path(tempfile.mkdtemp())
        dbp = tmp / "desk.sqlite3"
        h1 = storage.add_or_update_host("10.0.0.1", "OPNsense", "Firewall", "Rack", "22,443", 120, dbp)
        storage.add_or_update_host("10.0.0.2", "NAS", "", "", "", 300, dbp)
        services.create_monitor("Web", "http", "https://x.lan", {"url": "https://x.lan", "expected_status": "200-399", "keyword": "", "verify_tls": True},
                                300, h1, dbp)
        services.create_monitor("DNS", "dns", "nas.lan (A)", {"name": "nas.lan", "record_type": "A", "server": "", "expected": ""}, 300, None, dbp)
        with mock.patch.object(backup, "backup_dir", return_value=tmp / "b"):
            (tmp / "b").mkdir()
            zip_path = backup.create_backup("manuell", dbp)
        from app.server.importer import import_desktop_backup
        stats = import_desktop_backup(zip_path, org)
        self.assertEqual((stats["hosts"], stats["services"]), (2, 2))
        assets = {a["ip"]: a for a in repo.list_assets(org)}
        self.assertEqual(assets["10.0.0.1"]["label"], "OPNsense")
        self.assertEqual(assets["10.0.0.1"]["interval_seconds"], 120)
        web = [m for m in repo.list_monitors(org) if m["kind"] == "http"][0]
        self.assertEqual(web["asset_id"], assets["10.0.0.1"]["id"])
        again = import_desktop_backup(zip_path, org)
        self.assertEqual((again["hosts"], again["services"]), (0, 0))  # nichts doppelt


if __name__ == "__main__":
    unittest.main()
