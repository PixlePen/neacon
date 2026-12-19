"""Neacon 0.8.2: Agenten – Registrierung, Identität, Heartbeat, Inventar, Standort-Probe, Verwaltung.

Server-Teile benötigen NEACON_TEST_DATABASE_URL (wie tests/test_server.py).
"""
import io
import tarfile
import threading
import unittest
from datetime import timedelta

try:
    from test_server import TEST_DB, Client, enable_mfa, make_user, reset_db
except ImportError:
    from tests.test_server import TEST_DB, Client, enable_mfa, make_user, reset_db

from app.agent import core

if TEST_DB:
    from fastapi.testclient import TestClient

    from app.server import agents, db, monitoring, repo
    from app.server.app import app


class AgentCoreTests(unittest.TestCase):
    """Agentenseite ohne Server: Netzsperre, Ergebnis-Warteschlange, Adressprüfung."""

    def test_server_url_must_be_https(self):
        with self.assertRaises(core.AgentError):
            core.normalize_server("http://neacon.example")
        self.assertEqual(core.normalize_server("https://neacon.example/ "), "https://neacon.example")

    def test_allowed_networks(self):
        nets = "192.168.0.0/16, 10.0.0.0/8"
        self.assertTrue(core._allowed("192.168.5.1", nets))
        self.assertFalse(core._allowed("8.8.8.8", nets))
        self.assertFalse(core._allowed("kein-ip", nets))

    def test_schedule_skips_targets_outside_networks(self):
        ag = core.Agent({"server": "https://x", "credential": "nca_1.x", "agent_id": 1}, threading.Event())
        ag.targets = {"assets": [{"id": 1, "ip": "8.8.8.8", "ports": "", "interval": 60},
                                 {"id": 2, "ip": "192.168.1.1", "ports": "", "interval": 60}],
                      "monitors": [], "allowed_networks": "192.168.0.0/16"}
        ag.next_due = {("assets", 1): 0, ("assets", 2): 0}
        ran = []
        ag._run = lambda kind, t: ran.append(t["id"])
        ag.pool.submit = lambda fn, *a: fn(*a)
        ag.schedule()
        self.assertEqual(ran, [2])
        ag.pool.shutdown(wait=False)


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class AgentServerTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        self.org = repo.create_organization("Kunde")
        self.other = repo.create_organization("Fremd")
        self.c = TestClient(app, base_url="http://localhost")
        _, self.code, _ = agents.create_enrollment(self.org, "admin@test", "Büro-Server", True)

    def _enroll(self, code=None, **info):
        body = {"code": code or self.code, "hostname": "srv01", "platform": "windows", "os": "Windows 11 Pro", "version": "0.8.2", **info}
        return self.c.post("/agent/v1/enroll", json=body)

    def _h(self, cred):
        return {"Authorization": f"Bearer {cred}"}

    def test_enrollment_once_and_identity(self):
        r = self._enroll(self.code.lower().replace("-", " "))
        self.assertEqual(r.status_code, 200, r.text)
        cred = r.json()["credential"]
        self.assertTrue(cred.startswith("nca_"))
        self.assertEqual(self._enroll().status_code, 403, "Code ist nur einmal verwendbar")
        a = agents.get_agent(self.org, r.json()["agent_id"])
        self.assertEqual((a["name"], a["hostname"], a["platform"]), ("Büro-Server", "srv01", "windows"))
        self.assertNotIn(cred.encode(), bytes(a["secret_hash"]))
        # abgelaufener Code
        _, old, _ = agents.create_enrollment(self.org, "x", "", True)
        with db.tx() as con:
            con.execute("UPDATE agent_enrollments SET expires_at = now() - interval '1 minute' WHERE used_at IS NULL")
        self.assertEqual(self._enroll(old).status_code, 403)
        # falsche Zugangsdaten
        self.assertEqual(self.c.post("/agent/v1/heartbeat", json={}, headers=self._h(cred + "x")).status_code, 401)
        self.assertEqual(self.c.post("/agent/v1/heartbeat", json={}, headers=self._h("nct_benutzertoken")).status_code, 401)

    def test_heartbeat_inventory_targets_results(self):
        r = self._enroll()
        cred, aid = r.json()["credential"], r.json()["agent_id"]
        inv = {"hostname": "srv01", "os": {"name": "Windows 11 Pro"}, "memory": {"total": 16 * 1024 ** 3}, "disks": [], "network": []}
        hb = self.c.post("/agent/v1/heartbeat", json={"version": "0.8.2", "inventory": inv}, headers=self._h(cred)).json()
        self.assertEqual(hb["heartbeat_seconds"], agents.HEARTBEAT_SECONDS)
        self.assertEqual(agents.get_agent(self.org, aid)["inventory"]["memory"]["total"], 16 * 1024 ** 3)
        inside = repo.create_asset(self.org, ip="192.168.1.10", label="NAS", role="", notes="", ports="445", interval=300, actor_label="t")
        server_only = repo.create_asset(self.org, ip="192.168.1.11", label="Server", role="", notes="", ports="", interval=300, actor_label="t")
        foreign = repo.create_asset(self.other, ip="192.168.1.12", label="Fremd", role="", notes="", ports="", interval=300, actor_label="t")
        with db.tx() as con:
            con.execute("UPDATE assets SET probe_agent_id = %s WHERE id = %s", (aid, inside))
        t = self.c.get("/agent/v1/targets", headers=self._h(cred)).json()
        self.assertEqual([x["id"] for x in t["assets"]], [inside])
        self.assertEqual(t["assets"][0]["ports"], "445")
        # Server-Worker beansprucht Agenten-Ziele nicht
        claimed = {a["id"] for a in monitoring.claim("asset", "w1", 10)}
        self.assertNotIn(inside, claimed)
        self.assertIn(server_only, claimed)
        res = self.c.post("/agent/v1/results", headers=self._h(cred), json={"assets": [
            {"id": inside, "status": "online", "latency_ms": 1.5, "open_ports": [{"port": 445, "name": "SMB"}]},
            {"id": server_only, "status": "offline"}, {"id": foreign, "status": "offline"}, {"id": "x"}]}).json()
        self.assertEqual(res, {"accepted": 1, "rejected": 3})
        a = repo.get_asset(self.org, inside)
        self.assertEqual((a["status"], a["latency_ms"]), ("online", 1.5))
        # Schutz vor Ergebnis-Flut: sofort nochmal → abgelehnt
        res = self.c.post("/agent/v1/results", headers=self._h(cred), json={"assets": [{"id": inside, "status": "offline"}]}).json()
        self.assertEqual(res["rejected"], 1)
        # „Jetzt prüfen“ erreicht den Agenten über den Heartbeat
        repo.request_asset_check(self.org, inside)
        hb = self.c.post("/agent/v1/heartbeat", json={}, headers=self._h(cred)).json()
        self.assertEqual(hb["check_now"]["assets"], [inside])
        res = self.c.post("/agent/v1/results", headers=self._h(cred), json={"assets": [{"id": inside, "status": "offline"}]}).json()
        self.assertEqual(res["accepted"], 1)

    def test_network_restriction(self):
        aid = self._enroll().json()["agent_id"]
        agents.update_agent(self.org, aid, name="Büro", probe_enabled=True, networks="192.168.1.0/24")
        agents.assign_check(self.org, aid, "192.168.1.5")
        with self.assertRaises(agents.AgentError):
            agents.assign_check(self.org, aid, "8.8.8.8")
        with self.assertRaises(agents.AgentError):
            agents.assign_check(self.other, aid, "192.168.1.5")
        with self.assertRaises(agents.AgentError):
            agents.update_agent(self.org, aid, name="Büro", probe_enabled=True, networks="kein netz")

    def test_offline_once_then_online_no_false_outages(self):
        r = self._enroll()
        cred, aid = r.json()["credential"], r.json()["agent_id"]
        nas = repo.create_asset(self.org, ip="192.168.1.10", label="NAS", role="", notes="", ports="", interval=300, actor_label="t")
        with db.tx() as con:
            con.execute("UPDATE assets SET probe_agent_id = %s, status = 'online' WHERE id = %s", (aid, nas))
            con.execute("UPDATE agents SET last_seen_at = now() - interval '10 minutes' WHERE id = %s", (aid,))
        self.assertEqual(agents.mark_offline(), 1)
        self.assertEqual(agents.mark_offline(), 0, "nur eine Meldung")
        ev = db.all_("SELECT event_type FROM events WHERE organization_id = %s ORDER BY id", (self.org,))
        self.assertEqual([e["event_type"] for e in ev if e["event_type"].startswith("agent")], ["agent_offline"])
        self.assertNotIn("outage", [e["event_type"] for e in ev])
        self.assertEqual(repo.get_asset(self.org, nas)["status"], "online")
        self.c.post("/agent/v1/heartbeat", json={}, headers=self._h(cred))
        ev = [e["event_type"] for e in db.all_("SELECT event_type FROM events WHERE agent_id = %s ORDER BY id", (aid,))]
        self.assertEqual(ev, ["agent_offline", "agent_online"])

    def test_disable_and_delete_revoke_access(self):
        r = self._enroll()
        cred, aid = r.json()["credential"], r.json()["agent_id"]
        nas = repo.create_asset(self.org, ip="192.168.1.10", label="NAS", role="", notes="", ports="", interval=300, actor_label="t")
        with db.tx() as con:
            con.execute("UPDATE assets SET probe_agent_id = %s WHERE id = %s", (aid, nas))
        agents.set_status(self.org, aid, False)
        self.assertEqual(self.c.post("/agent/v1/heartbeat", json={}, headers=self._h(cred)).status_code, 401)
        agents.set_status(self.org, aid, True)
        self.assertEqual(self.c.post("/agent/v1/heartbeat", json={}, headers=self._h(cred)).status_code, 200)
        self.assertEqual(agents.delete_agent(self.org, aid), 1)
        self.assertIsNone(repo.get_asset(self.org, nas)["probe_agent_id"], "Ziel geht zurück an den Server")
        self.assertEqual(self.c.post("/agent/v1/heartbeat", json={}, headers=self._h(cred)).status_code, 401)

    def test_rotate_and_unenroll(self):
        cred = self._enroll().json()["credential"]
        new = self.c.post("/agent/v1/rotate", headers=self._h(cred)).json()["credential"]
        self.assertEqual(self.c.post("/agent/v1/heartbeat", json={}, headers=self._h(cred)).status_code, 401)
        self.assertEqual(self.c.post("/agent/v1/unenroll", headers=self._h(new)).status_code, 200)
        self.assertEqual(db.one("SELECT count(*) AS n FROM agents")["n"], 0)

    def test_linux_package(self):
        r = self.c.get("/agent/download/neacon-agent-linux.tar.gz")
        self.assertEqual(r.status_code, 200)
        names = tarfile.open(fileobj=io.BytesIO(r.content)).getnames()
        for n in ("neacon-agent/install.sh", "neacon-agent/app/agent/core.py", "neacon-agent/app/checks.py",
                  "neacon-agent/app/agent/linux/neacon-agent.service"):
            self.assertIn(n, names)
        self.assertFalse(any("/server/" in n for n in names), "kein Server-Code im Agentenpaket")


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class AgentUiTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        self.org = repo.create_organization("Kunde")
        make_user("chef@a.de", org=self.org, role="org_admin")
        make_user("leser@a.de", org=self.org, role="readonly")
        self.cl = Client()
        self.cl.login("chef@a.de")
        enable_mfa(self.cl)

    def tearDown(self):
        self.cl.close()

    def test_create_code_assign_and_permissions(self):
        r = self.cl.post(f"/o/{self.org}/agents/codes", {"note": "Köln", "probe": "1"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("NEAC-", r.text)
        self.assertIn("/agent/download/neacon-agent-linux.tar.gz", r.text)
        code = r.text.split('id="agent-code" class="mono token-once" readonly value="')[1].split('"')[0]
        tc = TestClient(app, base_url="http://localhost")
        aid = tc.post("/agent/v1/enroll", json={"code": code, "hostname": "koeln01", "platform": "linux"}).json()["agent_id"]
        self.assertEqual(self.cl.get(f"/o/{self.org}/agents/{aid}").status_code, 200)
        # Host mit Agent anlegen – außerhalb der Netze abgelehnt
        r = self.cl.post(f"/o/{self.org}/hosts", {"ip": "8.8.8.8", "label": "x", "probe": str(aid)})
        self.assertIn("err=", r.headers["location"])
        r = self.cl.post(f"/o/{self.org}/hosts", {"ip": "192.168.7.1", "label": "Router Köln", "probe": str(aid)})
        self.assertNotIn("err=", r.headers["location"])
        a = db.one("SELECT * FROM assets WHERE ip = '192.168.7.1'")
        self.assertEqual(a["probe_agent_id"], aid)
        hosts = self.cl.get(f"/o/{self.org}/api/hosts").json()
        self.assertEqual(hosts[0]["probe"], "Köln")
        # Leser sieht keine Agenten
        leser = Client()
        try:
            leser.login("leser@a.de")
            self.assertEqual(leser.get(f"/o/{self.org}/agents").status_code, 403)
        finally:
            leser.close()
        # Entfernen über die Oberfläche
        r = self.cl.post(f"/o/{self.org}/agents/{aid}/delete")
        self.assertIn("agent_deleted", r.headers["location"])
        self.assertIsNone(db.one("SELECT probe_agent_id FROM assets WHERE ip = '192.168.7.1'")["probe_agent_id"])


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class AgentShutdownTests(unittest.TestCase):
    """0.9.1: ordnungsgemäß heruntergefahrenes Gerät erzeugt keine Alarme."""

    def setUp(self):
        reset_db()
        self.org = repo.create_organization("Kunde")
        self.c = TestClient(app, base_url="http://localhost")
        _, code, _ = agents.create_enrollment(self.org, "admin@test", "PC-WS01", False)
        r = self.c.post("/agent/v1/enroll", json={"code": code, "hostname": "ntws0001", "platform": "windows"})
        self.agent_id, self.h = r.json()["agent_id"], {"Authorization": f"Bearer {r.json()['credential']}"}
        self.asset = repo.create_asset(self.org, ip="10.0.0.118", label="PC-WS01", role="", notes="", ports="", interval=60,
                                       actor_label="t")
        with db.tx() as con:
            con.execute("""INSERT INTO notification_channels (organization_id, kind, name, config, on_outage, on_warning, on_recovered)
                           VALUES (%s, 'ntfy', 'Push', '{}', true, true, true)""", (self.org,))
        inv = {"network": [{"name": "eth", "ipv4": ["10.0.0.118", "127.0.0.1"]}]}
        self.c.post("/agent/v1/heartbeat", headers=self.h, json={"inventory": inv})

    def _outbox(self):
        return db.all_("SELECT e.event_type FROM outbox o JOIN events e ON e.id = o.event_id WHERE o.channel LIKE 'ch:%%' ORDER BY o.id")

    def _host_result(self, status):
        from app.models import HostResult
        with db.tx() as con:
            a = con.execute("SELECT * FROM assets WHERE id = %s FOR UPDATE", (self.asset,)).fetchone()
            monitoring.apply_asset_result(con, a, HostResult(ip="10.0.0.118", hostname=None, open_ports=(), checked_ports=(),
                                                             status=status, latency_ms=1.0 if status == "online" else None), "")

    def test_host_linked_by_ip(self):
        self.assertEqual(repo.get_asset(self.org, self.asset)["device_agent_id"], self.agent_id)

    def test_shutdown_is_quiet_and_restart_logged(self):
        for _ in range(3):
            self._host_result("online")
        r = self.c.post("/agent/v1/shutdown", headers=self.h, json={"reason": "shutdown"})
        self.assertEqual(r.json()["reason"], "shutdown")
        a = agents.get_agent(self.org, self.agent_id)
        self.assertFalse(a["online"])
        self.assertIsNotNone(a["shutdown_at"])
        self.assertEqual(agents.mark_offline(), 0, "kein „Agent offline“ für heruntergefahrene Geräte")
        for _ in range(4):
            self._host_result("offline")
        outage = db.one("SELECT * FROM events WHERE asset_id = %s AND event_type = 'outage'", (self.asset,))
        self.assertTrue(outage and outage["in_maintenance"], "Ausfall gespeichert, aber still")
        self.assertEqual(self._outbox(), [])
        # Desktop/Übersicht: kein Problem
        from app.server import api, maintenance
        probs = api._problems(self.org, maintenance.active_targets(self.org))
        self.assertTrue(all(p.get("shutdown") for p in probs if p["type"] == "asset"))
        self.assertFalse([p for p in probs if p["type"] == "agent"])
        # Gerät startet wieder
        self.c.post("/agent/v1/heartbeat", headers=self.h, json={})
        self.assertTrue(db.one("SELECT 1 FROM events WHERE agent_id = %s AND event_type = 'agent_started'", (self.agent_id,)))
        for _ in range(3):
            self._host_result("online")
        rec = db.one("SELECT * FROM events WHERE asset_id = %s AND event_type = 'recovered'", (self.asset,))
        self.assertTrue(rec["in_maintenance"], "Wiederherstellung eines stillen Ausfalls bleibt still")
        self.assertEqual(self._outbox(), [])

    def test_unannounced_outage_still_alerts(self):
        for _ in range(3):
            self._host_result("online")
        for _ in range(4):
            self._host_result("offline")
        self.assertEqual([r["event_type"] for r in self._outbox()], ["outage"])
        with db.tx() as con:
            con.execute("UPDATE agents SET last_seen_at = now() - interval '10 minutes' WHERE id = %s", (self.agent_id,))
        self.assertEqual(agents.mark_offline(), 1)
        self.assertIn("agent_offline", [r["event_type"] for r in self._outbox()])

    def test_invalid_reason_defaults(self):
        self.assertEqual(self.c.post("/agent/v1/shutdown", headers=self.h, json={"reason": "x"}).json()["reason"], "shutdown")
        self.assertEqual(self.c.post("/agent/v1/shutdown", json={}).status_code, 401)


class AgentStopReasonTests(unittest.TestCase):
    def test_agent_notifies_on_stop(self):
        ag = core.Agent({"server": "https://x", "credential": "nca_1.x", "agent_id": 1}, threading.Event(), reason_fn=lambda: "shutdown")
        calls = []
        ag.client.call = lambda m, p, body=None, timeout=20: calls.append((p, body, timeout)) or {}
        ag.stop.set()
        ag.run()
        self.assertIn(("/agent/v1/shutdown", {"reason": "shutdown"}, 5), calls)
