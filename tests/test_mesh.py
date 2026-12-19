"""Neacon 0.9.3: Fernwartung über MeshCentral – Rechte, Mandantentrennung, Abgleich, Sitzungen, Agent-Download.

MeshCentral selbst wird hier durch eine Attrappe des Steuerkanals ersetzt; gegen ein echtes MeshCentral 1.2.5 mit
Linux-Agent wurde der Ablauf zusätzlich Ende-zu-Ende im Browser geprüft.
"""
import os
import unittest
from unittest import mock

try:
    from test_server import TEST_DB, Client, enable_mfa, make_user, reset_db
except ImportError:
    from tests.test_server import TEST_DB, Client, enable_mfa, make_user, reset_db


class FakeControl:
    """Antwortet wie MeshCentral auf die Aktionen, die Neacon nutzt."""
    groups: dict = {}          # meshid -> name
    nodes: dict = {}           # meshid -> [node]
    calls: list = []
    sent: list = []
    fail: str = ""

    def __init__(self, timeout=15):
        pass

    def __enter__(self):
        if FakeControl.fail:
            from app.server.mesh import MeshError
            raise MeshError(FakeControl.fail)
        return self

    def __exit__(self, *a):
        pass

    @property
    def ws(self):
        fc = self

        class W:
            def send(self, raw):
                import json
                FakeControl.sent.append(json.loads(raw))
        return W()

    def call(self, cmd, want=None):
        FakeControl.calls.append(cmd)
        a = cmd["action"]
        if a == "createmesh":
            mid = f"mesh/mesh/G{len(FakeControl.groups) + 1}"
            FakeControl.groups[mid] = cmd["meshname"]
            return {"meshid": mid, "result": "ok"}
        if a == "meshes":
            return {"meshes": [{"_id": k, "name": v} for k, v in FakeControl.groups.items()]}
        if a == "nodes":
            return {"nodes": FakeControl.nodes}
        if a == "createDeviceShareLink":
            return {"result": "OK", "publicid": "PUB123", "url": "https://intern:443/mesh/sharing?c=GEHEIM%2Bcookie"}
        raise AssertionError(a)


def node(nid, name, online=True, ip="10.0.0.5"):
    return {"_id": f"node/mesh/{nid}", "name": name, "osdesc": "Windows 11", "ip": ip, "conn": 1 if online else 0}


if TEST_DB:
    from app.server import agents, db, mesh, repo


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class RemoteTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        FakeControl.groups, FakeControl.nodes, FakeControl.calls, FakeControl.sent, FakeControl.fail = {}, {}, [], [], ""
        env = mock.patch.dict(os.environ, {"NEACON_MESH_URL": "ws://mesh.test:4430/mesh", "NEACON_MESH_PASSWORD": "pw",
                                           "NEACON_MESH_LOGIN_KEY": "k"})
        env.start()
        self.addCleanup(env.stop)
        from app.server.config import get_settings
        get_settings.cache_clear()
        self.addCleanup(get_settings.cache_clear)
        p = mock.patch.object(mesh, "Control", FakeControl)
        p.start()
        self.addCleanup(p.stop)
        self.org = repo.create_organization("Kunde A")
        self.other = repo.create_organization("Kunde B")
        self.agent_id = self._agent(self.org, "PC-ANNA")
        self.other_agent = self._agent(self.other, "PC-ANNA")      # gleicher Name bei anderem Kunden
        self.ga = mesh.ensure_group(self.org)
        self.gb = mesh.ensure_group(self.other)

    def _agent(self, org, host):
        from fastapi.testclient import TestClient
        from app.server.app import app
        _, code, _ = agents.create_enrollment(org, "t@t", host, False)
        r = TestClient(app, base_url="http://localhost").post("/agent/v1/enroll", json={"code": code, "hostname": host, "platform": "windows"})
        self.cred = r.json()["credential"]
        return r.json()["agent_id"]

    def _sync(self):
        FakeControl.nodes = {self.ga: [node("a1", "pc-anna.kunde-a.local"), node("a2", "drucker-pc", online=False)],
                             self.gb: [node("b1", "PC-ANNA")]}
        return mesh.sync()

    def test_group_per_org_and_sync_links_within_org(self):
        self.assertNotEqual(self.ga, self.gb)
        self.assertEqual(sorted(FakeControl.groups.values()), ["Neacon · Kunde A", "Neacon · Kunde B"])
        self.assertEqual(mesh.ensure_group(self.org), self.ga, "nicht doppelt angelegt")
        r = self._sync()
        self.assertEqual((r["nodes"], r["linked"]), (3, 2))
        a1 = mesh.node(self.org, "node/mesh/a1")
        self.assertEqual((a1["agent_id"], a1["online"]), (self.agent_id, True))
        self.assertEqual(mesh.node(self.other, "node/mesh/b1")["agent_id"], self.other_agent, "nie über Organisationsgrenzen")
        self.assertIsNone(mesh.node(self.other, "node/mesh/a1"))
        # Gerät verschwindet aus MeshCentral → auch hier weg
        FakeControl.nodes[self.ga] = [node("a1", "pc-anna")]
        mesh.sync()
        self.assertIsNone(mesh.node(self.org, "node/mesh/a2"))
        # Gruppe verloren (MeshCentral-Daten weg) → wird neu angelegt
        del FakeControl.groups[self.gb]
        self.assertEqual(mesh.sync()["lost_groups"], 1)
        self.assertEqual(db.one("SELECT mesh_group_id FROM organizations WHERE id = %s", (self.other,))["mesh_group_id"], "")

    def _tech(self, email="tech@nolden.tech", role="technician", org=None):
        make_user(email, org=org or self.org, role=role)
        c = Client()
        self.addCleanup(c.close)
        c.login(email)
        if role in ("technician", "org_admin"):
            enable_mfa(c)
        return c

    def test_connect_flow_audit_ticket_and_end(self):
        from app.server import tickets
        self._sync()
        c = self._tech()
        with db.tx() as con:
            t = tickets.create(con, org_id=self.org, title="PC langsam", body="x", source="technician", created_by="t")
        self.assertIn("Fernwartung", c.get(f"/o/{self.org}/remote").text)
        self.assertIn("Fernwartung starten", c.get(f"/o/{self.org}/agents/{self.agent_id}").text)
        self.assertIn("Gerät wählen", c.get(f"/o/{self.org}/tickets/{t['id']}").text)
        r = c.post(f"/o/{self.org}/remote/connect", {"node": "node/mesh/a1", "ticket": str(t["id"])})
        self.assertEqual(r.status_code, 303)
        self.assertEqual(r.headers["location"], "http://localhost:8000/mesh/sharing?c=GEHEIM%2Bcookie".replace(
            "http://localhost:8000", os.environ.get("NEACON_PUBLIC_URL", "http://localhost:8000")))
        share = [x for x in FakeControl.calls if x["action"] == "createDeviceShareLink"][0]
        self.assertEqual((share["p"], share["consent"], share["expire"]), (7, 71, 60), "Bildschirm+Terminal+Dateien, nur Hinweis")
        self.assertIn("Nolden.Tech", share["guestname"])
        s = db.one("SELECT * FROM remote_sessions")
        self.assertEqual((s["node_name"], s["ticket_id"], s["agent_id"], s["public_id"]), ("pc-anna.kunde-a.local", t["id"], self.agent_id, "PUB123"))
        self.assertNotIn("GEHEIM", str(dict(s)), "Link-Geheimnis wird nicht gespeichert")
        self.assertTrue(db.one("SELECT 1 FROM audit_log WHERE action = 'remote.started'"))
        self.assertIn("Fernwartung gestartet", db.one("SELECT body FROM ticket_comments WHERE kind = 'system' ORDER BY id DESC LIMIT 1")["body"])
        page = c.get(f"/o/{self.org}/remote").text
        self.assertIn("aktiv bis", page)
        c.post(f"/o/{self.org}/remote/sessions/{s['id']}/end")
        s = db.one("SELECT * FROM remote_sessions")
        self.assertIsNotNone(s["ended_at"])
        self.assertEqual(FakeControl.sent[-1], {"action": "removeDeviceShare", "nodeid": "node/mesh/a1", "publicid": "PUB123"})
        self.assertIn("Fernwartung beendet", db.one("SELECT body FROM ticket_comments WHERE kind = 'system' ORDER BY id DESC LIMIT 1")["body"])

    def test_isolation_and_permissions(self):
        self._sync()
        c = self._tech()
        # Gerät einer anderen Organisation über die eigene starten → nicht gefunden
        r = c.post(f"/o/{self.org}/remote/connect", {"node": "node/mesh/b1"})
        self.assertIn("err=", r.headers["location"])
        self.assertIsNone(db.one("SELECT 1 FROM remote_sessions"))
        # andere Organisation, in der man nicht Mitglied ist
        self.assertIn(c.post(f"/o/{self.other}/remote/connect", {"node": "node/mesh/b1"}).status_code, (403, 404))
        # Anwender und Nur-Lesen: keine Fernwartung
        for role, mail in (("member", "anna@kunde-a.de"), ("readonly", "ro@kunde-a.de")):
            u = self._tech(mail, role)
            self.assertIn(u.get(f"/o/{self.org}/remote").status_code, (403, 404), role)
            self.assertIn(u.post(f"/o/{self.org}/remote/connect", {"node": "node/mesh/a1"}).status_code, (403, 404), role)
            self.assertNotIn("Fernwartung", u.get(f"/o/{self.org}/").text, role)
        self.assertIsNone(db.one("SELECT 1 FROM remote_sessions"))

    def test_disable_per_org_ends_sessions(self):
        self._sync()
        admin = self._tech("chef@kunde-a.de", "org_admin")
        admin.post(f"/o/{self.org}/remote/connect", {"node": "node/mesh/a1"})
        self.assertEqual(db.one("SELECT count(*) AS n FROM remote_sessions WHERE ended_at IS NULL")["n"], 1)
        admin.post(f"/o/{self.org}/remote/settings", {"enabled": "0"})
        self.assertEqual(db.one("SELECT count(*) AS n FROM remote_sessions WHERE ended_at IS NULL")["n"], 0)
        r = admin.post(f"/o/{self.org}/remote/connect", {"node": "node/mesh/a1"})
        self.assertIn("ausgeschaltet", r.headers["location"].replace("%20", " "))
        # Techniker darf nicht ein-/ausschalten
        tech = self._tech()
        self.assertIn(tech.post(f"/o/{self.org}/remote/settings", {"enabled": "1"}).status_code, (403, 404))

    def test_expire_sessions(self):
        self._sync()
        u = db.one("SELECT * FROM users LIMIT 1") or {"id": None, "email": "x@y"}
        sess, _url = mesh.start_session(self.org, "node/mesh/a1", {"id": u["id"], "email": "x@y"})
        with db.tx() as con:
            con.execute("UPDATE remote_sessions SET expires_at = now() - interval '1 minute'")
        self.assertEqual(mesh.expire_sessions(), 1)
        self.assertEqual(db.one("SELECT ended_by FROM remote_sessions")["ended_by"], "abgelaufen")

    def test_agent_download_endpoint(self):
        from fastapi.testclient import TestClient
        from app.server.app import app
        tc = TestClient(app, base_url="http://localhost")
        self.assertEqual(tc.get("/agent/v1/remote/agent?os=windows").status_code, 401)
        h = {"Authorization": f"Bearer {self.cred}"}      # Agent von Kunde B (zuletzt registriert)
        with mock.patch.object(mesh, "_get", return_value=b"MZ" + b"\0" * 200_000) as g:
            r = tc.get("/agent/v1/remote/agent?os=windows", headers=h)
            self.assertEqual((r.status_code, len(r.content)), (200, 200_002))
            self.assertIn(f"meshid={self.gb.split('/')[-1]}", g.call_args[0][0], "Installer immer für die eigene Organisation")
            self.assertIn("key=k", g.call_args[0][0])
        with db.tx() as con:
            con.execute("UPDATE organizations SET remote_enabled = false WHERE id = %s", (self.other,))
        self.assertEqual(tc.get("/agent/v1/remote/agent?os=windows", headers=h).status_code, 403)
        self.assertTrue(db.one("SELECT 1 FROM audit_log WHERE action = 'agent.remote_installer'"))

    def test_new_session_ends_own_old_session(self):
        self._sync()
        u = {"id": None, "email": "tech@x.de"}
        with db.tx() as con:
            uid = con.execute("INSERT INTO users (email, display_name, status) VALUES ('tech@x.de', 'Tech', 'active') RETURNING id").fetchone()["id"]
        u["id"] = uid
        mesh.start_session(self.org, "node/mesh/a1", u)
        mesh.start_session(self.org, "node/mesh/a1", u)
        rows = db.all_("SELECT ended_by FROM remote_sessions ORDER BY id")
        self.assertEqual([r["ended_by"] for r in rows], ["durch neue Sitzung ersetzt", ""])
        self.assertEqual(sum(1 for x in FakeControl.sent if x["action"] == "removeDeviceShare"), 1)

    def test_mesh_unreachable_is_reported(self):
        self._sync()
        c = self._tech()
        FakeControl.fail = "MeshCentral nicht erreichbar: Verbindung abgelehnt"
        r = c.post(f"/o/{self.org}/remote/connect", {"node": "node/mesh/a1"})
        self.assertIn("err=", r.headers["location"])
        self.assertFalse(mesh.status()["ok"])


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class RemoteDisabledTests(unittest.TestCase):
    def test_not_configured(self):
        reset_db()
        org = repo.create_organization("Kunde")
        self.assertFalse(mesh.enabled())
        self.assertEqual(mesh.sync(), {"nodes": 0, "linked": 0})
        make_user("tech@x.de", org=org, role="technician")
        c = Client()
        self.addCleanup(c.close)
        c.login("tech@x.de")
        enable_mfa(c)
        self.assertIn("noch nicht eingerichtet", c.get(f"/o/{org}/remote").text)


if __name__ == "__main__":
    unittest.main()
