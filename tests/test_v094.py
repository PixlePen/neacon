"""Neacon 0.9.4: Software-Inventar, Update-Status, signierte Agent-Selbstaktualisierung, SNMP-Bandbreite und -Traps."""
import base64
import hashlib
import io
import json
import os
import shutil
import socket
import subprocess
import tarfile
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

try:
    from test_server import TEST_DB, Client, enable_mfa, make_user, reset_db
except ImportError:
    from tests.test_server import TEST_DB, Client, enable_mfa, make_user, reset_db

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.agent import selfupdate
from app.snmp_check import add_rates

KEY = Ed25519PrivateKey.generate()
PUB = base64.b64encode(KEY.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def signed(payload: dict, key=KEY) -> dict:
    raw = json.dumps(payload, sort_keys=True).encode()
    return {"payload": base64.b64encode(raw).decode(), "signature": base64.b64encode(key.sign(raw)).decode()}


def pkg_entry(name: str, data: bytes) -> dict:
    return {"file": name, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}


def linux_tarball(marker: str) -> bytes:
    buf = io.BytesIO()
    script = f"#!/bin/bash\necho upgraded > '{marker}'\necho \"$@\" >> '{marker}'\n".encode()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo("neacon-agent/install.sh")
        info.size, info.mode = len(script), 0o755
        tar.addfile(info, io.BytesIO(script))
    return buf.getvalue()


class SelfUpdateVerifyTests(unittest.TestCase):
    def feed(self, **over):
        p = {"app": "Neacon Agent", "version": "0.9.9", "windows": pkg_entry("Neacon-Agent-Setup-0.9.9.exe", b"MZxx"),
             "linux": pkg_entry("neacon-agent-0.9.9-linux.tar.gz", b"\x1f\x8bxx")}
        p.update(over)
        return p

    def test_signature_version_and_fields(self):
        pkg = selfupdate.verify_feed(signed(self.feed()), "linux", current="0.9.4", public_key=PUB)
        self.assertEqual((pkg["version"], pkg["file"]), ("0.9.9", "neacon-agent-0.9.9-linux.tar.gz"))
        other = Ed25519PrivateKey.generate()
        with self.assertRaisesRegex(selfupdate.UpdateError, "Signatur"):
            selfupdate.verify_feed(signed(self.feed(), other), "linux", current="0.9.4", public_key=PUB)
        tampered = signed(self.feed())
        tampered["payload"] = base64.b64encode(json.dumps(self.feed(version="1.0.0")).encode()).decode()
        with self.assertRaises(selfupdate.UpdateError):
            selfupdate.verify_feed(tampered, "linux", current="0.9.4", public_key=PUB)
        with self.assertRaisesRegex(selfupdate.UpdateError, "nicht neuer"):
            selfupdate.verify_feed(signed(self.feed(version="0.9.3")), "linux", current="0.9.4", public_key=PUB)
        with self.assertRaisesRegex(selfupdate.UpdateError, "gehört nicht"):
            selfupdate.verify_feed(signed(self.feed(app="Neacon")), "linux", current="0.9.4", public_key=PUB)
        with self.assertRaisesRegex(selfupdate.UpdateError, "Dateiname"):
            selfupdate.verify_feed(signed(self.feed(linux={**pkg_entry("x", b"1"), "file": "../../etc/passwd"})), "linux",
                                   current="0.9.4", public_key=PUB)

    def test_apply_linux_verifies_again_and_runs_install(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        marker = d / "marker.txt"
        tgz = linux_tarball(str(marker))
        feed = signed({"app": "Neacon Agent", "version": "0.9.9", "linux": pkg_entry("neacon-agent-0.9.9-linux.tar.gz", tgz)})
        root = d / "opt"
        (root / "app").mkdir(parents=True)
        (root / "app" / "config.py").write_text('APP_VERSION = "0.9.4"\n')
        upd = d / "update"
        upd.mkdir()

        def stage(data=tgz, version="0.9.9"):
            (upd / "neacon-agent-0.9.9-linux.tar.gz").write_bytes(data)
            (upd / "feed.json").write_text(json.dumps(feed))
            (upd / "package").write_text("neacon-agent-0.9.9-linux.tar.gz")
            (upd / "ready").write_text(version)

        with mock.patch.object(selfupdate, "UPDATE_PUBLIC_KEY", PUB):
            stage(tgz[:-3] + b"bad")                     # manipuliertes Paket
            self.assertEqual(selfupdate.apply_linux(upd, root), 1)
            self.assertFalse(marker.exists(), "nichts ausgeführt")
            self.assertFalse((upd / "ready").exists())
            stage()
            self.assertEqual(selfupdate.apply_linux(upd, root), 0)
            self.assertEqual(marker.read_text().split(), ["upgraded", "--upgrade"])
            self.assertEqual(sorted(p.name for p in upd.iterdir()), [], "aufgeräumt")
            marker.unlink()
            (root / "app" / "config.py").write_text('APP_VERSION = "1.0.0"\n')   # installiert ist schon neuer
            stage()
            self.assertEqual(selfupdate.apply_linux(upd, root), 1)
            self.assertFalse(marker.exists(), "kein Zurückstufen")
            self.assertEqual(selfupdate.apply_linux(upd, root), 0, "ohne ready nichts zu tun")

    def test_unsafe_tar_rejected(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            info = tarfile.TarInfo("../evil.sh")
            info.size = 1
            tar.addfile(info, io.BytesIO(b"x"))
        (d / "a.tgz").write_bytes(buf.getvalue())
        with self.assertRaisesRegex(selfupdate.UpdateError, "Unzulässig"):
            selfupdate._extract(d / "a.tgz", d / "x")
        self.assertFalse((d / "evil.sh").exists())

    def test_run_linux_stages_for_root_service(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        tgz = linux_tarball("/nonexistent")
        feed = signed({"app": "Neacon Agent", "version": "0.9.9", "linux": pkg_entry("neacon-agent-0.9.9-linux.tar.gz", tgz)})

        class FakeClient:
            def call(self, method, path, body=None, timeout=10):
                return feed

            def download(self, path, dest, max_bytes=0, timeout=0):
                Path(dest).write_bytes(tgz)
                return len(tgz)
        with mock.patch.object(selfupdate, "UPDATE_PUBLIC_KEY", PUB), mock.patch.object(selfupdate, "APP_VERSION", "0.9.4"):
            msg = selfupdate.run(FakeClient(), "0.9.9", "linux", d)
            self.assertIn("übergeben", msg)
            self.assertEqual((d / "ready").read_text(), "0.9.9")
            with self.assertRaisesRegex(selfupdate.UpdateError, "Angeboten"):
                selfupdate.run(FakeClient(), "0.9.8", "linux", d)


class RateTests(unittest.TestCase):
    def test_rates_wrap_and_reboot(self):
        prev = {"ctr_at": 1000.0, "ports": [{"idx": "1", "rxc": 1000, "txc": 2000, "c64": True, "physical": True, "oper": "up"},
                                             {"idx": "2", "rxc": 2 ** 32 - 100, "txc": 50, "c64": False, "physical": True, "oper": "up"},
                                             {"idx": "3", "rxc": 10 ** 12, "txc": 10 ** 12, "c64": True, "physical": True, "oper": "up"}]}
        cur = {"ctr_at": 1010.0, "ports": [{"idx": "1", "rxc": 11000, "txc": 4500, "c64": True, "physical": True, "oper": "up"},
                                            {"idx": "2", "rxc": 900, "txc": 50, "c64": False, "physical": True, "oper": "up"},
                                            {"idx": "3", "rxc": 5, "txc": 5, "c64": True, "physical": True, "oper": "up"}],
               "values": {"ports_up": 3}}
        add_rates(cur, prev)
        p1, p2, p3 = cur["ports"]
        self.assertEqual((p1["rx_bps"], p1["tx_bps"]), (8000, 2000))
        self.assertEqual(p2["rx_bps"], 800, "32-Bit-Überlauf")
        self.assertNotIn("rx_bps", p3, "Gerät neu gestartet → keine Fantasiewerte")
        self.assertEqual((cur["values"]["rx_total"], cur["values"]["tx_total"]), (8800, 2000))
        self.assertEqual(cur["values"]["rx:1"], 8000)
        fresh = {"ctr_at": 5000.0, "ports": [{"idx": "1", "rxc": 1, "txc": 1}], "values": {}}
        add_rates(fresh, cur)
        self.assertEqual(fresh["values"], {}, "zu großer Abstand → keine Rate")


if TEST_DB:
    from app.server import agent_updates, alerts, db, repo, software, traps
    from app.server.monitor_config import seal


def enroll(org, host, platform="windows", version="0.9.4"):
    from fastapi.testclient import TestClient
    from app.server import agents
    from app.server.app import app
    tc = TestClient(app, base_url="http://localhost")
    _, code, _ = agents.create_enrollment(org, "t@t", host, False)
    r = tc.post("/agent/v1/enroll", json={"code": code, "hostname": host, "platform": platform, "version": version})
    h = {"Authorization": f"Bearer {r.json()['credential']}"}
    tc.post("/agent/v1/heartbeat", headers=h, json={"version": version})
    return tc, r.json()["agent_id"], h


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class InventoryTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        self.org = repo.create_organization("Kunde A")
        self.other = repo.create_organization("Kunde B")
        self.tc, self.aid, self.h = enroll(self.org, "PC-ANNA")
        _, self.bid, self.bh = enroll(self.other, "PC-BOB")

    def test_software_store_search_isolation(self):
        items = [{"name": "7-Zip 24.08", "version": "24.08", "publisher": "Igor Pavlov", "installed": "2026-01-02"},
                 {"name": "Google Chrome", "version": "130.0", "publisher": "Google LLC", "installed": ""}]
        r = self.tc.post("/agent/v1/software", headers=self.h, json={"hash": "abc", "items": items})
        self.assertEqual(r.json()["count"], 2)
        self.tc.post("/agent/v1/software", headers=self.bh, json={"hash": "x", "items": [{"name": "Google Chrome", "version": "129"}]})
        self.assertEqual(self.tc.post("/agent/v1/software", json={"items": []}).status_code, 401)
        hb = self.tc.post("/agent/v1/heartbeat", headers=self.h, json={"version": "0.9.4"}).json()
        self.assertEqual((hb["software_hash"], hb["software_refresh"]), ("abc", False))
        hits = software.search(self.org, "chrome")
        self.assertEqual([(h["agent_name"], h["version"]) for h in hits], [("PC-ANNA", "130.0")], "nur eigene Organisation")
        self.assertEqual(software.search(self.org, "c"), [], "mindestens 2 Zeichen")
        self.assertEqual(software.search(self.org, "%"), [], "Platzhalter werden nicht ausgewertet")
        # Web
        make_user("tech@a.de", org=self.org, role="technician")
        c = Client()
        self.addCleanup(c.close)
        c.login("tech@a.de")
        enable_mfa(c)
        self.assertIn("7-Zip", c.get(f"/o/{self.org}/agents/{self.aid}").text)
        page = c.get(f"/o/{self.org}/software?q=chrome").text
        self.assertIn("PC-ANNA", page)
        self.assertNotIn("PC-BOB", page)
        self.assertEqual(c.post(f"/o/{self.org}/agents/{self.aid}/software/refresh").status_code, 303)
        self.assertTrue(self.tc.post("/agent/v1/heartbeat", headers=self.h, json={}).json()["software_refresh"])
        self.tc.post("/agent/v1/software", headers=self.h, json={"hash": "abc2", "items": items[:1]})
        self.assertFalse(self.tc.post("/agent/v1/heartbeat", headers=self.h, json={}).json()["software_refresh"])
        self.assertEqual(db.one("SELECT software_count FROM agents WHERE id = %s", (self.aid,))["software_count"], 1)

    def test_update_status_and_warnings(self):
        st = {"source": "Windows Update", "pending": 3, "security": 2, "reboot_required": True,
              "titles": ["[Sicherheit] KB5040442", "Defender"], "last_installed": "2026-10-01T10:00:00+00:00"}
        self.assertEqual(self.tc.post("/agent/v1/updates", headers=self.h, json={"status": st}).status_code, 200)
        a = db.one("SELECT * FROM agents WHERE id = %s", (self.aid,))
        self.assertIsNotNone(a["security_since"])
        # 0.9.7: sofort als Info sichtbar (Updates und Neustart getrennt), Warnung erst nach 14 bzw. 7 Tagen
        sev = {r["alert_key"].rsplit(":", 1)[-1]: r["severity"] for r in db.all_("SELECT * FROM alerts WHERE closed_at IS NULL")}
        self.assertEqual(sev, {"updates": "info", "reboot": "info"})
        self.assertEqual(software.evaluate(), 0, "nicht doppelt")
        with db.tx() as con:
            con.execute("UPDATE agents SET security_since = now() - interval '15 days', reboot_since = now() - interval '8 days' WHERE id = %s", (self.aid,))
        self.assertEqual(software.evaluate(), 2)
        al = db.one("SELECT * FROM alerts WHERE closed_at IS NULL AND alert_key = %s", (f"agent:{self.aid}:updates",))
        self.assertEqual((al["severity"], al["agent_id"]), ("warning", self.aid))
        self.assertIn("seit 15 Tagen", al["last_message"])
        self.assertEqual(software.evaluate(), 0, "nicht doppelt")
        self.tc.post("/agent/v1/updates", headers=self.h, json={"status": {**st, "security": 0, "pending": 0, "reboot_required": False}})
        self.assertEqual(software.evaluate(), 0, "beim Eintreffen schon erledigt")
        self.assertIsNone(db.one("SELECT 1 FROM alerts WHERE closed_at IS NULL"))
        self.assertTrue(db.one("SELECT 1 FROM events WHERE event_type = 'problem_ok'"))


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class AgentUpdateServerTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.exe, self.tgz = b"MZ" + b"\0" * 1000, b"\x1f\x8b" + b"\0" * 500
        (self.dir / "Neacon-Agent-Setup-0.9.9.exe").write_bytes(self.exe)
        (self.dir / "neacon-agent-0.9.9-linux.tar.gz").write_bytes(self.tgz)
        (self.dir / "agent-update.json").write_text(json.dumps(signed({
            "app": "Neacon Agent", "version": "0.9.9", "windows": pkg_entry("Neacon-Agent-Setup-0.9.9.exe", self.exe),
            "linux": pkg_entry("neacon-agent-0.9.9-linux.tar.gz", self.tgz)})))
        for p in (mock.patch.object(agent_updates, "RELEASE_DIR", self.dir), mock.patch.object(agent_updates, "UPDATE_PUBLIC_KEY", PUB)):
            p.start()
            self.addCleanup(p.stop)
        agent_updates._cache.clear()
        self.addCleanup(agent_updates._cache.clear)
        self.org = repo.create_organization("Kunde")

    def test_offer_policy_and_files(self):
        tc, aid, h = enroll(self.org, "PC1", version="0.9.4")
        with db.tx() as con:
            con.execute("UPDATE agents SET update_offered_at = NULL WHERE id = %s", (aid,))
        hb = tc.post("/agent/v1/heartbeat", headers=h, json={"version": "0.9.4"}).json()
        self.assertEqual(hb["update"], {"version": "0.9.9"})
        self.assertIsNone(tc.post("/agent/v1/heartbeat", headers=h, json={"version": "0.9.4"}).json()["update"], "gedrosselt")
        feed = tc.get("/agent/v1/self-update", headers=h).json()
        self.assertEqual(selfupdate.verify_feed(feed, "windows", current="0.9.4", public_key=PUB)["version"], "0.9.9")
        f = tc.get("/agent/v1/self-update/file?os=windows", headers=h)
        self.assertEqual(f.content, self.exe)
        self.assertEqual(tc.get("/agent/v1/self-update").status_code, 401)
        # automatisch aus → nur auf Anforderung
        with db.tx() as con:
            con.execute("UPDATE organizations SET agent_auto_update = false")
            con.execute("UPDATE agents SET update_offered_at = NULL")
        self.assertIsNone(tc.post("/agent/v1/heartbeat", headers=h, json={"version": "0.9.4"}).json()["update"])
        agent_updates.request(self.org, [aid])
        self.assertEqual(tc.post("/agent/v1/heartbeat", headers=h, json={"version": "0.9.4"}).json()["update"], {"version": "0.9.9"})
        # Agent meldet neue Version → Zustand zurückgesetzt, Ereignis
        tc.post("/agent/v1/heartbeat", headers=h, json={"version": "0.9.9"})
        a = db.one("SELECT * FROM agents WHERE id = %s", (aid,))
        self.assertEqual((a["update_state"], a["update_requested_at"]), ("", None))
        self.assertTrue(db.one("SELECT 1 FROM events WHERE event_type = 'agent_update'"))
        # Fehler melden
        tc.post("/agent/v1/self-update/status", headers=h, json={"state": "fehler", "message": "Prüfsumme", "version": "1.0"})
        self.assertIn("Prüfsumme", db.one("SELECT update_state FROM agents WHERE id = %s", (aid,))["update_state"])

    def test_old_agents_and_bad_feed(self):
        tc, aid, h = enroll(self.org, "ALT", version="0.9.3")
        with db.tx() as con:
            con.execute("UPDATE agents SET update_offered_at = NULL")
        self.assertIsNone(tc.post("/agent/v1/heartbeat", headers=h, json={"version": "0.9.3"}).json()["update"],
                          "0.9.3 kann sich nicht selbst aktualisieren")
        (self.dir / "agent-update.json").write_text(json.dumps(signed({"app": "Neacon Agent", "version": "0.9.9",
                                                                        "windows": pkg_entry("fehlt.exe", b"MZ")})))
        agent_updates._cache.clear()
        self.assertIsNone(agent_updates.manifest(), "Datei fehlt → kein Angebot")
        (self.dir / "agent-update.json").write_text(json.dumps(signed({"app": "Neacon Agent", "version": "0.9.9"},
                                                                        Ed25519PrivateKey.generate())))
        agent_updates._cache.clear()
        self.assertIsNone(agent_updates.feed(), "fremde Signatur → kein Angebot")

    def test_web_buttons(self):
        tc, aid, h = enroll(self.org, "PC1", version="0.9.4")
        make_user("chef@k.de", org=self.org, role="org_admin")
        c = Client()
        self.addCleanup(c.close)
        c.login("chef@k.de")
        enable_mfa(c)
        page = c.get(f"/o/{self.org}/agents").text
        self.assertIn("auf 0.9.9 aktualisieren", page)
        self.assertEqual(c.post(f"/o/{self.org}/agent-updates").status_code, 303)
        self.assertIsNotNone(db.one("SELECT update_requested_at FROM agents WHERE id = %s", (aid,))["update_requested_at"])
        c.post(f"/o/{self.org}/agent-updates/auto", {"on": "0"})
        self.assertFalse(db.one("SELECT agent_auto_update FROM organizations WHERE id = %s", (self.org,))["agent_auto_update"])
        self.assertIn("Agent auf 0.9.9 aktualisieren", c.get(f"/o/{self.org}/agents/{aid}").text)


@unittest.skipUnless(TEST_DB and shutil.which("snmptrap"), "Test-DB oder snmptrap fehlt")
class TrapTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        self.org = repo.create_organization("Kunde")
        self.other = repo.create_organization("Anderer Kunde")
        self.mid = self._monitor(self.org, "Switch Büro", "geheim1")
        self.oid = self._monitor(self.other, "Switch fremd", "anders2")   # gleiche IP, andere Community
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        self.port = s.getsockname()[1]
        s.close()
        self.listener = traps.Listener(port=self.port, host="127.0.0.1")
        self.assertTrue(self.listener.bind())
        self.listener.start()
        self.addCleanup(self.listener.stop.set)

    def _monitor(self, org, name, community):
        cfg = seal("snmp", {"host": "127.0.0.1", "port": 161, "version": "2c", "community": community, "profile": "switch"})
        with db.tx() as con:
            return con.execute("""INSERT INTO monitors (organization_id, name, kind, target, config, interval_seconds)
                                  VALUES (%s, %s, 'snmp', '127.0.0.1', %s, 60) RETURNING id""",
                               (org, name, json.dumps(cfg))).fetchone()["id"]

    def _send(self, *args):
        subprocess.run(args, check=True, capture_output=True, timeout=15)
        for _ in range(50):
            time.sleep(0.1)
            if db.one("SELECT count(*) AS n FROM snmp_traps")["n"] >= getattr(self, "_expect", 1):
                return

    def test_v2c_v1_inform_and_isolation(self):
        dest = f"127.0.0.1:{self.port}"
        self._expect = 1
        self._send("snmptrap", "-v", "2c", "-c", "geheim1", dest, "", "1.3.6.1.6.3.1.1.5.3",
                   "1.3.6.1.2.1.2.2.1.1.4", "i", "4", "1.3.6.1.2.1.31.1.1.1.1.4", "s", "Gi0/4")
        t = db.one("SELECT * FROM snmp_traps")
        self.assertEqual((t["monitor_id"], t["organization_id"]), (self.mid, self.org), "nur die Prüfung mit passender Community")
        self.assertIn("linkDown", t["summary"])
        self.assertIn("Gi0/4", t["summary"])
        e = db.one("SELECT * FROM events WHERE event_type = 'snmp_trap'")
        self.assertEqual(e["monitor_id"], self.mid)
        self.assertIsNotNone(db.one("SELECT check_requested_at FROM monitors WHERE id = %s", (self.mid,))["check_requested_at"])
        # falsche Community → ignoriert
        self._expect = 2
        self._send("snmptrap", "-v", "2c", "-c", "falsch", dest, "", "1.3.6.1.6.3.1.1.5.4")
        self.assertEqual(db.one("SELECT count(*) AS n FROM snmp_traps")["n"], 1)
        # v1-Trap (coldStart) für die andere Organisation
        self._send("snmptrap", "-v", "1", "-c", "anders2", dest, "1.3.6.1.4.1.8072", "127.0.0.1", "0", "0", "")
        self.assertEqual(db.one("SELECT monitor_id FROM snmp_traps ORDER BY id DESC LIMIT 1")["monitor_id"], self.oid)
        self.assertIn("coldStart", db.one("SELECT summary FROM snmp_traps ORDER BY id DESC LIMIT 1")["summary"])
        # Inform: snmpinform wartet auf die Antwort – ohne Antwort schlägt es fehl
        self._expect = 3
        r = subprocess.run(["snmpinform", "-v", "2c", "-c", "geheim1", "-r", "0", "-t", "3", dest, "", "1.3.6.1.2.1.33.2.1"],
                           capture_output=True, timeout=15)
        self.assertEqual(r.returncode, 0, r.stderr)
        time.sleep(0.5)
        self.assertIn("USV auf Batterie", db.one("SELECT summary FROM snmp_traps ORDER BY id DESC LIMIT 1")["summary"])

    def test_event_throttle(self):
        parsed = {"version": "2c", "community": b"geheim1", "trap_oid": "1.3.6.1.6.3.1.1.5.3", "varbinds": {}}
        for _ in range(3):
            traps.handle("127.0.0.1", parsed)
        self.assertEqual(db.one("SELECT count(*) AS n FROM snmp_traps")["n"], 3)
        self.assertEqual(db.one("SELECT count(*) AS n FROM events WHERE event_type = 'snmp_trap'")["n"], 1, "gleiche Trap-Art: 1 Meldung je 5 min")


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class StagingTests(AgentUpdateServerTests):
    """Gestaffelt: erst das Testgerät, die übrigen 24 h nachdem das Testgerät die neue Version meldet."""

    def _hb(self, tc, h, version="0.9.4"):
        return tc.post("/agent/v1/heartbeat", headers=h, json={"version": version}).json()["update"]

    def _reset(self):
        with db.tx() as con:
            con.execute("UPDATE agents SET update_offered_at = NULL")

    def test_pilot_first_then_rest_after_24h(self):
        tc1, a1, h1 = enroll(self.org, "PC1")        # am längsten registriert → Testgerät
        tc2, a2, h2 = enroll(self.org, "PC2")
        tcl, al, hl = enroll(self.org, "LNX1", platform="linux")   # eigenes Testgerät für Linux
        self._reset()
        self.assertIsNone(self._hb(tc2, h2), "PC2 wartet auf das Testgerät")
        self.assertEqual(self._hb(tc1, h1), {"version": "0.9.9"}, "Testgerät zuerst")
        self.assertEqual(self._hb(tcl, hl), {"version": "0.9.9"}, "Linux hat ein eigenes Testgerät")
        self._hb(tc1, h1, "0.9.9")                    # Testgerät ist aktualisiert
        self._reset()
        self.assertIsNone(self._hb(tc2, h2), "noch keine 24 h")
        st = agent_updates.stage_status(self.org)
        self.assertIn("folgen ab", next(x for x in st if x["platform"] == "windows")["text"])
        with db.tx() as con:
            con.execute("UPDATE agents SET version_changed_at = now() - interval '25 hours' WHERE id = %s", (a1,))
        self.assertEqual(self._hb(tc2, h2), {"version": "0.9.9"}, "nach 24 h folgen die übrigen")

    def test_explicit_pilot_and_manual(self):
        tc1, a1, h1 = enroll(self.org, "PC1")
        tc2, a2, h2 = enroll(self.org, "PC2")
        make_user("chef@k.de", org=self.org, role="org_admin")
        c = Client()
        self.addCleanup(c.close)
        c.login("chef@k.de")
        enable_mfa(c)
        c.post(f"/o/{self.org}/agent-updates/pilot", {"pilot": str(a2)})
        self.assertEqual(db.one("SELECT agent_pilot_id FROM organizations WHERE id = %s", (self.org,))["agent_pilot_id"], a2)
        self._reset()
        self.assertIsNone(self._hb(tc1, h1))
        self.assertEqual(self._hb(tc2, h2), {"version": "0.9.9"})
        self.assertIn("Testgerät", c.get(f"/o/{self.org}/agents").text)
        agent_updates.request(self.org, [a1])           # „Jetzt aktualisieren“ übergeht die Staffelung
        self.assertEqual(self._hb(tc1, h1), {"version": "0.9.9"})


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class ScriptTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        from app.server import scripts
        self.S = scripts
        self.org = repo.create_organization("Kunde")
        self.other = repo.create_organization("Andere")
        self.tc, self.win, self.hw = enroll(self.org, "PC1", "windows")
        _tc, self.lnx, self.hl = enroll(self.org, "SRV1", "linux")
        self.sid = scripts.save(self.org, scripts.validate("Hallo", "", "powershell", "Write-Output 'Hallo'", 60), "t")
        self.bid = scripts.save(self.org, scripts.validate("Bash", "", "bash", "echo hallo; id -u; exit 3", 60), "t")

    def test_disabled_by_default_and_signature(self):
        from app.agent import scripts as AS
        s = self.S.get(self.org, self.sid)
        with self.assertRaisesRegex(self.S.ScriptError, "ausgeschaltet"):
            self.S.run(self.org, s, [self.win], "t")
        with db.tx() as con:
            con.execute("UPDATE organizations SET scripts_enabled = true WHERE id = %s", (self.org,))
        with self.assertRaisesRegex(self.S.ScriptError, "nur Windows"):
            self.S.run(self.org, s, [self.lnx], "t")
        [run_id] = self.S.run(self.org, s, [self.win], "Techniker")
        hb = self.tc.post("/agent/v1/heartbeat", headers=self.hw, json={"version": "0.9.4", "scripts": "ok"}).json()
        key = hb["script_key"]
        [job] = [j for j in hb["jobs"] if j["kind"] == "script"]
        data = AS.verify(job, key, self.win)
        self.assertEqual((data["body"], data["run_id"], data["shell"]), ("Write-Output 'Hallo'", run_id, "powershell"))
        with self.assertRaisesRegex(AS.ScriptRefused, "anderes Gerät"):
            AS.verify(job, key, self.lnx)
        bad = dict(job, script=job["script"].replace("Hallo", "Böse"))
        with self.assertRaisesRegex(AS.ScriptRefused, "Signatur"):
            AS.verify(bad, key, self.win)
        other_key = base64.b64encode(Ed25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
        with self.assertRaisesRegex(AS.ScriptRefused, "Signatur"):
            AS.verify(job, other_key, self.win)
        with self.assertRaisesRegex(AS.ScriptRefused, "abgelaufen"):
            AS.verify(job, key, self.win, now=time.time() + 86400)
        # Ergebnis melden
        self.tc.post(f"/agent/v1/jobs/{job['id']}", headers=self.hw, json={"state": "running"})
        self.assertEqual(db.one("SELECT state FROM script_runs")["state"], "läuft")
        self.tc.post(f"/agent/v1/jobs/{job['id']}", headers=self.hw, json={"state": "done", "exit_code": 0, "output": "Hallo\n"})
        r = self.S.get_run(self.org, run_id)
        self.assertEqual((r["state"], r["exit_code"], r["output"]), ("fertig", 0, "Hallo\n"))
        self.assertTrue(db.one("SELECT 1 FROM audit_log WHERE action = 'script.finished'"))
        # zweite Meldung wird nicht mehr angenommen
        self.assertFalse(self.tc.post(f"/agent/v1/jobs/{job['id']}", headers=self.hw, json={"state": "done", "exit_code": 1}).json()["ok"])

    def test_refused_capability_and_web(self):
        with db.tx() as con:
            con.execute("UPDATE organizations SET scripts_enabled = true WHERE id = %s", (self.org,))
        # Agent meldet „lokal gesperrt“ → Server lässt nicht starten
        self.tc.post("/agent/v1/heartbeat", headers=self.hw, json={"version": "0.9.4", "scripts": "lokal gesperrt"})
        with self.assertRaisesRegex(self.S.ScriptError, "lokal gesperrt"):
            self.S.run(self.org, self.S.get(self.org, self.sid), [self.win], "t")
        self.tc.post("/agent/v1/heartbeat", headers=self.hw, json={"version": "0.9.4", "scripts": "ok"})
        make_user("tech@k.de", org=self.org, role="technician")
        make_user("anna@k.de", org=self.org, role="member")
        t = Client()
        self.addCleanup(t.close)
        t.login("tech@k.de")
        enable_mfa(t)
        for url in (f"/o/{self.org}/scripts", f"/o/{self.org}/scripts/new", f"/o/{self.org}/scripts/{self.sid}",
                    f"/o/{self.org}/agents/{self.win}"):
            self.assertEqual(t.get(url).status_code, 200, url)
        r = t.post(f"/o/{self.org}/scripts/run", {"script": str(self.sid), "agents": str(self.win), "back": f"/o/{self.org}/agents/{self.win}"})
        run = db.one("SELECT * FROM script_runs")
        self.assertEqual(r.headers["location"].split("?")[0], f"/o/{self.org}/scripts/runs/{run['id']}")
        self.assertEqual(t.get(f"/o/{self.org}/scripts/runs/{run['id']}").status_code, 200)
        self.assertTrue(db.one("SELECT 1 FROM audit_log WHERE action = 'script.run'"))
        # Techniker darf nicht ein-/ausschalten, Anwender sieht nichts
        self.assertIn(t.post(f"/o/{self.org}/scripts/settings", {"enabled": "0"}).status_code, (403, 404))
        a = Client()
        self.addCleanup(a.close)
        a.login("anna@k.de")
        self.assertIn(a.get(f"/o/{self.org}/scripts").status_code, (403, 404))
        self.assertIn(a.post(f"/o/{self.org}/scripts/{self.sid}/run", {"agents": str(self.win)}).status_code, (403, 404))
        # fremde Organisation: Gerät nicht gefunden
        _tc, foreign, _h = enroll(self.other, "FREMD", "windows")
        with self.assertRaisesRegex(self.S.ScriptError, "nicht gefunden"):
            self.S.run(self.org, self.S.get(self.org, self.sid), [foreign], "t")
        # Ausschalten bricht wartende Aufträge ab
        self.S.run(self.org, self.S.get(self.org, self.sid), [self.win], "t")
        with db.tx() as con:
            con.execute("UPDATE organizations SET scripts_enabled = false WHERE id = %s", (self.org,))
            con.execute("UPDATE agent_jobs SET state = 'expired' WHERE state = 'queued'")
        self.S.sync_expired()
        self.assertEqual(db.one("SELECT count(*) AS n FROM script_runs WHERE state = 'abgelaufen'")["n"], 2)

    def test_jobs_delivered_without_probe(self):
        with db.tx() as con:
            con.execute("UPDATE organizations SET scripts_enabled = true WHERE id = %s", (self.org,))
            con.execute("UPDATE agents SET probe_enabled = false")
        self.S.run(self.org, self.S.get(self.org, self.bid), [self.lnx], "t")
        _tc, _a, _h = None, None, None
        from fastapi.testclient import TestClient
        from app.server.app import app
        hb = TestClient(app, base_url="http://localhost").post("/agent/v1/heartbeat", headers=self.hl, json={"version": "0.9.4"}).json()
        self.assertEqual([j["kind"] for j in hb["jobs"]], ["script"])


@unittest.skipIf(os.name != "posix" or os.geteuid() != 0, "nur Linux als root")
class ScriptExecutionTests(unittest.TestCase):
    """Echte Ausführung (bash) und Root-Dienst mit Auftragsordnern."""

    def setUp(self):
        from app.agent import scripts as AS
        self.AS = AS
        self.key = Ed25519PrivateKey.generate()
        self.pub = base64.b64encode(self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def job(self, body, job_id=7, agent_id=42, timeout=20, shell="bash"):
        payload = {"v": 1, "kind": "script", "job_id": job_id, "run_id": 1, "agent_id": agent_id, "shell": shell, "body": body,
                   "timeout": timeout, "name": "Test", "expires": int(time.time()) + 600}
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        return {"id": job_id, "script": raw.decode(), "sig": base64.b64encode(self.key.sign(raw)).decode()}

    def test_execute_output_exitcode_timeout(self):
        data = self.AS.verify(self.job("echo hallo; echo fehler >&2; exit 3"), self.pub, 42)
        code, out = self.AS.execute(data, self.tmp / "w")
        self.assertEqual(code, 3)
        self.assertIn("hallo", out)
        self.assertIn("fehler", out)
        data = self.AS.verify(self.job("sleep 30 & sleep 30", timeout=5), self.pub, 42)
        t0 = time.time()
        code, out = self.AS.execute(data, self.tmp / "w")
        self.assertIsNone(code)
        self.assertIn("Zeitlimit", out)
        self.assertLess(time.time() - t0, 15, "Prozessgruppe wird beendet")
        self.assertEqual(list((self.tmp / "w").iterdir()), [], "Skriptdatei wird gelöscht")

    def test_root_runner(self):
        runner = self.tmp / "runner"
        (runner / "in").mkdir(parents=True)
        (runner / "out").mkdir()
        root = self.tmp / "root"
        root.mkdir()
        (root / "script.pub").write_text(self.pub)
        cfg = self.tmp / "agent.json"
        cfg.write_text(json.dumps({"agent_id": 42}))
        for j in (self.job("id -u", job_id=1), self.job("echo x", job_id=2, agent_id=99)):
            (runner / "in" / f"{j['id']}.json").write_text(json.dumps(j))
        forged = self.job("echo nett", job_id=3)
        forged["script"] = forged["script"].replace("nett", "rm -rf /tmp/x")
        (runner / "in" / "3.json").write_text(json.dumps(forged))
        with mock.patch.object(self.AS, "ROOT_DIR", root), mock.patch.object(self.AS, "WORK_DIR", self.tmp / "work"):
            self.assertEqual(self.AS.run_pending(runner, cfg), 3)
            ok = json.loads((runner / "out" / "1.json").read_text())
            self.assertEqual((ok["exit_code"], ok["output"].strip()), (0, "0"), "läuft als root")
            self.assertIn("anderes Gerät", json.loads((runner / "out" / "2.json").read_text())["error"])
            self.assertIn("Signatur", json.loads((runner / "out" / "3.json").read_text())["error"])
            self.assertEqual(list((runner / "in").iterdir()), [])
            # lokal gesperrt
            (root / "no-scripts").touch()
            j = self.job("echo x", job_id=4)
            (runner / "in" / "4.json").write_text(json.dumps(j))
            self.AS.run_pending(runner, cfg)
            self.assertIn("gesperrt", json.loads((runner / "out" / "4.json").read_text())["error"])
        self.assertTrue(self.AS.write_root_key(self.pub, self.tmp / "k" / "script.pub"))
        self.assertFalse(self.AS.write_root_key("QUFBQQ==", self.tmp / "k" / "script.pub"), "nie überschreiben")
        self.assertEqual((self.tmp / "k" / "script.pub").read_text().strip(), self.pub)


@unittest.skipUnless(TEST_DB and shutil.which("snmptrap"), "Test-DB oder snmptrap fehlt")
class AgentTrapTests(TrapTests):
    """Traps kommen am Agenten an (Receiver) und werden roh an den Server weitergeleitet – nur innerhalb seiner Organisation."""

    def setUp(self):
        reset_db()
        self.org = repo.create_organization("Kunde")
        self.other = repo.create_organization("Anderer Kunde")
        self.mid = self._monitor(self.org, "Switch Büro", "geheim1")
        self.oid = self._monitor(self.other, "Switch fremd", "geheim1")   # gleiche IP UND Community, andere Organisation
        self.tc, self.aid, self.h = enroll(self.org, "PROBE", "linux")
        from app.snmp_trap import Receiver
        self.got = []
        self.rx = Receiver(0, lambda ip, parsed, raw: self.got.append({"ip": ip, "data": base64.b64encode(raw).decode()}),
                           host="127.0.0.1")
        self.assertTrue(self.rx.bind())
        self.port = self.rx.sock.getsockname()[1]
        self.rx.start()
        self.addCleanup(self.rx.stop.set)

    def test_v2c_v1_inform_and_isolation(self):
        dest = f"127.0.0.1:{self.port}"
        subprocess.run(["snmptrap", "-v", "2c", "-c", "geheim1", dest, "", "1.3.6.1.4.1.318.0.5"], check=True, timeout=15)
        r = subprocess.run(["snmpinform", "-v", "2c", "-c", "geheim1", "-r", "0", "-t", "3", dest, "", "1.3.6.1.6.3.1.1.5.3"],
                           capture_output=True, timeout=15)
        self.assertEqual(r.returncode, 0, "Agent beantwortet Informs")
        for _ in range(30):
            if len(self.got) >= 2:
                break
            time.sleep(0.1)
        res = self.tc.post("/agent/v1/traps", headers=self.h, json={"traps": self.got}).json()
        self.assertEqual(res["accepted"], 2)
        rows = db.all_("SELECT * FROM snmp_traps ORDER BY id")
        self.assertEqual({r["monitor_id"] for r in rows}, {self.mid}, "nie die gleich konfigurierte Prüfung einer anderen Organisation")
        self.assertEqual({r["agent_id"] for r in rows}, {self.aid})
        self.assertIn("APC: auf Batterie", rows[0]["summary"])
        with db.tx() as con:
            con.execute("UPDATE agents SET probe_enabled = true")
        hb = self.tc.post("/agent/v1/heartbeat", headers=self.h, json={"version": "0.9.4"}).json()
        self.assertEqual(hb["traps"], {"enabled": True, "port": 162}, "Standort-Probe empfängt Traps")
        with db.tx() as con:
            con.execute("UPDATE agents SET probe_enabled = false")
        self.assertFalse(self.tc.post("/agent/v1/heartbeat", headers=self.h, json={"version": "0.9.4"}).json()["traps"]["enabled"])

    def test_event_throttle(self):
        self.skipTest("im Elterntest abgedeckt")


if __name__ == "__main__":
    unittest.main()
