"""Neacon 0.9.1: SNMP, Abhängigkeiten, Alarme, Vorlagen, Netzwerkscan über den Agenten."""
import json
import socket
import unittest

try:
    from test_server import TEST_DB, Client, enable_mfa, make_user, reset_db
except ImportError:
    from tests.test_server import TEST_DB, Client, enable_mfa, make_user, reset_db

from app import snmp
from app.checks import CheckConfigError
from app.snmp_check import normalize_snmp, public_config, run_snmp

SNMPD = ("127.0.0.1", 16161)


def snmpd_running() -> bool:
    try:
        snmp.Session(*SNMPD, community="public", timeout=0.5, retries=0).get(["1.3.6.1.2.1.1.5.0"])
        return True
    except (snmp.SnmpError, OSError):
        return False


HAVE_SNMPD = snmpd_running()


class BerTests(unittest.TestCase):
    def test_oid_roundtrip(self):
        for oid in ("1.3.6.1.2.1.1.5.0", "1.3.6.1.4.1.318.1.1.1.2.2.1.0", "1.3.6.1.2.1.31.1.1.1.18.1000001"):
            tag, content, _ = snmp.dec(snmp.enc_oid(oid))
            self.assertEqual(tag, snmp.OID)
            self.assertEqual(snmp.dec_oid(content), oid)

    def test_integer_encoding(self):
        for v in (0, 1, 127, 128, 255, 256, -1, -129, 2**31 - 1):
            tag, content, _ = snmp.dec(snmp.enc_int(v))
            self.assertEqual(snmp.dec_value(tag, content), v)

    def test_long_length(self):
        data = snmp.enc_str(b"x" * 300)
        tag, content, end = snmp.dec(data)
        self.assertEqual((tag, len(content), end), (snmp.OCTET_STRING, 300, len(data)))

    def test_truncated_is_error(self):
        with self.assertRaises(snmp.SnmpError):
            snmp.dec(b"\x30\x10\x02")

    def test_key_localization_rfc3414(self):
        # RFC 3414 A.3.2: Passwort "maplesyrup", Engine-ID 000000000000000000000002, SHA
        engine = bytes.fromhex("000000000000000000000002")
        self.assertEqual(snmp.password_to_key("maplesyrup", engine, "SHA").hex(),
                         "6695febc9288e36282235fc7151f128497b38f3f")
        self.assertEqual(snmp.password_to_key("maplesyrup", engine, "MD5").hex(), "526f5eed9fcce26f8964c2930787d82b")

    def test_text_helper(self):
        self.assertEqual(snmp.text(b"Toner\x00\x00"), "Toner")
        self.assertEqual(snmp.text(b"Gr\xfcn"), "Grün")


class SnmpConfigTests(unittest.TestCase):
    def test_v2c_and_v3_validation(self):
        t, c = normalize_snmp({"host": "192.168.1.2", "community": "geheim", "profile": "ups"})
        self.assertEqual((c["version"], c["community"], c["charge_warn"]), ("2c", "geheim", 50))
        with self.assertRaises(CheckConfigError):
            normalize_snmp({"host": "192.168.1.2", "community": ""})
        with self.assertRaises(CheckConfigError):
            normalize_snmp({"host": "x", "version": "3", "user": "u", "auth_pass": "kurz"})
        t, c = normalize_snmp({"host": "sw1.lan", "version": "3", "user": "neacon", "auth_pass": "authpass123",
                               "priv_pass": "privpass123", "profile": "switch", "watch_ports": "1, Uplink"})
        self.assertEqual((c["level"], c["watch_ports"]), ("authPriv", ["1", "Uplink"]))

    def test_keep_old_secret_on_edit(self):
        _, old = normalize_snmp({"host": "10.0.0.1", "community": "alt"})
        _, new = normalize_snmp({"host": "10.0.0.1", "community": ""}, old)
        self.assertEqual(new["community"], "alt")
        self.assertEqual(public_config(new)["community"], "")
        self.assertTrue(public_config(new)["has_community"])


@unittest.skipUnless(HAVE_SNMPD, "Test-snmpd auf 127.0.0.1:16161 nicht verfügbar")
class SnmpLiveTests(unittest.TestCase):
    """Gegen net-snmp (Konfiguration siehe Testumgebung: v2c public, v3 shauser SHA/AES)."""

    def test_v2c_v3(self):
        s2 = snmp.Session(*SNMPD, community="public")
        s3 = snmp.Session(*SNMPD, version="3", user="shauser", auth_pass="authpass123", priv_pass="privpass123")
        for s in (s2, s3):
            self.assertIn("1.3.6.1.2.1.1.5.0", s.get(["1.3.6.1.2.1.1.5.0"]))
            self.assertTrue(s.walk("1.3.6.1.2.1.2.2.1.2"))

    def test_v3_wrong_password(self):
        s = snmp.Session(*SNMPD, version="3", user="shauser", auth_pass="falsch-falsch", priv_pass="privpass123")
        with self.assertRaisesRegex(snmp.SnmpError, "Authentifizierung"):
            s.get(["1.3.6.1.2.1.1.5.0"])

    def test_profiles(self):
        base = {"host": SNMPD[0], "port": SNMPD[1], "community": "public"}
        ups = run_snmp(normalize_snmp({**base, "profile": "ups"})[1])
        self.assertEqual(ups.status, "online")
        self.assertEqual(ups.details["values"]["charge"], 96)
        pr = run_snmp(normalize_snmp({**base, "profile": "printer", "toner_warn": "10"})[1])
        self.assertEqual(pr.status, "warning", pr.summary)       # Cyan 9 %
        self.assertIn("Cyan Toner 9 %", pr.summary)
        ok = run_snmp(normalize_snmp({**base, "profile": "printer", "toner_warn": "5"})[1])
        self.assertEqual(ok.status, "online", ok.summary)
        sw = run_snmp(normalize_snmp({**base, "profile": "switch", "watch_ports": "gibtsnicht"})[1])
        self.assertEqual(sw.status, "warning")
        self.assertTrue(sw.details["ports"])

    def test_unreachable(self):
        r = run_snmp(normalize_snmp({"host": "127.0.0.1", "port": "16199", "community": "public"})[1], timeout=3)
        self.assertEqual(r.status, "offline")


if TEST_DB:
    from fastapi.testclient import TestClient

    from app.models import HostResult
    from app.server import agents, db, monitoring, repo
    from app.server.app import app


def _result(asset_id, status):
    with db.tx() as con:
        a = con.execute("SELECT * FROM assets WHERE id = %s FOR UPDATE", (asset_id,)).fetchone()
        monitoring.apply_asset_result(con, a, HostResult(ip=a["ip"], hostname=None, open_ports=(), checked_ports=(),
                                                         status=status, latency_ms=1.0 if status == "online" else None), "")


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class ServerSnmpAndDependencyTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        self.org = repo.create_organization("Kunde")
        make_user("chef@a.de", org=self.org, role="org_admin")
        self.cl = Client()
        self.addCleanup(self.cl.close)
        self.cl.login("chef@a.de")
        enable_mfa(self.cl)
        with db.tx() as con:
            con.execute("""INSERT INTO notification_channels (organization_id, kind, name, config, on_outage, on_warning, on_recovered)
                           VALUES (%s, 'ntfy', 'Push', '{}', true, true, true)""", (self.org,))

    def _outbox(self):
        return [r["event_type"] for r in db.all_(
            "SELECT e.event_type FROM outbox o JOIN events e ON e.id = o.event_id WHERE o.channel LIKE 'ch:%%' ORDER BY o.id")]

    def test_snmp_monitor_secret_encrypted_and_kept(self):
        r = self.cl.post(f"/o/{self.org}/services", {"kind": "snmp", "name": "USV", "snmp_host": "127.0.0.1",
                                                     "snmp_port": "16161", "snmp_version": "2c", "community": "public",
                                                     "profile": "ups", "interval": "60"})
        self.assertEqual(r.status_code, 303, r.text[:300])
        m = db.one("SELECT * FROM monitors WHERE kind = 'snmp'")
        self.assertNotIn("public", json.dumps(m["config"]))
        self.assertTrue(m["config"]["secret_enc"])
        page = self.cl.get(f"/o/{self.org}/services/{m['id']}")
        self.assertEqual(page.status_code, 200)
        self.assertNotIn("public", page.text.split("<dialog")[1] if "<dialog" in page.text else page.text)
        # Bearbeiten ohne Community → bleibt erhalten
        self.cl.post(f"/o/{self.org}/services/{m['id']}", {"kind": "snmp", "name": "USV Keller", "snmp_host": "127.0.0.1",
                                                          "snmp_port": "16161", "snmp_version": "2c", "community": "",
                                                          "profile": "ups", "interval": "60"})
        m2 = db.one("SELECT * FROM monitors WHERE id = %s", (m["id"],))
        from app.server.monitor_config import unseal
        self.assertEqual(unseal("snmp", m2["config"])["community"], "public")
        self.assertEqual(m2["name"], "USV Keller")
        if HAVE_SNMPD:
            res = monitoring.probe_monitor(m2)
            self.assertEqual(res.status, "online", res.summary)
            with db.tx() as con:
                monitoring.apply_monitor_result(con, con.execute("SELECT * FROM monitors WHERE id=%s FOR UPDATE", (m["id"],)).fetchone(), res)
            page = self.cl.get(f"/o/{self.org}/services/{m['id']}")
            self.assertIn("Gerätedaten", page.text)
            self.assertIn("Netzbetrieb", page.text)
            vals = self.cl.get(f"/o/{self.org}/api/services/{m['id']}/values").json()
            self.assertEqual(vals["points"][-1]["v"]["charge"], 96)

    def test_dependency_suppresses_child_outage(self):
        router = repo.create_asset(self.org, ip="10.0.0.1", label="Router", role="", notes="", ports="", interval=60)
        nas = repo.create_asset(self.org, ip="10.0.0.5", label="NAS", role="", notes="", ports="", interval=60)
        r = self.cl.post(f"/o/{self.org}/hosts/{nas}", {"ip": "10.0.0.5", "label": "NAS", "interval": "60", "parent": str(router)})
        self.assertEqual(r.status_code, 303)
        self.assertEqual(repo.get_asset(self.org, nas)["parent_asset_id"], router)
        # Kreis verhindern
        r = self.cl.post(f"/o/{self.org}/hosts/{router}", {"ip": "10.0.0.1", "label": "Router", "interval": "60", "parent": str(nas)})
        self.assertIn("Kreis", r.headers.get("location", ""))
        for aid in (router, nas):
            _result(aid, "online")
        # NAS-Fehler stößt sofort eine Prüfung des Routers an
        _result(nas, "offline")
        self.assertIsNotNone(repo.get_asset(self.org, router)["check_requested_at"])
        _result(router, "offline")
        for _ in range(3):
            _result(nas, "offline")
        for _ in range(3):
            _result(router, "offline")
        ev = db.one("SELECT * FROM events WHERE asset_id = %s AND event_type = 'outage'", (nas,))
        self.assertTrue(ev["in_maintenance"])
        self.assertIn("Router", ev["message"])
        self.assertEqual(self._outbox(), ["outage"], "nur der Router wird gemeldet")
        hp = {h["id"]: h for h in self.cl.get(f"/o/{self.org}/api/hosts").json()}
        self.assertEqual(hp[nas]["unreachable_via"], "Router")

    def test_child_alerts_when_parent_fine(self):
        router = repo.create_asset(self.org, ip="10.0.0.1", label="Router", role="", notes="", ports="", interval=60)
        nas = repo.create_asset(self.org, ip="10.0.0.5", label="NAS", role="", notes="", ports="", interval=60)
        with db.tx() as con:
            con.execute("UPDATE assets SET parent_asset_id = %s WHERE id = %s", (router, nas))
        for aid in (router, nas):
            _result(aid, "online")
        for _ in range(4):
            _result(nas, "offline")
            _result(router, "online")
        self.assertEqual(self._outbox(), ["outage"])
        self.assertFalse(db.one("SELECT in_maintenance FROM events WHERE asset_id = %s AND event_type = 'outage'", (nas,))["in_maintenance"])


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class AlertTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        from app.server import alerts
        self.alerts = alerts
        self.org = repo.create_organization("Kunde")
        make_user("chef@a.de", org=self.org, role="org_admin")
        make_user("leser@a.de", org=self.org, role="readonly")
        with db.tx() as con:
            self.now_ch = con.execute("""INSERT INTO notification_channels (organization_id, kind, name, config, on_outage, on_warning, on_recovered)
                           VALUES (%s, 'ntfy', 'Sofort', '{}', true, true, true) RETURNING id""", (self.org,)).fetchone()["id"]
            self.esc_ch = con.execute("""INSERT INTO notification_channels (organization_id, kind, name, config, on_outage, on_warning, on_recovered,
                           escalate_minutes) VALUES (%s, 'ntfy', 'Bereitschaft', '{}', true, false, true, 15) RETURNING id""", (self.org,)).fetchone()["id"]
        self.asset = repo.create_asset(self.org, ip="10.0.0.9", label="Server", role="", notes="", ports="", interval=60)

    def _outbox(self, ch):
        return [r["event_type"] for r in db.all_("""SELECT e.event_type FROM outbox o JOIN events e ON e.id = o.event_id
                                                     WHERE o.channel_id = %s ORDER BY o.id""", (ch,))]

    def _down(self):
        _result(self.asset, "online")
        for _ in range(3):
            _result(self.asset, "offline")

    def test_open_escalate_ack_close(self):
        self._down()
        [a] = self.alerts.open_alerts(self.org)
        self.assertEqual((a["kind"], a["severity"], a["title"]), ("asset", "critical", "Server"))
        self.assertEqual(self._outbox(self.now_ch), ["outage"])
        self.assertEqual(self._outbox(self.esc_ch), [], "Eskalationskanal nicht sofort")
        self.assertEqual(self.alerts.escalate(), 0, "erst nach 15 Minuten")
        with db.tx() as con:
            con.execute("UPDATE alerts SET opened_at = now() - interval '16 minutes'")
        self.assertEqual(self.alerts.escalate(), 1)
        self.assertEqual(self.alerts.escalate(), 0, "nur einmal je Kanal")
        self.assertEqual(self._outbox(self.esc_ch), ["escalated"])
        for _ in range(2):
            _result(self.asset, "online")
        self.assertEqual(self.alerts.open_alerts(self.org), [])
        self.assertEqual(self._outbox(self.esc_ch), ["escalated", "recovered"], "Entwarnung an den eskalierten Kanal")

    def test_ack_stops_escalation_web_and_permissions(self):
        self._down()
        [a] = self.alerts.open_alerts(self.org)
        lc = Client()
        self.addCleanup(lc.close)
        lc.login("leser@a.de")
        self.assertEqual(lc.get(f"/o/{self.org}/alerts").status_code, 200)
        self.assertEqual(lc.post(f"/o/{self.org}/alerts/{a['id']}/ack", {"comment": "x"}).status_code, 403)
        c = Client()
        self.addCleanup(c.close)
        c.login("chef@a.de")
        enable_mfa(c)
        page = c.get(f"/o/{self.org}/alerts")
        self.assertIn("Bestätigen", page.text)
        r = c.post(f"/o/{self.org}/alerts/{a['id']}/ack", {"comment": "Bin dran"})
        self.assertEqual(r.status_code, 303)
        a2 = self.alerts.get(self.org, a["id"])
        self.assertEqual(a2["ack_comment"], "Bin dran")
        with db.tx() as con:
            con.execute("UPDATE alerts SET opened_at = now() - interval '2 hours'")
        self.assertEqual(self.alerts.escalate(), 0)
        self.assertTrue(db.one("SELECT 1 FROM events WHERE event_type = 'acknowledged'"))

    def test_api_ack_with_token(self):
        from app.server import tokens
        self._down()
        [a] = self.alerts.open_alerts(self.org)
        uid = db.one("SELECT id FROM users WHERE email = 'chef@a.de'")["id"]
        _tid, tok = tokens.create(uid, "Desktop", None, "check", None)
        tc = TestClient(app, base_url="http://localhost")
        h = {"Authorization": f"Bearer {tok}"}
        lst = tc.get(f"/api/v1/organizations/{self.org}/alerts", headers=h).json()
        self.assertEqual(lst[0]["title"], "Server")
        r = tc.post(f"/api/v1/organizations/{self.org}/alerts/{a['id']}/ack", headers=h, json={"comment": "Desktop"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json()["acked"])
        self.assertEqual(tc.post(f"/api/v1/organizations/{self.org}/alerts/{a['id']}/ack", headers=h, json={}).status_code, 409)
        ov = tc.get("/api/v1/overview", headers=h).json()
        p = [x for x in ov["organizations"][0]["problems"] if x["type"] == "asset"][0]
        self.assertEqual((p["alert_id"], bool(p["acked_by"])), (a["id"], True))

    def test_quiet_alert_never_escalates(self):
        with db.tx() as con:
            con.execute("""INSERT INTO maintenance_windows (organization_id, title, starts_at, ends_at)
                           VALUES (%s, 'W', now() - interval '1 minute', now() + interval '1 hour')""", (self.org,))
        self._down()
        [a] = self.alerts.open_alerts(self.org)
        self.assertTrue(a["quiet"])
        with db.tx() as con:
            con.execute("UPDATE alerts SET opened_at = now() - interval '2 hours'")
        self.assertEqual(self.alerts.escalate(), 0)


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class TemplateTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        from app.server import device_templates as dt, metrics
        self.dt, self.M = dt, metrics
        self.org = repo.create_organization("Kunde")
        self.c = TestClient(app, base_url="http://localhost")
        self.ids = {}
        for host, plat in (("srv-win", "windows"), ("srv-lin", "linux")):
            _, code, _ = agents.create_enrollment(self.org, "a@t", host, False)
            r = self.c.post("/agent/v1/enroll", json={"code": code, "hostname": host, "platform": plat})
            self.ids[plat] = (r.json()["agent_id"], {"Authorization": f"Bearer {r.json()['credential']}"})

    def test_auto_and_manual_assignment_services_and_precedence(self):
        win_id, win_h = self.ids["windows"]
        lin_id, lin_h = self.ids["linux"]
        tid = self.dt.save(self.org, self.dt.validate("Windows-Server", "", "windows", "Spooler\nW32Time"), "t")
        self.M.save_trigger(self.org, self.M.validate_trigger("disk", "*", "70", "80", "0"), agent_id=None, enabled=True,
                            actor="t", template_id=tid)
        hb = self.c.post("/agent/v1/heartbeat", headers=win_h, json={}).json()
        self.assertEqual(hb["services"], ["Spooler", "W32Time"])
        self.assertEqual(self.c.post("/agent/v1/heartbeat", headers=lin_h, json={}).json()["services"], [])
        with db.tx() as con:
            win = con.execute("SELECT * FROM agents WHERE id = %s", (win_id,)).fetchone()
            lin = con.execute("SELECT * FROM agents WHERE id = %s", (lin_id,)).fetchone()
            tw = self.M.resolve(self.M.org_triggers(con, self.org, win), win_id, "disk", "disk:C:")
            tl = self.M.resolve(self.M.org_triggers(con, self.org, lin), lin_id, "disk", "disk:/")
        self.assertEqual(tw["template_id"], tid)
        self.assertIsNone(tl["template_id"], "Linux bekommt die Windows-Vorlage nicht")
        # manuell zuweisen → gilt auch für Linux
        self.dt.set_agent_templates(self.org, lin_id, [tid])
        with db.tx() as con:
            lin = con.execute("SELECT * FROM agents WHERE id = %s", (lin_id,)).fetchone()
            self.assertEqual(self.M.resolve(self.M.org_triggers(con, self.org, lin), lin_id, "disk", "disk:/")["template_id"], tid)
        # Agent-eigener Schwellwert schlägt Vorlage
        self.M.save_trigger(self.org, self.M.validate_trigger("disk", "*", "95", "", "0"), agent_id=win_id, enabled=True, actor="t")
        with db.tx() as con:
            win = con.execute("SELECT * FROM agents WHERE id = %s", (win_id,)).fetchone()
            self.assertEqual(self.M.resolve(self.M.org_triggers(con, self.org, win), win_id, "disk", "disk:C:")["agent_id"], win_id)

    def test_template_service_triggers_alert(self):
        win_id, win_h = self.ids["windows"]
        tid = self.dt.save(self.org, self.dt.validate("Win", "", "windows", "Spooler"), "t")
        from datetime import datetime, timedelta, timezone
        a = agents.get_agent(self.org, win_id)
        with db.tx() as con:
            for ago in (180, 120, 60, 0):
                con.execute("INSERT INTO metric_samples (agent_id, ts, data) VALUES (%s, %s, %s)",
                            (win_id, datetime.now(timezone.utc) - timedelta(seconds=ago), self.M.Jsonb({"svc:Spooler": 0.0})))
            self.M.evaluate(con, a)
        probs = self.M.active_problems(self.org)
        self.assertEqual([p["subject"] for p in probs], ["svc:Spooler"])
        self.assertTrue(db.one("SELECT 1 FROM alerts WHERE kind = 'metric' AND closed_at IS NULL"))

    def test_examples_and_pages(self):
        make_user("chef@a.de", org=self.org, role="org_admin")
        c = Client()
        self.addCleanup(c.close)
        c.login("chef@a.de")
        enable_mfa(c)
        self.assertEqual(c.get(f"/o/{self.org}/templates").status_code, 200)
        self.assertEqual(c.post(f"/o/{self.org}/templates/examples").status_code, 303)
        names = [t["name"] for t in self.dt.list_templates(self.org)]
        self.assertEqual(sorted(names), ["Arbeitsplatz", "Linux-Server", "Windows-Server"])
        t = next(t for t in self.dt.list_templates(self.org) if t["name"] == "Windows-Server")
        self.assertEqual(c.get(f"/o/{self.org}/templates/{t['id']}").status_code, 200)
        r = c.post(f"/o/{self.org}/triggers", {"metric": "mem", "scope": f"t:{t['id']}", "warn": "80", "crit": "90",
                                               "duration": "5", "enabled": "1"})
        self.assertEqual(r.headers["location"].split("?")[0], f"/o/{self.org}/templates/{t['id']}")
        page = c.get(f"/o/{self.org}/agents/{self.ids['windows'][0]}")
        self.assertIn("Vorlagen", page.text)


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class AgentScanTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        from app.server import agent_jobs
        self.J = agent_jobs
        self.org = repo.create_organization("Kunde")
        self.c = TestClient(app, base_url="http://localhost")
        _, code, _ = agents.create_enrollment(self.org, "a@t", "Probe", True)
        r = self.c.post("/agent/v1/enroll", json={"code": code, "hostname": "probe", "platform": "linux", "version": "0.9.1"})
        self.aid, self.h = r.json()["agent_id"], {"Authorization": f"Bearer {r.json()['credential']}"}
        self.c.post("/agent/v1/heartbeat", headers=self.h, json={"version": "0.9.1"})
        agents.update_agent(self.org, self.aid, name="Probe", probe_enabled=True, networks="192.168.50.0/24")

    def _a(self):
        return agents.get_agent(self.org, self.aid)

    def test_validation(self):
        with self.assertRaisesRegex(self.J.JobError, "freigegebenen"):
            self.J.create_scan(self.org, self._a(), "10.0.0.0/24", "", "t")
        with self.assertRaisesRegex(self.J.JobError, "zu groß"):
            self.J.create_scan(self.org, self._a(), "192.168.0.0/16", "", "t")
        with self.assertRaises(self.J.JobError):
            self.J.create_scan(self.org, self._a(), "192.168.50.0/24", ",".join(str(p) for p in range(1, 40)), "t")
        self.J.create_scan(self.org, self._a(), "192.168.50.0/25", "22,80", "t")
        with self.assertRaisesRegex(self.J.JobError, "bereits"):
            self.J.create_scan(self.org, self._a(), "192.168.50.128/25", "", "t")
        with db.tx() as con:
            con.execute("UPDATE agents SET agent_version = '0.9.0' WHERE id = %s", (self.aid,))
            con.execute("DELETE FROM agent_jobs")
        with self.assertRaisesRegex(self.J.JobError, "aktualisieren"):
            self.J.create_scan(self.org, self._a(), "192.168.50.0/24", "", "t")

    def test_flow_and_import(self):
        jid = self.J.create_scan(self.org, self._a(), "192.168.50.0/24", "22,80", "t")
        hb = self.c.post("/agent/v1/heartbeat", headers=self.h, json={"version": "0.9.1"}).json()
        self.assertEqual(hb["jobs"], [{"id": jid, "kind": "scan", "cidr": "192.168.50.0/24", "ports": [22, 80]}])
        r = self.c.post(f"/agent/v1/jobs/{jid}", headers=self.h, json={"state": "running", "progress": {"done": 10, "total": 254, "found": 1}})
        self.assertEqual(r.json()["state"], "running")
        r = self.c.post(f"/agent/v1/jobs/{jid}", headers=self.h, json={"state": "done", "hosts": [
            {"ip": "192.168.50.10", "hostname": "nas.lan", "status": "online", "latency_ms": 1.2, "open_ports": [{"port": 80, "name": "HTTP"}]},
            {"ip": "8.8.8.8", "status": "online"}]})
        self.assertEqual(r.json()["hosts"], 1, "Treffer außerhalb des Auftrags werden verworfen")
        self.assertEqual(self.c.post(f"/agent/v1/jobs/{jid}", headers=self.h, json={"state": "running"}).json()["ok"], False)
        self.assertEqual(self.c.post("/agent/v1/heartbeat", headers=self.h, json={}).json()["jobs"], [])
        make_user("chef@a.de", org=self.org, role="technician")
        cl = Client()
        self.addCleanup(cl.close)
        cl.login("chef@a.de")
        enable_mfa(cl)
        page = cl.get(f"/o/{self.org}/agents/{self.aid}/scans/{jid}")
        self.assertIn("192.168.50.10", page.text)
        r = cl.post(f"/o/{self.org}/agents/{self.aid}/scans/{jid}/import", {"ip": "192.168.50.10"})
        self.assertEqual(r.status_code, 303)
        a = db.one("SELECT * FROM assets WHERE ip = '192.168.50.10'")
        self.assertEqual((a["label"], a["probe_agent_id"], a["ports"]), ("nas", self.aid, "80"))

    def test_other_agent_cannot_report(self):
        jid = self.J.create_scan(self.org, self._a(), "192.168.50.0/24", "", "t")
        _, code, _ = agents.create_enrollment(self.org, "a@t", "Fremd", True)
        r = self.c.post("/agent/v1/enroll", json={"code": code, "hostname": "x", "platform": "linux"})
        h2 = {"Authorization": f"Bearer {r.json()['credential']}"}
        self.assertEqual(self.c.post(f"/agent/v1/jobs/{jid}", headers=h2, json={"state": "done", "hosts": []}).status_code, 422)

    def test_expire(self):
        jid = self.J.create_scan(self.org, self._a(), "192.168.50.0/24", "", "t")
        with db.tx() as con:
            con.execute("UPDATE agent_jobs SET expires_at = now() - interval '1 minute' WHERE id = %s", (jid,))
        self.assertEqual(self.J.expire_old(), 1)
        self.assertEqual(self.J.get_job(self.org, self.aid, jid)["state"], "expired")


class AgentScanRunnerTests(unittest.TestCase):
    def test_refuses_network_outside_allowed(self):
        import threading
        from unittest import mock
        from app.agent import core
        ag = core.Agent({"server": "https://x", "credential": "nca_1.x", "agent_id": 1}, threading.Event())
        ag.targets = {"assets": [], "monitors": [], "allowed_networks": "192.168.50.0/24"}
        calls = []
        ag.client.call = lambda m, p, body=None, timeout=20: calls.append((p, body)) or {"ok": True}
        with mock.patch("app.scanner.scan_network") as sn:
            ag.run_job({"id": 7, "kind": "scan", "cidr": "10.0.0.0/24", "ports": [22]})
            sn.assert_not_called()
        self.assertEqual(calls[0][1]["state"], "failed")
        from app.models import HostResult
        fake = [HostResult(ip="192.168.50.3", hostname="pc", open_ports=(), checked_ports=(), status="online", latency_ms=2.0)]
        with mock.patch("app.scanner.scan_network", return_value=fake):
            ag.run_job({"id": 8, "kind": "scan", "cidr": "192.168.50.0/24", "ports": [22]})
        done = [b for p, b in calls if p == "/agent/v1/jobs/8"][-1]
        self.assertEqual((done["state"], done["hosts"][0]["ip"]), ("done", "192.168.50.3"))
        ag.pool.shutdown(wait=False)


if __name__ == "__main__":
    unittest.main()
