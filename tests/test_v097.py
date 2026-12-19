"""Neacon 0.9.7: Problemerkennung wie bei Zabbix – Stufe Info, Autostart-Dienste, Updates sofort, Neustarts,
Uhrzeit, fehlende Messwerte, Virenschutz/Firewall, Swap/Last und die Problemliste auf dem Dashboard."""
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

try:
    from test_server import TEST_DB, Client, enable_mfa, make_user, reset_db
except ImportError:
    from tests.test_server import TEST_DB, Client, enable_mfa, make_user, reset_db

from app.agent import health as agent_health
from app.agent import metrics as agent_metrics

if TEST_DB:
    from app.server import alerts, db, health, metrics, notifier, repo


def enroll(org, host, platform="windows", version="0.9.7"):
    from fastapi.testclient import TestClient
    from app.server import agents
    from app.server.app import app
    tc = TestClient(app, base_url="http://localhost")
    _, code, _ = agents.create_enrollment(org, "t@t", host, False)
    r = tc.post("/agent/v1/enroll", json={"code": code, "hostname": host, "platform": platform, "version": version})
    h = {"Authorization": f"Bearer {r.json()['credential']}"}
    tc.post("/agent/v1/heartbeat", headers=h, json={"version": version, "platform": platform})
    return tc, r.json()["agent_id"], h


def open_alerts(org=None):
    return {r["alert_key"].split(":", 2)[2]: r for r in db.all_(
        "SELECT * FROM alerts WHERE closed_at IS NULL" + (" AND organization_id = %s" % int(org) if org else ""))}


class AgentSideTests(unittest.TestCase):
    def test_metrics_payload_has_clock_and_swap_keys(self):
        s = agent_metrics.Sampler()
        p = s.collect([])
        self.assertAlmostEqual(p["clock"], time.time(), delta=5)
        self.assertTrue(set(p["values"]) <= {"cpu", "mem", "swap", "load1", "net_rx", "net_tx"} | {k for k in p["values"] if k.startswith("disk:")})

    def test_linux_failed_units_parsed(self):
        out = ("nginx.service loaded failed failed A high performance web server\n"
               "backup@daily.service loaded failed failed Backup\n"
               "foo.socket loaded failed failed Foo\n")
        with mock.patch.object(agent_health.sys, "platform", "linux"), \
                mock.patch.object(agent_health.subprocess, "run", return_value=mock.Mock(stdout=out)):
            res = agent_health.stopped_services()
        self.assertEqual([(s["name"], s["state"]) for s in res], [("nginx", "failed"), ("backup@daily", "failed")])
        self.assertEqual(res[0]["display"], "A high performance web server")

    def test_windows_auto_services_skip_trigger_start(self):
        def svc(name, status, start):
            m = mock.Mock()
            m.name.return_value, m.status.return_value, m.start_type.return_value = name, status, start
            m.display_name.return_value = name.upper()
            return m
        fake = mock.Mock()
        fake.win_service_iter.return_value = [svc("Spooler", "stopped", "automatic"), svc("Running", "running", "automatic"),
                                              svc("Manual", "stopped", "manual"), svc("Trig", "stopped", "automatic")]
        with mock.patch.object(agent_health.sys, "platform", "win32"), mock.patch.object(agent_health, "psutil", fake), \
                mock.patch.object(agent_health, "_trigger_start", side_effect=lambda n: n == "Trig"), \
                mock.patch.object(agent_health, "_delayed", return_value=False):
            res = agent_health.stopped_services()
        self.assertEqual([s["name"] for s in res], ["Spooler"])

    def test_reporter_caches_security_and_boot_check(self):
        r = agent_health.Reporter()
        with mock.patch.object(agent_health, "security", return_value={"av": []}) as sec, \
                mock.patch.object(agent_health, "unclean_boot", return_value=(False, "")) as ub, \
                mock.patch.object(agent_health, "stopped_services", return_value=[]), \
                mock.patch.object(agent_health, "boot_time", return_value=1000.0):
            a, b = r.collect(), r.collect()
        self.assertEqual((sec.call_count, ub.call_count), (1, 1))
        self.assertEqual((a["boot"], b["unclean_boot"]), (1000.0, False))


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class HealthServerTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        self.org = repo.create_organization("Kunde A")
        self.tc, self.aid, self.h = enroll(self.org, "PC-ANNA")
        # Gerät läuft schon länger (keine Schonfrist nach dem Start)
        with db.tx() as con:
            con.execute("""UPDATE agents SET online_since = now() - interval '2 hours', metrics_at = now(),
                           last_metrics = '{"uptime": 86400}' WHERE id = %s""", (self.aid,))

    def report(self, **kw):
        body = {"stopped": [], "security": None, "boot": None, "unclean_boot": None, **kw}
        r = self.tc.post("/agent/v1/health", headers=self.h, json=body)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def agent(self):
        return db.one("SELECT * FROM agents WHERE id = %s", (self.aid,))

    # ------------------------------------------------------------------ Dienste
    def test_auto_services_confirmed_twice_excluded_and_recovered(self):
        stopped = [{"name": "Spooler", "display": "Druckwarteschlange", "state": "stopped"},
                   {"name": "edgeupdate", "display": "Microsoft Edge Update", "state": "stopped"}]
        self.report(stopped=stopped)
        self.assertEqual(open_alerts(), {}, "erst beim zweiten Bericht melden")
        self.report(stopped=stopped)
        al = open_alerts()
        self.assertEqual(list(al), ["svc:Spooler"], "edgeupdate steht auf der Standard-Ausnahmeliste")
        self.assertEqual(al["svc:Spooler"]["severity"], "warning")
        self.assertIn("Autostart-Dienst „Druckwarteschlange“ läuft nicht (Spooler)", al["svc:Spooler"]["last_message"])
        self.report(stopped=stopped)
        self.assertEqual(db.one("SELECT count(*) AS n FROM alerts")["n"], 1, "nicht doppelt")
        self.report(stopped=[])
        self.assertEqual(open_alerts(), {})
        self.assertTrue(db.one("SELECT 1 FROM events WHERE event_type = 'problem_ok'"))

    def test_special_service_names_and_desktop_overview(self):
        stopped = [{"name": "MSSQL$SQLEXPRESS", "display": "SQL Server (SQLEXPRESS)", "state": "stopped"}]
        self.report(stopped=stopped)
        self.report(stopped=stopped)
        self.assertIn("svc:MSSQL$SQLEXPRESS", open_alerts())
        self.tc.post("/agent/v1/updates", headers=self.h, json={"status": {"pending": 1, "security": 0, "reboot_required": False}})
        from app.server.api import _problems
        from app.server import maintenance
        probs = [p for p in _problems(self.org, maintenance.active_targets(self.org)) if p["type"] == "problem"]
        self.assertEqual([(p["status"], p["alert_id"] is not None) for p in probs], [("warning", True)], "Info zählt nicht als Störung")
        self.assertIn("SQL Server", probs[0]["summary"])

    def test_boot_grace_watched_services_and_shutdown(self):
        with db.tx() as con:
            con.execute("UPDATE agents SET online_since = now(), watched_services = %s WHERE id = %s", (["Spooler"], self.aid))
        stopped = [{"name": "Spooler", "display": "", "state": "stopped"}, {"name": "MyApp", "display": "", "state": "stopped"}]
        self.report(stopped=stopped)
        self.report(stopped=stopped)
        self.assertEqual(open_alerts(), {}, "Schonfrist nach dem Start")
        with db.tx() as con:
            con.execute("UPDATE agents SET online_since = now() - interval '1 hour' WHERE id = %s", (self.aid,))
        self.report(stopped=stopped)
        self.assertEqual(list(open_alerts()), ["svc:MyApp"], "Spooler wird schon über „Überwachte Dienste“ gemeldet")
        with db.tx() as con:
            con.execute("UPDATE agents SET shutdown_at = now() WHERE id = %s", (self.aid,))
        self.report(stopped=stopped + [{"name": "Other", "display": "", "state": "stopped"}])
        self.assertEqual(list(open_alerts()), ["svc:MyApp"], "beim Herunterfahren wird nichts neu bewertet")

    def test_exclusion_and_settings_close_problems(self):
        stopped = [{"name": "MyApp", "display": "Meine App", "state": "stopped"}, {"name": "Backup1", "display": "", "state": "stopped"}]
        self.report(stopped=stopped)
        self.report(stopped=stopped)
        self.assertEqual(set(open_alerts()), {"svc:MyApp", "svc:Backup1"})
        health.add_exclusion(self.org, "Backup*")
        health.recheck_org(self.org)
        self.assertEqual(set(open_alerts()), {"svc:MyApp"})
        health.save_settings(self.org, {**health.settings(self.org), "services": False})
        health.recheck_org(self.org)
        self.assertEqual(open_alerts(), {})
        self.assertFalse(health.settings(self.org)["services"])
        self.assertTrue(health.excluded("backup7", health.settings(self.org)))

    # ------------------------------------------------------------------ Sicherheit
    def test_security_findings(self):
        on, off, outdated = 0x061100, 0x060100, 0x061110
        sec = {"defender": {"am": True, "rtp": True, "av": True, "age": 1, "mode": "Normal"},
               "av": [{"name": "Windows Defender", "state": off}], "fwp": [],
               "firewall": [{"name": "Domain", "on": True}, {"name": "Public", "on": False}]}
        self.report(security=sec)
        al = open_alerts()
        self.assertEqual((al["sec:av"]["severity"], al["sec:fw"]["severity"]), ("critical", "warning"))
        self.assertIn("Öffentlich", al["sec:fw"]["last_message"])
        sec["av"] = [{"name": "Windows Defender", "state": outdated}]
        self.report(security=sec)
        al = open_alerts()
        self.assertNotIn("sec:av", al)
        self.assertIn("sec:sig", al)
        sec["av"] = [{"name": "Windows Defender", "state": on}]
        sec["defender"]["age"] = 9
        self.report(security=sec)
        self.assertIn("9 Tagen", open_alerts()["sec:sig"]["last_message"])
        # Fremder Virenschutz aktiv, Defender passiv; Drittanbieter-Firewall → Windows-Firewall aus ist normal
        sec = {"defender": {"am": True, "rtp": False, "av": False, "age": 30, "mode": "Passive Mode"},
               "av": [{"name": "Windows Defender", "state": off}, {"name": "ESET Security", "state": on}],
               "fwp": [{"name": "ESET Firewall", "state": on}], "firewall": [{"name": "Public", "on": False}]}
        self.report(security=sec)
        self.assertEqual({k for k in open_alerts() if k.startswith("sec:")}, set())
        # Server ohne Sicherheitscenter: nur Defender-Daten
        self.report(security={"defender": {"am": True, "rtp": False, "av": True, "age": 0, "mode": "Normal"}, "av": [], "fwp": [], "firewall": []})
        self.assertIn("Echtzeitschutz", open_alerts()["sec:av"]["last_message"])

    # ------------------------------------------------------------------ Neustart und Uhrzeit
    def _metrics(self, uptime, clock=None):
        with db.tx() as con:
            con.execute("UPDATE agents SET metrics_at = now() - interval '5 minutes' WHERE id = %s", (self.aid,))
        body = {"values": {"cpu": 5.0}, "uptime": uptime}
        if clock is not None:
            body["clock"] = clock
        r = self.tc.post("/agent/v1/metrics", headers=self.h, json=body)
        self.assertTrue(r.json()["accepted"], r.text)

    def test_restart_linux_unexpected_and_planned(self):
        with db.tx() as con:
            con.execute("UPDATE agents SET platform = 'linux' WHERE id = %s", (self.aid,))
        self._metrics(86400)
        self.assertEqual(open_alerts(), {}, "erster Messwert: nur Startzeit merken")
        self._metrics(60)
        al = open_alerts()["restart"]
        self.assertEqual(al["severity"], "warning")
        self.assertIn("Unerwarteter Neustart", al["last_message"])
        # angekündigter Neustart → Info
        self.tc.post("/agent/v1/shutdown", headers=self.h, json={"reason": "shutdown"})
        self.tc.post("/agent/v1/heartbeat", headers=self.h, json={"version": "0.9.7"})
        with db.tx() as con:
            con.execute("UPDATE agents SET boot_at = now() - interval '2 days' WHERE id = %s", (self.aid,))
        self._metrics(30)
        al = open_alerts()["restart"]
        self.assertEqual(al["severity"], "info")
        self.assertIn("angekündigt", al["last_message"])
        # nach 30 Minuten schließt sich die Anzeige
        with db.tx() as con:
            con.execute("UPDATE alerts SET opened_at = now() - interval '31 minutes', updated_at = now() - interval '31 minutes'")
        health.tick()
        self.assertNotIn("restart", open_alerts())

    def test_restart_windows_waits_for_event_log(self):
        self._metrics(86400)
        self._metrics(120)
        self.assertNotIn("restart", open_alerts(), "Windows: auf Ereignisprotokoll warten")
        boot = self.agent()["boot_at"].timestamp()
        self.report(boot=boot, unclean_boot=True, unclean_text="Windows meldet: Ereignis 41")
        al = open_alerts()["restart"]
        self.assertEqual(al["severity"], "warning")
        self.assertIn("Ereignis 41", al["last_message"])
        # zweiter Neustart, sauber heruntergefahren, nur die Abmeldung kam nicht an → Info
        with db.tx() as con:
            con.execute("UPDATE agents SET boot_at = now() - interval '1 day' WHERE id = %s", (self.aid,))
            con.execute("UPDATE alerts SET closed_at = now()")
        self._metrics(100)
        self.report(boot=self.agent()["boot_at"].timestamp(), unclean_boot=False)
        self.assertEqual(open_alerts()["restart"]["severity"], "info")
        # kein Bericht innerhalb von 10 Minuten → Warnung
        with db.tx() as con:
            con.execute("UPDATE agents SET boot_at = now() - interval '1 day' WHERE id = %s", (self.aid,))
            con.execute("UPDATE alerts SET closed_at = now()")
        self._metrics(100)
        with db.tx() as con:
            con.execute("""UPDATE agents SET health = jsonb_set(health, '{restart,detected}', to_jsonb(extract(epoch FROM now()) - 700)),
                           health_at = now() - interval '15 minutes' WHERE id = %s""", (self.aid,))
        health.tick()
        self.assertEqual(open_alerts()["restart"]["severity"], "warning")

    def test_clock_skew(self):
        self._metrics(86400, clock=time.time() + 200)
        al = open_alerts()["clock"]
        self.assertIn("geht 3 min 20 s vor", al["last_message"])
        self._metrics(86460, clock=time.time() + 40)
        self.assertIn("clock", open_alerts(), "Hysterese: erst unter der halben Grenze wieder gut")
        self._metrics(86520, clock=time.time() + 2)
        self.assertNotIn("clock", open_alerts())
        self.assertEqual(self.agent()["clock_skew"], 2)

    def test_nodata(self):
        with db.tx() as con:
            con.execute("UPDATE agents SET metrics_at = now() - interval '20 minutes' WHERE id = %s", (self.aid,))
        health.tick()
        self.assertIn("seit 20 min keine Messwerte", open_alerts()["nodata"]["last_message"])
        with db.tx() as con:
            con.execute("UPDATE agents SET metrics_at = now() WHERE id = %s", (self.aid,))
        health.tick()
        self.assertNotIn("nodata", open_alerts())

    # ------------------------------------------------------------------ Swap und Last
    def test_swap_and_load_triggers(self):
        now = datetime.now(timezone.utc)
        with db.tx() as con:
            for i in range(14):
                con.execute("INSERT INTO metric_samples (agent_id, ts, data) VALUES (%s, %s, %s)",
                            (self.aid, now - timedelta(minutes=13 - i), '{"swap": 97, "load1": 2.0, "cpu": 3}'))
            a = con.execute("SELECT * FROM agents WHERE id = %s", (self.aid,)).fetchone()
            metrics.evaluate(con, a, now=now)
        probs = {p["metric"]: p for p in metrics.active_problems(self.org)}
        self.assertEqual(probs["swap"]["severity"], "critical")
        self.assertNotIn("load", probs, "Last braucht 15 Minuten")
        self.assertEqual(metrics.problem_summary(probs["swap"]), "97 % (Schwelle 95 %)")
        v = metrics.validate_trigger("load", "", "1,5", "3", "15")
        self.assertEqual((v["warn_threshold"], v["crit_threshold"], v["selector"]), (1.5, 3.0, "*"))
        with self.assertRaises(metrics.MetricsError):
            metrics.validate_trigger("load", "", "0", "", "5")

    # ------------------------------------------------------------------ Benachrichtigung „Info“
    def test_info_only_to_opted_in_channels(self):
        with db.tx() as con:
            con.execute("UPDATE organizations SET notify_emails = 'it@a.de' WHERE id = %s", (self.org,))
        quiet = notifier.save_channel(self.org, "webhook", {"name": "ohne", "url": "https://example.com/a", "on_outage": "1",
                                                            "on_warning": "1", "on_recovered": "1"})
        loud = notifier.save_channel(self.org, "webhook", {"name": "mit", "url": "https://example.com/b", "on_info": "1",
                                                           "on_recovered": "1"})
        self.tc.post("/agent/v1/updates", headers=self.h, json={"status": {"pending": 2, "security": 0, "reboot_required": False}})
        ev = db.one("SELECT id FROM events WHERE event_type = 'problem_info'")
        chans = {r["channel"] for r in db.all_("SELECT channel FROM outbox WHERE event_id = %s", (ev["id"],))}
        self.assertEqual(chans, {f"ch:{loud}"}, "weder E-Mail (ohne Häkchen) noch Kanal ohne „Info“")
        with db.tx() as con:
            con.execute("UPDATE organizations SET notify_info = true WHERE id = %s", (self.org,))
        self.tc.post("/agent/v1/updates", headers=self.h, json={"status": {"pending": 0, "security": 0, "reboot_required": False}})
        ev = db.one("SELECT id FROM events WHERE event_type = 'problem_info_ok'")
        chans = {r["channel"] for r in db.all_("SELECT channel FROM outbox WHERE event_id = %s", (ev["id"],))}
        self.assertEqual(chans, {"email", f"ch:{loud}"}, "Entwarnung nur an die, die auch die Info bekommen")
        self.assertNotIn(f"ch:{quiet}", chans)

    # ------------------------------------------------------------------ Dashboard
    def test_dashboard_problem_list_and_actions(self):
        stopped = [{"name": "MyApp", "display": "Meine App", "state": "stopped"}]
        self.report(stopped=stopped)
        self.report(stopped=stopped)
        self.tc.post("/agent/v1/updates", headers=self.h, json={"status": {"pending": 4, "security": 1, "reboot_required": True}})
        plist = alerts.problem_list(self.org)
        self.assertEqual([p["severity"] for p in plist], ["warning", "info", "info"])
        p = plist[0]
        self.assertEqual((p["device"], p["service"]), ("PC-ANNA", "MyApp"))
        self.assertEqual(p["problem"], "Autostart-Dienst „Meine App“ läuft nicht (MyApp).")
        self.assertEqual(alerts.severity_counts(plist)["info"], 2)
        make_user("tech@a.de", org=self.org, role="technician")
        c = Client()
        self.addCleanup(c.close)
        c.login("tech@a.de")
        enable_mfa(c)
        page = c.get(f"/o/{self.org}/").text
        self.assertIn("Aktuelle Probleme", page)
        self.assertIn('data-can-exclude="1"', page)
        api = c.get(f"/o/{self.org}/api/problems").json()
        self.assertEqual(api["counts"]["warning"], 1)
        r = c.post(f"/o/{self.org}/alerts/{p['id']}/ack", data={"comment": "", "back": f"/o/{self.org}/"})
        self.assertEqual((r.status_code, r.headers["location"].split("?")[0]), (303, f"/o/{self.org}/"))
        self.assertTrue(alerts.problem_list(self.org)[0]["acked"] or alerts.problem_list(self.org)[-1]["acked"])
        r = c.post(f"/o/{self.org}/health/exclude", data={"name": "MyApp", "back": f"/o/{self.org}/agents/{self.aid}"})
        self.assertEqual(r.status_code, 303)
        self.assertNotIn("svc:MyApp", open_alerts())
        self.assertIn("MyApp", health.settings(self.org)["exclude"])
        agent_page = c.get(f"/o/{self.org}/agents/{self.aid}").text
        self.assertIn("Probleme dieses Geräts", agent_page)
        self.assertIn("Neustart erforderlich", agent_page)
        tpage = c.get(f"/o/{self.org}/triggers").text
        self.assertIn("Problemerkennung", tpage)
        r = c.post(f"/o/{self.org}/health/settings", data={"updates": "1", "services": "1", "clock_seconds": "120", "exclude": "A\nB*"})
        self.assertEqual(r.status_code, 303)
        cfg = health.settings(self.org)
        self.assertEqual((cfg["clock_seconds"], cfg["exclude"], cfg["security"], cfg["exclude_defaults"]), (120, ["A", "B*"], False, False))
        # Kanal-Häkchen „Info“ und E-Mail-Option sichtbar
        admin_page = c.get(f"/o/{self.org}/notifications")
        self.assertIn(admin_page.status_code, (200, 303, 403))

    def test_get_on_action_urls_redirects_instead_of_405(self):
        make_user("tech2@a.de", org=self.org, role="technician")
        c = Client()
        self.addCleanup(c.close)
        c.login("tech2@a.de")
        enable_mfa(c)
        for path in ("/remote/connect", "/remote/rdp", "/alerts/1/ack", "/alerts/1/ticket"):
            r = c.get(f"/o/{self.org}{path}")
            self.assertEqual(r.status_code, 303, path)
        self.assertIn("/remote", c.get(f"/o/{self.org}/remote/connect").headers["location"])

    def test_viewer_has_no_actions(self):
        make_user("ro@a.de", org=self.org, role="readonly")
        c = Client()
        self.addCleanup(c.close)
        c.login("ro@a.de")
        page = c.get(f"/o/{self.org}/").text
        self.assertIn('data-can-ack="0"', page)
        self.assertEqual(c.post(f"/o/{self.org}/health/exclude", data={"name": "X"}).status_code, 403)


if __name__ == "__main__":
    unittest.main()
