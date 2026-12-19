"""Neacon 0.9.5: Dienstüberwachung ohne Fehlalarm beim Herunterfahren/Hochfahren, Bei-Bedarf-Dienste."""
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

try:
    from test_server import TEST_DB, Client, enable_mfa, make_user, reset_db
except ImportError:
    from tests.test_server import TEST_DB, Client, enable_mfa, make_user, reset_db

from app.agent import metrics as AM
from app.server import metrics as M

NOW = datetime(2026, 10, 12, 12, 0, tzinfo=timezone.utc)


class AgentStartTypeTests(unittest.TestCase):
    def test_idle_state_by_start_type(self):
        self.assertEqual(AM._idle_state("manual"), "on_demand")
        self.assertEqual(AM._idle_state("disabled"), "disabled")
        self.assertEqual(AM._idle_state("auto"), "stopped")
        self.assertEqual(AM._idle_state(""), "stopped", "unbekannter Starttyp → wie bisher melden")

    def test_linux_unit_file_states(self):
        self.assertEqual(AM._linux_start_type("enabled"), "auto")
        self.assertEqual(AM._linux_start_type("static"), "manual")
        self.assertEqual(AM._linux_start_type("masked"), "disabled")
        self.assertEqual(AM._linux_start_type(""), "")

    def test_linux_service_state(self):
        def run(out):
            return mock.Mock(stdout=out)
        with mock.patch.object(AM.sys, "platform", "linux"), mock.patch.object(AM.subprocess, "run") as r:
            r.return_value = run("LoadState=loaded\nActiveState=inactive\nUnitFileState=static\n")
            self.assertEqual(AM.service_state("fstrim"), "on_demand")
            r.return_value = run("LoadState=loaded\nActiveState=inactive\nUnitFileState=enabled\n")
            self.assertEqual(AM.service_state("ssh"), "stopped")
            r.return_value = run("LoadState=loaded\nActiveState=active\nUnitFileState=static\n")
            self.assertEqual(AM.service_state("fstrim"), "running")
            r.return_value = run("LoadState=loaded\nActiveState=failed\nUnitFileState=enabled\n")
            self.assertEqual(AM.service_state("ssh"), "failed")

    def test_windows_service_state(self):
        class Svc:
            def __init__(self, status, start):
                self._s, self._t = status, start

            def status(self):
                return self._s

            def start_type(self):
                return self._t
        fake = mock.Mock()
        fake.NoSuchProcess = type("NSP", (Exception,), {})
        with mock.patch.object(AM.sys, "platform", "win32"), mock.patch.object(AM, "psutil", fake):
            fake.win_service_get.return_value = Svc("stopped", "manual")
            self.assertEqual(AM.service_state("Netman"), "on_demand")
            fake.win_service_get.return_value = Svc("stopped", "automatic")
            self.assertEqual(AM.service_state("Spooler"), "stopped")
            fake.win_service_get.return_value = Svc("running", "manual")
            self.assertEqual(AM.service_state("Netman"), "running")


class CleanPayloadTests(unittest.TestCase):
    def test_idle_states_give_no_sample(self):
        agent = {"watched_services": ["Netman", "Spooler", "Old"],
                 "inventory": {"services": [{"name": "Old", "start": "manual"}]}}
        values, services, _ = M.clean_payload(agent, {"values": {"cpu": 1},
                                                      "services": {"Netman": "on_demand", "Spooler": "stopped", "Old": "stopped"}})
        self.assertNotIn("svc:Netman", values)
        self.assertEqual(values["svc:Spooler"], 0.0)
        self.assertNotIn("svc:Old", values, "älterer Agent: Starttyp aus dem Inventar")
        self.assertEqual(services["Old"], "on_demand")

    def test_grace(self):
        self.assertTrue(M.in_service_grace({}, 120, NOW))
        self.assertFalse(M.in_service_grace({}, 3600, NOW))
        # Windows-Schnellstart: Betriebszeit läuft weiter, aber der Agent ist gerade erst wieder da
        self.assertTrue(M.in_service_grace({"online_since": NOW - timedelta(minutes=2)}, 86400, NOW))
        self.assertFalse(M.in_service_grace({"online_since": NOW - timedelta(minutes=10)}, 86400, NOW))
        self.assertTrue(M.in_service_grace({"shutdown_at": NOW}, 86400, NOW))


class CatalogContentTests(unittest.TestCase):
    def test_catalog_entries_valid(self):
        from app.server import script_catalog as C
        from app.server import scripts as S
        self.assertGreaterEqual(len(C.CATALOG), 30)
        plats = {C.platform(e) for e in C.CATALOG}
        self.assertEqual(plats, {"windows", "linux"})
        for e in C.CATALOG:
            S.validate(e["name"], e["description"], e["shell"], e["body"], e["timeout"])
            self.assertIn(e["category"], C.CATEGORIES, e["key"])
            self.assertTrue(e["body"].strip() and not e["body"].startswith(" "), e["key"])
            if e["shell"] == "powershell":
                # Typografische Anführungszeichen sind in PowerShell Stringbegrenzer → brechen das Skript
                self.assertFalse(any(ch in e["body"] for ch in "\u201c\u201d\u201e\u2018\u2019\u201a"), e["key"])
                for tok in ("??", " && ", " || ", "?."):
                    self.assertNotIn(tok, e["body"], f"{e['key']}: PowerShell-7-Syntax")
                self.assertNotIn("{_TBL}", e["body"])

    def test_bash_entries_parse(self):
        import shutil
        import subprocess
        import tempfile
        from app.server import script_catalog as C
        for e in C.CATALOG:
            if e["shell"] != "bash":
                continue
            with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as f:
                f.write(e["body"])
            r = subprocess.run(["bash", "-n", f.name], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"{e['key']}: {r.stderr}")
        if shutil.which("pwsh"):
            for e in C.CATALOG:
                if e["shell"] != "powershell":
                    continue
                with tempfile.NamedTemporaryFile("w", suffix=".ps1", delete=False, encoding="utf-8-sig") as f:
                    f.write(e["body"])
                with tempfile.NamedTemporaryFile("w", suffix=".ps1", delete=False) as chk:
                    chk.write("param($p)\n$t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile($p,[ref]$t,[ref]$e)\n"
                              "if($e.Count){$e|ForEach-Object{$_.Message};exit 1}\n")
                r = subprocess.run(["pwsh", "-NoProfile", "-File", chk.name, f.name], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, f"{e['key']}: {r.stdout}")


if TEST_DB:
    from fastapi.testclient import TestClient

    from app.server import agents, db, repo
    from app.server.app import app


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class ServiceAlarmTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        self.org = repo.create_organization("Kunde")
        self.c = TestClient(app, base_url="http://localhost")
        _, code, _ = agents.create_enrollment(self.org, "admin@test", "WS", True)
        r = self.c.post("/agent/v1/enroll", json={"code": code, "hostname": "ntws0001", "platform": "windows"})
        self.agent_id = r.json()["agent_id"]
        self.h = {"Authorization": f"Bearer {r.json()['credential']}"}
        M.set_watched_services(self.org, self.agent_id, ["Netman", "Spooler"])

    def _push(self, values, ago=0, **kw):
        a = agents.get_agent(self.org, self.agent_id)
        ts = datetime.now(timezone.utc) - timedelta(seconds=ago)
        with db.tx() as con:
            con.execute("INSERT INTO metric_samples (agent_id, ts, data) VALUES (%s, %s, %s)",
                        (self.agent_id, ts, M.Jsonb(values)))
            return M.evaluate(con, a, **kw)

    def _probs(self):
        return [(p["subject"], p["severity"]) for p in M.active_problems(self.org)]

    def test_heartbeat_sets_online_since_after_shutdown(self):
        self.c.post("/agent/v1/heartbeat", headers=self.h, json={})
        first = agents.get_agent(self.org, self.agent_id)["online_since"]
        self.assertIsNotNone(first)
        self.c.post("/agent/v1/heartbeat", headers=self.h, json={})
        self.assertEqual(agents.get_agent(self.org, self.agent_id)["online_since"], first, "bleibt beim Dauerbetrieb gleich")
        agents.shutdown(agents.get_agent(self.org, self.agent_id), "shutdown")
        with db.tx() as con:
            con.execute("UPDATE agents SET online_since = now() - interval '1 hour' WHERE id = %s", (self.agent_id,))
        self.c.post("/agent/v1/heartbeat", headers=self.h, json={})
        a = agents.get_agent(self.org, self.agent_id)
        self.assertGreater((a["online_since"] - first).total_seconds(), -1)
        self.assertLess((datetime.now(timezone.utc) - a["online_since"]).total_seconds(), 30)

    def test_no_new_service_alarm_during_boot_grace(self):
        for ago in (240, 180, 120, 60, 0):
            self._push({"svc:Spooler": 0.0}, ago, uptime=240)
        self.assertEqual(self._probs(), [], "in den ersten 5 Minuten keine Dienst-Meldung")
        self._push({"svc:Spooler": 0.0}, 0, uptime=400)
        self.assertEqual(self._probs(), [("svc:Spooler", "critical")], "danach wie gewohnt")

    def test_on_demand_service_never_alarms_and_clears_old_alarm(self):
        for ago in (180, 120, 60, 0):
            self._push({"svc:Netman": 0.0}, ago, uptime=9999)
        self.assertEqual(self._probs(), [("svc:Netman", "critical")], "alter Agent ohne Starttyp")
        self._push({"cpu": 5}, 0, uptime=9999, idle={"svc:Netman"})
        self.assertEqual(self._probs(), [])
        ok = db.all_("SELECT message FROM events WHERE agent_id = %s AND event_type = 'metric_ok'", (self.agent_id,))
        self.assertIn("nur bei Bedarf", ok[-1]["message"])

    def test_ingest_end_to_end_with_on_demand(self):
        with db.tx() as con:
            con.execute("UPDATE agents SET online_since = now() - interval '1 hour' WHERE id = %s", (self.agent_id,))
        r = self.c.post("/agent/v1/metrics", headers=self.h,
                        json={"values": {"cpu": 3}, "uptime": 9999, "services": {"Netman": "on_demand", "Spooler": "running"}})
        self.assertTrue(r.json()["accepted"], r.text)
        a = agents.get_agent(self.org, self.agent_id)
        self.assertEqual(a["last_metrics"]["services"]["Netman"], "on_demand")
        self.assertNotIn("svc:Netman", a["last_metrics"]["values"])



@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class CatalogTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        from app.server import scripts as S
        self.S = S
        self.org = repo.create_organization("Kunde")

    def test_adopt_skip_refresh(self):
        added, skipped = self.S.adopt(self.org, ["win-defender-status", "lx-smart", "gibt-es-nicht"], "t")
        self.assertEqual([a["key"] for a in added], ["win-defender-status", "lx-smart"])
        added2, skipped2 = self.S.adopt(self.org, ["lx-smart"], "t")
        self.assertEqual((added2, len(skipped2)), ([], 1), "zweimal übernehmen legt kein Duplikat an")
        st = self.S.catalog_state(self.org)
        self.assertFalse(st["lx-smart"]["outdated"])
        sid = st["lx-smart"]["id"]
        s = self.S.get(self.org, sid)
        self.S.save(self.org, self.S.validate(s["name"], s["description"], "bash", "echo eigen", 60), "t", sid)
        self.assertTrue(self.S.catalog_state(self.org)["lx-smart"]["outdated"])
        self.S.refresh_from_catalog(self.org, sid, "t")
        self.assertFalse(self.S.catalog_state(self.org)["lx-smart"]["outdated"])
        self.assertEqual(self.S.add_examples(self.org, "t"), 5)

    def test_catalog_pages(self):
        make_user("tech@a.de", org=self.org, role="technician")
        c = Client()
        self.addCleanup(c.close)
        c.login("tech@a.de")
        enable_mfa(c)
        page = c.get(f"/o/{self.org}/scripts/catalog").text
        self.assertIn("Defender-Status prüfen", page)
        self.assertIn("Docker-Container prüfen", page)
        lx = c.get(f"/o/{self.org}/scripts/catalog?p=linux").text
        self.assertNotIn("Defender-Status", lx)
        r = c.post(f"/o/{self.org}/scripts/catalog", data={"key": "lx-failed-units"})
        self.assertEqual(r.status_code, 303)
        self.assertRegex(r.headers["location"], r"/scripts/\d+\?msg=catalog_adopted")
        r = c.post(f"/o/{self.org}/scripts/catalog", data={"keys": ["win-bitlocker-status", "lx-failed-units"]})
        self.assertIn("schon%20vorhanden", r.headers["location"])
        detail = c.get(r.headers["location"].replace("http://localhost", "")).text
        self.assertIn("BitLocker-Status", detail)
        sid = self.S.catalog_state(self.org)["lx-failed-units"]["id"]
        self.assertIn("entspricht dem aktuellen Katalogstand", c.get(f"/o/{self.org}/scripts/{sid}").text)
        self.assertIn("Katalog", c.get(f"/o/{self.org}/scripts").text)


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class SelfcheckTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        from app.server import selfcheck
        self.SC = selfcheck

    def _states(self, res):
        return {r["key"]: r["state"] for r in res}

    def test_states_and_backup_reports(self):
        st = self._states(self.SC.run())
        self.assertEqual(st["worker"], "crit")
        self.assertEqual(st["backup"], "warn")
        self.assertEqual(st["backup_test"], "info")
        self.assertEqual(st["delivery"], "ok")
        with db.tx() as con:
            con.execute("INSERT INTO worker_heartbeats (name, version, started_at, last_seen, checks_run) VALUES ('w1', '0.9.5', now(), now(), 0)")
        self.SC.record_backup("neacon-1.tar.gz", 1234567)
        self.SC.record_backup_test(True, "Sicherung: ok")
        st = self._states(self.SC.run())
        self.assertEqual((st["worker"], st["backup"], st["backup_test"]), ("ok", "ok", "ok"))
        self.SC.record_backup_test(False, "pg_restore kaputt\nmehr")
        res = {r["key"]: r for r in self.SC.run()}
        self.assertEqual(res["backup_test"]["state"], "crit")
        self.assertIn("pg_restore kaputt", res["backup_test"]["message"])
        old = (datetime.now(timezone.utc) - timedelta(hours=80)).isoformat()
        self.SC._put("backup_last", {"at": old, "file": "x", "bytes": 1})
        self.assertEqual(self._states(self.SC.run())["backup"], "crit")

    def test_disk_thresholds(self):
        fake = mock.Mock(f_blocks=100, f_frsize=1024 ** 3, f_bavail=3)
        with mock.patch.object(self.SC.os, "statvfs", return_value=fake):
            self.assertEqual(self.SC.check_disk()["state"], "crit")
            fake.f_bavail = 10
            self.assertEqual(self.SC.check_disk()["state"], "warn")
            fake.f_bavail = 50
            self.assertEqual(self.SC.check_disk()["state"], "ok")

    def test_tick_mails_admins_only_on_change(self):
        make_user("chef@nolden.tech", admin=True)
        with db.tx() as con:
            con.execute("UPDATE users SET status = 'active'")
        sent = []
        self.SC.tick(sender=lambda s, b, to: sent.append((s, to)))
        self.assertEqual(len(sent), 1, "erster Lauf: Worker kritisch, Sicherung fehlt")
        self.assertEqual(sent[0][1], ["chef@nolden.tech"])
        self.SC.tick(sender=lambda s, b, to: sent.append((s, to)))
        self.assertEqual(len(sent), 1, "gleicher Zustand → keine neue Mail")
        self.SC.record_backup("neacon-2.tar.gz", 10)
        self.SC.tick(sender=lambda s, b, to: sent.append((s, b)))
        self.assertEqual(len(sent), 2)
        self.assertIn("Wieder ok: Sicherung", sent[1][1])

    def test_cli_and_admin_page(self):
        from app.server import cli
        self.assertEqual(cli.main(["backup-done", "neacon-x.tar.gz", "42"]), 0)
        self.assertEqual(cli.main(["backup-tested", "ok", "neacon-x.tar.gz", "alles", "gut"]), 0)
        self.assertEqual(self.SC.last(), {})
        self.SC.tick(sender=lambda *a: None)
        make_user("root@nolden.tech", admin=True)
        c = Client()
        self.addCleanup(c.close)
        c.login("root@nolden.tech")
        enable_mfa(c)
        page = c.get("/admin").text
        self.assertIn("Selbstüberwachung", page)
        self.assertIn("Sicherungstest", page)
