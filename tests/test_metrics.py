"""Neacon 0.9.0: Agent-Metriken, Trigger, Verdichtung, Graph-Daten."""
import unittest
from datetime import datetime, timedelta, timezone

try:
    from test_server import TEST_DB, Client, enable_mfa, make_user, reset_db
except ImportError:
    from tests.test_server import TEST_DB, Client, enable_mfa, make_user, reset_db

from app.server import metrics as M


def T(metric="cpu", warn=90.0, crit=98.0, dur=600, selector="*", agent_id=None, tid=1, enabled=True):
    return {"id": tid, "metric": metric, "selector": selector, "warn_threshold": warn, "crit_threshold": crit,
            "duration_seconds": dur, "agent_id": agent_id, "enabled": enabled}


NOW = datetime(2026, 10, 9, 12, 0, tzinfo=timezone.utc)


def samples(values, key="cpu", step=60):
    """Werte aufsteigend, letzter Wert = jetzt."""
    n = len(values)
    return [(NOW - timedelta(seconds=step * (n - 1 - i)), {key: v}) for i, v in enumerate(values)]


class AssessTests(unittest.TestCase):
    def test_needs_full_duration_above_threshold(self):
        t = T(dur=600)
        self.assertEqual(M.assess(t, "cpu", samples([95] * 11), None, NOW)[0], "warning")
        # ein Ausreißer nach unten in der Dauer → kein Alarm
        self.assertIsNone(M.assess(t, "cpu", samples([95] * 5 + [50] + [95] * 5), None, NOW)[0])
        # zu kurze Messdauer (Agent gerade gestartet) → kein Alarm
        self.assertIsNone(M.assess(t, "cpu", samples([99] * 4), None, NOW)[0])

    def test_critical_wins(self):
        self.assertEqual(M.assess(T(dur=120), "cpu", samples([99, 99, 99]), None, NOW)[0], "critical")
        self.assertEqual(M.assess(T(dur=0), "cpu", samples([10, 99]), None, NOW)[0], "critical")

    def test_hysteresis(self):
        t = T(dur=120)
        # unter Schwelle, aber innerhalb der Hysterese → bleibt Warnung
        self.assertEqual(M.assess(t, "cpu", samples([89, 88, 88]), "warning", NOW)[0], "warning")
        self.assertIsNone(M.assess(t, "cpu", samples([80, 80, 80]), "warning", NOW)[0])
        # von kritisch auf Warnung
        self.assertEqual(M.assess(t, "cpu", samples([93, 93, 93]), "critical", NOW)[0], "warning")

    def test_service(self):
        t = T("service", None, 1.0, dur=120)
        s = samples([0, 0, 0], key="svc:Spooler")
        self.assertEqual(M.assess(t, "svc:Spooler", s, None, NOW)[0], "critical")
        self.assertIsNone(M.assess(t, "svc:Spooler", samples([0, 0, 1], key="svc:Spooler"), "critical", NOW)[0])

    def test_resolve_most_specific(self):
        ts = [T("disk", tid=1), T("disk", selector="D:", tid=2), T("disk", agent_id=7, tid=3),
              T("disk", agent_id=7, selector="d:", tid=4)]
        self.assertEqual(M.resolve(ts, 7, "disk", "disk:D:")["id"], 4)
        self.assertEqual(M.resolve(ts, 7, "disk", "disk:C:")["id"], 3)
        self.assertEqual(M.resolve(ts, 8, "disk", "disk:D:")["id"], 2)
        self.assertEqual(M.resolve(ts, 8, "disk", "disk:/")["id"], 1)

    def test_validate_trigger(self):
        v = M.validate_trigger("cpu", "egal", "85", "95,5", "10")
        self.assertEqual((v["selector"], v["warn_threshold"], v["crit_threshold"], v["duration_seconds"]), ("*", 85, 95.5, 600))
        with self.assertRaises(M.MetricsError):
            M.validate_trigger("cpu", "", "95", "90", "5")
        with self.assertRaises(M.MetricsError):
            M.validate_trigger("disk", "", "", "", "5")
        with self.assertRaises(M.MetricsError):
            M.validate_trigger("disk", "C:", "150", "", "5")
        s = M.validate_trigger("service", "Spooler", "", "", "2", severity="warning")
        self.assertEqual((s["warn_threshold"], s["crit_threshold"]), (1.0, None))

    def test_clean_payload(self):
        agent = {"watched_services": ["Spooler"]}
        values, services, info = M.clean_payload(agent, {
            "values": {"cpu": 150, "mem": 42.123456, "disk:C:": 71, "evil;drop": 1, "net_rx": -5, "load1": "x", "svc:Spooler": 1},
            "services": {"Spooler": "stopped", "Fremd": "running"}, "uptime": 3600,
            "disks": {"C:": {"total": 100, "free": 29}}})
        self.assertEqual(values["cpu"], 100.0)
        self.assertEqual(values["mem"], 42.123)
        self.assertEqual(values["net_rx"], 0.0)
        self.assertEqual(values["svc:Spooler"], 0.0, "Dienstzustand kommt aus 'services', nicht aus 'values'")
        self.assertNotIn("evil;drop", values)
        self.assertNotIn("load1", values)
        self.assertEqual(services, {"Spooler": "stopped"})
        self.assertEqual(info["disks"]["C:"], {"total": 100, "free": 29})
        v2, s2, _ = M.clean_payload(agent, {"values": {}, "services": {"Spooler": "unknown"}})
        self.assertNotIn("svc:Spooler", v2, "unbekannter Zustand ist keine Störung")


class AgentSamplerTests(unittest.TestCase):
    def test_collect_shape(self):
        from app.agent import metrics as AM
        s = AM.Sampler()
        out = s.collect([])
        self.assertIn("cpu", out["values"])
        self.assertTrue(any(k.startswith("disk:") for k in out["values"]))
        self.assertTrue(all(0 <= v <= 100 for k, v in out["values"].items() if k != "net_rx" and k != "net_tx"))
        self.assertEqual(AM.service_state("bad;name"), "invalid")

    def test_windows_disk_key(self):
        from unittest import mock
        from app.agent import metrics as AM
        with mock.patch.object(AM.sys, "platform", "win32"):
            self.assertEqual(AM.disk_key("c:\\"), "C:")


if TEST_DB:
    from fastapi.testclient import TestClient

    from app.server import agents, db, events, maintenance, repo
    from app.server.app import app


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class MetricsServerTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        self.org = repo.create_organization("Kunde")
        self.c = TestClient(app, base_url="http://localhost")
        _, code, _ = agents.create_enrollment(self.org, "admin@test", "Srv", True)
        r = self.c.post("/agent/v1/enroll", json={"code": code, "hostname": "srv01", "platform": "windows"})
        self.agent_id = r.json()["agent_id"]
        self.h = {"Authorization": f"Bearer {r.json()['credential']}"}

    def _push(self, values, ago=0, services=None):
        """Messpunkt direkt mit Zeitstempel einfügen und auswerten (ohne 30-s-Sperre)."""
        a = agents.get_agent(self.org, self.agent_id)
        ts = datetime.now(timezone.utc) - timedelta(seconds=ago)
        with db.tx() as con:
            con.execute("INSERT INTO metric_samples (agent_id, ts, data) VALUES (%s, %s, %s)",
                        (self.agent_id, ts, M.Jsonb(values)))
            return M.evaluate(con, a)

    def _events(self, kind=None):
        return db.all_("SELECT * FROM events WHERE agent_id = %s" + (" AND event_type = %s" if kind else "") + " ORDER BY id",
                       (self.agent_id, kind) if kind else (self.agent_id,))

    def test_default_triggers_for_new_org(self):
        ts = M.list_triggers(self.org)
        self.assertEqual(sorted(t["metric"] for t in ts), ["cpu", "disk", "load", "mem", "service", "swap"])

    def test_ingest_endpoint_and_rate_limit(self):
        r = self.c.post("/agent/v1/metrics", headers=self.h, json={"values": {"cpu": 12.5, "mem": 40, "disk:C:": 50}})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json()["accepted"])
        r2 = self.c.post("/agent/v1/metrics", headers=self.h, json={"values": {"cpu": 13}})
        self.assertFalse(r2.json()["accepted"], "zweiter Messpunkt innerhalb von 30 s wird verworfen")
        self.assertEqual(self.c.post("/agent/v1/metrics", json={"values": {}}).status_code, 401)
        a = agents.get_agent(self.org, self.agent_id)
        self.assertEqual(a["last_metrics"]["values"]["cpu"], 12.5)
        hb = self.c.post("/agent/v1/heartbeat", headers=self.h, json={}).json()
        self.assertEqual(hb["metrics_seconds"], 60)
        self.assertEqual(hb["services"], [])

    def test_disk_trigger_lifecycle_one_event_per_change(self):
        for ago in range(360, -1, -60):
            self._push({"cpu": 10, "disk:C:": 90}, ago)
        self.assertEqual(len(self._events("metric_warning")), 1)
        self._push({"cpu": 10, "disk:C:": 91})
        self.assertEqual(len(self._events("metric_warning")), 1, "gleicher Zustand → kein neues Ereignis")
        probs = M.active_problems(self.org)
        self.assertEqual([(p["subject"], p["severity"]) for p in probs], [("disk:C:", "warning")])
        self._push({"cpu": 10, "disk:C:": 84})  # innerhalb Hysterese (85-3=82)
        self.assertEqual(len(self._events("metric_ok")), 0)
        self._push({"cpu": 10, "disk:C:": 70})
        ok = self._events("metric_ok")
        self.assertEqual(len(ok), 1)
        self.assertIn("Laufwerk C:", ok[0]["message"])
        self.assertEqual(M.active_problems(self.org), [])
        # Ereignis landet in der Outbox für Kanäle mit „Warnung“
        self.assertTrue(db.one("SELECT 1 FROM events WHERE id = %s AND severity = 'warning'", (self._events("metric_warning")[0]["id"],)))

    def test_overview_lists_metric_problems(self):
        from app.server import api
        for ago in range(360, -1, -60):
            self._push({"disk:C:": 96}, ago)
        probs = [p for p in api._problems(self.org, maintenance.active_targets(self.org)) if p["type"] == "metric"]
        self.assertEqual(len(probs), 1)
        self.assertEqual((probs[0]["status"], probs[0]["severity"]), ("offline", "critical"))
        self.assertIn("Laufwerk C:", probs[0]["name"])
        from app import remote
        pm = remote.problem_map({"organizations": [{"id": self.org, "name": "Kunde", "problems": probs}]})
        self.assertEqual(len(pm), 1)

    def test_agent_override_and_maintenance(self):
        # Agent-spezifischer Trigger: Laufwerk C: erst ab 95 %
        v = M.validate_trigger("disk", "C:", "95", "", "0")
        M.save_trigger(self.org, v, agent_id=self.agent_id, enabled=True, actor="t")
        self._push({"disk:C:": 92, "disk:D:": 92})
        probs = {p["subject"] for p in M.active_problems(self.org)}
        self.assertEqual(probs, set(), "D: braucht 5 min, C: ist durch Agent-Trigger erst ab 95 % betroffen")
        for ago in range(300, -1, -60):
            self._push({"disk:C:": 92, "disk:D:": 92}, ago)
        self.assertEqual({p["subject"] for p in M.active_problems(self.org)}, {"disk:D:"})
        # Wartungsfenster für den Agenten: Ereignis gespeichert, aber nicht zugestellt
        with db.tx() as con:
            con.execute("""INSERT INTO maintenance_windows (organization_id, title, starts_at, ends_at, agent_id)
                           VALUES (%s, 'Wartung', now() - interval '1 minute', now() + interval '1 hour', %s)""", (self.org, self.agent_id))
        self._push({"disk:C:": 99, "disk:D:": 92})
        ev = self._events("metric_warning")[-1]
        self.assertIn("Laufwerk C:", ev["message"])
        self.assertTrue(ev["in_maintenance"])
        self.assertIsNone(db.one("SELECT 1 FROM outbox WHERE event_id = %s", (ev["id"],)))

    def test_disabling_trigger_clears_state(self):
        for ago in range(600, -1, -60):
            self._push({"cpu": 99}, ago)
        self.assertEqual([p["severity"] for p in M.active_problems(self.org)], ["critical"])
        cpu = next(t for t in M.list_triggers(self.org) if t["metric"] == "cpu")
        M.save_trigger(self.org, M.validate_trigger("cpu", "*", "90", "98", "10"), agent_id=None, enabled=False,
                       actor="t", trigger_id=cpu["id"])
        self._push({"cpu": 99})
        self.assertEqual(M.active_problems(self.org), [])
        self.assertIn("nicht mehr überwacht", self._events("metric_ok")[-1]["message"])

    def test_watched_service(self):
        M.set_watched_services(self.org, self.agent_id, ["Spooler", " Spooler ", ""])
        with self.assertRaises(M.MetricsError):
            M.set_watched_services(self.org, self.agent_id, ["bad;name"])
        a = agents.get_agent(self.org, self.agent_id)
        self.assertEqual(a["watched_services"], ["Spooler"])
        for ago in (180, 120, 60, 0):
            self._push({"svc:Spooler": 0.0}, ago)
        self.assertEqual([(p["subject"], p["severity"]) for p in M.active_problems(self.org)], [("svc:Spooler", "critical")])

    def test_rollup_and_series(self):
        base = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0) - timedelta(hours=3)
        with db.tx() as con:
            for i in range(120):
                con.execute("INSERT INTO metric_samples (agent_id, ts, data) VALUES (%s, %s, %s)",
                            (self.agent_id, base + timedelta(minutes=i), M.Jsonb({"cpu": float(i % 60), "mem": 50.0})))
        r = M.rollup()
        self.assertGreaterEqual(r["hours"], 2)
        rows = db.all_("SELECT * FROM metric_rollups WHERE agent_id = %s AND level = 'h' ORDER BY bucket", (self.agent_id,))
        self.assertEqual(rows[0]["data"]["cpu"], [29.5, 0, 59])
        self.assertEqual(M.rollup()["hours"], 0, "zweiter Lauf ohne neue Stunden")
        s24 = M.series(self.agent_id, "24h")
        self.assertEqual(len(s24["points"]), 120)
        s7 = M.series(self.agent_id, "7d")
        self.assertEqual([p["v"]["cpu"][0] for p in s7["points"]][:2], [29.5, 29.5])
        y = M.series(self.agent_id, "1y")
        self.assertTrue(y["points"])

    def test_web_pages_and_permissions(self):
        make_user("admin@x.de", org=self.org, role="org_admin")
        make_user("leser@x.de", org=self.org, role="readonly")
        self._push({"cpu": 20, "mem": 30, "disk:C:": 40})
        c = Client()
        self.addCleanup(c.close)
        c.login("admin@x.de")
        enable_mfa(c)
        r = c.get(f"/o/{self.org}/agents/{self.agent_id}")
        self.assertEqual(r.status_code, 200)
        self.assertIn("Leistung", r.text)
        r = c.get(f"/o/{self.org}/agents/{self.agent_id}/metrics?range=7d")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["range"], "7d")
        self.assertEqual(c.get(f"/o/{self.org}/triggers").status_code, 200)
        r = c.post(f"/o/{self.org}/triggers", data={"metric": "disk", "selector": "D:", "warn": "80", "crit": "90",
                                                     "duration": "5", "scope": str(self.agent_id), "enabled": "1"})
        self.assertIn(r.status_code, (302, 303))
        self.assertTrue(any(t["selector"] == "D:" for t in M.list_triggers(self.org)))
        lc = Client()
        self.addCleanup(lc.close)
        lc.login("leser@x.de")
        self.assertEqual(lc.get(f"/o/{self.org}/agents/{self.agent_id}/metrics").status_code, 403)
        self.assertEqual(lc.post(f"/o/{self.org}/triggers", data={"metric": "cpu"}).status_code, 403)


if __name__ == "__main__":
    unittest.main()
