"""1.1: SIEM – Sammeln am Agenten, Vereinheitlichen, Regeln, Live-Zentrale."""
from __future__ import annotations

import json
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

try:
    from test_server import TEST_DB, Client, enable_mfa, make_user, reset_db
    from test_v097 import enroll, open_alerts
except ImportError:  # pragma: no cover
    from tests.test_server import TEST_DB, Client, enable_mfa, make_user, reset_db
    from tests.test_v097 import enroll, open_alerts

from app.agent import seclog

if TEST_DB:
    from app.server import db, repo, siem


def now(minus: int = 0) -> str:
    return (datetime.now(timezone.utc) - timedelta(seconds=minus)).isoformat()


def win(eid, log="Security", minus=0, **data):
    return {"src": "win", "log": log, "id": eid, "at": now(minus), "data": data}


def fail(user="admin", ip="203.0.113.9", minus=0):
    return win(4625, minus=minus, TargetUserName=user, TargetDomainName="NT", IpAddress=ip, LogonType="10", SubStatus="0xc000006a")


def journal(msg, comm="sshd", minus=0):
    return {"src": "journal", "comm": comm, "at": now(minus), "msg": msg}


class AgentSideTests(unittest.TestCase):
    def test_windows_script_uses_bookmarks(self):
        s = seclog.windows_script({"Security": 1200})
        self.assertIn("EventRecordID>1200", s)
        self.assertIn("'Security',1200", s)
        self.assertIn("'System',-1", s)            # erstes Mal: nur Stelle merken
        self.assertIn("Data[@Name=''LogonType'']=''10''", s)

    def test_parse_windows_first_run_only_marks(self):
        raw = json.dumps({"Security": {"last": 5000, "events": [], "error": ""}, "System": {"last": 70, "events": []},
                          "Microsoft-Windows-Windows Defender/Operational": {"last": None, "events": [], "error": "Kein Protokoll"}})
        ev, marks, st = seclog.parse_windows(raw, {})
        self.assertEqual((ev, marks), ([], {"Security": 5000, "System": 70}))
        self.assertTrue(st["ok"])

    def test_parse_windows_events_and_backlog(self):
        raw = json.dumps({"Security": {"last": 5100, "events": [{"id": 4625, "rec": 5050, "at": "2026-12-18T10:00:00Z",
                                                                 "data": {"TargetUserName": "admin", "IpAddress": "1.2.3.4"}}]},
                          "System": {"last": 90, "events": {"id": 7045, "rec": 80, "at": "x", "data": {"ServiceName": "evil"}}}})
        ev, marks, _ = seclog.parse_windows(raw, {"Security": 5000, "System": 70})
        self.assertEqual([e["id"] for e in ev], [4625, 7045])
        self.assertEqual(marks, {"Security": 5100, "System": 90})   # weniger als PER_LOG: bis zum Ende gelesen
        many = [{"id": 4625, "rec": 5000 + i, "at": "", "data": {}} for i in range(1, seclog.PER_LOG + 1)]
        raw = json.dumps({"Security": {"last": 20000, "events": many}})
        _, marks, st = seclog.parse_windows(raw, {"Security": 5000})
        self.assertEqual(marks["Security"], 20000)
        self.assertGreater(st["skipped"], 10000)
        _, marks, _ = seclog.parse_windows(json.dumps({"Security": {"last": 5400, "events": many}}), {"Security": 5000})
        self.assertEqual(marks["Security"], 5000 + seclog.PER_LOG)   # Rest kommt in der nächsten Runde

    def test_parse_journal(self):
        out = "\n".join([json.dumps({"__CURSOR": "c1", "__REALTIME_TIMESTAMP": "1766052000000000", "_COMM": "sshd",
                                     "MESSAGE": "Failed password for root from 198.51.100.7 port 22 ssh2"}),
                         json.dumps({"__CURSOR": "c2", "__REALTIME_TIMESTAMP": "1766052001000000", "_COMM": "sudo",
                                     "MESSAGE": list(b"anna : 3 incorrect password attempts ; TTY=pts/0")}), "kaputt"])
        ev, cur = seclog.parse_journal(out)
        self.assertEqual(cur, "c2")
        self.assertEqual(ev[1]["msg"][:4], "anna")
        self.assertEqual(ev[0]["at"], "2025-12-18T10:00:00Z")

    def test_collector_keeps_bookmark_until_sent(self):
        import tempfile, os
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"NEACON_AGENT_DIR": d}):
            c = seclog.Collector()
            c.state = {"cursor": "abc"}
            c.commit()
            self.assertEqual(seclog.Collector().state, {"cursor": "abc"})
            c.reset()
            self.assertEqual(seclog.Collector().state, {})


class NormalizeTests(unittest.TestCase):
    def setUp(self):
        if not TEST_DB:
            self.skipTest("keine Test-DB")

    def test_windows_kinds(self):
        n = siem.normalize
        self.assertIsNone(n(win(4624, TargetUserName="PC01$", LogonType="2")))      # Computerkonto
        self.assertIsNone(n(win(4624, TargetUserName="anna", LogonType="3")))       # Netzwerk
        e = n(win(4624, TargetUserName="anna", TargetDomainName="FIRMA", LogonType="10", IpAddress="::ffff:10.0.0.4"))
        self.assertEqual((e["kind"], e["user_name"], e["remote_addr"]), ("logon_ok", "FIRMA\\anna", "10.0.0.4"))
        self.assertIn("Remote Desktop", e["title"])
        self.assertEqual(n(fail())["kind"], "logon_fail")
        g = n(win(4732, TargetUserName="Administratoren", MemberName="CN=Max,OU=x", SubjectUserName="it"))
        self.assertEqual((g["kind"], g["severity"], g["user_name"]), ("group_add", "warning", "Max"))
        self.assertEqual(n(win(1102, SubjectUserName="x"))["severity"], "critical")
        self.assertEqual(n(win(104, log="System", Channel="Application"))["kind"], "log_cleared")
        self.assertEqual(n(win(1116, log="Microsoft-Windows-Windows Defender/Operational", **{"Threat Name": "Trojan:Win32/X"}))["kind"], "malware")
        self.assertIsNone(n(win(9999)))
        self.assertIsNone(n({"src": "win", "id": "kaputt"}))

    def test_journal_kinds(self):
        n = siem.normalize
        e = n(journal("Accepted publickey for dennis from 192.168.1.20 port 50000 ssh2: ED25519"))
        self.assertEqual((e["kind"], e["user_name"], e["remote_addr"]), ("ssh_ok", "dennis", "192.168.1.20"))
        self.assertEqual(n(journal("Failed password for invalid user oracle from 45.1.2.3 port 1 ssh2"))["user_name"], "oracle")
        self.assertEqual(n(journal("Invalid user test from 45.1.2.3 port 1"))["kind"], "ssh_fail")
        self.assertEqual(n(journal("anna : 3 incorrect password attempts ; TTY=pts/0 ; COMMAND=/bin/bash", "sudo"))["kind"], "sudo_fail")
        self.assertEqual(n(journal("anna : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/dnf upgrade", "sudo"))["kind"], "sudo")
        self.assertEqual(n(journal("new user: name=hacker, UID=1001, GID=1001", "useradd"))["kind"], "account_created")
        g = n(journal("add 'hacker' to group 'wheel'", "usermod"))
        self.assertEqual((g["kind"], g["severity"]), ("group_add", "warning"))
        self.assertIsNone(n(journal("add 'hacker' to shadow group 'users'", "usermod")))
        self.assertIsNone(n(journal("Connection closed by 1.2.3.4 port 22")))

    def test_syslog(self):
        e = siem.normalize({"src": "syslog", "ip": "192.168.1.1", "at": now(), "line": "<38>Dec 18 10:00:00 fw sshd: login failed for user admin from 45.9.9.9"})
        self.assertEqual((e["kind"], e["source_ip"], e["remote_addr"], e["user_name"]), ("logon_fail", "192.168.1.1", "45.9.9.9", "admin"))
        e = siem.normalize({"src": "syslog", "ip": "192.168.1.1", "at": now(), "line": "<11>kernel: disk error"})
        self.assertEqual((e["kind"], e["severity"]), ("syslog", "warning"))
        self.assertIsNone(siem.normalize({"src": "syslog", "ip": "kein", "line": "x"}))

    def test_bad_clock_replaced(self):
        e = siem.normalize(win(4625, TargetUserName="x") | {"at": "1999-01-01T00:00:00Z"})
        self.assertLess(abs((e["at"] - datetime.now(timezone.utc)).total_seconds()), 5)


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class ServerTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        self.org = repo.create_organization("Kunde A")
        self.tc, self.aid, self.h = enroll(self.org, "PC-ANNA", version="1.1.0")

    def on(self, **settings):
        with db.tx() as con:
            con.execute("UPDATE organizations SET siem_enabled = true, siem_settings = %s WHERE id = %s", (json.dumps(settings), self.org))

    def send(self, events, status=None, h=None):
        return self.tc.post("/agent/v1/events", headers=h or self.h, json={"events": events, "status": status or {"ok": True, "source": "windows"}})

    def test_off_by_default(self):
        hb = self.tc.post("/agent/v1/heartbeat", headers=self.h, json={"version": "1.1.0", "platform": "windows"}).json()
        self.assertEqual(hb["siem"], {"enabled": False})
        r = self.send([fail()]).json()
        self.assertEqual((r["accepted"], r["enabled"]), (0, False))
        self.assertEqual(db.one("SELECT count(*) AS n FROM siem_events")["n"], 0)

    def test_heartbeat_syslog_only_for_probes(self):
        self.on(syslog=True, syslog_port=5514)
        hb = self.tc.post("/agent/v1/heartbeat", headers=self.h, json={"version": "1.1.0"}).json()
        self.assertEqual(hb["siem"], {"enabled": True, "syslog_port": 0})
        with db.tx() as con:
            con.execute("UPDATE agents SET probe_enabled = true WHERE id = %s", (self.aid,))
        hb = self.tc.post("/agent/v1/heartbeat", headers=self.h, json={"version": "1.1.0"}).json()
        self.assertEqual(hb["siem"]["syslog_port"], 5514)

    def test_brute_force_and_breach(self):
        self.on()
        self.send([fail(minus=10) for _ in range(9)])
        self.assertNotIn(f"siem:brute", open_alerts(self.org))
        self.send([fail()])
        a = open_alerts(self.org)[f"siem:brute"]
        self.assertEqual(a["severity"], "warning")
        self.assertIn("10 fehlgeschlagene", a["last_message"])
        self.assertEqual(a["title"], "PC-ANNA · Viele Fehlanmeldungen")
        self.assertIn("203.0.113.9", a["last_message"])
        self.send([win(4624, TargetUserName="admin", LogonType="10", IpAddress="203.0.113.9")])
        self.assertEqual(open_alerts(self.org)[f"siem:breach"]["severity"], "critical")

    def test_exploited_vuln_raises_brute_force(self):
        self.on()
        with db.tx() as con:
            t = con.execute("""INSERT INTO threats (source, ext_id, cve, title, severity, exploited, published_at) VALUES ('kev','CVE-1','CVE-1','x','critical',true,now())
                               RETURNING id""").fetchone()["id"]
            con.execute("""INSERT INTO threat_matches (organization_id, agent_id, threat_id, software_key, software, certainty)
                           VALUES (%s,%s,%s,'k','Chrome','affected')""", (self.org, self.aid, t))
        self.send([fail() for _ in range(10)])
        a = open_alerts(self.org)[f"siem:brute"]
        self.assertEqual(a["severity"], "critical")
        self.assertIn("aktiv ausgenutzte", a["last_message"])

    def test_single_rules_and_toggle(self):
        self.on(rules={"account": False})
        self.send([win(1102, SubjectUserName="mallory"), win(4720, TargetUserName="neu"),
                   win(4732, TargetUserName="Administrators", MemberName="neu"),
                   win(1116, log="Microsoft-Windows-Windows Defender/Operational", **{"Threat Name": "EICAR"})])
        a = open_alerts(self.org)
        self.assertEqual(a[f"siem:log_cleared"]["severity"], "critical")
        self.assertEqual(a[f"siem:malware"]["severity"], "critical")
        self.assertEqual(a[f"siem:admin"]["severity"], "warning")
        self.assertNotIn(f"siem:account_created", a)

    def test_alerts_close_when_window_passes_and_when_disabled(self):
        self.on()
        self.send([fail() for _ in range(12)])
        with db.tx() as con:
            con.execute("UPDATE siem_events SET at = at - interval '1 hour'")
        siem.run_once()
        self.assertNotIn(f"siem:brute", open_alerts(self.org))
        self.send([win(1102)])
        with db.tx() as con:
            con.execute("UPDATE organizations SET siem_enabled = false WHERE id = %s", (self.org,))
        siem.run_once()
        self.assertFalse([k for k in open_alerts(self.org) if k.startswith("siem:")])

    def test_silent_source_and_errors(self):
        self.on()
        self.send([], {"ok": False, "error": "keine Leserechte", "source": "journal"})
        self.assertEqual(open_alerts(self.org)[f"siem:source"]["severity"], "info")
        with db.tx() as con:
            con.execute("UPDATE siem_sources SET last_at = now() - interval '45 minutes'")
            con.execute("UPDATE agents SET online = true, last_seen_at = now()")
        siem.run_once()
        self.assertEqual(open_alerts(self.org)[f"siem:silent"]["severity"], "warning")
        self.send([])
        self.assertNotIn(f"siem:silent", open_alerts(self.org))

    def test_syslog_only_from_probe_with_syslog_on(self):
        self.on()
        line = {"src": "syslog", "ip": "192.168.1.1", "at": now(), "line": "<38>login failed for user admin from 45.9.9.9"}
        self.assertEqual(self.send([line]).json()["accepted"], 0)
        self.on(syslog=True, brute_count=3)
        with db.tx() as con:
            con.execute("UPDATE agents SET probe_enabled = true WHERE id = %s", (self.aid,))
        self.assertEqual(self.send([line] * 3).json()["accepted"], 3)
        a = open_alerts(self.org)
        self.assertIn(f"siem:brute:192.168.1.1", a)
        self.assertIn("Gerät 192.168.1.1", a[f"siem:brute:192.168.1.1"]["title"])

    def test_retention(self):
        self.on(retention_days=7)
        self.send([fail()])
        with db.tx() as con:
            con.execute("UPDATE siem_events SET received_at = now() - interval '8 days'")
        self.assertEqual(siem.run_once()["removed"], 1)

    def test_live_data(self):
        self.on()
        self.send([fail() for _ in range(10)] + [win(4624, TargetUserName="anna", LogonType="2")])
        d = siem.live(self.org)
        self.assertEqual(d["state"], "warning")
        self.assertEqual((d["kpi"]["fails"], d["kpi"]["logons"], d["kpi"]["devices"]), (10, 1, 1))
        self.assertEqual(d["devices"][0]["state"], "warning")
        self.assertEqual(len(d["events"]), 11)
        self.assertEqual(d["top"]["addr"][0], {"v": "203.0.113.9", "n": 10})
        self.assertEqual(sum(b["notice"] for b in d["timeline"]), 10)
        self.assertEqual(siem.live(self.org, d["last_id"])["events"], [])
        self.assertEqual(len(siem.search(self.org, kind="auth", severity="notice")), 10)
        self.assertEqual(len(siem.search(self.org, q="anna")), 1)

    def test_throttle_and_size(self):
        self.on()
        self.assertEqual(self.tc.post("/agent/v1/events", headers=self.h, content=b"x" * (3 * 1024 * 1024)).status_code, 413)
        self.assertEqual(self.tc.post("/agent/v1/events", json={"events": []}).status_code, 401)


class AgentLoopTests(unittest.TestCase):
    def make(self):
        import os, tempfile, threading
        from app.agent import core
        d = tempfile.mkdtemp()
        p = mock.patch.dict(os.environ, {"NEACON_AGENT_DIR": d})
        p.start()
        self.addCleanup(p.stop)
        ag = core.Agent({"server": "https://x", "credential": "nca_1.x", "agent_id": 1}, threading.Event())
        return ag, core

    def test_off_until_server_says_on(self):
        ag, core = self.make()
        ag.client = mock.Mock()
        ag.siem_tick()
        self.assertFalse(ag.siem_busy.is_set())
        ag.siem_config({"enabled": True, "syslog_port": 0})
        self.assertTrue(ag.siem_enabled)
        self.assertIsNone(ag.seclog.syslog)

    def test_job_sends_and_commits_only_on_success(self):
        ag, core = self.make()
        ag.siem_config({"enabled": True})
        ag.seclog.collect = mock.Mock(return_value=([{"src": "journal", "msg": "x"}], {"ok": True, "source": "journal"}))
        ag.seclog.state = {"cursor": "neu"}
        ag.client = mock.Mock()
        ag.client.call.side_effect = core.AgentError("HTTP 502")
        ag._siem_job()
        self.assertEqual(ag.seclog._load(), {})            # nicht gespeichert → nächste Runde liest erneut
        ag.seclog.state = {"cursor": "neu"}
        ag.client.call.side_effect = None
        ag.client.call.return_value = {"ok": True}
        ag._siem_job()
        self.assertEqual(ag.seclog._load(), {"cursor": "neu"})
        args = ag.client.call.call_args
        self.assertEqual(args.args[:2], ("POST", "/agent/v1/events"))
        self.assertEqual(args.args[2]["events"][0]["msg"], "x")
        ag.client.call.side_effect = core.AgentError("HTTP 404")
        ag._siem_job()
        self.assertFalse(ag.siem_supported)                # Server ohne SIEM: nicht weiter versuchen

    def test_disable_resets_bookmarks(self):
        ag, core = self.make()
        ag.siem_config({"enabled": True})
        ag.seclog.state = {"cursor": "abc"}
        ag.seclog.commit()
        ag.siem_config({"enabled": False})
        self.assertEqual(ag.seclog._load(), {})

    def test_syslog_receiver_only_for_probe(self):
        import socket, time
        ag, core = self.make()
        ag.probe_enabled = False
        ag.siem_config({"enabled": True, "syslog_port": 15514})
        self.assertIsNone(ag.seclog.syslog)
        ag.probe_enabled = True
        ag.targets = {"allowed_networks": "127.0.0.0/8"}
        ag.siem_config({"enabled": True, "syslog_port": 15514})
        self.addCleanup(lambda: ag.seclog.syslog and ag.seclog.syslog.stop.set())
        self.assertIsNotNone(ag.seclog.syslog)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(b"<38>login failed for user admin", ("127.0.0.1", 15514))
        s.close()
        for _ in range(30):
            if ag.seclog.syslog_queue:
                break
            time.sleep(0.05)
        batch, st = ag.seclog.take_syslog()
        self.assertEqual((batch[0]["ip"], batch[0]["line"][:4], st["running"]), ("127.0.0.1", "<38>", True))
        ag.siem_config({"enabled": False})
        self.assertIsNone(ag.seclog.syslog)


class SyslogLinuxTests(unittest.TestCase):
    def setUp(self):
        if not TEST_DB:
            self.skipTest("keine Test-DB")

    def n(self, line):
        return siem.normalize({"src": "syslog", "ip": "192.168.10.30", "at": now(), "line": line})

    def test_rsyslog_auth_lines(self):
        e = self.n("<86>Dec 18 21:40:01 pve sshd[1234]: Accepted publickey for root from 192.168.10.20 port 50000 ssh2: ED25519")
        self.assertEqual((e["kind"], e["user_name"], e["remote_addr"], e["source_ip"]), ("ssh_ok", "root", "192.168.10.20", "192.168.10.30"))
        e = self.n("<38>1 2026-12-18T21:40:01+01:00 nas sshd-session 99 - - Failed password for admin from 45.1.2.3 port 22 ssh2")
        self.assertEqual(e["kind"], "logon_fail")             # RFC 5424: grobe Auswertung reicht
        e = self.n("<85>Dec 18 21:40:01 pve sudo:   dennis : 3 incorrect password attempts ; TTY=pts/0 ; COMMAND=/bin/bash")
        self.assertEqual((e["kind"], e["user_name"]), ("sudo_fail", "dennis"))
        e = self.n("<86>Dec 18 21:40:01 pve sshd[1]: Failed password for invalid user oracle from 45.9.9.9 port 1 ssh2")
        self.assertEqual((e["kind"], e["user_name"]), ("ssh_fail", "oracle"))
        self.assertIsNone(self.n("<86>Dec 18 21:40:01 pve sshd[1]: Connection closed by 45.9.9.9 port 1"))
        e = self.n("<14>Dec 18 21:40:01 fw kernel: link up")
        self.assertEqual(e["kind"], "syslog")
