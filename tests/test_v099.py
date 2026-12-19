"""Neacon 0.9.9: Sicherheitslage – Versionsabgleich, Quellen (KEV, BSI, EUVD), Treffer, Alarme, Seite und Rechte."""
import json
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

try:
    from test_server import TEST_DB, Client, enable_mfa, make_user, reset_db
    from test_v097 import enroll, open_alerts
except ImportError:
    from tests.test_server import TEST_DB, Client, enable_mfa, make_user, reset_db
    from tests.test_v097 import enroll, open_alerts

from app.server import vuln_match as vm

if TEST_DB:
    from app.server import agent_updates, db, health, repo, selfcheck, threats

NOW = datetime.now(timezone.utc)


def prog(name, version="1.0", publisher=""):
    return vm.Program(name, version, publisher)


def entry(vendor, product, *versions, platforms=()):
    return {"vendor": vendor, "product": product, "versions": list(versions), "platforms": list(platforms)}


class MatchTests(unittest.TestCase):
    def chk(self, p, *entries):
        return vm.check(p, list(entries))

    def test_product_names(self):
        same = vm.same_product
        self.assertEqual(same(prog("Google Chrome", publisher="Google LLC"), "Google", "Chrome"), "strong")
        self.assertEqual(same(prog("Mozilla Firefox (x64 de)", "131.0", "Mozilla"), "Mozilla", "Firefox"), "strong")
        self.assertEqual(same(prog("Mozilla Firefox ESR (x64 de)", "128.0", "Mozilla"), "Mozilla", "Firefox"), "")
        self.assertEqual(same(prog("7-Zip 24.08 (x64)", "24.08", "Igor Pavlov"), "7-Zip", "7-Zip"), "strong")
        self.assertEqual(same(prog("VMware Workstation", "17.5", "VMware, Inc."), "n/a", "VMware Workstation"), "strong")
        # Nebenprodukte und andere Hersteller bzw. Systeme sind nicht dasselbe Programm
        self.assertEqual(same(prog("Microsoft Edge Update", "1.3", "Microsoft Corporation"), "Microsoft", "Microsoft Edge (Chromium-based)"), "")
        self.assertEqual(same(prog("Microsoft Edge", "131.0", "Microsoft Corporation"), "Microsoft", "Microsoft Edge (EdgeHTML-based)"), "")
        self.assertEqual(same(prog("Google Chrome", publisher="Google LLC"), "Google", "Chrome for Android"), "")
        self.assertEqual(same(prog("Reader", publisher="Foxit"), "Adobe", "Reader"), "")

    def test_compare(self):
        self.assertEqual(vm.compare("24.08", "24.8.0.0"), 0)
        self.assertEqual(vm.compare("9.10", "9.9"), 1)
        self.assertEqual(vm.compare("24.005.20320", "2019.010.20098"), 1, "Adobe-Jahreszahlen")
        self.assertIsNone(vm.compare("1.0.2", "1.0.2zg"))
        self.assertIsNone(vm.compare("16.0", "https://aka.ms/OfficeSecurityReleases"))

    def test_ranges(self):
        chrome = entry("Google", "Chrome", {"v": "131.0.6778.204", "lt": "131.0.6778.204", "s": "affected"})
        star = entry("google", "chrome", {"v": "*", "s": "affected"})
        self.assertEqual(self.chk(prog("Google Chrome", "131.0.6778.86", "Google LLC"), chrome, star), ("affected", "131.0.6778.204"))
        self.assertEqual(self.chk(prog("Google Chrome", "131.0.6778.204", "Google LLC"), chrome, star), ("", ""), "„*“ darf nicht überstimmen")
        for text, hit in (("0 <1.26.2", True), ("1.25.0 <1.26.2", True), ("< 1.25.0", False), (">= 1.25.2, < 1.25.5", False), ("1.25.1", True),
                          ("1.25.x", True), ("1.24.0 and earlier", False), ("prior to 1.26", True), ("1.20 through 1.25.1", True), ("≤ 1.25", False),
                          (">= 1.25.0-rc0, < 1.25.4", True)):
            self.assertEqual(vm.affected("1.25.1", [{"v": text}])[0], hit, text)
        for text in ("n/a", "", "*", "siehe Herstellerseite"):
            self.assertIsNone(vm.affected("1.25.1", [{"v": text}])[0], text)

    def test_parallel_branches(self):
        esr = [entry("Mozilla", "Firefox ESR", {"v": "unspecified", "lt": "128.3.1"}), entry("Mozilla", "Firefox ESR", {"v": "unspecified", "lt": "115.16.1"})]
        f = lambda v: self.chk(prog("Mozilla Firefox ESR (x64 de)", v, "Mozilla"), *esr)  # noqa: E731
        self.assertEqual(f("115.16.1"), ("", ""), "gepatchter 115er-Zweig ist nicht betroffen")
        self.assertEqual(f("115.5.0"), ("affected", "115.16.1"))
        self.assertEqual(f("128.2.0"), ("affected", "128.3.1"))

    def test_uncertain_stays_possible(self):
        office = entry("Microsoft", "Microsoft 365 Apps for Enterprise", {"v": "16.0.1", "lt": "https://aka.ms/OfficeSecurityReleases"})
        self.assertEqual(self.chk(prog("Microsoft 365 Apps for Enterprise - de-de", "16.0.18129.20158", "Microsoft Corporation"), office)[0], "possible")
        weak = entry("n/a", "PgBouncer", {"v": "0 <1.26.2"})
        self.assertEqual(self.chk(prog("PgBouncer", "1.25.0", "Irgendwer"), weak)[0], "possible", "Hersteller unbekannt → kein Alarm")
        mac = entry("Zoom", "Zoom Workplace", {"v": "0", "lt": "9"}, platforms=["MacOS"])
        self.assertEqual(self.chk(prog("Zoom Workplace", "6.2", "Zoom Video Communications, Inc."), mac), ("", ""))

    def test_unaffected_and_exact_lists(self):
        e = entry("V", "Tool", {"v": "0", "le": "5.0", "s": "affected"}, {"v": "4.9.9", "s": "unaffected"})
        self.assertEqual(self.chk(prog("V Tool", "4.9.9", "V"), e), ("", ""))
        self.assertEqual(self.chk(prog("V Tool", "4.9", "V"), e)[0], "affected")
        only = entry("V", "Tool", {"v": "24.08"})
        self.assertEqual([self.chk(prog("V Tool", v, "V"), only)[0] for v in ("24.08", "24.07", "24.09")], ["affected", "possible", ""])


def kev_doc(*items):
    base = {"vendorProject": "Google", "product": "Chromium V8", "shortDescription": "Text", "requiredAction": "Patch",
            "knownRansomwareCampaignUse": "Unknown", "notes": "https://example.org/a ; javascript:alert(1) ; https://example.org/b"}
    return json.dumps({"catalogVersion": "x", "vulnerabilities": [{**base, **i} for i in items]}).encode()


def cve_doc(cve, vendor, product, lt, score=8.8):
    return json.dumps({"cveMetadata": {"cveId": cve}, "containers": {"cna": {
        "affected": [{"vendor": vendor, "product": product, "versions": [{"version": "0", "lessThan": lt, "status": "affected"}]}],
        "metrics": [{"cvssV3_1": {"baseScore": score}}]}}}).encode()


def bsi_doc(*items):
    return ("<?xml version='1.0' encoding='UTF-8'?><rss version='2.0'><channel><title>WID</title>" + "".join(
        f"<item><title>{t}</title><link>https://wid.cert-bund.de/portal/wid/securityadvisory?name={i}</link>"
        f"<description>Ein Angreifer kann …</description><category>{c}</category><pubDate>{d}</pubDate></item>" for i, t, c, d in items)
        + "</channel></rss>").encode()


def euvd_item(no, cve, vendor, product, versions, score=9.8, **kw):
    when = (NOW - timedelta(days=1)).strftime("%b %d, %Y, 7:30:00 PM")
    return {"id": f"EUVD-2026-{no}", "aliases": f"{cve}\nGHSA-aaaa-bbbb-cccc\n", "description": f"{product} flaw", "baseScore": score, "epss": 0.5,
            "datePublished": when, "dateUpdated": when, "references": "https://example.org/x\n",
            "enisaIdProduct": [{"product": {"name": product, "vendor": {"name": vendor}}, "product_version": v} for v in versions],
            "enisaIdVendor": [{"vendor": {"name": vendor}}], **kw}


class FakeNet:
    """Ersetzt threats.fetch: beantwortet die festen Adressen aus dem Speicher."""

    def __init__(self):
        day = (NOW - timedelta(days=2)).strftime("%Y-%m-%d")
        rss = (NOW - timedelta(days=1)).strftime("%a, %d %b %Y 12:45:47 GMT")
        self.kev = kev_doc({"cveID": "CVE-2026-1001", "dateAdded": day, "vulnerabilityName": "Google Chromium V8 Type Confusion"},
                           {"cveID": "CVE-2025-1002", "dateAdded": "2025-01-10", "vendorProject": "Microsoft", "product": "Office",
                            "vulnerabilityName": "Alte Office-Lücke", "knownRansomwareCampaignUse": "Known"})
        self.cve = {"CVE-2026-1001": cve_doc("CVE-2026-1001", "Google", "Chrome", "150.0.1.2"),
                    "CVE-2025-1002": cve_doc("CVE-2025-1002", "n/a", "n/a", "n/a")}
        self.bsi = bsi_doc(("WID-SEC-2026-0001", "[NEU] [hoch] VideoLAN VLC media player: Schwachstelle ermöglicht Codeausführung", "hoch", rss),
                           ("WID-SEC-2026-0002", "[UPDATE] [UNGEPATCHT] [kritisch] Notepad++: Mehrere Schwachstellen", "kritisch", rss))
        self.euvd = [euvd_item(1, "CVE-2026-2001", "win.rar GmbH", "WinRAR", ["0 <7.13"]),
                     euvd_item(2, "CVE-2026-1001", "Google", "Chrome", ["0 <150.0.1.2"], 9.6)]
        self.down, self.calls = set(), []

    def __call__(self, url, etag="", timeout=60, limit=0):
        self.calls.append(url)
        if not threats._allowed(url):
            raise AssertionError(url)
        for d in self.down:
            if d in url:
                raise threats.FetchError(f"{d} nicht erreichbar")
        if "known_exploited" in url:
            return self.kev, "etag1"
        if "cert-bund" in url:
            return self.bsi, ""
        if "enisa" in url:
            items = [] if "exploited=true" in url else self.euvd
            return json.dumps({"items": items, "total": len(items)}).encode(), ""
        cve = url.rsplit("/", 1)[1].removesuffix(".json")
        if cve not in self.cve:
            raise threats.FetchError("HTTP 404", 404)
        return self.cve[cve], ""


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class ThreatServerTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        self.org = repo.create_organization("Kunde A")
        self.tc, self.aid, self.h = enroll(self.org, "PC-ANNA", version="0.9.8")
        self.net = FakeNet()
        for p in (mock.patch.object(threats, "fetch", self.net), mock.patch.object(threats.time, "sleep")):
            p.start()
            self.addCleanup(p.stop)

    def software(self, *items, aid=None, h=None):
        body = {"hash": str(time.time()), "items": [dict(zip(("name", "version", "publisher", "installed"), i)) for i in items]}
        r = self.tc.post("/agent/v1/software", headers=h or self.h, json=body)
        self.assertEqual(r.status_code, 200, r.text)

    CHROME = ("Google Chrome", "149.0.0.1", "Google LLC", "2026-01-01")
    RAR = ("WinRAR 7.01 (64-Bit)", "7.01.0", "win.rar GmbH", "")

    def matches(self):
        return {(r["software_key"], r["certainty"]): r for r in db.all_("SELECT m.*, t.ext_id FROM threat_matches m JOIN threats t ON t.id = m.threat_id")}

    # ------------------------------------------------------------------ Einlesen
    def test_sources_are_stored_and_merged(self):
        threats.run_once()
        rows = {r["ext_id"]: r for r in db.all_("SELECT * FROM threats")}
        self.assertEqual(set(rows), {"CVE-2026-1001", "CVE-2025-1002", "WID-SEC-2026-0001", "WID-SEC-2026-0002", "EUVD-2026-1"},
                         "CVE-2026-1001 steht nur einmal drin (KEV, ergänzt um die EUVD-Wertung)")
        k = rows["CVE-2026-1001"]
        self.assertTrue(k["exploited"])
        self.assertAlmostEqual(k["score"], 9.6, places=1)
        self.assertEqual(k["refs"], ["https://example.org/a", "https://example.org/b"])
        self.assertTrue(rows["CVE-2025-1002"]["ransomware"])
        b = rows["WID-SEC-2026-0002"]
        self.assertEqual((b["severity"], b["unpatched"], b["is_new"], b["product"], b["title"]),
                         ("critical", True, False, "Notepad++", "Notepad++: Mehrere Schwachstellen"))
        self.assertEqual((rows["EUVD-2026-1"]["severity"], rows["EUVD-2026-1"]["exploited"]), ("critical", False))
        threats.run_once(force=True)
        self.assertEqual(db.one("SELECT count(*) AS n FROM threats")["n"], 5, "zweiter Abruf legt nichts doppelt an")

    def test_cve_records_are_loaded_for_all_not_only_for_own_software(self):
        """Datenschutz: aus den Abrufen darf nicht hervorgehen, welche Programme im Einsatz sind."""
        self.software(self.CHROME)
        threats.run_once()
        asked = {u.rsplit("/", 1)[1].removesuffix(".json") for u in self.net.calls if "cve" in u.lower() and "known" not in u}
        self.assertEqual(asked, {"CVE-2026-1001", "CVE-2025-1002"})
        self.assertFalse([u for u in self.net.calls if "chrome" in u.lower() or "PC-ANNA" in u])

    def test_one_source_down_does_not_stop_the_others(self):
        self.net.down = {"cert-bund", "www.cisa.gov"}
        threats.run_once()
        st = threats.state()
        self.assertEqual(st["kev"]["error"], "", "zweite KEV-Adresse springt ein")
        self.assertIn("raw.githubusercontent.com", st["kev"]["url"])
        self.assertIn("nicht erreichbar", st["bsi"]["error"])
        self.assertEqual(selfcheck.check_threats(NOW)["state"], "ok", "erst nach 48 h melden")
        self.assertEqual(selfcheck.check_threats(NOW + timedelta(hours=49))["state"], "warn")

    def test_broken_answers_are_rejected(self):
        threats.run_once()
        self.net.kev = b"<html>Wartung</html>"
        self.net.bsi = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><rss/>'
        self.net.euvd = None
        threats.run_once(force=True)
        self.assertEqual(db.one("SELECT count(*) AS n FROM threats")["n"], 5, "alte Daten bleiben")
        self.assertTrue(all(threats.state()[k]["error"] for k in ("kev", "bsi", "euvd")))

    def test_fetch_only_allows_fixed_hosts(self):
        mock.patch.stopall()
        for u in ("http://www.cisa.gov/x", "https://evil.example/x", "file:///etc/passwd", "https://www.cisa.gov.evil.example/"):
            with self.assertRaises(threats.FetchError):
                threats.fetch(u)

    def test_switched_off_means_no_request(self):
        repo.set_settings({"threat_feeds": "0"})
        threats.run_once(force=True)
        self.assertEqual(self.net.calls, [])
        self.assertIsNone(selfcheck.check_threats(NOW))

    # ------------------------------------------------------------------ Treffer und Alarme
    def test_matches_alerts_and_recovery(self):
        self.software(self.CHROME, self.RAR, ("VLC media player", "3.0.20", "VideoLAN", ""), ("Notepad++ (64-bit x64)", "8.6", "Notepad++ Team", ""),
                      ("Google Update Helper", "1.3", "Google LLC", ""))
        threats.run_once()
        m = self.matches()
        self.assertEqual(set(m), {("google-chrome", "affected"), ("winrar", "affected"), ("vlc-media-player", "possible")},
                         "reine BSI-Updates ergeben keinen Verdacht")
        self.assertEqual(m[("google-chrome", "affected")]["fixed"], "150.0.1.2")
        al = open_alerts()
        self.assertEqual({k: a["severity"] for k, a in al.items()}, {"vuln:google-chrome": "warning", "vuln:winrar": "info"})
        self.assertIn("1 aktiv ausgenutzte Lücke (CVE-2026-1001). Auf 150.0.1.2 oder neuer aktualisieren.", al["vuln:google-chrome"]["last_message"])
        # Programm aktualisiert → Alarm schließt sich beim nächsten Abgleich
        self.software(("Google Chrome", "150.0.1.2", "Google LLC", "2026-12-01"), ("WinRAR 7.20 (64-Bit)", "7.20.0", "win.rar GmbH", ""))
        threats.run_once()
        self.assertEqual(self.matches(), {})
        self.assertEqual(open_alerts(), {})

    def test_first_load_reports_once_when_complete(self):
        self.software(self.CHROME)
        with mock.patch.object(threats, "pending_records", return_value=5):
            threats.run_once()
        self.assertEqual(open_alerts(), {}, "erst alle Versionsangaben laden, dann gebündelt melden")
        threats.match_all()
        self.assertEqual(list(open_alerts()), ["vuln:google-chrome"])

    def test_possible_disappears_after_reinstall(self):
        self.software(("VLC media player", "3.0.20", "VideoLAN", NOW.date().isoformat()))
        threats.run_once()
        self.assertEqual(self.matches(), {}, "nach der Meldung aktualisiert")

    def test_old_uncertain_findings_are_ignored(self):
        self.software(("Microsoft Office", "16.0", "Microsoft Corporation", ""))
        threats.run_once()
        self.assertEqual(self.matches(), {}, "Lücke von 2025 ohne Versionsangabe")

    def test_linux_is_not_compared(self):
        _tc, aid, h = enroll(self.org, "srv1", "linux", "0.9.8")
        self.software(("google-chrome", "1.0", "Google LLC", ""), h=h)
        threats.run_once()
        self.assertEqual(self.matches(), {})

    def test_setting_off_closes_alerts(self):
        self.software(self.CHROME)
        threats.run_once()
        self.assertEqual(list(open_alerts()), ["vuln:google-chrome"])
        health.save_settings(self.org, {"vulns": False})
        health.recheck_org(self.org)
        self.assertEqual(open_alerts(), {})
        health.save_settings(self.org, {"vulns": True})
        health.recheck_org(self.org)
        self.assertEqual(list(open_alerts()), ["vuln:google-chrome"])

    # ------------------------------------------------------------------ Oberfläche
    def login(self, email, role, org=None):
        make_user(email, org=org or self.org, role=role)
        c = Client()
        self.addCleanup(c.close)
        c.login(email)
        if role in ("org_admin", "technician"):
            enable_mfa(c)
        return c

    def test_page_dismiss_restore_and_ticket(self):
        self.software(self.CHROME, self.RAR)
        threats.run_once()
        c = self.login("tech@a.de", "technician")
        b = f"/o/{self.org}/threats"
        html = c.get(b).text
        for s in ("Sicherheitslage", "Google Chrome", "CVE-2026-1001", "PC-ANNA", "Aktualisieren auf <b>150.0.1.2</b>", "CISA KEV: "):
            self.assertIn(s, html)
        self.assertIn("wird ausgenutzt", c.get(b + "?view=all").text)
        self.assertIn("VLC media player", c.get(b + "?view=bsi").text)
        self.assertIn("noch kein Update", c.get(b + "?view=bsi&q=notepad").text)
        self.assertIn("Nichts gefunden", c.get(b + "?view=all&q=%25%25gibtsnicht").text)
        tid = db.one("SELECT id FROM threats WHERE cve = 'CVE-2026-1001'")["id"]
        d = c.get(f"{b}/{tid}").text
        for s in ("vor 150.0.1.2", "https://nvd.nist.gov/vuln/detail/CVE-2026-1001", "Betroffen", "PC-ANNA"):
            self.assertIn(s, d)
        self.assertNotIn("javascript:", d)
        self.assertEqual(c.get(f"{b}/999999").status_code, 404)
        self.assertEqual(c.get(f"{b}/99999999999999999999999").status_code, 404)
        alert = open_alerts()["vuln:google-chrome"]
        self.assertEqual(c.post(f"/o/{self.org}/alerts/{alert['id']}/ticket").status_code, 303)
        self.assertIn("NT-", c.get(b).text)
        self.assertEqual(c.post(b + "/dismiss", {"key": "google-chrome", "certainty": "affected"}).status_code, 303)
        self.assertEqual(list(open_alerts()), ["vuln:winrar"])
        self.assertIn("Ausgeblendet: 1", c.get(b).text)
        # Neue Lücke im selben Programm erscheint trotz Ausblenden
        self.net.euvd.append(euvd_item(3, "CVE-2026-2003", "Google", "Chrome", ["0 <151.0.0.0"]))
        threats.run_once(force=True)
        self.assertIn("CVE-2026-2003", open_alerts()["vuln:google-chrome"]["last_message"])
        c.post(b + "/restore", {"key": "google-chrome"})
        self.assertIn("CVE-2026-1001", open_alerts()["vuln:google-chrome"]["last_message"])

    def test_tenants_and_roles(self):
        self.software(self.CHROME)
        threats.run_once()
        other = repo.create_organization("Kunde B")
        b = self.login("tech@b.de", "technician", other)
        self.assertEqual(b.get(f"/o/{self.org}/threats").status_code, 404)
        self.assertNotIn("PC-ANNA", b.get(f"/o/{other}/threats").text)
        tid = db.one("SELECT id FROM threats WHERE cve = 'CVE-2026-1001'")["id"]
        self.assertNotIn("PC-ANNA", b.get(f"/o/{other}/threats/{tid}").text)
        self.assertEqual(b.post(f"/o/{self.org}/threats/dismiss", {"key": "google-chrome", "certainty": "affected"}).status_code, 404)
        m = self.login("user@a.de", "member")
        self.assertEqual(m.get(f"/o/{self.org}/threats").status_code, 403)
        self.assertNotIn("/threats", m.get(f"/o/{self.org}/").text)

    def test_refresh_is_throttled(self):
        c = self.login("tech@a.de", "technician")
        url = f"/o/{self.org}/threats/refresh"
        self.assertIn("threats_requested", c.post(url).headers["location"])
        threats.run_once()
        self.assertIn("threats_recent", c.post(url).headers["location"])

    def test_setup_links_use_agent_version(self):
        c = self.login("tech@a.de", "technician")
        with mock.patch.object(agent_updates, "latest_version", return_value="0.9.8"):
            self.assertEqual(agent_updates.setup_version(), "0.9.8")
            self.assertNotIn("Neacon-Agent-Setup-0.9.9", c.get(f"/o/{self.org}/remote").text)


if __name__ == "__main__":
    unittest.main()
