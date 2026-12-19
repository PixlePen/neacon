"""Neacon 0.9.10: Sicherheitslage für Linux – Versionsregeln, Distributionsdaten, Treffer, Alarme; Update-Skript."""
import gzip
import io
import itertools
import json
import lzma
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

try:
    from test_server import TEST_DB, Client, enable_mfa, make_user, reset_db
    from test_v097 import enroll, open_alerts
    from test_v099 import FakeNet
except ImportError:
    from tests.test_server import TEST_DB, Client, enable_mfa, make_user, reset_db
    from tests.test_v097 import enroll, open_alerts
    from tests.test_v099 import FakeNet

from app.server import distro
from app.server.threats import FetchError

if TEST_DB:
    from app.server import db, repo, threats

PKG = Path(__file__).resolve().parents[1] / "packaging" / "server"
REPOMD = (b'<?xml version="1.0"?><repomd xmlns="http://linux.duke.edu/metadata/repo"><data type="primary"><location href="repodata/p.xml.zst"/></data>'
          b'<data type="updateinfo"><location href="repodata/%s"/></data></repomd>')


def update(adv, typ, sev, cves, *pkgs):
    ps = "".join(f'<package name="{n}" version="{v}" release="{r}" epoch="0" arch="x86_64" src="{s}-{v}-{r}.src.rpm"><filename>x</filename></package>'
                 for n, v, r, s in pkgs)
    refs = "".join(f'<reference href="https://bugzilla.redhat.com/1" id="1" type="bugzilla" title="{c} foo: bar [fedora-44]"/>' for c in cves)
    return (f'<update from="updates@fedoraproject.org" status="stable" type="{typ}" version="2.0"><id>{adv}</id><title>t</title>'
            f'<issued date="2026-12-01 00:00:00"/><severity>{sev}</severity><description>d</description><references>{refs}</references>'
            f'<pkglist><collection short="F44"><name>Fedora 44</name>{ps}</collection></pkglist></update>')


UPDATEINFO = ("<?xml version='1.0' encoding='UTF-8'?><updates>"
              + update("FEDORA-2026-aa", "security", "Critical", ["CVE-2026-1001", "CVE-2026-3000"],
                       ("openssl-libs", "3.5.4", "2.fc44", "openssl"), ("openssl", "3.5.4", "2.fc44", "openssl"))
              + update("FEDORA-2026-bb", "security", "Moderate", ["CVE-2026-3001"], ("vim-minimal", "9.1.900", "1.fc44", "vim"))
              + update("FEDORA-2026-cc", "bugfix", "None", [], ("bash", "5.3.9", "1.fc44", "bash"))
              + update("FEDORA-2026-dd", "security", "Important", ["CVE-2026-3002"], ("kernel-core", "6.17.9", "300.fc44", "kernel"))
              + "</updates>").encode()
PACKAGES = b"""Package: libssl3t64
Source: openssl
Version: 3.5.1-1

Package: dmsetup
Source: lvm2 (2.03.31-2)
Version: 2:1.02.205-2

Package: sudo
Version: 1.9.16p2-3

Package: zlib1g
Source: zlib (1:1.3.dfsg+really1.3.1-1)
Version: 1:1.3.dfsg+really1.3.1-1+b1
"""
PACKAGES_SEC = b"Package: libssl3t64\nSource: openssl\nVersion: 3.5.1-1+deb13u2\n"


def rel(fixed, status="resolved", urgency="not yet assigned"):
    return {"trixie": {"status": status, "repositories": {"trixie": "x"}, **({"fixed_version": fixed} if fixed else {}), "urgency": urgency}}


TRACKER = json.dumps({
    "openssl": {"CVE-2026-1001": {"description": "ä { } \" ", "releases": rel("3.5.1-1+deb13u2", urgency="high**")},
                "CVE-2020-1": {"releases": rel("0")}, "TEMP-0000000-ABC": {"releases": rel("9")},
                "CVE-2026-3005": {"releases": rel(None, "open")}},
    "lvm2": {"CVE-2026-3003": {"releases": rel("2.03.32-1")}},
    "sudo": {"CVE-2025-32463": {"releases": rel("1.9.16p2-3")}},
    "zlib": {"CVE-2026-3004": {"releases": {"sid": {"status": "resolved", "fixed_version": "9:9"}}}}}, indent=1).encode()


def notice(no, cves, *pk):
    return {"id": f"USN-{no}-1", "cves_ids": cves, "release_packages": {"noble": [
        {"name": "openssl", "version": "3.0.13-0ubuntu3.7", "is_source": True},
        *({"name": n, "version": v, "is_source": False, "source_link": f"https://launchpad.net/ubuntu/+source/{s}", "pocket": p} for n, v, s, p in pk)]}}


class VersionTests(unittest.TestCase):
    def test_rpm_rules(self):
        # Vektoren aus der rpm-Testsuite (rpmvercmp)
        for a, b, r in (("1.0", "1.0", 0), ("1.0", "2.0", -1), ("2.0.1", "2.0.1a", -1), ("5.5p1", "5.5p2", -1), ("5.5p10", "5.5p1", 1), ("10xyz", "10.1xyz", -1),
                        ("xyz10", "xyz10.1", -1), ("xyz.4", "8", -1), ("xyz.4", "2", -1), ("5.5p2", "5.6p1", -1), ("6.0.rc1", "6.0", 1), ("10b2", "10a1", 1),
                        ("1.0a", "1.0aa", -1), ("10.0001", "10.1", 0), ("10.0001", "10.0039", -1), ("4.999.9", "5.0", -1), ("20101121", "20101122", -1),
                        ("2_0", "2.0", 0), ("1.0~rc1", "1.0", -1), ("1.0~rc1", "1.0~rc2", -1), ("1.0~rc1~git123", "1.0~rc1", -1), ("1.0^", "1.0", 1),
                        ("1.0^git1", "1.0^git2", -1), ("1.0^git1", "1.01", -1), ("1.0^20160101", "1.0.1", -1), ("1.0~rc1^git1", "1.0~rc1", 1),
                        ("1.0^git1~pre", "1.0^git1", -1)):
            self.assertEqual(distro._rpm_part(a, b), r, (a, b))
            self.assertEqual(distro._rpm_part(b, a), -r, (b, a))
        self.assertEqual(distro.rpm_compare("6.17.10-100.fc43", "6.17.9-300.fc44"), 1)
        self.assertEqual(distro.rpm_compare("3.5.4-2.fc44", "3.5.4-10.fc44"), -1)

    @unittest.skipUnless(shutil.which("dpkg"), "dpkg fehlt")
    def test_deb_rules_match_dpkg(self):
        vs = ["1.0", "1.0-1", "1:0.9", "1.0~rc1-1", "1.0-1+deb13u2", "1.0-1+deb13u10", "1.0-1+b1", "1.0-1~bpo12+1", "3.0.13-0ubuntu3.6", "3.0.13-0ubuntu3.10",
              "1.9.16p2-3", "1.9.16p2-3+deb13u1", "2:1.02.205-2", "1:1.3.dfsg+really1.3.1-1", "0", "1.0a", "1.0+", "1.00", "6.8.0-90.91", "6.8.0-100.1"]
        for a, b in itertools.combinations(vs, 2):
            want = -1 if subprocess.run(["dpkg", "--compare-versions", a, "lt", b]).returncode == 0 else \
                1 if subprocess.run(["dpkg", "--compare-versions", a, "gt", b]).returncode == 0 else 0
            self.assertEqual(distro.deb_compare(a, b), want, (a, b))
            self.assertEqual(distro.deb_compare(b, a), -want, (b, a))


class ParserTests(unittest.TestCase):
    def test_identify(self):
        f = lambda n, v: distro.identify({"name": n, "version": v})  # noqa: E731
        self.assertEqual(f("Fedora Linux", "44 (Workstation Edition)"), ("fedora", "44"))
        self.assertEqual(f("Debian GNU/Linux", "13 (trixie)"), ("debian", "trixie"))
        self.assertEqual(f("Ubuntu", "24.04.3 LTS (Noble Numbat)"), ("ubuntu", "noble"))
        for n, v in (("Raspbian GNU/Linux", "12 (bookworm)"), ("Linux Mint", "22 (Wilma)"), ("Arch Linux", ""), ("Debian GNU/Linux", "")):
            self.assertIsNone(f(n, v))
        self.assertIsNone(distro.identify(None))

    def test_updateinfo_in_all_compressions(self):
        import zstandard
        for name, data in (("u.xml.zst", zstandard.ZstdCompressor().compress(UPDATEINFO)), ("u.xml.gz", gzip.compress(UPDATEINFO)),
                           ("u.xml.xz", lzma.compress(UPDATEINFO)), ("u.xml", UPDATEINFO)):
            self.assertEqual(distro.updateinfo_path(REPOMD % name.encode()), "repodata/" + name)
            rows = distro.parse_updateinfo(distro._open(data, name))
            self.assertEqual({r[2] for r in rows}, {"openssl", "openssl-libs", "vim-minimal", "kernel-core"}, name + ": nur Sicherheitsupdates")
            self.assertIn(("FEDORA-2026-aa", "openssl", "openssl-libs", "3.5.4-2.fc44", ["CVE-2026-1001", "CVE-2026-3000"], "critical"), rows)
            with self.assertRaises(FetchError):
                distro.parse_updateinfo(distro._open(data[:len(data) // 2], name))
        with self.assertRaises(FetchError):
            distro.updateinfo_path(REPOMD % b"../../etc/passwd")

    def test_debian(self):
        self.assertEqual(distro.parse_packages(io.BytesIO(PACKAGES)), [
            ("libssl3t64", "3.5.1-1", "openssl", "3.5.1-1"), ("dmsetup", "2:1.02.205-2", "lvm2", "2.03.31-2"),
            ("sudo", "1.9.16p2-3", "sudo", "1.9.16p2-3"), ("zlib1g", "1:1.3.dfsg+really1.3.1-1+b1", "zlib", "1:1.3.dfsg+really1.3.1-1")])
        t = distro.parse_tracker(TRACKER, {"trixie"})["trixie"]
        self.assertEqual(sorted(t), [("lvm2", "2.03.32-1", ["CVE-2026-3003"], "unknown"), ("openssl", "3.5.1-1+deb13u2", ["CVE-2026-1001"], "high"),
                                     ("sudo", "1.9.16p2-3", ["CVE-2025-32463"], "unknown")])
        for bad in (b"<html>", TRACKER[:-40], b"[]"):
            with self.assertRaises(FetchError):
                distro.parse_tracker(bad, {"trixie"})

    def test_ubuntu_skips_esm(self):
        doc = {"total_results": 1, "notices": [notice(1, ["CVE-2026-1001", "x"], ("libssl3t64", "3.0.13-0ubuntu3.7", "openssl", "security"),
                                                      ("foo", "1.0-2ubuntu0.1~esm1", "foo", "esm-apps"))]}
        self.assertEqual(distro.parse_notices(doc, "noble"),
                         ([("USN-1-1", "openssl", "libssl3t64", "3.0.13-0ubuntu3.7", ["CVE-2026-1001"], "unknown")], ["USN-1-1"], 1))


class LinuxNet(FakeNet):
    def __init__(self):
        super().__init__()
        self.notices = [notice(i, ["CVE-2026-1001"] if i == 45 else ["CVE-2026-4000"],
                               ("libssl3t64", f"3.0.13-0ubuntu3.{i // 10}", "openssl", "security")) for i in range(45, 0, -1)]

    def __call__(self, url, etag="", timeout=60, limit=0):
        if not any(h in url for h in distro.HOSTS):
            return super().__call__(url, etag, timeout, limit)
        self.calls.append(url)
        for d in self.down:
            if d in url:
                raise FetchError(f"{d} nicht erreichbar")
        if "repomd" in url:
            return REPOMD % b"u.xml.gz", ""
        if "u.xml.gz" in url:
            return gzip.compress(UPDATEINFO), ""
        if "Packages.xz" in url:
            return lzma.compress(PACKAGES_SEC if "security" in url else PACKAGES), ""
        if "tracker" in url:
            return (None, etag) if etag == "t1" else (TRACKER, "t1")
        off = int(url.split("offset=")[1].split("&")[0])
        return json.dumps({"total_results": len(self.notices), "notices": self.notices[off:off + 20]}).encode(), ""


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class LinuxServerTests(unittest.TestCase):
    OS = {"fedora": ("Fedora Linux", "44 (Workstation Edition)"), "debian": ("Debian GNU/Linux", "13 (trixie)"),
          "ubuntu": ("Ubuntu", "24.04.3 LTS (Noble Numbat)"), "arch": ("Arch Linux", "")}

    def setUp(self):
        reset_db()
        self.org = repo.create_organization("Kunde A")
        self.net = LinuxNet()
        for p in (mock.patch.object(threats, "fetch", self.net), mock.patch.object(threats.time, "sleep")):
            p.start()
            self.addCleanup(p.stop)

    def device(self, name, system, *pk, org=None):
        tc, aid, h = enroll(org or self.org, name, "linux", "0.9.8")
        n, v = self.OS[system]
        r = tc.post("/agent/v1/heartbeat", headers=h, json={"version": "0.9.8", "platform": "linux", "inventory": {"os": {"name": n, "version": v}}})
        self.assertEqual(r.status_code, 200, r.text)
        self.software(tc, h, *pk)
        return tc, aid, h

    def software(self, tc, h, *pk):
        items = [dict(zip(("name", "version", "publisher"), p)) for p in pk]
        self.assertEqual(tc.post("/agent/v1/software", headers=h, json={"hash": str(time.time()), "items": items}).status_code, 200)

    def found(self, aid):
        return {r["source"]: r for r in db.all_("SELECT * FROM linux_findings WHERE agent_id = %s", (aid,))}

    FP = "Fedora Project"

    def test_fedora(self):
        tc, aid, h = self.device("ntnb0001", "fedora", ("openssl-libs", "3.5.4-1.fc44", self.FP), ("openssl", "3.5.4-1.fc44", self.FP),
                                 ("vim-minimal", "9.1.900-1.fc44", self.FP), ("bash", "5.3.0-1.fc44", self.FP),
                                 ("kernel-core", "6.17.1-300.fc44", self.FP), ("kernel-core", "6.17.9-300.fc44", self.FP))
        threats.run_once()
        f = self.found(aid)
        self.assertEqual(set(f), {"openssl"}, "alter Kernel neben dem neuen zählt nicht")
        self.assertEqual((f["openssl"]["package"], f["openssl"]["installed"], f["openssl"]["fixed"], f["openssl"]["severity"]),
                         ("openssl", "3.5.4-1.fc44", "3.5.4-2.fc44", "critical"))
        al = open_alerts()
        self.assertEqual({k: a["severity"] for k, a in al.items()}, {"vuln:linux-pakete": "warning"})
        self.assertIn("aktiv ausgenutzte Lücke in openssl (CVE-2026-1001). Update ist verfügbar: sudo dnf upgrade", al["vuln:linux-pakete"]["last_message"])
        self.software(tc, h, ("openssl-libs", "3.5.4-2.fc44", self.FP), ("openssl", "3.5.4-2.fc44", self.FP))
        threats.run_once()
        self.assertEqual((self.found(aid), open_alerts()), ({}, {}))

    def test_fedora_foreign_repositories_are_ignored(self):
        _, aid, _ = self.device("f", "fedora", ("openssl", "1.0-1", "RPM Fusion"))
        threats.run_once()
        self.assertEqual(self.found(aid), {})

    def test_debian(self):
        _, aid, _ = self.device("srv", "debian", ("libssl3t64:amd64", "3.5.1-1", "Debian OpenSSL Team"), ("dmsetup", "2:1.02.205-2", "Debian LVM Team"),
                                ("sudo", "1.9.16p2-3", ""), ("zlib1g:amd64", "1:1.3.dfsg+really1.3.1-1+b1", ""), ("eigenes", "0.1", ""))
        _, pve, _ = self.device("pve", "debian", ("libssl3t64", "3.5.1-1+deb13u2", ""), ("dmsetup", "2:1.02.200-1", ""), ("sudo", "1.0", "Proxmox Support Team"))
        threats.run_once()
        f = self.found(aid)
        self.assertEqual({k: v["cves"] for k, v in f.items()}, {"openssl": ["CVE-2026-1001"], "lvm2": ["CVE-2026-3003"]})
        self.assertEqual(self.found(pve), {}, "gepatcht; unbekannte Version mit eigener Zählung; Proxmox-Paket")
        n = len([u for u in self.net.calls if "Packages" in u])
        threats.run_once(force=True)
        self.assertEqual(len([u for u in self.net.calls if "Packages" in u]), n, "Paketlisten nur einmal am Tag")
        self.assertEqual(set(self.found(aid)), {"openssl", "lvm2"}, "„unverändert“ löscht nichts")

    def test_ubuntu_pages_and_increment(self):
        _, aid, _ = self.device("ub", "ubuntu", ("libssl3t64:amd64", "3.0.13-0ubuntu3.2", ""))
        with mock.patch.object(distro, "UBUNTU_BUDGET", -1):
            threats.run_once()
            self.assertEqual(self.found(aid), {}, "erst auswerten, wenn alles geladen ist")
            self.assertEqual(distro.devices(self.org)[0]["state"], "loading")
        for _ in range(3):
            threats.run_once()
        self.assertEqual(db.one("SELECT count(*) AS n, count(DISTINCT advisory) AS d FROM distro_fixes"), {"n": 45, "d": 45})
        self.assertEqual(self.found(aid)["openssl"]["fixed"], "3.0.13-0ubuntu3.4")
        self.net.notices.insert(0, notice(99, ["CVE-2026-5000"], ("libssl3t64", "3.0.13-0ubuntu3.9", "openssl", "security")))
        before = len(self.net.calls)
        threats.run_once(force=True)
        self.assertEqual(len([u for u in self.net.calls[before:] if "ubuntu.com" in u]), 2, "nur bis zur ersten bekannten Seite")
        self.assertEqual(self.found(aid)["openssl"]["fixed"], "3.0.13-0ubuntu3.9")

    def test_only_needed_distributions_are_loaded(self):
        threats.run_once()
        self.assertFalse([u for u in self.net.calls if any(h in u for h in distro.HOSTS)])
        self.device("ntnb0001", "fedora")
        threats.run_once()
        self.assertTrue([u for u in self.net.calls if "/44/" in u])
        self.assertFalse([u for u in self.net.calls if "debian" in u or "ubuntu" in u])

    def test_error_keeps_last_result(self):
        _, aid, _ = self.device("f", "fedora", ("openssl", "3.5.4-1.fc44", self.FP))
        threats.run_once()
        self.net.down = {"fedoraproject"}
        threats.run_once(force=True)
        self.assertIn("nicht erreichbar", threats.state()["linux:fedora:44"]["error"])
        self.assertEqual(set(self.found(aid)), {"openssl"})

    def test_page_detail_and_tenants(self):
        self.device("ntnb0001", "fedora", ("openssl", "3.5.4-1.fc44", self.FP))
        self.device("arch1", "arch", ("openssl", "1", ""))
        self.device("sauber", "fedora", ("openssl", "3.5.4-2.fc44", self.FP))
        other = repo.create_organization("Kunde B")
        self.device("fremd", "fedora", ("openssl", "3.5.4-1.fc44", self.FP), org=other)
        threats.run_once()
        make_user("t@a.de", org=self.org, role="technician")
        c = Client()
        self.addCleanup(c.close)
        c.login("t@a.de")
        enable_mfa(c)
        html = c.get(f"/o/{self.org}/threats").text
        for s in ("ntnb0001", "3.5.4-1.fc44 → 3.5.4-2.fc44", "sudo dnf upgrade --refresh", "1 ausgenutzt", "nicht unterstützt", "aktuell", "Fedora 44: "):
            self.assertIn(s, html)
        self.assertNotIn("fremd", html)
        self.assertNotIn("Software-Inventar von einem Windows", html)
        tid = db.one("SELECT id FROM threats WHERE cve = 'CVE-2026-1001'")["id"]
        d = c.get(f"/o/{self.org}/threats/{tid}").text
        self.assertIn("ntnb0001", d)
        self.assertNotIn("sauber", d)
        self.assertNotIn("fremd", d)
        self.assertEqual(threats.numbers(self.org)["devices"], 1)
        self.assertEqual(threats.listing(self.org, "exploited", "CVE-2026-1001")[0][0]["hit"], 1)
        alert = open_alerts(self.org)["vuln:linux-pakete"]
        self.assertEqual(c.post(f"/o/{self.org}/alerts/{alert['id']}/ticket").status_code, 303)
        self.assertIn("NT-", c.get(f"/o/{self.org}/threats").text)


class UpdateScriptTests(unittest.TestCase):
    """update.sh mit nachgebautem docker/df."""

    def run_update(self, free, after=None, build_ok=True):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        srv = tmp / "packaging" / "server"
        srv.mkdir(parents=True)
        (tmp / "app").mkdir()
        (tmp / "app" / "config.py").write_text('APP_VERSION = "0.9.10"\n')
        shutil.copy(PKG / "update.sh", srv)
        (srv / ".env").write_text("NEACON_VERSION=0.9.9\nNEACON_MESH_PASSWORD=x\nNEACON_MESH_LOGIN_KEY=y\nNEACON_TRUSTED_PROXIES=\n")
        (srv / "backup.sh").write_text("#!/bin/bash\necho SICHERUNG\n")
        (srv / "neacon.sh").write_text("#!/bin/bash\n")
        bin_ = tmp / "bin"
        bin_.mkdir()
        (bin_ / "docker").write_text(f"""#!/bin/bash
echo "$*" >> {tmp}/log
case "$*" in
  "ps -a"*) echo neacon-server:0.9.9; echo postgres:16-alpine;;
  "image ls"*) printf 'neacon-server:0.9.9\\nneacon-server:0.9.7\\nfremd:1\\n<none>:<none>\\n';;
  "builder prune"*) echo {after if after is not None else free} > {tmp}/free;;
  "compose build"*) exit {0 if build_ok else 1};;
esac
""")
        (bin_ / "df").write_text(f"#!/bin/bash\necho H; echo \"x 1 1 $(cat {tmp}/free) 1% /\"\n")
        (bin_ / "install").write_text("#!/bin/bash\n")
        for f in [*bin_.iterdir(), srv / "backup.sh"]:
            f.chmod(0o755)
        # „neacon“ nicht wirklich installieren
        s = (srv / "update.sh").read_text().replace("/usr/local/bin", str(tmp / "ziel"))
        (srv / "update.sh").write_text(s)
        (tmp / "free").write_text(str(free))
        p = subprocess.run(["bash", str(srv / "update.sh")], capture_output=True, text=True, env={**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}"})
        return p, (tmp / "log").read_text() if (tmp / "log").exists() else "", (srv / ".env").read_text()

    def test_enough_space(self):
        p, log, env = self.run_update(9000)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("NEACON_VERSION=0.9.10", env)
        self.assertLess(log.index("compose up -d"), log.index("builder prune"), "aufgeräumt wird erst nach dem Start")
        self.assertIn("image rm neacon-server:0.9.7", log)
        self.assertNotIn("image rm neacon-server:0.9.9", log)
        self.assertNotIn("fremd", log)
        self.assertNotIn("volume", log)

    def test_cleanup_makes_room(self):
        p, log, _ = self.run_update(50, after=4000)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertLess(log.index("builder prune"), log.index("compose build"))

    def test_abort_before_any_change(self):
        p, log, env = self.run_update(50, after=900)
        self.assertEqual(p.returncode, 1)
        self.assertIn("nur 900 MB frei", p.stderr)
        self.assertNotIn("SICHERUNG", p.stdout)
        self.assertNotIn("compose", log)
        self.assertIn("NEACON_VERSION=0.9.9", env)

    def test_failed_build_restores_version(self):
        p, log, env = self.run_update(9000, build_ok=False)
        self.assertEqual(p.returncode, 1)
        self.assertIn("NEACON_VERSION=0.9.9", env)
        self.assertNotIn("up -d", log)


class BackupTestScript(unittest.TestCase):
    def test_key_check_survives_long_archives(self):
        s = (PKG / "backup-test.sh").read_text()
        self.assertNotIn('meshcentral.tar.gz" 2>/dev/null | grep -q', s, "grep -q + pipefail meldete intakte Sicherungen als beschädigt")
        self.assertIn('> "$WORK/mesh.list"', s)


if __name__ == "__main__":
    unittest.main()
