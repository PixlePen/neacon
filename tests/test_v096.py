"""Neacon 0.9.6: Bildschirm über RDP (Wayland/GNOME) – Gerätescript, Guacamole-Protokoll, Tunnel-Zugriff."""
import os
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

try:
    from test_server import TEST_DB, Client, enable_mfa, make_user, reset_db
except ImportError:
    from tests.test_server import TEST_DB, Client, enable_mfa, make_user, reset_db

from app.server import rdp


class ProtocolTests(unittest.TestCase):
    def test_encode_and_parse(self):
        self.assertEqual(rdp.encode("select", "rdp"), "6.select,3.rdp;")
        self.assertEqual(rdp.encode("", "abc"), "0.,3.abc;")
        p = rdp.InstructionParser()
        self.assertEqual(p.feed("4.sync,3.123;5.mo"), ["4.sync,3.123;"])
        self.assertEqual(p.feed("use,1.1;"), ["5.mouse,1.1;"])
        # Längen zählen Zeichen, nicht Bytes – Umlaute über Byte-Grenzen hinweg
        data = rdp.encode("name", "Grüße").encode()
        p2 = rdp.InstructionParser()
        out = []
        for i in range(len(data)):
            out += p2.feed_bytes(data[i:i + 1])
        self.assertEqual(out, ["4.name,5.Grüße;"])
        self.assertEqual(rdp.split_elements(out[0]), ["name", "Grüße"])
        with self.assertRaises(ValueError):
            rdp.InstructionParser().feed("x.abc;")

    def test_parse_result(self):
        ok = rdp.parse_result('Ausgabe\nNEACON_RDP {"ok":true,"port":3389,"mode":"desktop"}\n')
        self.assertEqual((ok["ok"], ok["port"]), (True, 3389))
        bad = rdp.parse_result("bash: grdctl: command not found")
        self.assertFalse(bad["ok"])
        self.assertIn("command not found", bad["error"])

    def test_device_script_inputs(self):
        s = rdp.device_script("enable", "abc123")
        self.assertTrue(s.startswith("bash <<'NEACON_RDP_EOF'"))
        self.assertIn("PW='abc123'", s)
        with self.assertRaises(ValueError):
            rdp.device_script("enable", "x'; rm -rf /")
        with self.assertRaises(ValueError):
            rdp.device_script("format")
        r = subprocess.run(["bash", "-n"], input=rdp.DEVICE_SCRIPT, text=True, capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_is_linux(self):
        self.assertTrue(rdp.is_linux({"os": "Fedora Linux 44 (Workstation Edition)"}))
        self.assertFalse(rdp.is_linux({"os": "Microsoft Windows 11 Pro"}))
        self.assertFalse(rdp.is_linux({"os": ""}))


FAKES = {
    "loginctl": r'''
        case "$1" in
          list-sessions) echo "2 $FAKE_UID $FAKE_USER seat0 tty2" ;;
          show-session)
            p="$4"; [ "$3" = "-p" ] || p="$3"
            case "$p" in Class) echo user ;; Remote) echo no ;; Active) echo yes ;; Type) echo wayland ;;
                         Name) echo "$FAKE_USER" ;; Desktop) echo "${FAKE_DESKTOP:-GNOME}" ;; esac ;;
        esac''',
    "grdctl": r'''
        echo "grdctl $*" >> "$FAKE_LOG"
        args="$*"; args="${args#--system }"
        case "$args" in
          status) st=disabled; [ -f "$FAKE_DIR/enabled" ] && st=enabled
                  printf 'RDP:\n\tStatus: %s\n\tPort: 3389\n\tUsername: (hidden)\nVNC:\n\tStatus: disabled\n\tPort: 5900\n' "$st" ;;
          "rdp enable") touch "$FAKE_DIR/enabled" ;;
          "rdp disable") rm -f "$FAKE_DIR/enabled" ;;
        esac''',
    "runuser": 'shift 3; exec "$@"',
    "ss": r'''
        echo "LISTEN 0 10 0.0.0.0:3389 0.0.0.0:*"
        [ -f "$FAKE_DIR/listen" ] && echo "LISTEN 0 10 127.0.0.1:$(cat "$FAKE_DIR/listen") 0.0.0.0:*"
        true''',
    "systemctl": r'''
        echo "systemctl $*" >> "$FAKE_LOG"
        case "$*" in *"stop neacon-krdp"*) rm -f "$FAKE_DIR/listen" ;; *show-environment*) echo WAYLAND_DISPLAY=wayland-0 ;; esac''',
    "systemd-run": r'''
        echo "systemd-run $*" >> "$FAKE_LOG"
        prev=""; for a in "$@"; do [ "$prev" = "--port" ] && echo "$a" > "$FAKE_DIR/listen"; prev="$a"; done''',
    "krdpserver": r'''
        [ -n "$FAKE_NO_KRDP" ] && exit 127
        if [ -n "$FAKE_KRDP_OLD" ]; then echo "  -u, --username  --port"; else echo "  -u, --username  --address  --port  --plasma"; fi''',
    "firewall-cmd": r'''
        echo "firewall-cmd $*" >> "$FAKE_LOG"
        case "$1" in --state) echo running ;; --get-active-zones) printf 'FedoraWorkstation\n  interfaces: eth0\n' ;; esac''',
}


@unittest.skipUnless(os.geteuid() == 0 and shutil.which("useradd") and shutil.which("openssl"), "braucht root, useradd, openssl")
class DeviceScriptTests(unittest.TestCase):
    """Führt das echte Gerätescript mit nachgebauten GNOME-/systemd-Werkzeugen aus."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.user = "neacontest"
        subprocess.run(["useradd", "-m", "-d", str(cls.tmp / "home"), cls.user], capture_output=True)
        cls.bin = cls.tmp / "bin"
        cls.bin.mkdir()
        for name, body in FAKES.items():
            f = cls.bin / name
            f.write_text("#!/bin/bash\n" + textwrap.dedent(body))
            f.chmod(0o755)

    @classmethod
    def tearDownClass(cls):
        subprocess.run(["userdel", "-r", cls.user], capture_output=True)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def run_script(self, action, pw="", **env):
        state = self.tmp / "state"
        e = {**os.environ, "PATH": f"{self.bin}:{os.environ['PATH']}", "FAKE_USER": self.user,
             "FAKE_UID": str(subprocess.check_output(["id", "-u", self.user]).decode().strip()),
             "FAKE_DIR": str(self.tmp), "FAKE_LOG": str(self.tmp / "log"), "NEACON_RDP_STATE": str(state), **env}
        r = subprocess.run(["bash", "-c", rdp.device_script(action, pw)], env=e, capture_output=True, text=True, timeout=60)
        return rdp.parse_result(r.stdout), (self.tmp / "log").read_text() if (self.tmp / "log").exists() else ""

    def setUp(self):
        for f in ("log", "enabled", "listen"):
            (self.tmp / f).unlink(missing_ok=True)
        shutil.rmtree(self.tmp / "state", ignore_errors=True)

    def test_enable_then_disable(self):
        res, log = self.run_script("enable", "geheim123")
        self.assertTrue(res["ok"], res)
        self.assertEqual((res["port"], res["mode"], res["session_user"]), (3389, "desktop", self.user))
        self.assertIn("grdctl rdp set-credentials neacon geheim123", log)
        self.assertIn("grdctl rdp disable-view-only", log)
        self.assertIn('--add-rich-rule=rule port port="3389" protocol="tcp" reject', log)
        self.assertTrue((self.tmp / "home/.local/share/neacon-rdp/tls.key").exists())
        self.assertEqual(oct((self.tmp / "home/.local/share/neacon-rdp/tls.key").stat().st_mode & 0o777), "0o600")
        # zweites Einschalten in derselben Sitzung ist erlaubt (eigene Freigabe)
        self.assertTrue(self.run_script("enable", "neu456")[0]["ok"])
        res, log = self.run_script("disable")
        self.assertTrue(res["ok"])
        self.assertIn("grdctl rdp disable", log)
        self.assertIn("grdctl rdp clear-credentials", log)
        self.assertIn("--remove-rich-rule", log)
        self.assertFalse((self.tmp / "enabled").exists())

    def test_users_own_sharing_is_not_touched(self):
        (self.tmp / "enabled").touch()
        res, log = self.run_script("enable", "x1")
        self.assertFalse(res["ok"])
        self.assertIn("selbst eingerichtet", res["error"])
        self.assertNotIn("set-credentials", log)

    def test_kde_plasma_with_krdp(self):
        res, log = self.run_script("enable", "kde12345", FAKE_DESKTOP="KDE")
        self.assertTrue(res["ok"], res)
        self.assertEqual((res["port"], res["server"], res["prompt"], res["session_user"]), (3390, "krdp", False, self.user))
        self.assertIn("systemd-run --user --quiet --collect --unit=neacon-krdp", log)
        self.assertIn("--port 3390 -u neacon -p kde12345", log)
        self.assertIn("--address 127.0.0.1 --plasma", log)
        self.assertNotIn("grdctl", log, "GNOME-Werkzeuge werden unter KDE nicht angefasst")
        self.assertNotIn("add-rich-rule", log, "nur auf 127.0.0.1 – keine Firewall-Regel nötig")
        res, log = self.run_script("disable")
        self.assertTrue(res["ok"])
        self.assertIn("systemctl --user stop neacon-krdp.service", log)

    def test_kde_old_krdp_without_address_and_plasma(self):
        res, log = self.run_script("enable", "kde12345", FAKE_DESKTOP="KDE", FAKE_KRDP_OLD="1")
        self.assertTrue(res["ok"], res)
        self.assertTrue(res["prompt"], "ohne --plasma muss der Benutzer bestätigen")
        self.assertIn('--add-rich-rule=rule port port="3390" protocol="tcp" reject', log)

    def test_kde_without_krdp(self):
        k = self.bin / "krdpserver"
        k.rename(self.tmp / "krdpserver.off")
        self.addCleanup((self.tmp / "krdpserver.off").rename, k)
        res, _ = self.run_script("enable", "x1", FAKE_DESKTOP="KDE")
        self.assertFalse(res["ok"])
        self.assertIn("dnf install krdp", res["error"])


if TEST_DB:
    from fastapi.testclient import TestClient
    from starlette.websockets import WebSocketDisconnect

    from app.server import db, repo
    from app.server.app import app


@unittest.skipUnless(TEST_DB, "NEACON_TEST_DATABASE_URL nicht gesetzt")
class RdpSessionTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        self.org = repo.create_organization("Kunde")
        with db.tx() as con:
            con.execute("""INSERT INTO remote_nodes (node_id, organization_id, name, os, online)
                           VALUES ('node/mesh/lx1', %s, 'NB-LINUX01', 'Fedora Linux 44 (Workstation Edition)', true),
                                  ('node/mesh/win1', %s, 'PC-WS01', 'Microsoft Windows 11 Pro', true)""", (self.org, self.org))
        from unittest import mock
        env = {"NEACON_MESH_URL": "ws://127.0.0.1:9/mesh", "NEACON_MESH_PASSWORD": "x", "NEACON_GUACD": "127.0.0.1:9"}
        self.env = mock.patch.dict(os.environ, env)
        self.env.start()
        from app.server.config import get_settings
        get_settings.cache_clear()
        self.addCleanup(get_settings.cache_clear)
        self.addCleanup(self.env.stop)

    def _tech(self, email="tech@k.de"):
        make_user(email, org=self.org, role="technician")
        c = Client()
        self.addCleanup(c.close)
        c.login(email)
        enable_mfa(c)
        return c

    def test_start_rules_and_page(self):
        u = make_user("t2@k.de", org=self.org, role="technician")
        user = repo.get_user(u[0] if isinstance(u, tuple) else u)
        with self.assertRaisesRegex(rdp.RdpError, "nur für Linux"):
            rdp.start(self.org, "node/mesh/win1", user)
        sess, token = rdp.start(self.org, "node/mesh/lx1", user)
        self.assertEqual((sess["method"], sess["rdp_state"]), ("rdp", "neu"))
        self.assertTrue(rdp.check_token(sess, token))
        self.assertFalse(rdp.check_token(sess, token + "x"))
        self.assertNotIn(token, str(sess))
        # zweite Sitzung ersetzt die erste
        sess2, _ = rdp.start(self.org, "node/mesh/lx1", user)
        self.assertIsNotNone(db.one("SELECT ended_at FROM remote_sessions WHERE id = %s", (sess["id"],))["ended_at"])
        with db.tx() as con:
            con.execute("UPDATE organizations SET remote_enabled = false WHERE id = %s", (self.org,))
        with self.assertRaisesRegex(rdp.RdpError, "ausgeschaltet"):
            rdp.start(self.org, "node/mesh/lx1", user)

    def test_web_flow_and_tunnel_guard(self):
        c = self._tech()
        page = c.get(f"/o/{self.org}/remote").text
        self.assertIn("Bildschirm (RDP)", page)
        self.assertEqual(page.count("/remote/rdp?"), 1, "nur beim Linux-Gerät")
        # 0.9.8: Start per signiertem Link (kein Formular mehr) – falsche Signatur startet nichts
        import html as _html
        import re as _re
        href = _html.unescape(_re.search(r'href="(/o/\d+/remote/rdp\?[^"]+)"', page).group(1))
        r = c.get(href)
        self.assertEqual(r.status_code, 303)
        self.assertRegex(r.headers["location"], r"/remote/rdp/\d+#t=[\w-]{20,}$")
        bad = c.get(href.replace("sig=", "sig=0"))
        self.assertIn("nicht gestartet", _html.unescape(__import__("urllib.parse").parse.unquote(bad.headers["location"])))
        self.assertEqual(self._tech("tech3@k.de").get(href).headers["location"].split("?")[0], f"/o/{self.org}/remote",
                         "Link eines anderen Benutzers gilt nicht")
        r = c.post(f"/o/{self.org}/remote/rdp", data={"node": "node/mesh/lx1"})
        self.assertEqual(r.status_code, 303)
        loc = r.headers["location"]
        self.assertRegex(loc, r"/remote/rdp/\d+#t=[\w-]{20,}$")
        path, token = loc.split("#t=")
        page = c.get(path).text
        self.assertIn("guacamole-common", page)
        self.assertIn("NB-LINUX01", page)
        sid = int(path.rsplit("/", 1)[1])
        # anderer Techniker sieht die Sitzung nicht
        other = self._tech("tech2@k.de")
        self.assertEqual(other.get(path).status_code, 404)
        # Tunnel: ohne Herkunft, ohne/mit falschem Schlüssel, vor „bereit“ → abgelehnt
        tc = TestClient(app, base_url="http://localhost")
        tc.cookies = c.c.cookies
        for url, headers in ((f"{path}/tunnel?token={token}", {}),
                             (f"{path}/tunnel?token=falsch", {"origin": "http://localhost"}),
                             (f"{path}/tunnel?token={token}", {"origin": "http://localhost"})):
            with self.assertRaises(WebSocketDisconnect):
                with tc.websocket_connect(url, headers=headers, subprotocols=["guacamole"]) as ws:
                    ws.receive_text()
        # Beenden
        self.assertEqual(c.post(f"{path}/end", headers={"x-csrf-token": c.csrf}).json(), {"ok": True})
        row = db.one("SELECT ended_at, ended_by FROM remote_sessions WHERE id = %s", (sid,))
        self.assertIsNotNone(row["ended_at"])


if __name__ == "__main__":
    unittest.main()
