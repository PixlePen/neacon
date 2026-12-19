import http.server
import os
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from app.checks import CheckConfigError, _der_not_after, check_http, check_tls, normalize_config, parse_status_spec


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        code = 500 if self.path.startswith("/fail") else 200
        body = b"<html>Neacon status: installed</html>"
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _serve(server):
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return t


class ValidationTests(unittest.TestCase):
    def test_http_config(self):
        target, cfg = normalize_config("http", {"url": "https://nas.lan/status", "expected_status": "200,301"})
        self.assertEqual(target, "https://nas.lan/status")
        self.assertTrue(cfg["verify_tls"])
        for bad in ("ftp://x", "nas.lan", "https://user:pw@nas.lan/", "https://"):
            with self.assertRaises(CheckConfigError):
                normalize_config("http", {"url": bad})
        with self.assertRaises(CheckConfigError):
            parse_status_spec("2xx")

    def test_tls_and_dns_config(self):
        target, cfg = normalize_config("tls", {"host": "pve01.lan", "port": "8006"})
        self.assertEqual((target, cfg["server_name"], cfg["warn_days"]), ("pve01.lan:8006", "pve01.lan", 21))
        with self.assertRaises(CheckConfigError):
            normalize_config("tls", {"host": "bad host!", "port": "443"})
        _, dcfg = normalize_config("dns", {"name": "nas.lan", "record_type": "a", "server": "10.0.0.31"})
        self.assertEqual(dcfg["record_type"], "A")
        with self.assertRaises(CheckConfigError):
            normalize_config("dns", {"name": "nas.lan", "server": "pihole.lan"})
        with self.assertRaises(CheckConfigError):
            normalize_config("dns", {"name": "nas.lan", "record_type": "PTR"})


class HttpCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        _serve(cls.server)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_ok_and_keyword(self):
        r = check_http({"url": self.base + "/", "expected_status": "200-399", "keyword": "installed", "verify_tls": True}, 5)
        self.assertEqual(r.status, "online")
        self.assertEqual(r.details["status_code"], 200)
        r = check_http({"url": self.base + "/", "expected_status": "200-399", "keyword": "fehlt", "verify_tls": True}, 5)
        self.assertEqual(r.status, "offline")

    def test_wrong_status_and_unreachable(self):
        r = check_http({"url": self.base + "/fail", "expected_status": "200-399", "verify_tls": True}, 5)
        self.assertEqual(r.status, "offline")
        self.assertIn("500", r.summary)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        r = check_http({"url": f"http://127.0.0.1:{port}/", "expected_status": "200", "verify_tls": True}, 2)
        self.assertEqual(r.status, "offline")


@unittest.skipUnless(subprocess.run(["which", "openssl"], capture_output=True).returncode == 0, "openssl fehlt")
class TlsCheckTests(unittest.TestCase):
    def _cert(self, days: int) -> tuple[str, str]:
        d = tempfile.mkdtemp()
        key, crt = os.path.join(d, "k.pem"), os.path.join(d, "c.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt,
                        "-days", str(days), "-subj", "/CN=localhost"], check=True, capture_output=True)
        return crt, key

    def _tls_server(self, crt, key):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)

        def loop():
            while True:
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                try:
                    with ctx.wrap_socket(conn, server_side=True) as t:
                        t.recv(1)
                except Exception:
                    pass

        threading.Thread(target=loop, daemon=True).start()
        self.addCleanup(srv.close)
        return srv.getsockname()[1]

    def test_self_signed_valid_and_expiring(self):
        crt, key = self._cert(400)
        port = self._tls_server(crt, key)
        r = check_tls({"host": "127.0.0.1", "port": port, "server_name": "localhost", "warn_days": 21}, 5)
        self.assertEqual(r.status, "online", r.summary)
        self.assertFalse(r.details["trusted"])
        self.assertGreater(r.details["days_left"], 390)
        r = check_tls({"host": "127.0.0.1", "port": port, "server_name": "localhost", "warn_days": 500}, 5)
        self.assertEqual(r.status, "warning")
        r = check_tls({"host": "127.0.0.1", "port": port, "server_name": "localhost", "warn_days": 21, "require_trusted": True}, 5)
        self.assertEqual(r.status, "warning")

    def test_der_parser(self):
        crt, _ = self._cert(30)
        der = ssl.PEM_cert_to_DER_cert(Path(crt).read_text())
        self.assertIsNotNone(_der_not_after(der))


if __name__ == "__main__":
    unittest.main()
