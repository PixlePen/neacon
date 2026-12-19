import base64
import hashlib
import http.server
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app import updater

KEY = Ed25519PrivateKey.generate()
PUB = base64.b64encode(KEY.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
SETUP = b"MZ" + b"\0" * 5000


def make_feed(version="9.9.0", url="https://example.invalid/Neacon-Setup.exe", data=SETUP, app="Neacon", key=KEY):
    payload = {"app": app, "version": version, "notes": "Test", "published": "2026-10-08",
               "windows": {"url": url, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}}
    raw = json.dumps(payload).encode()
    return {"payload": base64.b64encode(raw).decode(), "signature": base64.b64encode(key.sign(raw)).decode()}


class FeedTests(unittest.TestCase):
    def test_valid_feed(self):
        info = updater.verify_feed(make_feed(), PUB)
        self.assertEqual(info.version, "9.9.0")
        self.assertTrue(updater.is_newer("9.9.0", "0.6.0"))
        self.assertFalse(updater.is_newer("0.5.9", "0.6.0"))
        self.assertFalse(updater.is_newer("0.6.0", "0.6.0"))

    def test_tampered_or_foreign_feed_is_rejected(self):
        feed = make_feed()
        payload = json.loads(base64.b64decode(feed["payload"]))
        payload["windows"]["url"] = "https://evil.example/setup.exe"
        feed["payload"] = base64.b64encode(json.dumps(payload).encode()).decode()
        with self.assertRaises(updater.UpdateError):
            updater.verify_feed(feed, PUB)
        with self.assertRaises(updater.UpdateError):
            updater.verify_feed(make_feed(key=Ed25519PrivateKey.generate()), PUB)
        with self.assertRaises(updater.UpdateError):
            updater.verify_feed(make_feed(url="http://example.invalid/x.exe"), PUB)
        with self.assertRaises(updater.UpdateError):
            updater.verify_feed(make_feed(app="Anders"), PUB)
        with self.assertRaises(updater.UpdateError):
            updater.verify_feed({"payload": "!!", "signature": "x"}, PUB)

    def test_feed_url_validation(self):
        updater.validate_feed_url("https://www.nolden.tech/neacon/update.json")
        updater.validate_feed_url("http://127.0.0.1:8000/update.json")
        for bad in ("http://www.nolden.tech/update.json", "ftp://x", "", "file:///c:/x"):
            with self.assertRaises(updater.UpdateError):
                updater.validate_feed_url(bad)


class _Files(http.server.BaseHTTPRequestHandler):
    files: dict = {}

    def do_GET(self):
        data = self.files.get(self.path)
        if data is None:
            self.send_response(404); self.end_headers(); return
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


class DownloadTests(unittest.TestCase):
    def setUp(self):
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Files)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.shutdown)
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        tmp = Path(tempfile.mkdtemp())
        p = mock.patch.object(updater, "updates_dir", return_value=tmp)
        p.start(); self.addCleanup(p.stop)
        p2 = mock.patch.object(updater, "UPDATE_PUBLIC_KEY", PUB)
        p2.start(); self.addCleanup(p2.stop)

    def test_check_and_download(self):
        _Files.files = {"/setup.exe": SETUP}
        feed = make_feed(url=self.base + "/setup.exe")
        _Files.files["/update.json"] = json.dumps(feed).encode()
        with mock.patch.object(updater.storage, "set_internal"):
            info = updater.check(self.base + "/update.json")
        self.assertIsNotNone(info)
        path = updater.download(info)
        self.assertTrue(updater.verify_downloaded(path, info))

    def test_modified_download_is_discarded(self):
        _Files.files = {"/setup.exe": b"MZ" + b"\1" * 5000}  # andere Datei als signiert
        info = updater.verify_feed(make_feed(url=self.base + "/setup.exe"), PUB)
        with self.assertRaises(updater.UpdateError):
            updater.download(info)
        self.assertEqual(list(updater.updates_dir().glob("*.exe")), [])

    def test_no_update_when_same_version(self):
        _Files.files = {"/update.json": json.dumps(make_feed(version=updater.APP_VERSION)).encode()}
        with mock.patch.object(updater.storage, "set_internal"):
            self.assertIsNone(updater.check(self.base + "/update.json"))


if __name__ == "__main__":
    unittest.main()
