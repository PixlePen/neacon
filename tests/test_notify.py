import tempfile
import time
import unittest
from pathlib import Path

from app import notify, services, storage
from app.checks import CheckResult
from app.models import HostResult


class NotifyTests(unittest.TestCase):
    def setUp(self):
        self.db = Path(tempfile.mkdtemp()) / "n.sqlite3"
        storage.set_settings({"email_enabled": "1", "smtp_host": "mail.lan", "mail_from": "n@lan.de",
                              "mail_to": "a@lan.de", "failure_threshold": "1"}, self.db)
        self.hid = storage.add_or_update_host("10.0.0.9", "NAS", "", "", "22", 300, self.db)
        self.sent = []

    def _outage(self):
        on = HostResult(ip="10.0.0.9", hostname=None, open_ports=(), checked_ports=(), latency_ms=1, status="online")
        off = HostResult(ip="10.0.0.9", hostname=None, open_ports=(), checked_ports=(), status="offline")
        storage.record_check(self.hid, on, self.db)
        storage.record_check(self.hid, off, self.db)

    def test_outage_is_mailed_once(self):
        self._outage()
        n = notify.Notifier(self.db, sender=lambda subj, body, st, db: self.sent.append((subj, body)))
        self.assertEqual(n.process(time.time()), 1)
        self.assertEqual(n.process(time.time()), 0)
        self.assertIn("Ausfall: NAS", self.sent[0][0])
        self.assertIn("10.0.0.9", self.sent[0][1])

    def test_failed_delivery_is_retried_with_backoff(self):
        self._outage()

        def broken(*_):
            raise notify.MailError("SMTP-Server nicht erreichbar.")

        n = notify.Notifier(self.db, sender=broken)
        now = time.time()
        n.process(now)
        st = notify.outbox_status(self.db)
        self.assertEqual((st["pending"], st["failed"]), (1, 0))
        self.assertIn("nicht erreichbar", st["last_error"])
        ok = notify.Notifier(self.db, sender=lambda *a: self.sent.append(a))
        self.assertEqual(ok.process(now + 1), 0)          # noch im Backoff
        self.assertEqual(ok.process(now + 61), 1)         # nach 60 s erneut

    def test_disabled_email_creates_no_outbox(self):
        storage.set_settings({"email_enabled": "0"}, self.db)
        self._outage()
        self.assertEqual(notify.outbox_status(self.db)["pending"], 0)

    def test_service_warning_creates_mail(self):
        mid = services.create_monitor("Proxmox-Zertifikat", "tls", "pve:8006", {"host": "pve", "port": 8006}, 3600, None, self.db)
        services.record_monitor_result(mid, CheckResult("online", "Gültig"), self.db)
        services.record_monitor_result(mid, CheckResult("warning", "Läuft in 5 Tagen ab"), self.db)
        n = notify.Notifier(self.db, sender=lambda subj, body, st, db: self.sent.append((subj, body)))
        n.process(time.time())
        self.assertIn("Warnung: Proxmox-Zertifikat", self.sent[0][0])


class ServiceStateTests(unittest.TestCase):
    def test_debounce_and_events(self):
        db = Path(tempfile.mkdtemp()) / "s.sqlite3"
        mid = services.create_monitor("Web", "http", "http://x", {"url": "http://x"}, 300, None, db)
        services.record_monitor_result(mid, CheckResult("online", "HTTP 200", 12.0), db)
        for _ in range(2):
            services.record_monitor_result(mid, CheckResult("offline", "HTTP 500"), db)
        self.assertEqual(services.get_monitor(mid, db)["status"], "online")  # noch nicht bestätigt
        services.record_monitor_result(mid, CheckResult("offline", "HTTP 500"), db)
        self.assertEqual(services.get_monitor(mid, db)["status"], "offline")
        types = [e["event_type"] for e in services.monitor_events(mid, db_path=db)]
        self.assertEqual(types.count("outage"), 1)
        self.assertEqual(services.monitor_summary(db)["offline"], 1)


if __name__ == "__main__":
    unittest.main()
