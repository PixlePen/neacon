import tempfile
import threading
import time
import unittest
from pathlib import Path

from app.models import HostResult
from app.monitor import HostMonitor, is_due
from app.storage import add_or_update_host, connect, get_host, host_checks, host_events


class DueTests(unittest.TestCase):
    def test_new_host_is_due(self):
        self.assertTrue(is_due({"last_check_at": None, "check_interval_seconds": 300}, 1000))

    def test_check_interval_is_respected_on_the_boundary(self):
        host = {"last_check_at": 1000.0, "check_interval_seconds": 300}
        self.assertFalse(is_due(host, 1299.99))
        self.assertTrue(is_due(host, 1300))

    def test_interval_never_drops_below_60_seconds(self):
        host = {"last_check_at": 1000.0, "check_interval_seconds": 2}
        self.assertFalse(is_due(host, 1059))
        self.assertTrue(is_due(host, 1060))


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.db = Path(self.folder.name) / "test.sqlite3"
        self.host_id = add_or_update_host("127.0.0.1", "Test", "", "", "8080", 60, self.db)

    def _await_checks(self, expected):
        limit = time.monotonic() + 3
        while time.monotonic() < limit:
            if len(host_checks(self.host_id, db_path=self.db)) >= expected:
                return
            time.sleep(0.01)
        self.fail(f"Erwartet: mindestens {expected} gespeicherte Prüfungen")

    def test_background_checks_first_time_and_then_waits_for_interval(self):
        calls = []

        def probe(ip, ports):
            calls.append((ip, tuple(p.port for p in ports)))
            return HostResult(ip=ip, hostname=None, open_ports=(), checked_ports=(8080,), status="offline")

        monitor = HostMonitor(self.db, poll_seconds=0.02, max_workers=1, probe=probe)
        monitor.start()
        try:
            self._await_checks(1)
            time.sleep(0.09)
            self.assertEqual(len(host_checks(self.host_id, db_path=self.db)), 1)
            self.assertEqual(calls, [("127.0.0.1", (8080,))])
            self.assertEqual(get_host(self.host_id, self.db)["status"], "offline")
        finally:
            monitor.stop()
        self.assertEqual(monitor.schedule_due(time.time()), 0)

    def test_manual_check_and_background_do_not_overlap(self):
        started = threading.Event()
        release = threading.Event()

        def slow_probe(ip, ports):
            started.set()
            if not release.wait(3):
                raise TimeoutError("Test konnte Prüfung nicht freigeben")
            return HostResult(ip=ip, hostname=None, open_ports=(), checked_ports=(), status="online")

        monitor = HostMonitor(self.db, poll_seconds=0.02, max_workers=1, probe=slow_probe)
        monitor.start()
        try:
            self.assertTrue(started.wait(2), "Automatischer Check nicht gestartet")
            self.assertFalse(monitor.check_now(self.host_id))
            self.assertEqual(monitor.schedule_due(time.time()), 0)
        finally:
            release.set()
            monitor.stop()
        self.assertEqual(len(host_checks(self.host_id, db_path=self.db)), 1)

    def test_failed_probe_is_persisted_as_unknown_with_safe_error(self):
        def broken_probe(ip, ports):
            raise RuntimeError("Geheimes internes Detail")

        monitor = HostMonitor(self.db, poll_seconds=30, probe=broken_probe)
        with self.assertLogs("app.monitor", level="ERROR"):
            self.assertTrue(monitor.check_now(self.host_id))
        checks = host_checks(self.host_id, db_path=self.db)
        self.assertEqual(len(checks), 1)
        self.assertEqual(checks[0]["status"], "unknown")
        self.assertIn("technisch", checks[0]["error"])
        self.assertNotIn("Geheimes", checks[0]["error"])
        self.assertEqual(get_host(self.host_id, self.db)["status"], "unknown")

    def test_status_change_to_recovered_is_logged(self):
        result_status = ["offline", "online", "online"]

        def probe(ip, ports):
            return HostResult(ip=ip, hostname=None, open_ports=(), checked_ports=(), status=result_status.pop(0))

        monitor = HostMonitor(self.db, probe=probe)
        self.assertTrue(monitor.check_now(self.host_id))
        self.assertTrue(monitor.check_now(self.host_id))
        self.assertEqual(get_host(self.host_id, self.db)["status"], "offline")  # 1/2 – noch nicht bestätigt
        self.assertTrue(monitor.check_now(self.host_id))
        self.assertEqual(get_host(self.host_id, self.db)["status"], "online")
        self.assertIn("recovered", [row["event_type"] for row in host_events(self.host_id, db_path=self.db)])

    def test_worker_limits_checks_to_two_at_once(self):
        for idx in range(2, 5):
            add_or_update_host(f"127.0.0.{idx}", db_path=self.db)
        gate = threading.Event()
        lock = threading.Lock()
        simultaneous = [0, 0]  # active, observed maximum

        def slow_probe(ip, ports):
            with lock:
                simultaneous[0] += 1
                simultaneous[1] = max(simultaneous[1], simultaneous[0])
            gate.wait(1.5)
            with lock:
                simultaneous[0] -= 1
            return HostResult(ip=ip, hostname=None, open_ports=(), checked_ports=(), status="online")

        monitor = HostMonitor(self.db, poll_seconds=0.01, max_workers=2, probe=slow_probe)
        monitor.start()
        try:
            time.sleep(0.1)
            with lock:
                self.assertEqual(simultaneous[1], 2)
        finally:
            gate.set()
            monitor.stop()
        with connect(self.db) as con:
            count = con.execute("SELECT COUNT(*) FROM checks").fetchone()[0]
        self.assertEqual(count, 2)  # Weitere Hosts werden nicht unbeschränkt queued.


if __name__ == "__main__":
    unittest.main()
