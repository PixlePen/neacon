import tempfile
import unittest
from pathlib import Path

from app.models import HostResult
from app.monitor import is_due
from app.storage import (
    add_or_update_host, get_host, get_settings, host_events, next_state, record_check, set_settings,
)


def res(status):
    return HostResult(ip="10.0.0.9", hostname=None, open_ports=(), checked_ports=(), latency_ms=1.0 if status == "online" else None, status=status)


class NextStateTests(unittest.TestCase):
    def test_first_result_applies_immediately(self):
        self.assertEqual(next_state("unknown", 0, 0, "offline", 3, 2)[0], "offline")
        self.assertEqual(next_state("unknown", 0, 0, "online", 3, 2)[0], "online")

    def test_outage_needs_threshold(self):
        state = ("online", 0, 0)
        for _ in range(2):
            state = next_state(*state, "offline", 3, 2)
            self.assertEqual(state[0], "online")
        state = next_state(*state, "offline", 3, 2)
        self.assertEqual(state, ("offline", 3, 0))

    def test_single_success_resets_failures(self):
        state = next_state("online", 2, 0, "online", 3, 2)
        self.assertEqual(state, ("online", 0, 1))

    def test_unknown_raw_changes_nothing(self):
        self.assertEqual(next_state("online", 2, 0, "unknown", 3, 2), ("online", 2, 0))

    def test_threshold_one_is_immediate(self):
        self.assertEqual(next_state("online", 0, 0, "offline", 1, 1)[0], "offline")


class DebounceStorageTests(unittest.TestCase):
    def setUp(self):
        self.db = Path(tempfile.mkdtemp()) / "d.sqlite3"
        self.hid = add_or_update_host("10.0.0.9", "X", "", "", "22", 300, self.db)

    def test_flapping_creates_no_events(self):
        record_check(self.hid, res("online"), self.db)
        for raw in ["offline", "online", "offline", "offline", "online"]:
            record_check(self.hid, res(raw), self.db)
        self.assertEqual(get_host(self.hid, self.db)["status"], "online")
        types = [e["event_type"] for e in host_events(self.hid, db_path=self.db)]
        self.assertNotIn("outage", types)

    def test_confirmed_outage_and_recovery_one_event_each(self):
        record_check(self.hid, res("online"), self.db)
        for _ in range(4):
            record_check(self.hid, res("offline"), self.db)
        for _ in range(3):
            record_check(self.hid, res("online"), self.db)
        types = [e["event_type"] for e in host_events(self.hid, db_path=self.db)]
        self.assertEqual(types.count("outage"), 1)
        self.assertEqual(types.count("recovered"), 1)

    def test_confirmation_checks_run_every_minute(self):
        record_check(self.hid, res("online"), self.db)
        record_check(self.hid, res("offline"), self.db)
        host = get_host(self.hid, self.db)
        self.assertEqual(host["fail_streak"], 1)
        t = host["last_check_at"]
        self.assertFalse(is_due(host, t + 59))
        self.assertTrue(is_due(host, t + 60))  # statt erst nach 300 s

    def test_settings_validation_and_effect(self):
        self.assertEqual(get_settings(self.db)["failure_threshold"], "3")
        with self.assertRaises(ValueError):
            set_settings({"failure_threshold": "0"}, self.db)
        with self.assertRaises(ValueError):
            set_settings({"close_action": "explode"}, self.db)
        set_settings({"failure_threshold": "1"}, self.db)
        record_check(self.hid, res("online"), self.db)
        record_check(self.hid, res("offline"), self.db)
        self.assertEqual(get_host(self.hid, self.db)["status"], "offline")


if __name__ == "__main__":
    unittest.main()
