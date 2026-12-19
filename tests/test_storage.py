import tempfile
import unittest
from pathlib import Path

from app.models import HostResult, PortCheck
from app.storage import (
    add_or_update_host,
    get_host,
    host_checks,
    host_events,
    markdown_export,
    record_check,
    save_scan,
    scan_results,
)


class StorageTests(unittest.TestCase):
    def test_save_scan_and_export_markdown(self):
        db = Path(tempfile.mktemp(suffix=".sqlite3"))
        result = HostResult(
            ip="10.0.0.52",
            hostname="jellyfin.local",
            open_ports=(PortCheck(8096, "Jellyfin"),),
            checked_ports=(22, 80, 443, 8096),
            latency_ms=12.3,
            status="online",
        )
        scan_id = save_scan("10.0.0.0/24", [result], db)
        rows = scan_results(scan_id, db)
        self.assertEqual(len(rows), 1)
        doc = markdown_export(scan_id, db)
        self.assertIn("Neacon", doc)
        self.assertIn("10.0.0.52", doc)
        self.assertIn("Jellyfin", doc)

    def test_host_check_records_status_event(self):
        db = Path(tempfile.mktemp(suffix=".sqlite3"))
        host_id = add_or_update_host("10.0.0.52", "Jellyfin", "Media", "", "8096", 300, db)
        result = HostResult(
            ip="10.0.0.52",
            hostname="jellyfin.local",
            open_ports=(PortCheck(8096, "Jellyfin"),),
            checked_ports=(8096,),
            latency_ms=9.1,
            status="online",
        )
        record_check(host_id, result, db)
        host = get_host(host_id, db)
        self.assertEqual(host["status"], "online")
        self.assertEqual(len(host_checks(host_id, db_path=db)), 1)
        self.assertGreaterEqual(len(host_events(host_id, db_path=db)), 2)


if __name__ == "__main__":
    unittest.main()
