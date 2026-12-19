import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from app import backup, storage


class BackupTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.db = self.dir / "live.sqlite3"
        self.hid = storage.add_or_update_host("10.0.0.5", "pve-01", "Proxmox", "Notiz", "22", 300, self.db)
        patcher = mock.patch.object(backup, "backup_dir", return_value=self.dir / "backups")
        patcher.start()
        self.addCleanup(patcher.stop)
        (self.dir / "backups").mkdir()

    def test_backup_and_restore_roundtrip(self):
        b = backup.create_backup("manuell", self.db)
        with zipfile.ZipFile(b) as z:
            self.assertEqual(set(z.namelist()), {"neacon.sqlite3", "manifest.json"})
            self.assertEqual(json.loads(z.read("manifest.json"))["counts"]["hosts"], 1)
        storage.add_or_update_host("10.0.0.99", "Neu", "", "", "", 300, self.db)
        storage.delete_host(self.hid, self.db)
        calls = []
        backup.restore_backup(b, pause=lambda: calls.append("p"), resume=lambda: calls.append("r"), db_path=self.db)
        ips = {h["ip"] for h in storage.list_hosts(self.db)}
        self.assertEqual(ips, {"10.0.0.5"})
        self.assertEqual(calls, ["p", "r"])
        kinds = [x["kind"] for x in backup.list_backups()]
        self.assertIn("vor-wiederherstellung", kinds)  # Sicherheitskopie wurde angelegt

    def test_tampered_backup_is_rejected(self):
        b = backup.create_backup("manuell", self.db)
        bad = self.dir / "bad.zip"
        with zipfile.ZipFile(b) as src, zipfile.ZipFile(bad, "w") as dst:
            dst.writestr("manifest.json", src.read("manifest.json"))
            dst.writestr("neacon.sqlite3", src.read("neacon.sqlite3")[:-10] + b"x" * 10)
        with self.assertRaises(backup.BackupError):
            backup.restore_backup(bad, db_path=self.db)
        self.assertEqual(len(storage.list_hosts(self.db)), 1)  # nichts überschrieben

    def test_foreign_files_are_rejected(self):
        for content in ({"x.txt": b"hallo"}, {"manifest.json": b"{}", "neacon.sqlite3": b"x", "extra": b""}):
            p = self.dir / "f.zip"
            with zipfile.ZipFile(p, "w") as z:
                for k, v in content.items():
                    z.writestr(k, v)
            with self.assertRaises(backup.BackupError):
                backup.validate_backup(p, self.dir)
        p = self.dir / "nozip.zip"
        p.write_bytes(b"kein zip")
        with self.assertRaises(backup.BackupError):
            backup.validate_backup(p, self.dir)

    def test_safe_names_and_prune(self):
        for bad in ("../x.zip", "neacon-backup-..\\x.zip", "andere.zip"):
            with self.assertRaises(backup.BackupError):
                backup.safe_backup_path(bad)
        for _ in range(4):
            backup.create_backup("automatisch", self.db)
        backup.prune(2, "automatisch")
        self.assertEqual(sum(1 for x in backup.list_backups() if x["kind"] == "automatisch"), 2)


if __name__ == "__main__":
    unittest.main()
