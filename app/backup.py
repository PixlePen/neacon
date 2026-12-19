"""Datensicherung und Wiederherstellung.

Eine Sicherung ist eine ZIP-Datei mit genau zwei Einträgen:
  - ``neacon.sqlite3`` – konsistente Kopie über die SQLite-Backup-API
  - ``manifest.json``  – Programm, Version, Zeitpunkt, Prüfsumme, Kennzahlen

Vor jeder Wiederherstellung wird automatisch eine Sicherheitskopie des
aktuellen Stands angelegt. Die Wiederherstellung prüft Aufbau, Prüfsumme und
Datenbank-Integrität, bevor sie etwas überschreibt.
"""
from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import tempfile
import threading
import time
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Callable

from . import storage
from .config import APP_NAME, APP_VERSION, data_dir

log = logging.getLogger(__name__)

MAX_DB_BYTES = 1024 * 1024 * 1024  # 1 GiB entpackt – Schutz vor ZIP-Bomben
REQUIRED_TABLES = {"hosts", "events", "checks"}
_restore_lock = threading.Lock()


class BackupError(Exception):
    pass


def backup_dir() -> Path:
    path = data_dir() / "backups"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _counts(db: Path) -> dict:
    con = sqlite3.connect(db)
    try:
        out = {}
        for table in ("hosts", "monitors", "events", "checks"):
            try:
                out[table] = con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            except sqlite3.Error:
                out[table] = 0
        return out
    finally:
        con.close()


def create_backup(kind: str = "manuell", db_path: Path | None = None, dest: Path | None = None) -> Path:
    """Erstellt eine Sicherung und gibt den Pfad der ZIP-Datei zurück."""
    db_path = Path(db_path or storage.DB_PATH)
    storage.init_db(db_path)
    dest = dest or backup_dir()
    dest.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    target = dest / f"neacon-backup-{stamp}-{kind}.zip"
    n = 1
    while target.exists():
        target = dest / f"neacon-backup-{stamp}-{kind}-{n}.zip"
        n += 1
    with tempfile.TemporaryDirectory() as tmp:
        snap = Path(tmp) / "neacon.sqlite3"
        src = sqlite3.connect(db_path)
        dst = sqlite3.connect(snap)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        manifest = {
            "app": APP_NAME,
            "format": 1,
            "app_version": APP_VERSION,
            "created_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "kind": kind,
            "sha256": _sha256(snap),
            "size": snap.stat().st_size,
            "counts": _counts(snap),
        }
        tmp_zip = target.with_suffix(".zip.part")
        with zipfile.ZipFile(tmp_zip, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
            z.write(snap, "neacon.sqlite3")
            z.writestr("manifest.json", json.dumps(manifest, indent=2, ensure_ascii=False))
        tmp_zip.replace(target)
    log.info("Sicherung erstellt: %s", target.name)
    return target


def list_backups() -> list[dict]:
    out = []
    for p in sorted(backup_dir().glob("neacon-backup-*.zip"), reverse=True):
        info = {"name": p.name, "size": p.stat().st_size, "mtime": p.stat().st_mtime, "kind": "", "app_version": ""}
        try:
            with zipfile.ZipFile(p) as z:
                m = json.loads(z.read("manifest.json"))
            info.update(kind=m.get("kind", ""), app_version=m.get("app_version", ""), counts=m.get("counts", {}))
        except Exception:
            info["kind"] = "beschädigt"
        out.append(info)
    return out


def safe_backup_path(name: str) -> Path:
    """Nur Dateinamen aus dem Sicherungsordner – kein Pfad-Traversal."""
    if "/" in name or "\\" in name or not name.startswith("neacon-backup-") or not name.endswith(".zip"):
        raise BackupError("Ungültiger Sicherungsname.")
    path = backup_dir() / name
    if not path.is_file():
        raise BackupError("Sicherung nicht gefunden.")
    return path


def prune(keep: int, kind: str = "automatisch") -> int:
    """Behält die neuesten ``keep`` Sicherungen einer Art, löscht ältere."""
    files = sorted(backup_dir().glob(f"neacon-backup-*-{kind}*.zip"), reverse=True)
    removed = 0
    for old in files[max(1, keep):]:
        try:
            old.unlink()
            removed += 1
        except OSError:
            log.warning("Alte Sicherung konnte nicht gelöscht werden: %s", old.name)
    return removed


def validate_backup(path: Path, workdir: Path) -> tuple[Path, dict]:
    """Prüft eine Sicherung und entpackt die Datenbank nach ``workdir``."""
    try:
        z = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as exc:
        raise BackupError("Die Datei ist keine gültige Neacon-Sicherung (kein ZIP).") from exc
    with z:
        names = set(z.namelist())
        if names != {"neacon.sqlite3", "manifest.json"}:
            raise BackupError("Die Sicherung hat einen unerwarteten Aufbau.")
        info = z.getinfo("neacon.sqlite3")
        if info.file_size > MAX_DB_BYTES or z.getinfo("manifest.json").file_size > 64 * 1024:
            raise BackupError("Die Sicherung ist zu groß.")
        try:
            manifest = json.loads(z.read("manifest.json"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise BackupError("Das Manifest der Sicherung ist beschädigt.") from exc
        if manifest.get("app") != APP_NAME or manifest.get("format") != 1:
            raise BackupError("Die Datei stammt nicht aus Neacon.")
        db = workdir / "restore.sqlite3"
        with z.open("neacon.sqlite3") as src, open(db, "wb") as dst:
            written = 0
            for chunk in iter(lambda: src.read(1024 * 1024), b""):
                written += len(chunk)
                if written > MAX_DB_BYTES:
                    raise BackupError("Die Sicherung ist zu groß.")
                dst.write(chunk)
    if _sha256(db) != manifest.get("sha256"):
        raise BackupError("Prüfsumme stimmt nicht – die Sicherung ist beschädigt oder verändert.")
    con = sqlite3.connect(db)
    try:
        if con.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise BackupError("Die Datenbank in der Sicherung ist beschädigt.")
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    except sqlite3.DatabaseError as exc:
        raise BackupError("Die Datenbank in der Sicherung ist nicht lesbar.") from exc
    finally:
        con.close()
    if not REQUIRED_TABLES <= tables:
        raise BackupError("In der Sicherung fehlen Neacon-Tabellen.")
    return db, manifest


def restore_backup(path: Path, *, pause: Callable[[], None] | None = None, resume: Callable[[], None] | None = None,
                   db_path: Path | None = None) -> dict:
    """Stellt eine Sicherung wieder her. Rückgabe: Manifest der Sicherung."""
    db_path = Path(db_path or storage.DB_PATH)
    if not _restore_lock.acquire(blocking=False):
        raise BackupError("Es läuft bereits eine Wiederherstellung.")
    try:
        with tempfile.TemporaryDirectory() as tmp:
            restored, manifest = validate_backup(path, Path(tmp))
            create_backup("vor-wiederherstellung", db_path)
            if pause:
                pause()
            try:
                src = sqlite3.connect(restored)
                dst = sqlite3.connect(db_path, timeout=30)
                try:
                    src.backup(dst)  # überschreibt den Inhalt transaktional
                finally:
                    dst.close()
                    src.close()
                storage._initialized.discard(str(Path(db_path).resolve()))
                storage.init_db(db_path)  # ältere Sicherungen werden migriert
                with storage.connect(db_path) as con:
                    con.execute("UPDATE hosts SET last_check_at = NULL")  # sofort neu prüfen
                    try:
                        con.execute("UPDATE monitors SET last_check_at = NULL")
                        con.execute("UPDATE outbox SET state = 'skipped' WHERE state = 'pending'")
                    except sqlite3.Error:
                        pass
            finally:
                if resume:
                    resume()
        log.info("Sicherung wiederhergestellt: %s (Version %s)", path.name, manifest.get("app_version"))
        return manifest
    finally:
        _restore_lock.release()


class AutoBackup:
    """Legt einmal täglich eine automatische Sicherung an (falls aktiviert)."""

    def __init__(self, interval_hours: float = 24, poll_seconds: float = 600) -> None:
        self.interval = interval_hours * 3600
        self.poll = poll_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="neacon-autobackup", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=10)

    def due(self) -> bool:
        latest = max((p.stat().st_mtime for p in backup_dir().glob("neacon-backup-*-automatisch*.zip")), default=0)
        return time.time() - latest >= self.interval

    def _loop(self) -> None:
        self._stop.wait(60)  # Start nicht verzögern
        while not self._stop.is_set():
            try:
                st = storage.get_settings()
                if st.get("backup_auto") == "1" and self.due():
                    create_backup("automatisch")
                    prune(int(st.get("backup_keep", "7")), "automatisch")
            except Exception:
                log.exception("Automatische Sicherung fehlgeschlagen")
            self._stop.wait(self.poll)
