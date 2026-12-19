"""Signaturgeprüfte Updates.

Ablauf
1. Neacon lädt den Update-Feed (``update.json``, max. 64 KiB) über HTTPS.
2. Die Signatur (Ed25519) wird mit dem fest eingebauten öffentlichen Schlüssel
   von Nolden.Tech geprüft. Ohne gültige Signatur wird nichts angeboten.
3. Nur neuere Versionen werden angeboten (kein Downgrade).
4. Das Setup wird heruntergeladen; Größe und SHA-256 müssen exakt zum signierten
   Feed passen. Erst dann kann es – nach Bestätigung – gestartet werden.

Es werden keine Daten über die Installation übertragen; die Prüfung ist ein
einfacher GET-Abruf und standardmäßig nur manuell.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from . import storage
from .config import APP_NAME, APP_VERSION, UPDATE_PUBLIC_KEY, data_dir

log = logging.getLogger(__name__)

MAX_FEED = 64 * 1024
MAX_SETUP = 200 * 1024 * 1024
USER_AGENT = f"Neacon/{APP_VERSION} (Update-Prüfung)"
_download_lock = threading.Lock()


class UpdateError(Exception):
    pass


@dataclass
class UpdateInfo:
    version: str
    notes: str
    url: str
    sha256: str
    size: int
    published: str


def parse_version(v: str) -> tuple[int, ...]:
    if not re.fullmatch(r"\d+(\.\d+){1,3}", v or ""):
        raise UpdateError(f"Ungültige Versionsangabe: {v!r}")
    return tuple(int(x) for x in v.split("."))


def is_newer(candidate: str, current: str = APP_VERSION) -> bool:
    return parse_version(candidate) > parse_version(current)


def validate_feed_url(url: str) -> str:
    url = (url or "").strip()
    parts = urlsplit(url)
    local = parts.hostname in ("127.0.0.1", "localhost")
    if not parts.hostname or (parts.scheme != "https" and not (parts.scheme == "http" and local)):
        raise UpdateError("Die Update-Adresse muss mit https:// beginnen.")
    return url


def verify_feed(feed: dict, public_key_b64: str | None = None) -> UpdateInfo:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        raw = base64.b64decode(feed["payload"], validate=True)
        sig = base64.b64decode(feed["signature"], validate=True)
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64 or UPDATE_PUBLIC_KEY))
    except (KeyError, TypeError, ValueError) as exc:
        raise UpdateError("Der Update-Feed ist ungültig aufgebaut.") from exc
    try:
        key.verify(sig, raw)
    except InvalidSignature as exc:
        raise UpdateError("Die Signatur des Updates ist ungültig – das Update wird nicht angeboten.") from exc
    try:
        data = json.loads(raw)
        win = data["windows"]
        info = UpdateInfo(
            version=str(data["version"]), notes=str(data.get("notes", ""))[:4000], url=str(win["url"]),
            sha256=str(win["sha256"]).lower(), size=int(win["size"]), published=str(data.get("published", "")),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise UpdateError("Der Update-Feed ist unvollständig.") from exc
    if data.get("app") != APP_NAME:
        raise UpdateError("Der Update-Feed gehört nicht zu Neacon.")
    parse_version(info.version)
    if not info.url.startswith("https://") and not urlsplit(info.url).hostname in ("127.0.0.1", "localhost"):
        raise UpdateError("Die Download-Adresse des Updates ist nicht sicher (kein HTTPS).")
    if not re.fullmatch(r"[0-9a-f]{64}", info.sha256) or not 0 < info.size <= MAX_SETUP:
        raise UpdateError("Prüfsumme oder Größe im Update-Feed sind ungültig.")
    return info


def _get(url: str, limit: int, timeout: float = 20):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Cache-Control": "no-cache"})
    try:
        return urllib.request.urlopen(req, timeout=timeout)
    except urllib.error.HTTPError as exc:
        raise UpdateError(f"Update-Server antwortet mit HTTP {exc.code}.") from exc
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise UpdateError("Update-Server nicht erreichbar.") from exc


def check(url: str | None = None) -> UpdateInfo | None:
    """Prüft auf Updates. Rückgabe: Info zur neueren Version oder None."""
    st = storage.get_settings()
    url = validate_feed_url(url or st["update_url"])
    with _get(url, MAX_FEED) as res:
        body = res.read(MAX_FEED + 1)
    if len(body) > MAX_FEED:
        raise UpdateError("Der Update-Feed ist zu groß.")
    try:
        feed = json.loads(body)
    except ValueError as exc:
        raise UpdateError("Der Update-Feed ist kein gültiges JSON.") from exc
    info = verify_feed(feed)
    newer = is_newer(info.version)
    storage.set_internal({
        "update_last_check": str(time.time()),
        "update_latest": info.version,
        "update_feed": json.dumps(feed) if newer else "",
    })
    return info if newer else None


def cached_update() -> UpdateInfo | None:
    """Zuletzt gefundenes Update (erneut signaturgeprüft)."""
    raw = storage.get_internal("update_feed")
    if not raw:
        return None
    try:
        info = verify_feed(json.loads(raw))
        return info if is_newer(info.version) else None
    except (UpdateError, ValueError):
        return None


def updates_dir() -> Path:
    path = data_dir() / "updates"
    path.mkdir(parents=True, exist_ok=True)
    return path


def download(info: UpdateInfo) -> Path:
    """Lädt das Setup und prüft Größe, SHA-256 und Dateityp."""
    if not _download_lock.acquire(blocking=False):
        raise UpdateError("Es läuft bereits ein Download.")
    try:
        target = updates_dir() / f"Neacon-Setup-{info.version}.exe"
        part = target.with_suffix(".part")
        h = hashlib.sha256()
        size = 0
        with _get(info.url, MAX_SETUP, timeout=60) as res, open(part, "wb") as fh:
            for chunk in iter(lambda: res.read(256 * 1024), b""):
                size += len(chunk)
                if size > info.size or size > MAX_SETUP:
                    raise UpdateError("Die heruntergeladene Datei ist größer als angekündigt.")
                h.update(chunk)
                fh.write(chunk)
        if size != info.size or h.hexdigest() != info.sha256:
            part.unlink(missing_ok=True)
            raise UpdateError("Prüfsumme stimmt nicht – der Download wurde verworfen.")
        with open(part, "rb") as fh:
            if fh.read(2) != b"MZ":
                part.unlink(missing_ok=True)
                raise UpdateError("Die heruntergeladene Datei ist kein Windows-Setup.")
        part.replace(target)
        log.info("Update %s heruntergeladen und geprüft", info.version)
        return target
    finally:
        _download_lock.release()


def verify_downloaded(path: Path, info: UpdateInfo) -> bool:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return path.stat().st_size == info.size and h.hexdigest() == info.sha256


def launch_installer(path: Path) -> None:
    """Startet das Setup losgelöst. Der Installer beendet Neacon selbst (``--quit``)."""
    if sys.platform != "win32":
        raise UpdateError("Die automatische Installation ist nur unter Windows verfügbar.")
    flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    subprocess.Popen([str(path)], close_fds=True, creationflags=flags, cwd=str(path.parent))


class AutoUpdateCheck:
    """Prüft – falls aktiviert – einmal täglich auf Updates."""

    def __init__(self, on_found=None, poll_seconds: float = 3600) -> None:
        self.on_found = on_found
        self.poll = poll_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="neacon-updatecheck", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    def _loop(self) -> None:
        self._stop.wait(120)
        while not self._stop.is_set():
            try:
                st = storage.get_settings()
                last = float(storage.get_internal("update_last_check") or 0)
                if st.get("update_auto") == "1" and time.time() - last > 86400:
                    info = check()
                    if info and self.on_found:
                        self.on_found(info)
            except UpdateError as exc:
                log.info("Automatische Update-Prüfung: %s", exc)
                storage.set_internal({"update_last_check": str(time.time())})
            except Exception:
                log.exception("Automatische Update-Prüfung fehlgeschlagen")
            self._stop.wait(self.poll)
