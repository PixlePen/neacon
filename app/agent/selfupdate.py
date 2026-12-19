"""0.9.4: Selbstaktualisierung des Agenten – nur mit gültiger Signatur von Nolden.Tech.

Ablauf: Server bietet im Heartbeat eine Version an → Agent holt den signierten Feed, prüft die Signatur (Ed25519,
fest eingebauter öffentlicher Schlüssel), dass die Version neuer ist als die eigene, lädt das Paket und prüft SHA-256
und Größe. Erst dann:
- Windows: das signierte Setup läuft unbeaufsichtigt (/S) – die Registrierung bleibt erhalten.
- Linux: der Agent hat keine Root-Rechte; er legt Paket und Feed in seinen Ordner und meldet „bereit“. Ein eigener
  Root-Dienst (neacon-agent-update) prüft Signatur und Prüfsumme ein zweites Mal und installiert erst dann.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from ..config import APP_VERSION, UPDATE_PUBLIC_KEY

log = logging.getLogger("neacon.agent.update")
MAX_SIZE = 80 * 1024 * 1024


class UpdateError(Exception):
    pass


def _version(v: str) -> tuple[int, ...]:
    if not re.fullmatch(r"\d+(\.\d+){1,3}", v or ""):
        raise UpdateError(f"Ungültige Version {v!r}")
    return tuple(int(x) for x in v.split("."))


def verify_feed(feed: dict, platform: str, current: str | None = None, public_key: str | None = None) -> dict:
    """Signatur, App, Version (nur neuer) und Paketangaben prüfen → Paketangaben für dieses System."""
    current = current or APP_VERSION
    public_key = public_key or UPDATE_PUBLIC_KEY
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        raw = base64.b64decode(feed["payload"], validate=True)
        sig = base64.b64decode(feed["signature"], validate=True)
        Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key)).verify(sig, raw)
        data = json.loads(raw)
    except InvalidSignature as exc:
        raise UpdateError("Signatur des Agent-Updates ungültig – wird nicht installiert.") from exc
    except (KeyError, TypeError, ValueError) as exc:
        raise UpdateError("Agent-Update-Feed ungültig aufgebaut.") from exc
    if data.get("app") != "Neacon Agent":
        raise UpdateError("Feed gehört nicht zum Neacon Agent.")
    if _version(str(data.get("version"))) <= _version(current):
        raise UpdateError(f"Version {data.get('version')} ist nicht neuer als {current}.")
    pkg = data.get(platform)
    if not isinstance(pkg, dict):
        raise UpdateError(f"Kein Paket für {platform}.")
    if not re.fullmatch(r"[0-9a-f]{64}", str(pkg.get("sha256", ""))) or not 0 < int(pkg.get("size") or 0) <= MAX_SIZE:
        raise UpdateError("Prüfsumme oder Größe im Feed ungültig.")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,120}", str(pkg.get("file", ""))):
        raise UpdateError("Dateiname im Feed ungültig.")
    return {"version": data["version"], **pkg}


def verify_file(path: Path, pkg: dict) -> None:
    h = hashlib.sha256()
    n = 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
            n += len(chunk)
    if n != int(pkg["size"]) or h.hexdigest() != pkg["sha256"]:
        raise UpdateError("Prüfsumme des Agent-Pakets stimmt nicht – wird nicht installiert.")


def run(client, offered: str, platform: str, workdir: Path) -> str:
    """Im Agenten: Update holen, prüfen und anstoßen. Gibt eine Statusmeldung zurück."""
    feed = client.call("GET", "/agent/v1/self-update")
    pkg = verify_feed(feed, platform)
    if pkg["version"] != offered:
        raise UpdateError(f"Angeboten war {offered}, der Feed nennt {pkg['version']}.")
    workdir.mkdir(parents=True, exist_ok=True)
    target = workdir / pkg["file"]
    client.download(f"/agent/v1/self-update/file?os={platform}", target, max_bytes=MAX_SIZE)
    verify_file(target, pkg)
    if platform == "windows":
        if not target.read_bytes()[:2] == b"MZ":
            raise UpdateError("Das Windows-Paket ist kein Programm.")
        flags = 0x00000008 | 0x00000200 | 0x08000000   # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
        subprocess.Popen([str(target), "/S"], creationflags=flags, close_fds=True, cwd=str(workdir))
        return f"Setup {pkg['version']} gestartet"
    (workdir / "feed.json").write_text(json.dumps(feed))
    (workdir / "package").write_text(pkg["file"])
    (workdir / "ready").write_text(pkg["version"])
    return f"Paket {pkg['version']} an den Update-Dienst übergeben"


# --------------------------------------------------------------------------- Linux: Root-Dienst

def apply_linux(update_dir: Path, install_root: Path = Path("/opt/neacon-agent")) -> int:
    """Als root (neacon-agent-update.service): erneut prüfen, entpacken, install.sh --upgrade."""
    ready = update_dir / "ready"
    if not ready.exists():
        return 0
    try:
        ready.unlink()
    except OSError:
        pass
    try:
        feed = json.loads((update_dir / "feed.json").read_text()[:200_000])
        installed = _installed_version(install_root)
        pkg = verify_feed(feed, "linux", current=installed)
        name = (update_dir / "package").read_text().strip()
        if name != pkg["file"]:
            raise UpdateError("Paketname passt nicht zum Feed.")
        src = update_dir / name
        if src.is_symlink() or not src.is_file():
            raise UpdateError("Paketdatei fehlt.")
        tmp = Path(tempfile.mkdtemp(prefix="neacon-update-"))
        try:
            local = tmp / "pkg.tar.gz"
            shutil.copyfile(src, local)           # zuerst kopieren, dann prüfen – keine Änderung zwischen Prüfen und Nutzen
            verify_file(local, pkg)
            _extract(local, tmp / "x")
            script = tmp / "x" / "neacon-agent" / "install.sh"
            if not script.is_file():
                raise UpdateError("install.sh fehlt im Paket.")
            r = subprocess.run(["bash", str(script), "--upgrade"], cwd=str(script.parent), capture_output=True, text=True, timeout=600)
            print(r.stdout[-2000:], r.stderr[-2000:])
            if r.returncode != 0:
                raise UpdateError(f"install.sh meldet Fehler {r.returncode}")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        print(f"Neacon Agent auf {pkg['version']} aktualisiert.")
        return 0
    except (UpdateError, OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as exc:
        print(f"Aktualisierung abgebrochen: {exc}", file=sys.stderr)
        return 1
    finally:
        for f in ("feed.json", "package"):
            try:
                (update_dir / f).unlink()
            except OSError:
                pass
        for p in update_dir.glob("*.tar.gz"):
            try:
                p.unlink()
            except OSError:
                pass


def _extract(archive: Path, dest: Path) -> None:
    """Sicher entpacken: nur normale Dateien und Ordner unterhalb von dest (auch auf Python ohne tarfile-Filter)."""
    dest.mkdir(parents=True, exist_ok=True)
    base = dest.resolve()
    with tarfile.open(archive) as tar:
        for m in tar.getmembers():
            target = (dest / m.name).resolve()
            if not str(target).startswith(str(base) + os.sep) or not (m.isfile() or m.isdir()):
                raise UpdateError(f"Unzulässiger Eintrag im Paket: {m.name}")
            if m.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with tar.extractfile(m) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)
            os.chmod(target, 0o755 if m.mode & 0o111 else 0o644)


def _installed_version(root: Path) -> str:
    try:
        m = re.search(r'APP_VERSION = "([^"]+)"', (root / "app" / "config.py").read_text())
        return m.group(1) if m else APP_VERSION
    except OSError:
        return APP_VERSION


def workdir() -> Path:
    """Im (nur für SYSTEM/Administratoren bzw. den Agent-Benutzer zugänglichen) Konfigurationsordner."""
    from . import store
    return store.config_dir() / "update"
