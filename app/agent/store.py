"""Konfiguration und Zugangsdaten des Agenten.

Windows: ``%ProgramData%\\Nolden.Tech\\Neacon Agent\\agent.json`` – das Geheimnis ist mit DPAPI
(Computer-Bereich) verschlüsselt, der Ordner ist nur für SYSTEM und Administratoren lesbar
(setzt der Installer). Linux: ``/etc/neacon-agent/agent.json`` mit Rechten 600 für den Dienstbenutzer.
"""
from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
from pathlib import Path

ENTROPY = b"NoldenTech.Neacon.Agent"


def config_dir() -> Path:
    override = os.environ.get("NEACON_AGENT_DIR")
    if override:
        return Path(override)
    if sys.platform == "win32":
        return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Nolden.Tech" / "Neacon Agent"
    return Path("/etc/neacon-agent")


def config_path() -> Path:
    return config_dir() / "agent.json"


def _dpapi(data: bytes, protect: bool) -> bytes:
    import ctypes
    from ctypes import wintypes

    class BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    ebuf = ctypes.create_string_buffer(ENTROPY, len(ENTROPY))
    entropy = BLOB(len(ENTROPY), ctypes.cast(ebuf, ctypes.POINTER(ctypes.c_char)))
    out = BLOB()
    flags = 0x1 | 0x4  # UI_FORBIDDEN | LOCAL_MACHINE (Dienst als SYSTEM muss lesen können)
    fn = ctypes.windll.crypt32.CryptProtectData if protect else ctypes.windll.crypt32.CryptUnprotectData
    if not fn(ctypes.byref(blob_in), None, ctypes.byref(entropy), None, None, flags, ctypes.byref(out)):
        raise OSError("Zugangsdaten konnten nicht geschützt gespeichert/gelesen werden.")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out.pbData)


def protect(secret: str) -> str:
    if sys.platform == "win32":
        return "dpapi:" + base64.b64encode(_dpapi(secret.encode(), True)).decode()
    return "plain:" + secret


def unprotect(value: str) -> str:
    if value.startswith("dpapi:"):
        return _dpapi(base64.b64decode(value[6:]), False).decode()
    if value.startswith("plain:"):
        return value[6:]
    return ""


def load() -> dict:
    p = config_path()
    if not p.exists():
        return {}
    data = json.loads(p.read_text(encoding="utf-8"))
    data["credential"] = unprotect(data.get("credential_enc", "")) if data.get("credential_enc") else ""
    return data


def save(data: dict) -> None:
    d = config_dir()
    d.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        os.chmod(d, 0o700)
    out = {k: v for k, v in data.items() if k != "credential"}
    if data.get("credential"):
        out["credential_enc"] = protect(data["credential"])
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".agent-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=2)
        if sys.platform != "win32":
            os.chmod(tmp, 0o600)
        os.replace(tmp, config_path())
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def remove() -> None:
    config_path().unlink(missing_ok=True)
