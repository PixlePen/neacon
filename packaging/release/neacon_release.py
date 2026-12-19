"""Werkzeug für signierte Neacon-Updates (Ed25519).

Befehle
  keygen  <privat.key> <public.txt>
      Erzeugt ein neues Schlüsselpaar. Den privaten Schlüssel NIE weitergeben
      oder ins Repository legen. Der öffentliche Schlüssel gehört nach
      app/config.py (UPDATE_PUBLIC_KEY).

  sign    <privat.key> <setup.exe> <version> <download-url> [hinweise.txt] > update.json
      Erstellt den signierten Update-Feed. Die Setup-Datei wird unter
      <download-url> veröffentlicht, update.json unter der in Neacon
      eingestellten Feed-Adresse (Standard: https://www.nolden.tech/neacon/update.json).

  sign-agent <privat.key> <Agent-Setup.exe> <agent-linux.tar.gz> <version> > agent-update.json
      Signierter Feed für die Selbstaktualisierung der Agenten (liegt beim Server unter
      app/server/agent_release/ zusammen mit beiden Paketen).

  verify  <public-base64> <update.json>
      Prüft einen Feed.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def keygen(priv_path: str, pub_path: str) -> None:
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    Path(priv_path).write_bytes(pem)
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    Path(pub_path).write_text(base64.b64encode(raw).decode() + "\n")
    print("Öffentlicher Schlüssel:", base64.b64encode(raw).decode())


def sign(priv_path: str, setup: str, version: str, url: str, notes_file: str | None = None) -> None:
    key = serialization.load_pem_private_key(Path(priv_path).read_bytes(), password=None)
    data = Path(setup).read_bytes()
    if not data.startswith(b"MZ"):
        raise SystemExit("Die Setup-Datei ist keine Windows-Programmdatei.")
    if not url.startswith("https://"):
        raise SystemExit("Die Download-Adresse muss mit https:// beginnen.")
    payload = {
        "app": "Neacon",
        "channel": "stable",
        "version": version,
        "published": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "notes": Path(notes_file).read_text(encoding="utf-8").strip() if notes_file else "",
        "windows": {"url": url, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)},
    }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
    feed = {"payload": base64.b64encode(raw).decode(), "signature": base64.b64encode(key.sign(raw)).decode()}
    print(json.dumps(feed, indent=2))


def sign_agent(priv_path: str, exe: str, tgz: str, version: str) -> None:
    key = serialization.load_pem_private_key(Path(priv_path).read_bytes(), password=None)
    w, l = Path(exe).read_bytes(), Path(tgz).read_bytes()
    if not w.startswith(b"MZ"):
        raise SystemExit("Das Agent-Setup ist keine Windows-Programmdatei.")
    if not l.startswith(b"\x1f\x8b"):
        raise SystemExit("Das Linux-Paket ist kein .tar.gz.")
    payload = {
        "app": "Neacon Agent",
        "channel": "stable",
        "version": version,
        "published": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "windows": {"file": Path(exe).name, "sha256": hashlib.sha256(w).hexdigest(), "size": len(w)},
        "linux": {"file": Path(tgz).name, "sha256": hashlib.sha256(l).hexdigest(), "size": len(l)},
    }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
    print(json.dumps({"payload": base64.b64encode(raw).decode(), "signature": base64.b64encode(key.sign(raw)).decode()}, indent=2))


def verify(pub_b64: str, feed_path: str) -> None:
    feed = json.loads(Path(feed_path).read_text())
    raw = base64.b64decode(feed["payload"])
    Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64)).verify(base64.b64decode(feed["signature"]), raw)
    print("Signatur gültig:", json.loads(raw)["version"])


if __name__ == "__main__":
    cmd, *args = sys.argv[1:] or ["help"]
    {"keygen": keygen, "sign": sign, "sign-agent": sign_agent, "verify": verify}.get(cmd, lambda *a: print(__doc__))(*args)
