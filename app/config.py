"""Zentrale Laufzeitkonfiguration für Neacon.

Alle Werte lassen sich über Umgebungsvariablen überschreiben. Der Desktop-
Launcher setzt diese Variablen, bevor er die Anwendung importiert.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

APP_NAME = "Neacon"
APP_VERSION = "1.1.0"
BRAND = "Nolden.Tech"
BRAND_URL = "https://www.nolden.tech"
APP_TAGLINE = "Lokales Netzwerk-Inventar und Live-Monitoring für Homelabs."

# Signaturgeprüfte Updates (Ed25519). Nur Feeds, die mit dem passenden privaten
# Schlüssel von Nolden.Tech signiert sind, werden akzeptiert.
UPDATE_PUBLIC_KEY = "8Fcyc6mD+W04DKMl19z3VuvHy2rC5Kjsot25iMWm9OM="
UPDATE_URL_DEFAULT = "https://www.nolden.tech/neacon/update.json"


def data_dir() -> Path:
    """Ordner für Datenbank und Logs.

    Reihenfolge: ``NEACON_DATA_DIR`` → Windows ``%LOCALAPPDATA%\\Nolden.Tech\\Neacon``
    → ``$XDG_DATA_HOME/neacon`` bzw. ``~/.local/share/neacon``.
    """
    override = os.environ.get("NEACON_DATA_DIR")
    if override:
        path = Path(override)
    elif sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        path = Path(base) / "Nolden.Tech" / "Neacon"
    else:
        base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
        path = Path(base) / "neacon"
    path.mkdir(parents=True, exist_ok=True)
    return path


def db_path() -> Path:
    override = os.environ.get("NEACON_DB")
    return Path(override) if override else data_dir() / "neacon.sqlite3"


def allowed_hosts() -> set[str]:
    """Erlaubte HTTP-Host-Namen (Schutz gegen DNS-Rebinding)."""
    hosts = {"127.0.0.1", "localhost", "[::1]", "::1"}
    extra = os.environ.get("NEACON_ALLOWED_HOSTS", "")
    hosts.update(h.strip().lower() for h in extra.split(",") if h.strip())
    return hosts
