"""Server-Konfiguration ausschließlich über Umgebungsvariablen (siehe .env.example)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache
from urllib.parse import urlsplit


class ConfigError(RuntimeError):
    pass


def _bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None or value == "":
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def _int(name: str, default: int, low: int, high: int) -> int:
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} muss eine Zahl sein.") from exc
    if not low <= value <= high:
        raise ConfigError(f"{name} muss zwischen {low} und {high} liegen.")
    return value


@dataclass(frozen=True)
class Settings:
    database_url: str
    secret_key: str
    public_url: str
    allowed_hosts: frozenset[str] = field(default_factory=frozenset)
    cookie_secure: bool = True
    session_idle_minutes: int = 720
    session_max_days: int = 7
    worker_concurrency: int = 4
    worker_poll_seconds: int = 2
    retention_days: int = 30
    mfa_required_roles: frozenset[str] = frozenset({"platform_admin", "org_admin", "technician"})
    instance_name: str = "Neacon"
    mesh_url: str = ""            # z. B. ws://meshcentral:4430/mesh – leer = Fernwartung aus
    mesh_user: str = "neacon"
    mesh_password: str = ""
    mesh_login_key: str = ""      # MeshCentral „loginKey“: ohne ?key= keine Anmeldeseite unter /mesh/
    remote_minutes: int = 60
    guacd: str = ""               # 0.9.6: Bildschirm über RDP (Wayland) – guacd-Adresse, z. B. guacd:4822; leer = aus
    rdp_bridge_host: str = "api"  # unter diesem Namen erreicht guacd den API-Container (Tunnel zum Gerät)
    rdp_keyboard: str = "de-de-qwertz"

    @property
    def public_host(self) -> str:
        return (urlsplit(self.public_url).hostname or "").lower()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    url = os.environ.get("NEACON_DATABASE_URL", "").strip()
    if not url:
        raise ConfigError("NEACON_DATABASE_URL fehlt (z. B. postgresql://neacon:…@db:5432/neacon).")
    secret = os.environ.get("NEACON_SECRET_KEY", "").strip()
    if len(secret) < 32:
        raise ConfigError("NEACON_SECRET_KEY fehlt oder ist zu kurz (mindestens 32 Zeichen, zufällig).")
    public_url = os.environ.get("NEACON_PUBLIC_URL", "http://localhost:8000").strip().rstrip("/")
    parts = urlsplit(public_url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ConfigError("NEACON_PUBLIC_URL muss eine vollständige Adresse sein, z. B. https://neacon.example.lan")
    hosts = {parts.hostname.lower(), "localhost", "127.0.0.1"}
    hosts.update(h.strip().lower() for h in os.environ.get("NEACON_ALLOWED_HOSTS", "").split(",") if h.strip())
    return Settings(
        database_url=url,
        secret_key=secret,
        public_url=public_url,
        allowed_hosts=frozenset(hosts),
        cookie_secure=_bool("NEACON_COOKIE_SECURE", parts.scheme == "https"),
        session_idle_minutes=_int("NEACON_SESSION_IDLE_MINUTES", 720, 5, 10080),
        session_max_days=_int("NEACON_SESSION_MAX_DAYS", 7, 1, 90),
        worker_concurrency=_int("NEACON_WORKER_CONCURRENCY", 4, 1, 16),
        worker_poll_seconds=_int("NEACON_WORKER_POLL_SECONDS", 2, 1, 60),
        retention_days=_int("NEACON_RETENTION_DAYS", 30, 1, 3650),
        instance_name=os.environ.get("NEACON_INSTANCE_NAME", "Neacon").strip()[:60] or "Neacon",
        mesh_url=os.environ.get("NEACON_MESH_URL", "").strip().rstrip("/"),
        mesh_user=os.environ.get("NEACON_MESH_USER", "neacon").strip() or "neacon",
        mesh_password=os.environ.get("NEACON_MESH_PASSWORD", "").strip(),
        mesh_login_key=os.environ.get("NEACON_MESH_LOGIN_KEY", "").strip(),
        remote_minutes=_int("NEACON_REMOTE_MINUTES", 60, 5, 480),
        guacd=os.environ.get("NEACON_GUACD", "").strip(),
        rdp_bridge_host=os.environ.get("NEACON_RDP_BRIDGE_HOST", "api").strip() or "api",
        rdp_keyboard=os.environ.get("NEACON_RDP_KEYBOARD", "de-de-qwertz").strip() or "de-de-qwertz",
    )
