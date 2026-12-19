"""Betriebsart „Mit Neacon Server verbinden“.

Neacon Desktop fragt dann alle 30 Sekunden die Übersicht des Servers ab (``GET /api/v1/overview``
mit persönlichem API-Token) und zeigt sie im Programm, im Tray und als Windows-Benachrichtigung.
Die lokale Überwachung pausiert in dieser Betriebsart; lokale Daten bleiben unverändert erhalten.

Sicherheit
- Nur HTTPS. Das Token liegt unter Windows mit DPAPI verschlüsselt (an das Benutzerkonto gebunden).
- Zertifikate werden immer geprüft: gegen den Windows-Zertifikatsspeicher oder ein hinterlegtes
  Stammzertifikat (z. B. Caddys interne CA, ``neacon ca-cert``). Kein „Zertifikat ignorieren“.
"""
from __future__ import annotations

import base64
import json
import logging
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from typing import Callable
from urllib.parse import urlsplit

from . import storage
from .config import APP_VERSION

log = logging.getLogger("neacon.remote")
POLL_SECONDS = 30
TIMEOUT = 12
ENTROPY = b"NoldenTech.Neacon.ServerToken"
MAX_RESPONSE = 4 * 1024 * 1024


class RemoteError(Exception):
    pass


# --------------------------------------------------------------------------- Konfiguration

def mode() -> str:
    return "server" if storage.get_internal("remote_mode") == "server" else "local"


def _protect(token: str) -> str:
    if sys.platform == "win32":
        from .notify import _dpapi
        return "dpapi:" + base64.b64encode(_dpapi(token.encode("utf-8"), True, ENTROPY)).decode("ascii")
    return "plain:" + token  # nur Entwicklung/Linux – unter Windows immer DPAPI


def _unprotect(value: str) -> str:
    if value.startswith("dpapi:") and sys.platform == "win32":
        from .notify import _dpapi
        try:
            return _dpapi(base64.b64decode(value[6:]), False, ENTROPY).decode("utf-8")
        except Exception:
            return ""
    if value.startswith("plain:"):
        return value[6:]
    return ""


def config() -> dict:
    enc = storage.get_internal("remote_token")
    return {"mode": mode(), "url": storage.get_internal("remote_url"), "token": _unprotect(enc) if enc else "",
            "has_token": bool(enc), "ca_pem": storage.get_internal("remote_ca")}


def normalize_url(url: str) -> str:
    url = url.strip().rstrip("/")
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise RemoteError("Bitte die Adresse des Servers mit https:// angeben, z. B. https://neacon.nolden.tech")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise RemoteError("Bitte nur die Adresse des Servers angeben (ohne Zugangsdaten oder Parameter).")
    return f"https://{parts.netloc}{parts.path.rstrip('/')}"


def normalize_ca(pem: str) -> str:
    pem = pem.strip()
    if not pem:
        return ""
    if "-----BEGIN CERTIFICATE-----" not in pem or len(pem) > 20000:
        raise RemoteError("Das Stammzertifikat muss im PEM-Format sein (beginnt mit -----BEGIN CERTIFICATE-----).")
    try:
        ssl.create_default_context(cadata=pem)
    except ssl.SSLError as exc:
        raise RemoteError("Das Stammzertifikat konnte nicht gelesen werden.") from exc
    return pem


def save(mode_value: str, url: str, token: str, ca_pem: str) -> None:
    current = config()
    url = normalize_url(url) if (url or mode_value == "server") else ""
    ca = normalize_ca(ca_pem)
    token = token.strip()
    if token and (not token.startswith("nct_") or len(token) > 100):
        raise RemoteError("Das sieht nicht nach einem Neacon-API-Token aus (beginnt mit nct_).")
    if mode_value == "server" and not (token or current["has_token"]):
        raise RemoteError("Bitte ein API-Token angeben (Neacon Server → Konto → API-Tokens).")
    values = {"remote_mode": "server" if mode_value == "server" else "local", "remote_url": url, "remote_ca": ca}
    if token:
        values["remote_token"] = _protect(token)
    storage.set_internal(values)
    STATE.reset()


def forget() -> None:
    storage.set_internal({"remote_mode": "local", "remote_url": "", "remote_token": "", "remote_ca": ""})
    STATE.reset()


# --------------------------------------------------------------------------- HTTP

def _context(ca_pem: str) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if ca_pem:
        ctx.load_verify_locations(cadata=ca_pem)
    return ctx


def request(path: str, *, method: str = "GET", cfg: dict | None = None, body: dict | None = None) -> dict:
    cfg = cfg or config()
    if not cfg["url"] or not cfg["token"]:
        raise RemoteError("Server-Verbindung ist nicht eingerichtet.")
    headers = {"Authorization": f"Bearer {cfg['token']}", "Accept": "application/json",
               "User-Agent": f"Neacon-Desktop/{APP_VERSION}"}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    elif method == "POST":
        data = b""
    req = urllib.request.Request(cfg["url"] + path, method=method, headers=headers, data=data)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT, context=_context(cfg["ca_pem"])) as resp:
            raw = resp.read(MAX_RESPONSE + 1)
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            raise RemoteError("Token ungültig, abgelaufen oder widerrufen – bitte neues Token eintragen.") from exc
        if exc.code == 403:
            raise RemoteError("Für diese Aktion fehlt die Berechtigung (Umfang des Tokens oder deine Rolle in der Organisation).") from exc
        if exc.code == 422:
            try:
                detail = json.loads(exc.read(4096).decode("utf-8")).get("detail", "")
            except Exception:
                detail = ""
            raise RemoteError(f"Der Server hat die Daten abgelehnt: {detail}" if detail else "Der Server hat die Daten abgelehnt.") from exc
        if exc.code == 404:
            raise RemoteError("Nicht gefunden – ist das die richtige Server-Adresse (Neacon 0.8 oder neuer)?") from exc
        raise RemoteError(f"Server antwortet mit HTTP {exc.code}.") from exc
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, ssl.SSLCertVerificationError) or "CERTIFICATE_VERIFY_FAILED" in str(reason):
            raise RemoteError("Zertifikat des Servers ist nicht vertrauenswürdig. Stammzertifikat hinterlegen "
                              "(auf dem Server: neacon ca-cert) oder in Windows importieren.") from exc
        raise RemoteError(f"Server nicht erreichbar ({reason}).") from exc
    except (TimeoutError, OSError) as exc:
        raise RemoteError("Server nicht erreichbar (Zeitüberschreitung).") from exc
    if len(raw) > MAX_RESPONSE:
        raise RemoteError("Antwort des Servers ist zu groß.")
    try:
        return json.loads(raw.decode("utf-8")) if raw else {}
    except ValueError as exc:
        raise RemoteError("Unerwartete Antwort – ist das wirklich ein Neacon Server?") from exc


def fetch_overview(cfg: dict | None = None) -> dict:
    data = request("/api/v1/overview", cfg=cfg)
    if not isinstance(data, dict) or "organizations" not in data:
        raise RemoteError("Unerwartete Antwort – ist das wirklich ein Neacon Server (0.8 oder neuer)?")
    return data


def fetch_siem(org_id: int, since: int = 0, minutes: int = 60) -> dict:
    """SIEM-Live-Zentrale einer Organisation (Neacon Server ab 1.1)."""
    try:
        data = request(f"/api/v1/organizations/{int(org_id)}/siem/live?since={max(0, int(since))}&minutes={int(minutes)}")
    except RemoteError as exc:
        if str(exc).startswith("Nicht gefunden"):
            raise RemoteError("Der Neacon Server kennt das SIEM noch nicht – bitte auf 1.1 oder neuer aktualisieren.") from exc
        raise
    if not isinstance(data, dict) or "devices" not in data:
        raise RemoteError("Unerwartete Antwort vom Neacon Server.")
    return data


def fetch_threats(org_id: int) -> dict:
    """Sicherheitslage einer Organisation (Neacon Server ab 0.9.11)."""
    try:
        data = request(f"/api/v1/organizations/{int(org_id)}/threats")
    except RemoteError as exc:
        if str(exc).startswith("Nicht gefunden"):
            raise RemoteError("Der Neacon Server kennt die Sicherheitslage noch nicht – bitte auf 0.9.11 oder neuer aktualisieren.") from exc
        raise
    if not isinstance(data, dict) or "affected" not in data:
        raise RemoteError("Unerwartete Antwort des Servers.")
    return data


def push_hosts(org_id: int, hosts: list[dict], source: str) -> dict:
    """Hosts (z. B. aus einem Netzwerkscan) in einer Server-Organisation anlegen. Vorhandene IPs bleiben unverändert."""
    if not hosts:
        raise RemoteError("Bitte mindestens einen Host auswählen.")
    return request(f"/api/v1/organizations/{int(org_id)}/assets/import", method="POST",
                   body={"source": source[:120], "hosts": hosts[:1024]})


def check_now(org_id: int, kind: str, item_id: int) -> None:
    path = "assets" if kind == "asset" else "monitors"
    request(f"/api/v1/organizations/{int(org_id)}/{path}/{int(item_id)}/check", method="POST")


# --------------------------------------------------------------------------- Zustand + Abfrage

def problem_map(overview: dict) -> dict[tuple, dict]:
    """Bestätigte Probleme (offline/Warnung, ohne Wartung) als {(org, typ, id): eintrag}."""
    out = {}
    for org in overview.get("organizations", []):
        for p in org.get("problems", []):
            if p.get("maintenance") or p.get("shutdown") or p.get("unreachable_via") or p.get("status") not in ("offline", "warning"):
                continue
            out[(org["id"], p["type"], p["id"])] = {**p, "org": org["name"]}
    return out


def transitions(old: dict[tuple, dict] | None, new: dict[tuple, dict]) -> list[tuple[str, str, str]]:
    """→ Liste (titel, text, art) für Windows-Benachrichtigungen. Beim ersten Abruf keine Meldungen."""
    if old is None:
        return []
    out = []
    for key, p in new.items():
        prev = old.get(key)
        if prev is None or prev["status"] != p["status"]:
            label = "Störung" if p["status"] == "offline" else "Warnung"
            out.append((f"{label}: {p['name']}", f"{p['org']}" + (f" · {p['summary']}" if p.get("summary") else ""), p["status"]))
    for key, p in old.items():
        if key not in new:
            out.append((f"Wieder in Ordnung: {p['name']}", p["org"], "recovered"))
    return out


class RemoteState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        with getattr(self, "lock", threading.Lock()):
            self.overview: dict | None = None
            self.error = ""
            self.last_ok = 0.0
            self.last_try = 0.0
            self.failures = 0
            self._problems: dict | None = None
            self._lost_notified = False
        self.wake = threading.Event() if not hasattr(self, "wake") else self.wake
        self.wake.set()

    def snapshot(self) -> dict:
        with self.lock:
            return {"overview": self.overview, "error": self.error, "last_ok": self.last_ok, "last_try": self.last_try,
                    "connected": bool(self.overview) and not self.error}

    def poll_once(self, notify: Callable[[str, str], None] | None = None, fetch=None) -> None:
        now = time.time()
        try:
            data = (fetch or fetch_overview)()
        except RemoteError as exc:
            with self.lock:
                self.error = str(exc)
                self.last_try = now
                self.failures += 1
                lost = self.failures == 4 and self.overview is not None and not self._lost_notified
                if lost:
                    self._lost_notified = True
            if lost and notify:
                notify("Neacon Server nicht erreichbar", str(exc))
            return
        new = problem_map(data)
        with self.lock:
            changes = transitions(self._problems, new)
            restored = self._lost_notified
            self.overview, self.error, self.last_ok, self.last_try = data, "", now, now
            self.failures, self._problems, self._lost_notified = 0, new, False
        if notify:
            if restored:
                notify("Neacon Server wieder erreichbar", data.get("server", {}).get("url", ""))
            if len(changes) > 3:
                bad = sum(1 for c in changes if c[2] == "offline")
                notify("Neacon Server", f"{len(changes)} Statuswechsel, davon {bad} Störungen.")
            else:
                for title, text, _kind in changes:
                    notify(title, text)


STATE = RemoteState()


class RemotePoller:
    """Hintergrund-Thread: fragt in der Betriebsart „Server“ alle 30 s die Übersicht ab."""

    def __init__(self, stop: threading.Event, notify: Callable[[str, str], None] | None = None) -> None:
        self.stop = stop
        self.notify = notify
        self.thread = threading.Thread(target=self._loop, name="neacon-remote", daemon=True)

    def start(self) -> None:
        self.thread.start()

    def _loop(self) -> None:
        while not self.stop.is_set():
            try:
                if mode() == "server":
                    allow = storage.get_settings().get("notify_desktop", "1") == "1"
                    STATE.poll_once(self.notify if allow else None)
            except Exception:
                log.exception("Abfrage des Neacon Servers fehlgeschlagen")
            STATE.wake.clear()
            # Kurz warten oder sofort, wenn die Einstellungen geändert wurden
            for _ in range(POLL_SECONDS * 2):
                if self.stop.is_set() or STATE.wake.is_set():
                    break
                time.sleep(0.5)
