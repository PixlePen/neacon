"""0.9.4: Selbstaktualisierung der Agenten.

Der Server verteilt nur, was Nolden.Tech signiert hat: ``agent_release/agent-update.json`` enthält Version, Dateiname,
SHA-256 und Größe der Pakete, signiert (Ed25519) mit dem Release-Schlüssel. Der Agent prüft Signatur, Version (kein
Zurückstufen) und Prüfsumme selbst – ein kompromittierter Server kann Agenten also keine fremden Programme unterschieben.
"""
from __future__ import annotations

import base64
import json
import logging
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ..config import UPDATE_PUBLIC_KEY
from . import db

log = logging.getLogger("neacon.agent_updates")
RELEASE_DIR = Path(__file__).resolve().parent / "agent_release"
OFFER_EVERY = timedelta(minutes=30)
STAGE = timedelta(hours=24)          # Testgerät muss so lange auf der neuen Version laufen, bevor die übrigen folgen
_cache: dict = {}


def _version(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split(".")) if re.fullmatch(r"\d+(\.\d+){1,3}", v or "") else (0,)


def feed() -> dict | None:
    """Signierter Feed (unverändert, wie von Nolden.Tech erzeugt) – nur wenn die Signatur stimmt und die Dateien passen."""
    p = RELEASE_DIR / "agent-update.json"
    try:
        stat = p.stat()
    except OSError:
        return None
    if _cache.get("mtime") == stat.st_mtime:
        return _cache.get("feed")
    feed_doc = manifest = None
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        doc = json.loads(p.read_text())
        raw = base64.b64decode(doc["payload"])
        Ed25519PublicKey.from_public_bytes(base64.b64decode(UPDATE_PUBLIC_KEY)).verify(base64.b64decode(doc["signature"]), raw)
        data = json.loads(raw)
        if data.get("app") != "Neacon Agent":
            raise ValueError("falsche App")
        for os_name in ("windows", "linux"):
            f = data.get(os_name)
            if f and not (RELEASE_DIR / Path(f["file"]).name).is_file():
                raise ValueError(f"Datei fehlt: {f['file']}")
        feed_doc, manifest = doc, data
    except Exception as exc:  # noqa: BLE001
        log.error("Agent-Update-Feed ungültig – Selbstaktualisierung aus: %s", exc)
    _cache.update(mtime=stat.st_mtime, feed=feed_doc, manifest=manifest)
    return feed_doc


def manifest() -> dict | None:
    feed()
    return _cache.get("manifest")


def latest_version() -> str:
    m = manifest()
    return m["version"] if m else ""


def setup_version() -> str:
    """Version des Windows-Setups für Links und Befehle – der Server kann neuer sein als das letzte Agent-Paket."""
    from ..config import APP_VERSION
    return latest_version() or APP_VERSION


def file_path(os_name: str) -> Path | None:
    m = manifest()
    if not m or os_name not in ("windows", "linux") or not m.get(os_name):
        return None
    p = RELEASE_DIR / Path(m[os_name]["file"]).name
    return p if p.is_file() else None


def needs_update(agent_version: str) -> bool:
    v = latest_version()
    return bool(v) and _version(agent_version) < _version(v)


def offer(agent: dict, reported_version: str) -> dict | None:
    """Im Heartbeat: soll dieser Agent jetzt aktualisieren? (automatisch je Organisation oder per Knopf)"""
    m = manifest()
    current = reported_version or agent.get("agent_version") or ""
    if not m:
        return None
    if not needs_update(current):
        if agent.get("update_state") or agent.get("update_requested_at"):
            with db.tx() as con:
                if agent.get("update_state", "").startswith(("angeboten", "lädt", "installiert")):
                    from .events import add_event
                    add_event(con, org_id=agent["organization_id"], agent_id=agent["id"], event_type="agent_update",
                              message=f"Agent „{agent['name']}“ aktualisiert auf {current}.")
                con.execute("UPDATE agents SET update_state = '', update_requested_at = NULL WHERE id = %s", (agent["id"],))
        return None
    if _version(current) < (0, 9, 4) or agent.get("platform") not in ("windows", "linux") or not m.get(agent["platform"]):
        return None          # ältere Agenten können sich noch nicht selbst aktualisieren
    if not agent.get("update_requested_at") and not stage_allows(agent, m["version"]):
        return None
    last = agent.get("update_offered_at")
    if last and datetime.now(timezone.utc) - last < OFFER_EVERY:
        return None
    with db.tx() as con:
        con.execute("UPDATE agents SET update_offered_at = now(), update_state = %s WHERE id = %s",
                    (f"angeboten: {m['version']}", agent["id"]))
    return {"version": m["version"]}


def mark(agent: dict, state: str) -> None:
    with db.tx() as con:
        con.execute("UPDATE agents SET update_state = %s WHERE id = %s", (f"{state}: {latest_version()}"[:120], agent["id"]))


def report(agent: dict, state: str, message: str, version: str) -> None:
    text = f"{state}: {version}" + (f" – {message}" if message else "")
    with db.tx() as con:
        con.execute("UPDATE agents SET update_state = %s WHERE id = %s", (text[:300], agent["id"]))
        if state == "fehler":
            from .events import add_event
            add_event(con, org_id=agent["organization_id"], agent_id=agent["id"], event_type="agent_update",
                      message=f"Agent „{agent['name']}“: Aktualisierung auf {version} fehlgeschlagen – {message}"[:500])


def request(org_id: int, agent_ids: list[int]) -> int:
    with db.tx() as con:
        return con.execute("""UPDATE agents SET update_requested_at = now(), update_offered_at = NULL
                              WHERE organization_id = %s AND id = ANY(%s) AND status = 'active'""", (org_id, agent_ids)).rowcount


# --------------------------------------------------------------------------- Staffelung

def pilot_for(org_id: int, platform: str) -> dict | None:
    """Testgerät der Organisation für dieses System: ausgewählt, sonst das am längsten registrierte aktive Gerät,
    das sich selbst aktualisieren kann (ab 0.9.4)."""
    org = db.one("SELECT agent_pilot_id FROM organizations WHERE id = %s", (org_id,))
    if org and org["agent_pilot_id"]:
        p = db.one("SELECT * FROM agents WHERE id = %s AND status = 'active' AND platform = %s", (org["agent_pilot_id"], platform))
        if p:
            return p
    for a in db.all_("""SELECT * FROM agents WHERE organization_id = %s AND status = 'active' AND platform = %s
                        ORDER BY enrolled_at, id""", (org_id, platform)):
        if _version(a["agent_version"] or "0") >= (0, 9, 4):
            return a
    return None


def stage_allows(agent: dict, version: str) -> bool:
    """Automatisches Update: erst das Testgerät, die übrigen 24 h nachdem das Testgerät die neue Version meldet."""
    org = db.one("SELECT agent_auto_update FROM organizations WHERE id = %s", (agent["organization_id"],))
    if not org or not org["agent_auto_update"]:
        return False
    pilot = pilot_for(agent["organization_id"], agent["platform"])
    if pilot is None or pilot["id"] == agent["id"]:
        return True
    if _version(pilot["agent_version"] or "0") < _version(version) or not pilot["version_changed_at"]:
        return False
    return datetime.now(timezone.utc) - pilot["version_changed_at"] >= STAGE


def stage_status(org_id: int) -> list[dict]:
    """Für die Agentenliste: pro System Testgerät und Stand der Staffelung."""
    v = latest_version()
    if not v:
        return []
    out = []
    for platform in ("windows", "linux"):
        outdated = [a for a in db.all_("SELECT * FROM agents WHERE organization_id = %s AND status = 'active' AND platform = %s",
                                       (org_id, platform)) if needs_update(a["agent_version"] or "0")]
        pilot = pilot_for(org_id, platform)
        if not outdated and not pilot:
            continue
        if not outdated:
            text = "alle aktuell"
        elif pilot is None:
            text = "kein Gerät kann sich selbst aktualisieren – einmal per Setup auf 0.9.4 bringen"
        elif needs_update(pilot["agent_version"] or "0"):
            text = f"Testgerät „{pilot['name']}“ wird zuerst aktualisiert"
        else:
            since = pilot["version_changed_at"]
            due = (since + STAGE) if since else None
            if due and due > datetime.now(timezone.utc):
                text = (f"Testgerät „{pilot['name']}“ läuft mit {v} – die übrigen {len(outdated)} folgen ab "
                        f"{due.astimezone().strftime('%d.%m. %H:%M')}")
            else:
                text = f"Testgerät „{pilot['name']}“ läuft stabil mit {v} – die übrigen {len(outdated)} werden aktualisiert"
        out.append({"platform": platform, "pilot": pilot, "text": text, "outdated": len(outdated)})
    return out
