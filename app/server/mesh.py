"""0.9.3: Fernwartung über MeshCentral (eigener Container, erreichbar unter <öffentliche Adresse>/mesh/).

Neacon steuert MeshCentral über dessen Steuerkanal (WebSocket ``control.ashx``) mit einem eigenen Dienstkonto:

- **eine Gerätegruppe pro Organisation** („Neacon · <Organisation>“) – Geräte einer Organisation sind nie in der
  Gruppe einer anderen;
- **Sitzungen** sind zeitlich begrenzte Freigabelinks für genau ein Gerät (Bildschirm, Terminal, Dateien). Techniker
  brauchen kein MeshCentral-Konto; wer sich verbindet, steht im Audit-Log (und im Ticket);
- der Benutzer am Gerät sieht einen **Hinweis mit Symbolleiste**, solange jemand verbunden ist (keine Zustimmung nötig).

Der MeshCentral-Agent läuft auf dem Gerät als SYSTEM bzw. root – Terminal und Dateien haben Administratorrechte.
"""
from __future__ import annotations

import base64
import json
import logging
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, quote, urlsplit

from . import db
from .config import get_settings

log = logging.getLogger("neacon.mesh")

# Freigabe: 1 = Terminal, 2 = Bildschirm, 4 = Dateien
PROTOCOLS = 1 | 2 | 4
# Hinweis statt Zustimmung: Benachrichtigung bei Bildschirm (1), Terminal (2), Dateien (4) + Symbolleiste (64)
CONSENT_NOTIFY = 1 | 2 | 4 | 64
AGENT_IDS = {"windows": 4, "linux": 6}      # MeshCentral: 4 = Windows x64, 6 = Linux x86-64
MAX_AGENT_BYTES = 60 * 1024 * 1024


class MeshError(Exception):
    pass


def enabled() -> bool:
    s = get_settings()
    return bool(s.mesh_url and s.mesh_password)


def _key(sep: str = "?") -> str:
    k = get_settings().mesh_login_key
    return f"{sep}key={quote(k)}" if k else ""


def _http_base() -> str:
    url = get_settings().mesh_url
    return "http" + url[2:] if url.startswith("ws") else url


class Control:
    """Kurzlebige Verbindung zum Steuerkanal. ``with Control() as c: c.call({...})``"""

    def __init__(self, timeout: float = 15):
        self.timeout = timeout
        self.ws = None

    def __enter__(self) -> "Control":
        if not enabled():
            raise MeshError("Fernwartung ist auf diesem Server nicht eingerichtet (NEACON_MESH_URL/NEACON_MESH_PASSWORD).")
        from websockets.sync.client import connect
        s = get_settings()
        b = lambda v: base64.b64encode(v.encode()).decode()  # noqa: E731
        try:
            self.ws = connect(f"{s.mesh_url}/control.ashx{_key()}", additional_headers={"x-meshauth": f"{b(s.mesh_user)},{b(s.mesh_password)}"},
                              open_timeout=self.timeout, close_timeout=2, max_size=32 * 1024 * 1024)
        except Exception as exc:  # noqa: BLE001 – Netzwerk, Handshake, 401 …
            raise MeshError(f"MeshCentral nicht erreichbar: {exc}") from exc
        return self

    def __exit__(self, *exc) -> None:
        try:
            self.ws.close()
        except Exception:  # noqa: BLE001
            pass

    def call(self, cmd: dict, *, want: str | None = None, raw: bool = False) -> dict:
        rid = f"neacon{time.monotonic_ns()}"
        cmd = {**cmd, "responseid": rid}
        self.ws.send(json.dumps(cmd))
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            try:
                m = json.loads(self.ws.recv(timeout=max(0.1, deadline - time.monotonic())))
            except TimeoutError:
                break
            except Exception as exc:  # noqa: BLE001
                raise MeshError(f"Verbindung zu MeshCentral abgebrochen: {exc}") from exc
            if m.get("responseid") == rid or (want and m.get("action") == want and "responseid" not in m):
                res = m.get("result")
                if not raw and res not in (None, "ok", "OK"):
                    raise MeshError(f"MeshCentral: {res}")
                return m
        raise MeshError(f"MeshCentral antwortet nicht ({cmd.get('action')}).")


# --------------------------------------------------------------------------- Gerätegruppen

def group_name(org: dict) -> str:
    return f"Neacon · {org['name']}"[:64]


def ensure_group(org_id: int, c: Control | None = None) -> str:
    """MeshCentral-Gerätegruppe der Organisation (wird beim ersten Bedarf angelegt)."""
    org = db.one("SELECT id, name, mesh_group_id FROM organizations WHERE id = %s", (org_id,))
    if not org:
        raise MeshError("Organisation nicht gefunden.")
    if org["mesh_group_id"]:
        return org["mesh_group_id"]
    own = c is None
    c = c or Control().__enter__()
    try:
        r = c.call({"action": "createmesh", "meshname": group_name(org), "meshtype": 2,
                    "desc": f"Neacon Organisation {org['id']} – nicht von Hand ändern",
                    "consent": CONSENT_NOTIFY})
        mesh_id = r["meshid"]
    finally:
        if own:
            c.__exit__(None, None, None)
    with db.tx() as con:
        con.execute("UPDATE organizations SET mesh_group_id = %s WHERE id = %s AND mesh_group_id = ''", (mesh_id, org_id))
    return db.one("SELECT mesh_group_id FROM organizations WHERE id = %s", (org_id,))["mesh_group_id"]


def short_id(mesh_id: str) -> str:
    return mesh_id.split("/")[-1]


# --------------------------------------------------------------------------- Agent-Installer

def fetch_agent(org_id: int, os_name: str) -> tuple[bytes, str]:
    """MeshCentral-Agent für die Gruppe der Organisation (Windows: Programm mit eingebetteten Einstellungen)."""
    if os_name not in AGENT_IDS:
        raise MeshError("Nur Windows und Linux werden unterstützt.")
    mid = short_id(ensure_group(org_id))
    url = f"{_http_base()}/meshagents?id={AGENT_IDS[os_name]}&meshid={quote(mid)}&installflags=0{_key('&')}"
    data = _get(url)
    if len(data) < 100_000:
        raise MeshError("MeshCentral hat keinen Agenten geliefert.")
    return data, ("NeaconFernwartung.exe" if os_name == "windows" else "meshagent")


def fetch_settings(org_id: int) -> str:
    """Einstellungen (.msh) für den Linux-Agenten."""
    mid = short_id(ensure_group(org_id))
    text = _get(f"{_http_base()}/meshsettings?id={quote(mid)}{_key('&')}").decode("utf-8", "replace")
    if "MeshServer=" not in text:
        raise MeshError("MeshCentral hat keine Agent-Einstellungen geliefert.")
    return "\n".join(line for line in text.splitlines() if not line.startswith("translation=")) + "\n"


def _get(url: str) -> bytes:
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "Neacon"}), timeout=60) as r:
            data = r.read(MAX_AGENT_BYTES + 1)
    except Exception as exc:  # noqa: BLE001
        raise MeshError(f"Download von MeshCentral fehlgeschlagen: {exc}") from exc
    if len(data) > MAX_AGENT_BYTES:
        raise MeshError("Antwort von MeshCentral zu groß.")
    return data


# --------------------------------------------------------------------------- Abgleich (Worker)

def sync() -> dict:
    """Geräte aller Neacon-Gruppen abgleichen: online/offline, Name, IP; Zuordnung zum Neacon-Agent über den Hostnamen."""
    out = {"nodes": 0, "linked": 0}
    if not enabled():
        return out
    groups = {r["mesh_group_id"]: r["id"] for r in db.all_("SELECT id, mesh_group_id FROM organizations WHERE mesh_group_id <> ''")}
    if not groups:
        return out
    with Control() as c:
        existing = {m["_id"] for m in (c.call({"action": "meshes"}, want="meshes").get("meshes") or [])}
        nodes = c.call({"action": "nodes"}).get("nodes") or {}
    lost = [mid for mid in groups if mid not in existing]
    if lost:
        # Gruppe in MeshCentral verschwunden (z. B. Daten verloren) → beim nächsten Bedarf neu anlegen
        log.warning("MeshCentral-Gruppen fehlen, werden neu angelegt: %s", len(lost))
        with db.tx() as con:
            con.execute("UPDATE organizations SET mesh_group_id = '' WHERE mesh_group_id = ANY(%s)", (lost,))
        for mid in lost:
            groups.pop(mid, None)
        out["lost_groups"] = len(lost)
    now = datetime.now(timezone.utc)
    seen: set[str] = set()
    with db.tx() as con:
        for mesh_id, items in nodes.items():
            org_id = groups.get(mesh_id)
            if org_id is None:
                continue
            for n in items:
                online = bool((n.get("conn") or 0) & 1)
                seen.add(n["_id"])
                out["nodes"] += 1
                con.execute(
                    """INSERT INTO remote_nodes (node_id, organization_id, name, os, ip, online, last_seen_at)
                       VALUES (%s, %s, %s, %s, %s, %s, %s)
                       ON CONFLICT (node_id) DO UPDATE SET organization_id = EXCLUDED.organization_id, name = EXCLUDED.name,
                           os = EXCLUDED.os, ip = EXCLUDED.ip, online = EXCLUDED.online,
                           last_seen_at = COALESCE(EXCLUDED.last_seen_at, remote_nodes.last_seen_at), updated_at = now(),
                           agent_id = CASE WHEN remote_nodes.organization_id = EXCLUDED.organization_id THEN remote_nodes.agent_id END""",
                    (n["_id"], org_id, (n.get("name") or "")[:200], (n.get("osdesc") or "")[:200], (n.get("ip") or "")[:64],
                     online, now if online else None))
        if seen:
            con.execute("DELETE FROM remote_nodes WHERE NOT (node_id = ANY(%s))", (list(seen),))
        else:
            con.execute("DELETE FROM remote_nodes")
        # Zuordnung zum Neacon-Agent: gleicher Hostname in derselben Organisation, eindeutig
        out["linked"] = con.execute(
            """UPDATE remote_nodes rn SET agent_id = a.id FROM agents a
               WHERE rn.agent_id IS NULL AND a.organization_id = rn.organization_id
                 AND lower(split_part(a.hostname, '.', 1)) = lower(split_part(rn.name, '.', 1)) AND a.hostname <> ''
                 AND NOT EXISTS (SELECT 1 FROM remote_nodes x WHERE x.agent_id = a.id)
                 AND (SELECT count(*) FROM agents b WHERE b.organization_id = a.organization_id
                        AND lower(split_part(b.hostname, '.', 1)) = lower(split_part(a.hostname, '.', 1))) = 1
                 AND (SELECT count(*) FROM remote_nodes y WHERE y.organization_id = rn.organization_id
                        AND lower(split_part(y.name, '.', 1)) = lower(split_part(rn.name, '.', 1))) = 1""").rowcount
    return out


def nodes(org_id: int) -> list[dict]:
    return db.all_("""SELECT rn.*, a.name AS agent_name FROM remote_nodes rn LEFT JOIN agents a ON a.id = rn.agent_id
                      WHERE rn.organization_id = %s ORDER BY rn.online DESC, lower(rn.name)""", (org_id,))


def node(org_id: int, node_id: str) -> dict | None:
    return db.one("SELECT * FROM remote_nodes WHERE organization_id = %s AND node_id = %s", (org_id, node_id))


def node_for_agent(org_id: int, agent_id: int) -> dict | None:
    return db.one("SELECT * FROM remote_nodes WHERE organization_id = %s AND agent_id = %s", (org_id, agent_id))


def link(org_id: int, node_id: str, agent_id: int | None) -> None:
    with db.tx() as con:
        if agent_id is not None:
            if not con.execute("SELECT 1 FROM agents WHERE id = %s AND organization_id = %s", (agent_id, org_id)).fetchone():
                raise MeshError("Agent nicht gefunden.")
            con.execute("UPDATE remote_nodes SET agent_id = NULL WHERE agent_id = %s", (agent_id,))
        con.execute("UPDATE remote_nodes SET agent_id = %s WHERE node_id = %s AND organization_id = %s", (agent_id, node_id, org_id))


# --------------------------------------------------------------------------- Sitzungen

def start_session(org_id: int, node_id: str, user: dict, *, ticket_id: int | None = None, reason: str = "") -> tuple[dict, str]:
    """Freigabelink für ein Gerät erzeugen → (Sitzung, URL). Die URL enthält das Geheimnis und wird nicht gespeichert."""
    org = db.one("SELECT name, remote_enabled FROM organizations WHERE id = %s", (org_id,))
    if not org or not org["remote_enabled"]:
        raise MeshError("Fernwartung ist für diese Organisation ausgeschaltet.")
    n = node(org_id, node_id)
    if not n:
        raise MeshError("Gerät nicht gefunden.")
    s = get_settings()
    label = (user.get("display_name") or user["email"])[:80]
    # 0.9.4: eigene, noch offene Sitzungen auf demselben Gerät zuerst beenden (geschlossener Tab beendet nichts)
    for old_s in db.all_("""SELECT id FROM remote_sessions WHERE organization_id = %s AND node_id = %s AND user_id = %s
                            AND ended_at IS NULL""", (org_id, node_id, user["id"])):
        end_session(org_id, old_s["id"], "durch neue Sitzung ersetzt")
    guest = f"{label} · Nolden.Tech"[:120]
    with Control() as c:
        r = c.call({"action": "createDeviceShareLink", "nodeid": node_id, "guestname": guest, "p": PROTOCOLS,
                    "consent": CONSENT_NOTIFY, "expire": s.remote_minutes})
    cookie = (parse_qs(urlsplit(r.get("url") or "").query).get("c") or [""])[0]
    if not cookie:
        raise MeshError("MeshCentral hat keinen Sitzungslink geliefert.")
    url = f"{s.public_url}/mesh/sharing?c={quote(cookie, safe='')}"
    with db.tx() as con:
        sess = con.execute(
            """INSERT INTO remote_sessions (organization_id, node_id, node_name, agent_id, ticket_id, user_id, user_label,
                                            public_id, reason, expires_at)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING *""",
            (org_id, node_id, n["name"], n["agent_id"], ticket_id, user["id"], label, str(r.get("publicid") or "")[:64],
             reason[:300], datetime.now(timezone.utc) + timedelta(minutes=s.remote_minutes))).fetchone()
        if ticket_id:
            from . import tickets
            tickets.system_note(con, ticket_id, f"Fernwartung gestartet: {label} → {n['name']} (bis "
                                                f"{sess['expires_at'].astimezone().strftime('%H:%M')} Uhr)")
    return sess, url


def end_session(org_id: int, session_id: int, by: str) -> dict | None:
    sess = db.one("SELECT * FROM remote_sessions WHERE id = %s AND organization_id = %s AND ended_at IS NULL", (session_id, org_id))
    if not sess:
        return None
    if sess.get("method") == "rdp":
        from . import rdp
        return rdp.end(org_id, session_id, by)
    _remove_share(sess)
    with db.tx() as con:
        con.execute("UPDATE remote_sessions SET ended_at = now(), ended_by = %s WHERE id = %s", (by[:120], session_id))
        if sess["ticket_id"]:
            from . import tickets
            tickets.system_note(con, sess["ticket_id"], f"Fernwartung beendet: {sess['node_name']} – {by}")
    return sess


def _remove_share(sess: dict) -> None:
    if not sess["public_id"]:
        return
    try:
        with Control(timeout=8) as c:
            c.ws.send(json.dumps({"action": "removeDeviceShare", "nodeid": sess["node_id"], "publicid": sess["public_id"]}))
            time.sleep(0.3)
    except MeshError as exc:
        log.warning("Freigabe %s konnte nicht entfernt werden: %s", sess["public_id"], exc)


def expire_sessions() -> int:
    rows = db.all_("SELECT * FROM remote_sessions WHERE ended_at IS NULL AND expires_at <= now() LIMIT 100")
    for r in rows:
        _remove_share(r)
        with db.tx() as con:
            con.execute("UPDATE remote_sessions SET ended_at = expires_at, ended_by = 'abgelaufen' WHERE id = %s", (r["id"],))
        if r.get("method") == "rdp":
            from . import rdp
            rdp.release(r)
    return len(rows)


def sessions(org_id: int, limit: int = 30) -> list[dict]:
    return db.all_("""SELECT s.*, t.number AS ticket_number FROM remote_sessions s LEFT JOIN tickets t ON t.id = s.ticket_id
                      WHERE s.organization_id = %s ORDER BY s.started_at DESC LIMIT %s""", (org_id, limit))


def status() -> dict:
    """Für die Plattform-Einstellungen: erreichbar? Version? Geräte?"""
    if not enabled():
        return {"ok": False, "message": "nicht eingerichtet"}
    try:
        with Control(timeout=8) as c:
            n = c.call({"action": "nodes"}).get("nodes") or {}
        k = sum(len(v) for v in n.values())
        return {"ok": True, "message": f"verbunden · {k} {'Gerät' if k == 1 else 'Geräte'}"}
    except MeshError as exc:
        return {"ok": False, "message": str(exc)}
