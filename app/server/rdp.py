"""0.9.6: Bildschirm über RDP für Linux mit Wayland (GNOME Remote Desktop; ab 0.9.8 auch KDE Plasma mit KRdp) – ohne offenen
Port beim Kunden.

Ablauf einer Sitzung:

1. Der Techniker startet „Bildschirm (RDP)“. Neacon legt eine Fernwartungssitzung mit Methode ``rdp`` an, erzeugt ein
   Einmal-Passwort und einen Tunnel-Schlüssel.
2. **Vorbereiten:** Über den MeshCentral-Agenten (läuft als root) führt Neacon ein festes Skript aus: es schaltet die
   GNOME-Bildschirmfreigabe (RDP) für die angemeldete Sitzung ein – bzw. „Remote-Anmeldung“, wenn niemand angemeldet
   ist –, setzt Zertifikat und Zugangsdaten und sperrt den RDP-Port in der Firewall nach außen.
3. **Verbinden:** Der Browser spricht über einen WebSocket mit Neacon (Guacamole-Protokoll). Neacon reicht an ``guacd``
   weiter; guacd verbindet sich per RDP mit einer kurzlebigen Brücke im API-Container, die über den Relay von
   MeshCentral (``meshrelay.ashx``) zum Gerät auf ``127.0.0.1:<port>`` tunnelt.
4. **Beenden/Ablauf:** Tunnel schließt, das Skript schaltet die Freigabe wieder ab und entfernt die Firewall-Regel.

GNOME zeigt während der Sitzung das Symbol „Bildschirm wird geteilt“ in der oberen Leiste.
"""
from __future__ import annotations

import asyncio
import codecs
import hashlib
import json
import logging
import re
import secrets
import socket
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from . import db, mesh
from .config import get_settings
from .security import decrypt, encrypt

log = logging.getLogger("neacon.rdp")

RDP_USER = "neacon"
PREPARE_TIMEOUT = 75


class RdpError(Exception):
    pass


def enabled() -> bool:
    return mesh.enabled() and bool(get_settings().guacd)


def is_linux(node: dict | None) -> bool:
    os_name = ((node or {}).get("os") or "").lower()
    return bool(os_name) and "windows" not in os_name and "mac" not in os_name


# --------------------------------------------------------------------------- Skript auf dem Gerät

DEVICE_SCRIPT = r"""
ACTION='__ACTION__'; PW='__PW__'; RUSER='__USER__'
STATE="${NEACON_RDP_STATE:-/var/lib/neacon-rdp}"
out() { printf '\nNEACON_RDP %s\n' "$1"; exit 0; }
err() { out "{\"ok\":false,\"error\":\"$1\"}"; }
[ "$(id -u)" = 0 ] || err "Fernwartungs-Agent läuft nicht als root"
mkdir -p -m 700 "$STATE"
command -v loginctl >/dev/null 2>&1 || err "loginctl fehlt (kein systemd)"
asuser() { runuser -u "$U" -- env HOME="$H" XDG_RUNTIME_DIR="/run/user/$UIDN" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UIDN/bus" "$@"; }
setuser() { U="$1"; UIDN=$(id -u "$U"); H=$(getent passwd "$U" | cut -d: -f6); }
rdpport() { awk '/^RDP:/{r=1;next} /^[^ \t]/{r=0} r && /Port:/{print $2; exit}'; }
fw_close() {
  command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1 || return 0
  for z in $(firewall-cmd --get-active-zones 2>/dev/null | awk '!/^[ \t]/{print $1}'); do
    firewall-cmd -q --zone="$z" --add-rich-rule="rule port port=\"$1\" protocol=\"tcp\" reject" 2>/dev/null && echo "$z" >> "$STATE/fw-$1"
  done
}
fw_open() {
  for f in "$STATE"/fw-*; do
    [ -f "$f" ] || continue; p="${f##*/fw-}"
    while read -r z; do firewall-cmd -q --zone="$z" --remove-rich-rule="rule port port=\"$p\" protocol=\"tcp\" reject" 2>/dev/null; done < "$f"
    rm -f "$f"
  done
}
mkcert() {
  [ -s "$1/tls.crt" ] && [ -s "$1/tls.key" ] && return 0
  command -v openssl >/dev/null 2>&1 || err "openssl fehlt (sudo dnf install openssl)"
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=$(hostname)" -keyout "$1/tls.key" -out "$1/tls.crt" >/dev/null 2>&1 \
    || err "TLS-Zertifikat konnte nicht erzeugt werden"
  chmod 600 "$1/tls.key"
}

if [ "$ACTION" = disable ]; then
  for f in "$STATE"/kde-*; do
    [ -f "$f" ] || continue; setuser "${f##*/kde-}"
    asuser systemctl --user stop neacon-krdp.service >/dev/null 2>&1
    rm -f "$f"
  done
  for f in "$STATE"/user-*; do
    [ -f "$f" ] || continue; setuser "${f##*/user-}"
    asuser grdctl rdp disable >/dev/null 2>&1; asuser grdctl rdp clear-credentials >/dev/null 2>&1
    rm -f "$f"
  done
  if [ -f "$STATE/system" ]; then
    grdctl --system rdp disable >/dev/null 2>&1; grdctl --system rdp clear-credentials >/dev/null 2>&1
    systemctl disable --now gnome-remote-desktop.service >/dev/null 2>&1
    rm -f "$STATE/system"
  fi
  fw_open
  out '{"ok":true,"mode":"off"}'
fi

SID=""; TYPE=""
for s in $(loginctl list-sessions --no-legend 2>/dev/null | awk '{print $1}'); do
  [ "$(loginctl show-session "$s" -p Class --value)" = user ] || continue
  [ "$(loginctl show-session "$s" -p Remote --value)" = no ] || continue
  [ "$(loginctl show-session "$s" -p Active --value)" = yes ] || continue
  t=$(loginctl show-session "$s" -p Type --value)
  case "$t" in wayland|x11) SID="$s"; TYPE="$t"; break ;; esac
done

if [ -n "$SID" ]; then
  setuser "$(loginctl show-session "$SID" -p Name --value)"
  DESK=$(loginctl show-session "$SID" -p Desktop --value)
  case "$(printf '%s' "$DESK" | tr 'A-Z' 'a-z')" in *kde*|*plasma*) KDE=1 ;; *) KDE="" ;; esac
fi

if [ -n "$SID" ] && [ -n "$KDE" ]; then
  # 0.9.8: KDE Plasma – KRdp (krdpserver) nur für diese Sitzung, nur auf 127.0.0.1, ohne Rückfrage dank --plasma
  command -v krdpserver >/dev/null 2>&1 || err "KRdp ist nicht installiert (sudo dnf install krdp)"
  command -v systemd-run >/dev/null 2>&1 || err "systemd-run fehlt"
  HELP=$(krdpserver --help 2>&1)
  D="$H/.local/share/neacon-rdp"
  install -d -m 700 -o "$U" -g "$(id -g "$U")" "$D"
  mkcert "$D"; chown "$U:$(id -g "$U")" "$D/tls.crt" "$D/tls.key"
  asuser systemctl --user stop neacon-krdp.service >/dev/null 2>&1
  asuser systemctl --user reset-failed neacon-krdp.service >/dev/null 2>&1
  P=""
  for c in 3390 3391 3392 3393 3394 3395 3396 3397 3398 3399; do
    ss -ltn 2>/dev/null | grep -q ":$c " || { P=$c; break; }
  done
  [ -n "$P" ] || err "Kein freier Port für KRdp (3390-3399 belegt)"
  set -- --port "$P" -u "$RUSER" -p "$PW" --certificate "$D/tls.crt" --certificate-key "$D/tls.key"
  LOOP=""; PROMPT=false
  printf '%s' "$HELP" | grep -q -- '--address' && { set -- "$@" --address 127.0.0.1; LOOP=1; }
  if printf '%s' "$HELP" | grep -q -- '--plasma'; then set -- "$@" --plasma; else PROMPT=true; fi
  WD=$(asuser systemctl --user show-environment 2>/dev/null | sed -n 's/^WAYLAND_DISPLAY=//p')
  asuser systemd-run --user --quiet --collect --unit=neacon-krdp --property=Restart=no \
    --setenv=XDG_SESSION_TYPE=wayland --setenv=WAYLAND_DISPLAY="${WD:-wayland-0}" "$(command -v krdpserver)" "$@" >/dev/null 2>&1 \
    || err "KRdp konnte in der Sitzung nicht gestartet werden"
  echo "$P" > "$STATE/kde-$U"
  for i in $(seq 1 20); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 1; done
  ss -ltn 2>/dev/null | grep -q ":$P " || { asuser systemctl --user stop neacon-krdp.service >/dev/null 2>&1; rm -f "$STATE/kde-$U"
    err "KRdp lauscht nicht auf Port $P (journalctl --user -u neacon-krdp im Benutzerkonto ansehen)"; }
  [ -n "$LOOP" ] || fw_close "$P"
  out "{\"ok\":true,\"mode\":\"desktop\",\"port\":$P,\"user\":\"$RUSER\",\"session_user\":\"$U\",\"desktop\":\"$DESK\",\"type\":\"$TYPE\",\"server\":\"krdp\",\"prompt\":$PROMPT}"
fi

if ! command -v grdctl >/dev/null 2>&1; then
  [ -n "$SID" ] && err "gnome-remote-desktop ist nicht installiert (sudo dnf install gnome-remote-desktop)"
  err "Niemand ist am Gerät angemeldet. Unter KDE Plasma geht der Bildschirm nur mit angemeldetem Benutzer; die Anmeldung aus der Ferne bietet nur GNOME."
fi
if [ -n "$SID" ]; then
  BEFORE=$(asuser grdctl status 2>/dev/null)
  if printf '%s\n' "$BEFORE" | awk '/^RDP:/{r=1;next} /^[^ \t]/{r=0} r' | grep -qi 'Status:[[:space:]]*enabled' && [ ! -f "$STATE/user-$U" ]; then
    err "Der Benutzer hat die Bildschirmfreigabe selbst eingerichtet (Einstellungen > System > Remote Desktop). Neacon ändert sie nicht - dort ausschalten und erneut versuchen."
  fi
  D="$H/.local/share/neacon-rdp"
  install -d -m 700 -o "$U" -g "$(id -g "$U")" "$D"
  mkcert "$D"; chown "$U:$(id -g "$U")" "$D/tls.crt" "$D/tls.key"
  asuser grdctl rdp set-tls-cert "$D/tls.crt" >/dev/null 2>&1 && asuser grdctl rdp set-tls-key "$D/tls.key" >/dev/null 2>&1 \
    || err "TLS-Zertifikat konnte nicht gesetzt werden"
  asuser grdctl rdp set-credentials "$RUSER" "$PW" >/dev/null 2>&1 || err "Zugangsdaten konnten nicht gesetzt werden (Schlüsselbund des Benutzers gesperrt?)"
  asuser grdctl rdp disable-view-only >/dev/null 2>&1
  asuser grdctl rdp enable >/dev/null 2>&1 || err "Bildschirmfreigabe konnte nicht eingeschaltet werden"
  touch "$STATE/user-$U"
  asuser systemctl --user enable gnome-remote-desktop.service >/dev/null 2>&1
  asuser systemctl --user restart gnome-remote-desktop.service >/dev/null 2>&1
  MODE=desktop; STATUS='asuser grdctl status'
else
  id gnome-remote-desktop >/dev/null 2>&1 || err "Niemand ist angemeldet und die Remote-Anmeldung von GNOME ist nicht verfügbar"
  D=/etc/neacon-rdp
  install -d -m 750 -o root -g gnome-remote-desktop "$D"
  mkcert "$D"; chgrp gnome-remote-desktop "$D/tls.key" "$D/tls.crt"; chmod 640 "$D/tls.key"
  grdctl --system rdp set-tls-cert "$D/tls.crt" >/dev/null 2>&1 && grdctl --system rdp set-tls-key "$D/tls.key" >/dev/null 2>&1 \
    || err "TLS-Zertifikat konnte nicht gesetzt werden"
  grdctl --system rdp set-credentials "$RUSER" "$PW" >/dev/null 2>&1 || err "Zugangsdaten konnten nicht gesetzt werden"
  grdctl --system rdp enable >/dev/null 2>&1 || err "Remote-Anmeldung konnte nicht eingeschaltet werden"
  touch "$STATE/system"
  systemctl enable gnome-remote-desktop.service >/dev/null 2>&1
  systemctl restart gnome-remote-desktop.service >/dev/null 2>&1
  MODE=login; U=""; DESK="Anmeldebildschirm"; TYPE=""; STATUS='grdctl --system status'
fi

P=""
for i in $(seq 1 20); do
  P=$($STATUS 2>/dev/null | rdpport)
  [ -n "$P" ] && ss -ltn 2>/dev/null | grep -q ":$P " && break
  sleep 1
done
[ -n "$P" ] || P=3389
ss -ltn 2>/dev/null | grep -q ":$P " || err "GNOME Remote Desktop lauscht nicht auf Port $P"
fw_close "$P"
out "{\"ok\":true,\"mode\":\"$MODE\",\"port\":$P,\"user\":\"$RUSER\",\"session_user\":\"$U\",\"desktop\":\"$DESK\",\"type\":\"$TYPE\"}"
"""


def device_script(action: str, password: str = "") -> str:
    if action not in ("enable", "disable"):
        raise ValueError(action)
    if not re.fullmatch(r"[A-Za-z0-9]{0,64}", password):
        raise ValueError("Passwort darf nur Buchstaben und Ziffern enthalten.")
    body = DEVICE_SCRIPT.replace("__ACTION__", action).replace("__PW__", password).replace("__USER__", RDP_USER)
    # über bash ausführen, unabhängig davon, welche Shell der Agent für „runcommands“ nimmt
    return "bash <<'NEACON_RDP_EOF'\n" + body.strip() + "\nNEACON_RDP_EOF\n"


def parse_result(output: str) -> dict:
    for line in reversed((output or "").splitlines()):
        if line.startswith("NEACON_RDP "):
            try:
                data = json.loads(line[len("NEACON_RDP "):])
            except ValueError:
                break
            if isinstance(data, dict):
                return data
    tail = " ".join((output or "").strip().split())[-200:]
    return {"ok": False, "error": f"Unerwartete Antwort vom Gerät{': ' + tail if tail else ''}"}


def run_on_device(node_id: str, action: str, password: str = "", timeout: float = PREPARE_TIMEOUT) -> dict:
    with mesh.Control(timeout=timeout) as c:
        r = c.call({"action": "runcommands", "nodeids": [node_id], "type": 3, "runAsUser": 0, "reply": True,
                    "cmds": device_script(action, password)}, raw=True)
    res = r.get("result")
    if res in ("Agent not connected", "Access denied", "Invalid nodeid", "Invalid command type"):
        raise RdpError({"Agent not connected": "Das Gerät ist bei der Fernwartung gerade nicht verbunden.",
                        "Access denied": "MeshCentral verweigert den Zugriff.",
                        "Invalid command type": "Das Gerät ist kein Linux-Gerät."}.get(res, f"MeshCentral: {res}"))
    return parse_result(str(res or ""))


# --------------------------------------------------------------------------- Sitzungen

def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def start(org_id: int, node_id: str, user: dict, *, ticket_id: int | None = None) -> tuple[dict, str]:
    """Sitzung anlegen (noch nicht vorbereitet). → (Sitzung, Tunnel-Schlüssel)"""
    if not enabled():
        raise RdpError("Bildschirm über RDP ist auf diesem Server nicht eingerichtet (guacd fehlt – neacon update).")
    org = db.one("SELECT remote_enabled FROM organizations WHERE id = %s", (org_id,))
    if not org or not org["remote_enabled"]:
        raise RdpError("Fernwartung ist für diese Organisation ausgeschaltet.")
    n = mesh.node(org_id, node_id)
    if not n:
        raise RdpError("Gerät nicht gefunden.")
    if not is_linux(n):
        raise RdpError("Bildschirm über RDP gibt es nur für Linux-Geräte – Windows-Geräte nutzen die normale Fernwartung.")
    if not n["online"]:
        raise RdpError("Das Gerät ist bei der Fernwartung gerade nicht verbunden.")
    label = (user.get("display_name") or user["email"])[:80]
    for old in db.all_("""SELECT id FROM remote_sessions WHERE organization_id = %s AND node_id = %s AND ended_at IS NULL
                          AND method = 'rdp'""", (org_id, node_id)):
        end(org_id, old["id"], "durch neue Sitzung ersetzt")
    password = secrets.token_hex(16)
    token = secrets.token_urlsafe(32)
    minutes = get_settings().remote_minutes
    with db.tx() as con:
        sess = con.execute(
            """INSERT INTO remote_sessions (organization_id, node_id, node_name, agent_id, ticket_id, user_id, user_label,
                                            reason, expires_at, method, rdp_state, rdp_secret, tunnel_hash)
               VALUES (%s, %s, %s, %s, %s, %s, %s, 'Bildschirm (RDP)', %s, 'rdp', 'neu', %s, %s) RETURNING *""",
            (org_id, node_id, n["name"], n["agent_id"], ticket_id, user["id"], label,
             datetime.now(timezone.utc) + timedelta(minutes=minutes), encrypt(password), _hash(token))).fetchone()
        if ticket_id:
            from . import tickets
            tickets.system_note(con, ticket_id, f"Fernwartung (Bildschirm über RDP) gestartet: {label} → {n['name']}")
    return sess, token


def get(org_id: int, session_id: int) -> dict | None:
    return db.one("SELECT * FROM remote_sessions WHERE id = %s AND organization_id = %s AND method = 'rdp'", (session_id, org_id))


def active(sess: dict | None) -> bool:
    return bool(sess) and sess["ended_at"] is None and sess["expires_at"] > datetime.now(timezone.utc)


def prepare(org_id: int, session_id: int) -> dict:
    """Bildschirmfreigabe auf dem Gerät einschalten (GNOME Remote Desktop bzw. ab 0.9.8 KRdp unter KDE). Blockiert bis zu ~75 s."""
    sess = get(org_id, session_id)
    if not active(sess):
        raise RdpError("Die Sitzung ist beendet oder abgelaufen.")
    if sess["rdp_state"] == "bereit":
        return {"ok": True, "mode": sess["rdp_mode"], "port": sess["rdp_port"]}
    with db.tx() as con:
        con.execute("UPDATE remote_sessions SET rdp_state = 'vorbereiten' WHERE id = %s", (session_id,))
    try:
        res = run_on_device(sess["node_id"], "enable", decrypt(sess["rdp_secret"]))
    except (mesh.MeshError, RdpError) as exc:
        res = {"ok": False, "error": str(exc)}
    port = res.get("port")
    if res.get("ok") and isinstance(port, int) and 0 < port < 65536:
        mode = "login" if res.get("mode") == "login" else "desktop"
        with db.tx() as con:
            con.execute("""UPDATE remote_sessions SET rdp_state = 'bereit', rdp_port = %s, rdp_mode = %s, rdp_message = %s
                           WHERE id = %s""",
                        (port, mode, (f"{res.get('desktop') or ''} · {res.get('session_user') or ''}".strip(" ·")
                         + (" · Benutzer muss die Freigabe am Gerät bestätigen" if res.get("prompt") else ""))[:200], session_id))
        return {"ok": True, "mode": mode, "port": port, "desktop": res.get("desktop"), "session_user": res.get("session_user"),
                "prompt": bool(res.get("prompt"))}
    msg = str(res.get("error") or "Unbekannter Fehler")[:300]
    with db.tx() as con:
        con.execute("UPDATE remote_sessions SET rdp_state = 'fehler', rdp_message = %s WHERE id = %s", (msg, session_id))
    return {"ok": False, "error": msg}


def release(sess: dict) -> None:
    """Freigabe auf dem Gerät wieder abschalten (best effort)."""
    if sess.get("method") != "rdp" or sess.get("rdp_state") in (None, "neu"):
        return
    try:
        res = run_on_device(sess["node_id"], "disable", timeout=45)
        if not res.get("ok"):
            log.warning("RDP-Freigabe auf %s nicht abgeschaltet: %s", sess["node_name"], res.get("error"))
    except (mesh.MeshError, RdpError) as exc:
        log.warning("RDP-Freigabe auf %s nicht abgeschaltet: %s", sess["node_name"], exc)
    with db.tx() as con:
        con.execute("UPDATE remote_sessions SET rdp_state = 'abgeschaltet', rdp_secret = '' WHERE id = %s", (sess["id"],))


def end(org_id: int, session_id: int, by: str) -> dict | None:
    sess = db.one("SELECT * FROM remote_sessions WHERE id = %s AND organization_id = %s AND ended_at IS NULL", (session_id, org_id))
    if not sess:
        return None
    with db.tx() as con:
        con.execute("UPDATE remote_sessions SET ended_at = now(), ended_by = %s WHERE id = %s", (by[:120], session_id))
        if sess["ticket_id"]:
            from . import tickets
            tickets.system_note(con, sess["ticket_id"], f"Fernwartung beendet: {sess['node_name']} – {by}")
    release(sess)
    return sess


def check_token(sess: dict, token: str) -> bool:
    return bool(sess.get("tunnel_hash")) and secrets.compare_digest(sess["tunnel_hash"], _hash(token or ""))


def connection_params(sess: dict, bridge_port: int) -> dict:
    s = get_settings()
    return {"hostname": s.rdp_bridge_host, "port": str(bridge_port), "username": RDP_USER,
            "password": decrypt(sess["rdp_secret"]), "security": "any", "ignore-cert": "true",
            "resize-method": "display-update", "server-layout": s.rdp_keyboard, "disable-audio": "true",
            "enable-wallpaper": "true", "enable-font-smoothing": "true", "enable-desktop-composition": "true",
            "client-name": "Neacon", "timezone": "Europe/Berlin"}


# --------------------------------------------------------------------------- Guacamole-Protokoll

def encode(*elements) -> str:
    return ",".join(f"{len(str(e))}.{e}" for e in elements) + ";"


class InstructionParser:
    """Zerlegt einen Guacamole-Datenstrom in vollständige Anweisungen (Längen in Zeichen, nicht Bytes)."""

    def __init__(self):
        self.buf = ""
        self._dec = codecs.getincrementaldecoder("utf-8")("replace")

    def feed_bytes(self, data: bytes) -> list[str]:
        return self.feed(self._dec.decode(data))

    def feed(self, text: str) -> list[str]:
        self.buf += text
        out, pos, start = [], 0, 0
        buf = self.buf
        while True:
            dot = buf.find(".", pos)
            if dot == -1:
                break
            length_txt = buf[pos:dot]
            if not length_txt.isdigit() or len(length_txt) > 9:
                raise ValueError("Ungültige Guacamole-Anweisung")
            end = dot + 1 + int(length_txt)
            if end >= len(buf):
                break
            term = buf[end]
            if term == ";":
                out.append(buf[start:end + 1])
                start = pos = end + 1
            elif term == ",":
                pos = end + 1
            else:
                raise ValueError("Ungültige Guacamole-Anweisung")
        self.buf = buf[start:]
        if len(self.buf) > 8 * 1024 * 1024:
            raise ValueError("Anweisung zu groß")
        return out


def split_elements(instr: str) -> list[str]:
    out, pos = [], 0
    while pos < len(instr):
        dot = instr.index(".", pos)
        n = int(instr[pos:dot])
        out.append(instr[dot + 1:dot + 1 + n])
        pos = dot + 1 + n + 1
    return out


async def _read_instruction(reader: asyncio.StreamReader, parser: InstructionParser, pending: list[str], timeout: float) -> str:
    while not pending:
        data = await asyncio.wait_for(reader.read(65536), timeout)
        if not data:
            raise RdpError("guacd hat die Verbindung geschlossen.")
        pending.extend(parser.feed_bytes(data))
    return pending.pop(0)


async def guacd_handshake(reader, writer, params: dict, width: int, height: int, dpi: int) -> tuple[InstructionParser, list[str]]:
    """select → args → size/audio/video/image/timezone → connect → ready."""
    parser, pending = InstructionParser(), []
    writer.write(encode("select", params.get("_protocol", "rdp")).encode())
    await writer.drain()
    args = split_elements(await _read_instruction(reader, parser, pending, 10))
    if not args or args[0] != "args":
        raise RdpError("guacd antwortet nicht wie erwartet.")
    values = []
    for name in args[1:]:
        values.append(name if name.startswith("VERSION_") else params.get(name, ""))
    writer.write((encode("size", width, height, dpi) + encode("audio") + encode("video")
                  + encode("image", "image/png", "image/jpeg", "image/webp")
                  + encode("timezone", params.get("timezone", "Europe/Berlin")) + encode("connect", *values)).encode())
    await writer.drain()
    while True:
        instr = split_elements(await _read_instruction(reader, parser, pending, 30))
        if instr[0] == "ready":
            return parser, pending
        if instr[0] == "error":
            raise RdpError(f"guacd: {instr[1] if len(instr) > 1 else 'Fehler'}")


# --------------------------------------------------------------------------- Brücke guacd → MeshCentral-Relay → Gerät

def relay_cookie(node_id: str, port: int) -> str:
    with mesh.Control(timeout=15) as c:
        r = c.call({"action": "getcookie", "nodeid": node_id, "tcpport": port}, raw=True)
    cookie = r.get("cookie")
    if not cookie:
        raise RdpError("MeshCentral hat keinen Tunnel freigegeben.")
    return cookie


class Bridge:
    """Lauscht kurzzeitig im API-Container; jede Verbindung von guacd wird über den MeshCentral-Relay zum Gerät getunnelt."""

    def __init__(self, sess: dict):
        self.sess = sess
        self.server: asyncio.base_events.Server | None = None
        self.port = 0
        self.tasks: set[asyncio.Task] = set()
        self.allowed: set[str] = set()

    async def start(self) -> int:
        host = get_settings().guacd.rsplit(":", 1)[0]
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(host, None)
            self.allowed = {i[4][0] for i in infos}
        except OSError:
            self.allowed = set()
        self.server = await asyncio.start_server(self._client, host="0.0.0.0", port=0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self.port

    async def _client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = (writer.get_extra_info("peername") or ("", 0))[0]
        if self.allowed and peer not in self.allowed and peer.removeprefix("::ffff:") not in self.allowed:
            log.warning("RDP-Brücke: Verbindung von %s abgelehnt (nicht guacd)", peer)
            writer.close()
            return
        task = asyncio.current_task()
        self.tasks.add(task)
        try:
            await self._relay(reader, writer)
        except Exception as exc:  # noqa: BLE001
            log.info("RDP-Brücke beendet: %s", exc)
        finally:
            self.tasks.discard(task)
            writer.close()

    async def _relay(self, reader, writer) -> None:
        from websockets.asyncio.client import connect
        cookie = await asyncio.to_thread(relay_cookie, self.sess["node_id"], int(self.sess["rdp_port"]))
        url = f"{get_settings().mesh_url}/meshrelay.ashx?auth={quote(cookie, safe='')}"
        async with connect(url, open_timeout=15, close_timeout=2, max_size=None, ping_interval=20) as ws:
            first = await asyncio.wait_for(ws.recv(), 30)
            while not (isinstance(first, str) and first in ("c", "cr")):
                first = await asyncio.wait_for(ws.recv(), 30)

            async def up():
                while data := await reader.read(65536):
                    await ws.send(data)
                await ws.close()

            async def down():
                async for msg in ws:
                    if isinstance(msg, bytes):
                        writer.write(msg)
                        await writer.drain()

            done, pending = await asyncio.wait({asyncio.create_task(up()), asyncio.create_task(down())},
                                               return_when=asyncio.FIRST_COMPLETED)
            for t in pending:
                t.cancel()

    async def close(self) -> None:
        if self.server:
            self.server.close()
        for t in list(self.tasks):
            t.cancel()


# --------------------------------------------------------------------------- Browser-Tunnel

async def serve_tunnel(ws, sess: dict, width: int, height: int, dpi: int) -> None:
    """WebSocket (Guacamole-Tunnel) ↔ guacd. ``ws`` ist ein Starlette-WebSocket, bereits akzeptiert."""
    s = get_settings()
    bridge = Bridge(sess)
    port = await bridge.start()
    host, _, gport = s.guacd.rpartition(":")
    reader = writer = None
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host or s.guacd, int(gport or 4822)), 10)
        parser, pending = await guacd_handshake(reader, writer, connection_params(sess, port), width, height, dpi)
        await ws.send_text(encode("", str(uuid.uuid4())))
        if pending:
            await ws.send_text("".join(pending))
        client_parser = InstructionParser()

        async def from_guacd():
            while data := await reader.read(65536):
                items = parser.feed_bytes(data)
                if items:
                    await ws.send_text("".join(items))

        async def from_browser():
            while True:
                text = await ws.receive_text()
                fwd = []
                for instr in client_parser.feed(text):
                    if instr.startswith("0.,"):                      # interne Anweisung (ping) → zurückspiegeln
                        await ws.send_text(instr)
                        continue
                    fwd.append(instr)
                if fwd:
                    writer.write("".join(fwd).encode())
                    await writer.drain()

        async def watch():
            while True:
                await asyncio.sleep(5)
                cur = await asyncio.to_thread(get, sess["organization_id"], sess["id"])
                if not active(cur):
                    try:
                        await ws.send_text(encode("error", "Die Sitzung wurde beendet.", "521"))
                    except Exception:  # noqa: BLE001
                        pass
                    return

        tasks = {asyncio.create_task(from_guacd()), asyncio.create_task(from_browser()), asyncio.create_task(watch())}
        done, pend = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for t in pend:
            t.cancel()
        for t in done:
            if t.exception() and not isinstance(t.exception(), (asyncio.CancelledError,)):
                log.info("RDP-Tunnel beendet: %s", t.exception())
    except (OSError, asyncio.TimeoutError, RdpError, ValueError) as exc:
        msg = str(exc) if isinstance(exc, RdpError) else "Bildschirmdienst (guacd) nicht erreichbar."
        log.warning("RDP-Tunnel: %s", exc)
        try:
            await ws.send_text(encode("", str(uuid.uuid4())) + encode("error", msg, "512"))
        except Exception:  # noqa: BLE001
            pass
    finally:
        if writer:
            writer.close()
        await bridge.close()
        try:
            await ws.close()
        except Exception:  # noqa: BLE001
            pass


def guacd_reachable() -> bool:
    s = get_settings()
    if not s.guacd:
        return False
    host, _, port = s.guacd.rpartition(":")
    try:
        with socket.create_connection((host or s.guacd, int(port or 4822)), timeout=3):
            return True
    except OSError:
        return False
