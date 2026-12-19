"""Benachrichtigungskanäle: Webhook (JSON, HMAC-signiert; Slack/Discord-kompatibel), Microsoft Teams
(Workflows/Adaptive Card) und ntfy (Push aufs Handy).

Sicherheit
- Ziel-URLs stammen von Org-Admins, der Worker steht aber im Monitoring-Netz. Deshalb wird jede
  Adresse vor dem Senden aufgelöst und geprüft (kein Loopback, kein Link-Local/Cloud-Metadaten,
  private Netze nur nach Freigabe durch den Plattform-Admin). Verbunden wird genau mit der geprüften
  IP (kein DNS-Rebinding), Weiterleitungen werden nicht verfolgt.
- URLs, Geheimnisse, ntfy-Themen und -Tokens liegen verschlüsselt in der Datenbank.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import socket
import ssl
import time
from urllib.parse import urlsplit

from ..config import APP_VERSION, BRAND
from . import db, repo
from .config import get_settings as server_settings
from .security import decrypt, encrypt

log = logging.getLogger(__name__)
KINDS = {"webhook": "Webhook", "teams": "Microsoft Teams", "ntfy": "ntfy (Push)"}
WEBHOOK_FORMATS = {"neacon": "Neacon-JSON (signiert)", "slack": "Slack-kompatibel", "discord": "Discord"}
TYPE_DE = {"outage": "Ausfall", "recovered": "Wieder in Ordnung", "warning": "Warnung",
           "agent_offline": "Agent offline", "agent_online": "Agent wieder verbunden",
           "metric_critical": "Kritisch", "metric_warning": "Warnung", "metric_ok": "Wieder normal",
           "problem_critical": "Kritisch", "problem_warning": "Warnung", "problem_info": "Info", "problem_ok": "Behoben",
           "problem_info_ok": "Info erledigt", "updates_warning": "Updates", "updates_ok": "Updates erledigt",
           "escalated": "Eskalation – unbestätigt", "updates_warning": "Updates", "updates_ok": "Updates erledigt",
           "snmp_trap": "SNMP-Trap",
           "ticket_new": "Neues Ticket", "ticket_reply": "Antwort auf Ticket", "ticket_sla": "Ticket überfällig", "test": "Test"}
BACKOFF = (60, 300, 900, 3600)
MAX_ATTEMPTS = 5
TIMEOUT = 10
MAX_BODY = 64 * 1024


class NotifyError(Exception):
    pass


class ChannelConfigError(ValueError):
    pass


# --------------------------------------------------------------------------- sichere HTTP-Zustellung

def allow_private() -> bool:
    return repo.get_settings().get("allow_private_targets") == "1"


def _check_ip(ip: ipaddress._BaseAddress, private_ok: bool) -> None:
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        raise NotifyError(f"Ziel-Adresse {ip} ist nicht erlaubt.")
    if not ip.is_global and not private_ok:
        raise NotifyError(f"Ziel {ip} liegt in einem privaten Netz. Erlauben unter Verwaltung → Einstellungen.")


def validate_url(url: str, private_ok: bool | None = None) -> str:
    url = (url or "").strip()
    parts = urlsplit(url)
    private_ok = allow_private() if private_ok is None else private_ok
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise ChannelConfigError("Bitte eine vollständige Adresse mit https:// angeben.")
    if parts.scheme == "http" and not private_ok:
        raise ChannelConfigError("Unverschlüsseltes http:// ist nur erlaubt, wenn interne Ziele freigegeben sind.")
    if parts.username or parts.password:
        raise ChannelConfigError("Zugangsdaten in der URL werden nicht unterstützt.")
    if len(url) > 2000:
        raise ChannelConfigError("Die Adresse ist zu lang.")
    return url


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, ip, port, **kw):
        super().__init__(host, port, **kw)
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, ip, port, **kw):
        super().__init__(host, port, **kw)
        self._ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


def post_json(url: str, payload: dict, headers: dict | None = None, private_ok: bool | None = None) -> int:
    private_ok = allow_private() if private_ok is None else private_ok
    url = validate_url(url, private_ok)
    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(parts.hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise NotifyError(f"Name {parts.hostname} konnte nicht aufgelöst werden.") from exc
    ips = []
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        _check_ip(ip, private_ok)
        ips.append(str(ip))
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    hdrs = {"Content-Type": "application/json; charset=utf-8", "User-Agent": f"Neacon-Server/{APP_VERSION}",
            "Accept": "*/*", **(headers or {})}
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    last_exc: Exception | None = None
    for ip in ips[:3]:
        try:
            if parts.scheme == "https":
                conn = _PinnedHTTPSConnection(parts.hostname, ip, port, timeout=TIMEOUT, context=ssl.create_default_context())
            else:
                conn = _PinnedHTTPConnection(parts.hostname, ip, port, timeout=TIMEOUT)
            try:
                conn.request("POST", path, body=body, headers=hdrs)
                resp = conn.getresponse()
                text = resp.read(MAX_BODY)
            finally:
                conn.close()
        except ssl.SSLError as exc:
            raise NotifyError("TLS-Fehler – Zertifikat des Ziels ist nicht vertrauenswürdig.") from exc
        except (socket.timeout, TimeoutError) as exc:
            last_exc = NotifyError("Zeitüberschreitung beim Ziel.")
            continue
        except OSError as exc:
            last_exc = NotifyError("Ziel nicht erreichbar.")
            continue
        if 200 <= resp.status < 300:
            return resp.status
        hint = text[:120].decode("utf-8", "replace").strip()
        raise NotifyError(f"Ziel antwortet mit HTTP {resp.status}" + (f": {hint}" if hint else ""))
    raise last_exc or NotifyError("Ziel nicht erreichbar.")


# --------------------------------------------------------------------------- Kanal-Konfiguration

def channel_secret(ch: dict) -> dict:
    if not ch.get("secret_enc"):
        return {}
    try:
        return json.loads(decrypt(ch["secret_enc"]))
    except ValueError as exc:
        raise NotifyError(str(exc)) from exc


def normalize(kind: str, form: dict, existing: dict | None = None) -> tuple[str, dict, dict]:
    """Formularwerte → (Name, config, secret). Leere Geheimnis-Felder behalten beim Bearbeiten den alten Wert."""
    if kind not in KINDS:
        raise ChannelConfigError("Unbekannte Kanalart.")
    old = channel_secret(existing) if existing else {}
    name = str(form.get("name", "")).strip()[:80] or KINDS[kind]
    if kind == "webhook":
        fmt = str(form.get("format", "neacon"))
        if fmt not in WEBHOOK_FORMATS:
            raise ChannelConfigError("Unbekanntes Webhook-Format.")
        url = str(form.get("url", "")).strip() or old.get("url", "")
        secret = str(form.get("secret", "")).strip() or old.get("secret", "")
        if not url:
            raise ChannelConfigError("Bitte die Webhook-Adresse angeben.")
        validate_url(url)
        if len(secret) > 200:
            raise ChannelConfigError("Das Geheimnis ist zu lang (max. 200 Zeichen).")
        return name, {"format": fmt, "host": urlsplit(url).hostname}, {"url": url, "secret": secret}
    if kind == "teams":
        url = str(form.get("url", "")).strip() or old.get("url", "")
        if not url:
            raise ChannelConfigError("Bitte die Workflow-Adresse aus Teams angeben.")
        validate_url(url)
        return name, {"host": urlsplit(url).hostname}, {"url": url}
    server = (str(form.get("server", "")).strip() or "https://ntfy.sh").rstrip("/")
    validate_url(server)
    topic = str(form.get("topic", "")).strip() or old.get("topic", "")
    token = str(form.get("token", "")).strip() or old.get("token", "")
    if not topic or len(topic) > 64 or not all(c.isalnum() or c in "-_" for c in topic):
        raise ChannelConfigError("Thema: 1–64 Zeichen, nur Buchstaben, Ziffern, - und _. Auf ntfy.sh möglichst schwer erratbar wählen.")
    return name, {"server": server}, {"topic": topic, "token": token}


def describe(ch: dict) -> str:
    cfg = ch["config"] or {}
    if ch["kind"] == "webhook":
        return f"{WEBHOOK_FORMATS.get(cfg.get('format'), '')} → {cfg.get('host', '')}"
    if ch["kind"] == "teams":
        return f"Workflow → {cfg.get('host', '')}"
    return f"{cfg.get('server', '')} · Thema ••••"


# --------------------------------------------------------------------------- Nachrichten

def _name(e: dict) -> str:
    if e.get("ticket_number"):
        return f"{e['ticket_number']} {e.get('ticket_title') or ''}".strip()
    return e.get("monitor_name") or e.get("asset_label") or e.get("asset_ip") or (f"Agent {e['agent_name']}" if e.get("agent_name") else "Unbekannt")


def _title(org: dict, events: list[dict]) -> str:
    if len(events) == 1:
        e = events[0]
        return f"{TYPE_DE.get(e['event_type'], e['event_type'])}: {_name(e)}"
    outages = sum(1 for e in events if e["event_type"] in ("outage", "metric_critical", "agent_offline", "problem_critical"))
    return f"{len(events)} Statuswechsel" + (f", davon {outages} Ausfälle" if outages else "") + f" · {org['name']}"


def _when(e: dict) -> str:
    return e["created_at"].astimezone().strftime("%d.%m.%Y %H:%M:%S")


def _line(e: dict) -> str:
    where = f" ({e['asset_ip']})" if e.get("asset_ip") else ""
    return f"{_when(e)} · {TYPE_DE.get(e['event_type'], e['event_type'])} · {_name(e)}{where} – {e['message']}"


def _link(org: dict) -> str:
    return f"{server_settings().public_url}/o/{org['id']}/"


def _event_json(e: dict) -> dict:
    return {"id": e["id"], "type": e["event_type"], "severity": e.get("severity", "info"),
            "message": e["message"], "old_status": e.get("old_status"), "new_status": e.get("new_status"),
            "created_at": e["created_at"].isoformat(),
            "target": {"type": "monitor" if e.get("monitor_id") else "asset" if e.get("asset_id") else "agent",
                       "id": e.get("monitor_id") or e.get("asset_id") or e.get("agent_id"),
                       "name": _name(e), "ip": e.get("asset_ip")}}


def build_request(ch: dict, org: dict, events: list[dict]) -> tuple[str, dict, dict]:
    """→ (URL, JSON-Payload, Header) für den Kanal."""
    secret = channel_secret(ch)
    cfg = ch["config"] or {}
    title = _title(org, events)
    link = (f"{server_settings().public_url}/o/{org['id']}/tickets/{events[0]['ticket_id']}"
            if len(events) == 1 and events[0].get("ticket_id") else _link(org))
    text = "\n".join(_line(e) for e in events)
    worst = "outage" if any(e["event_type"] in ("outage", "agent_offline", "metric_critical", "problem_critical")
                            or (e["event_type"] == "escalated" and e.get("severity") == "critical") for e in events) else \
            "warning" if any(e["event_type"] in ("warning", "metric_warning", "escalated", "problem_warning", "updates_warning")
                             for e in events) else \
            "recovered" if all(e["event_type"] in ("recovered", "agent_online", "metric_ok", "problem_ok", "problem_info_ok", "updates_ok")
                               for e in events) else \
            "info" if all(e["event_type"] == "problem_info" for e in events) else events[0]["event_type"]
    if ch["kind"] == "webhook":
        fmt = cfg.get("format", "neacon")
        if fmt == "slack":
            return secret["url"], {"text": f"*[Neacon · {org['name']}] {title}*\n{text}\n<{link}|Zur Übersicht>"}, {}
        if fmt == "discord":
            return secret["url"], {"username": "Neacon", "content": f"**[Neacon · {org['name']}] {title}**\n{text}\n{link}"[:1990]}, {}
        payload = {"source": "neacon", "version": APP_VERSION, "sent_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                   "organization": {"id": org["id"], "name": org["name"]}, "title": title, "url": link,
                   "events": [_event_json(e) for e in events]}
        headers = {"X-Neacon-Event": worst}
        if secret.get("secret"):
            ts = str(int(time.time()))
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            sig = hmac.new(secret["secret"].encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
            headers.update({"X-Neacon-Timestamp": ts, "X-Neacon-Signature": f"sha256={sig}"})
        return secret["url"], payload, headers
    if ch["kind"] == "teams":
        color = {"outage": "Attention", "warning": "Warning"}.get(worst, "Good")
        facts = [{"title": TYPE_DE.get(e["event_type"], e["event_type"]), "value": f"{_name(e)} – {e['message']} ({_when(e)})"} for e in events[:15]]
        card = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
                "body": [{"type": "TextBlock", "text": f"Neacon · {org['name']}", "size": "Small", "isSubtle": True},
                         {"type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium", "color": color, "wrap": True},
                         {"type": "FactSet", "facts": facts}],
                "actions": [{"type": "Action.OpenUrl", "title": "In Neacon öffnen", "url": link}]}
        return secret["url"], {"type": "message", "attachments": [
            {"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": card}]}, {}
    priority = {"outage": 5, "warning": 4, "info": 2}.get(worst, 3)
    tags = {"outage": ["rotating_light"], "warning": ["warning"], "recovered": ["white_check_mark"],
            "info": ["information_source"]}.get(worst, ["bell"])
    headers = {"Authorization": f"Bearer {secret['token']}"} if secret.get("token") else {}
    return cfg.get("server", "https://ntfy.sh") + "/", {
        "topic": secret["topic"], "title": f"[{org['name']}] {title}"[:250], "message": text[:3500],
        "priority": priority, "tags": tags, "click": link}, headers


def send(ch: dict, org: dict, events: list[dict], poster=None) -> None:
    url, payload, headers = build_request(ch, org, events)
    (poster or post_json)(url, payload, headers)


def test_event(org: dict) -> dict:
    from datetime import datetime, timezone
    return {"id": 0, "event_type": "test", "severity": "info", "message": f"Testnachricht von Neacon Server für {org['name']}.",
            "created_at": datetime.now(timezone.utc), "monitor_name": "Neacon-Test", "asset_ip": None, "asset_id": None,
            "monitor_id": None, "old_status": None, "new_status": None}


# --------------------------------------------------------------------------- Outbox

def process_outbox(poster=None) -> int:
    """Stellt fällige Kanal-Benachrichtigungen zu – gebündelt pro Kanal, mit Wiederholung."""
    delivered = 0
    with db.tx() as con:
        rows = con.execute(
            """SELECT o.id AS outbox_id, o.attempts, o.organization_id, o.channel_id, e.*, a.ip AS asset_ip,
                      a.label AS asset_label, m.name AS monitor_name, ag.name AS agent_name,
                      t.number AS ticket_number, t.title AS ticket_title
               FROM outbox o JOIN events e ON e.id = o.event_id
               LEFT JOIN assets a ON a.id = e.asset_id LEFT JOIN monitors m ON m.id = e.monitor_id
               LEFT JOIN agents ag ON ag.id = e.agent_id LEFT JOIN tickets t ON t.id = e.ticket_id
               WHERE o.state = 'pending' AND o.next_attempt_at <= now() AND o.channel_id IS NOT NULL
               ORDER BY o.id LIMIT 200 FOR UPDATE OF o SKIP LOCKED"""
        ).fetchall()
        groups: dict[int, list[dict]] = {}
        for r in rows:
            groups.setdefault(r["channel_id"], []).append(r)
        private_ok = allow_private()
        poster = poster or post_json
        for ch_id, items in groups.items():
            ids = [r["outbox_id"] for r in items]
            ch = con.execute("SELECT * FROM notification_channels WHERE id = %s", (ch_id,)).fetchone()
            if not ch or not ch["enabled"]:
                con.execute("UPDATE outbox SET state='skipped', last_error='Kanal deaktiviert.' WHERE id = ANY(%s)", (ids,))
                continue
            org = con.execute("SELECT * FROM organizations WHERE id = %s", (ch["organization_id"],)).fetchone()
            try:
                send(ch, org, items, lambda u, p, h: poster(u, p, h, private_ok))
            except Exception as exc:
                reason = str(exc) if isinstance(exc, (NotifyError, ChannelConfigError)) else "Zustellung fehlgeschlagen."
                log.warning("Kanal %s (%s) fehlgeschlagen: %s", ch_id, ch["kind"], reason)
                con.execute("UPDATE notification_channels SET last_error = %s WHERE id = %s", (reason[:300], ch_id))
                for r in items:
                    attempts = r["attempts"] + 1
                    if attempts >= MAX_ATTEMPTS:
                        con.execute("UPDATE outbox SET state='failed', attempts=%s, last_error=%s WHERE id=%s",
                                    (attempts, reason[:300], r["outbox_id"]))
                    else:
                        con.execute("""UPDATE outbox SET attempts=%s, last_error=%s,
                                       next_attempt_at = now() + make_interval(secs => %s) WHERE id=%s""",
                                    (attempts, reason[:300], BACKOFF[min(attempts - 1, len(BACKOFF) - 1)], r["outbox_id"]))
                continue
            con.execute("UPDATE outbox SET state='sent', sent_at=now(), attempts=attempts+1, last_error='' WHERE id = ANY(%s)", (ids,))
            con.execute("UPDATE notification_channels SET last_sent_at = now(), last_error = '' WHERE id = %s", (ch_id,))
            delivered += len(items)
    return delivered


# --------------------------------------------------------------------------- Datenzugriff

def list_channels(org_id: int) -> list[dict]:
    return db.all_("SELECT * FROM notification_channels WHERE organization_id = %s ORDER BY id", (org_id,))


def get_channel(org_id: int, ch_id: int) -> dict | None:
    return db.one("SELECT * FROM notification_channels WHERE id = %s AND organization_id = %s", (ch_id, org_id))


def save_channel(org_id: int, kind: str, form: dict, ch_id: int | None = None) -> int:
    existing = get_channel(org_id, ch_id) if ch_id else None
    if ch_id and not existing:
        raise ChannelConfigError("Kanal nicht gefunden.")
    kind = existing["kind"] if existing else kind
    name, config, secret = normalize(kind, form, existing)
    flags = {f: form.get(f) in ("1", "on", "true", True) for f in ("on_outage", "on_warning", "on_recovered", "on_ticket", "on_info")}
    if not any(flags.values()):
        raise ChannelConfigError("Bitte mindestens eine Ereignisart auswählen.")
    esc_raw = str(form.get("escalate_minutes") or "0")
    escalate = int(esc_raw) if esc_raw.isdigit() and int(esc_raw) <= 1440 else 0
    with db.tx() as con:
        if existing:
            con.execute("""UPDATE notification_channels SET name=%s, config=%s, secret_enc=%s, on_outage=%s, on_warning=%s,
                           on_recovered=%s, on_ticket=%s, on_info=%s, escalate_minutes=%s, updated_at=now()
                           WHERE id=%s AND organization_id=%s""",
                        (name, json.dumps(config), encrypt(json.dumps(secret)), flags["on_outage"], flags["on_warning"],
                         flags["on_recovered"], flags["on_ticket"], flags["on_info"], escalate, ch_id, org_id))
            return ch_id
        n = con.execute("SELECT count(*) AS n FROM notification_channels WHERE organization_id = %s", (org_id,)).fetchone()["n"]
        if n >= 20:
            raise ChannelConfigError("Höchstens 20 Kanäle pro Organisation.")
        return int(con.execute(
            """INSERT INTO notification_channels (organization_id, kind, name, config, secret_enc, on_outage, on_warning, on_recovered,
                                                  on_ticket, on_info, escalate_minutes)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id""",
            (org_id, kind, name, json.dumps(config), encrypt(json.dumps(secret)), flags["on_outage"], flags["on_warning"],
             flags["on_recovered"], flags["on_ticket"], flags["on_info"], escalate)).fetchone()["id"])


def org_delivery_log(org_id: int, limit: int = 15) -> list[dict]:
    return db.all_(
        """SELECT o.*, c.name AS channel_name, c.kind, e.event_type, e.message
           FROM outbox o JOIN events e ON e.id = o.event_id LEFT JOIN notification_channels c ON c.id = o.channel_id
           WHERE o.organization_id = %s ORDER BY o.id DESC LIMIT %s""", (org_id, limit))
