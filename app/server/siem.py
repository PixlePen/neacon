"""1.1: SIEM – Sicherheitsereignisse annehmen, vereinheitlichen, nach Regeln auswerten und für die Live-Zentrale liefern.

Die Agenten schicken nur ausgewählte Rohereignisse (Windows-Ereignis-IDs, Journal-Zeilen von sshd/sudo/…, Syslog-Zeilen).
Hier wird daraus ein einheitliches Ereignis (Art, Stufe, Benutzer, Herkunft, Titel). Die Regeln öffnen Probleme in der
gewohnten Problemliste (Schlüssel ``agent:<id>:siem:…``) – mit E-Mail, Benachrichtigung und Ticket wie jedes andere Problem.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
from datetime import datetime, timedelta, timezone

from psycopg import Connection

from . import db, health

log = logging.getLogger("neacon.siem")
MAX_BATCH = 1000

DEFAULTS = {
    "retention_days": 30,
    "syslog": False, "syslog_port": 514,
    "brute_count": 10, "brute_minutes": 5,
    "rules": {"brute": True, "breach": True, "cleared": True, "admin": True, "malware": True, "av": True, "sudo": True,
              "lockout": True, "silent": True, "account": True, "service": False, "night": False},
    "night_from": 22, "night_to": 6,
}
RULES = [  # (Schlüssel, Bezeichnung, Beschreibung)
    ("brute", "Viele Fehlanmeldungen", "Ab der eingestellten Zahl fehlgeschlagener Anmeldungen in wenigen Minuten (Windows, SSH, Syslog)."),
    ("breach", "Anmeldung nach Fehlversuchen", "Erfolgreiche Anmeldung kurz nach vielen Fehlversuchen von derselben Adresse – kritisch."),
    ("cleared", "Protokoll gelöscht", "Jemand hat das Sicherheits- oder Systemprotokoll geleert – typisch zum Spurenverwischen. Kritisch."),
    ("admin", "Neues Mitglied in Admin-Gruppe", "Konto zu Administratoren, Domänen-Admins, sudo/wheel o. ä. hinzugefügt."),
    ("malware", "Schadsoftware gefunden", "Microsoft Defender meldet einen Fund. Kritisch."),
    ("av", "Virenschutz abgeschaltet", "Echtzeitschutz von Microsoft Defender wurde ausgeschaltet."),
    ("sudo", "sudo/su abgelehnt", "Mehrere falsche Passwörter oder fehlende Berechtigung für sudo/su unter Linux."),
    ("lockout", "Konto gesperrt", "Windows hat ein Konto nach zu vielen Fehlversuchen gesperrt."),
    ("silent", "Gerät liefert keine Ereignisse", "Ein Agent ist online, schickt aber seit 30 Minuten keine Sicherheitsereignisse."),
    ("account", "Konto angelegt oder gelöscht", "Hinweis, wenn ein lokales Konto neu angelegt oder gelöscht wurde."),
    ("service", "Neuer Dienst installiert", "Hinweis bei jedem neuen Windows-Dienst – kommt auch bei normalen Updates vor."),
    ("night", "Anmeldung in der Nacht", "Hinweis bei interaktiver Anmeldung in den eingestellten Nachtstunden."),
]

KINDS = {  # Art → (Bezeichnung, Gruppe für die Zentrale)
    "logon_ok": ("Anmeldung", "auth"), "logon_fail": ("Fehlanmeldung", "auth"), "lockout": ("Konto gesperrt", "auth"),
    "ssh_ok": ("SSH-Anmeldung", "auth"), "ssh_fail": ("SSH-Fehlversuch", "auth"),
    "sudo": ("sudo", "priv"), "sudo_fail": ("sudo/su abgelehnt", "priv"),
    "account_created": ("Konto angelegt", "account"), "account_deleted": ("Konto gelöscht", "account"),
    "group_add": ("Gruppe erweitert", "account"), "log_cleared": ("Protokoll gelöscht", "tamper"),
    "service_installed": ("Dienst installiert", "system"), "malware": ("Schadsoftware", "malware"),
    "av_disabled": ("Virenschutz aus", "malware"), "syslog": ("Syslog", "network"),
}
FAIL_KINDS = ("logon_fail", "ssh_fail")
OK_KINDS = ("logon_ok", "ssh_ok")
ADMIN_GROUPS = {"administratoren", "administrators", "domänen-admins", "domain admins", "organisations-admins",
                "enterprise admins", "schema-admins", "schema admins", "remotedesktopbenutzer", "remote desktop users",
                "sudo", "wheel", "admin", "root", "docker", "lxd", "libvirt"}
LOGON_TYPES = {"2": "an der Konsole", "7": "beim Entsperren", "10": "per Remote Desktop", "11": "mit gespeicherten Daten"}
SEVERITIES = ("info", "notice", "warning", "critical")


# --------------------------------------------------------------------------- Einstellungen

def settings(org_id: int, con: Connection | None = None) -> dict:
    row = (con.execute("SELECT siem_enabled, siem_settings FROM organizations WHERE id = %s", (org_id,)).fetchone() if con
           else db.one("SELECT siem_enabled, siem_settings FROM organizations WHERE id = %s", (org_id,)))
    s = json.loads(json.dumps(DEFAULTS))
    raw = (row or {}).get("siem_settings") or {}
    for k, v in raw.items():
        if k == "rules" and isinstance(v, dict):
            s["rules"].update({r: bool(x) for r, x in v.items() if r in s["rules"]})
        elif k in s and k != "rules":
            s[k] = v
    s["enabled"] = bool(row and row["siem_enabled"])
    return s


def heartbeat_config(agent: dict) -> dict:
    """Teil der Heartbeat-Antwort: sammeln ja/nein, Syslog-Port für Standort-Proben."""
    s = settings(agent["organization_id"])
    if not s["enabled"]:
        return {"enabled": False}
    port = int(s["syslog_port"]) if s["syslog"] and agent.get("probe_enabled") else 0
    return {"enabled": True, "syslog_port": port}


# --------------------------------------------------------------------------- Vereinheitlichen

def _when(v) -> datetime:
    now = datetime.now(timezone.utc)
    try:
        t = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        if t.tzinfo is None:
            t = t.replace(tzinfo=timezone.utc)
        # Uhr eines Geräts kann falsch gehen: unplausible Zeiten durch den Empfangszeitpunkt ersetzen
        return t if now - timedelta(days=7) < t < now + timedelta(minutes=10) else now
    except (ValueError, TypeError):
        return now


def _s(v, n: int = 200) -> str:
    return " ".join(str(v or "").split())[:n]


def _addr(v) -> str:
    v = _s(v, 64).strip("[]")
    if v.startswith("::ffff:"):
        v = v[7:]
    try:
        ipaddress.ip_address(v)
        return v
    except ValueError:
        return ""


def _user(d: dict, name: str = "TargetUserName", domain: str = "TargetDomainName") -> str:
    u, dom = _s(d.get(name), 120), _s(d.get(domain), 80)
    if not u or u == "-":
        return ""
    return f"{dom}\\{u}" if dom and dom not in ("-", ".") and "\\" not in u and "@" not in u else u


def _ev(kind: str, sev: str, title: str, at, user: str = "", addr: str = "", **detail) -> dict:
    return {"kind": kind, "severity": sev, "title": title[:300], "at": _when(at), "user_name": user[:160],
            "remote_addr": addr, "detail": {k: v for k, v in detail.items() if v not in (None, "")}}


def from_windows(e: dict) -> dict | None:
    d = e.get("data") if isinstance(e.get("data"), dict) else {}
    eid, logname, at = int(e.get("id") or 0), _s(e.get("log"), 80), e.get("at")
    if logname == "Security":
        if eid == 4624:
            lt = _s(d.get("LogonType"), 4)
            user = _user(d)
            if user.endswith("$") or lt not in LOGON_TYPES:
                return None
            addr = _addr(d.get("IpAddress"))
            return _ev("logon_ok", "info", f"Anmeldung {LOGON_TYPES[lt]}: {user}" + (f" von {addr}" if addr else ""), at, user, addr,
                       logon_type=lt, workstation=_s(d.get("WorkstationName"), 80), event_id=eid)
        if eid == 4625:
            user = _user(d) or "(unbekannt)"
            addr = _addr(d.get("IpAddress"))
            return _ev("logon_fail", "notice", f"Fehlanmeldung: {user}" + (f" von {addr}" if addr else ""), at, user, addr,
                       logon_type=_s(d.get("LogonType"), 4), status=_s(d.get("SubStatus") or d.get("Status"), 20),
                       workstation=_s(d.get("WorkstationName"), 80), event_id=eid)
        if eid == 4740:
            user = _user(d)
            return _ev("lockout", "warning", f"Konto gesperrt: {user}", at, user, caller=_s(d.get("TargetDomainName"), 80), event_id=eid)
        if eid in (4720, 4726):
            user, by = _user(d), _user(d, "SubjectUserName", "SubjectDomainName")
            kind = "account_created" if eid == 4720 else "account_deleted"
            return _ev(kind, "notice", f"Konto {'angelegt' if eid == 4720 else 'gelöscht'}: {user}" + (f" (durch {by})" if by else ""),
                       at, user, by=by, event_id=eid)
        if eid in (4728, 4732, 4756):
            group = _s(d.get("TargetUserName"), 120)
            member = _s(d.get("MemberName"), 200)
            m = re.match(r"CN=([^,]+)", member)
            member = m.group(1) if m else (member if member and member != "-" else _s(d.get("MemberSid"), 80))
            by = _user(d, "SubjectUserName", "SubjectDomainName")
            admin = group.lower() in ADMIN_GROUPS
            return _ev("group_add", "warning" if admin else "info", f"{member} zur Gruppe „{group}“ hinzugefügt" + (f" (durch {by})" if by else ""),
                       at, member, group=group, admin=admin, by=by, event_id=eid)
        if eid == 1102:
            by = _s(d.get("SubjectUserName"), 120)
            return _ev("log_cleared", "critical", "Sicherheitsprotokoll wurde gelöscht" + (f" (durch {by})" if by else ""), at, by,
                       log="Security", event_id=eid)
    elif logname == "System":
        if eid == 7045:
            name, path = _s(d.get("ServiceName"), 120), _s(d.get("ImagePath"), 300)
            return _ev("service_installed", "info", f"Neuer Dienst: {name}", at, _s(d.get("AccountName"), 120),
                       service=name, path=path, start=_s(d.get("StartType"), 40), event_id=eid)
        if eid == 104:
            ch = _s(d.get("Channel"), 120) or "unbekannt"
            by = _s(d.get("SubjectUserName"), 120)
            return _ev("log_cleared", "critical", f"Protokoll „{ch}“ wurde gelöscht" + (f" (durch {by})" if by else ""), at, by, log=ch, event_id=eid)
    elif "Defender" in logname:
        if eid in (1116, 1117):
            threat = _s(d.get("Threat Name"), 200) or "unbekannt"
            action = _s(d.get("Action Name"), 80)
            return _ev("malware", "critical", f"Schadsoftware {'entfernt' if eid == 1117 else 'gefunden'}: {threat}", at,
                       _s(d.get("Detection User"), 120), threat=threat, path=_s(d.get("Path"), 300), action=action,
                       severity_name=_s(d.get("Severity Name"), 40), event_id=eid)
        if eid == 5001:
            return _ev("av_disabled", "warning", "Echtzeitschutz von Microsoft Defender ausgeschaltet", at, event_id=eid)
    return None


_J = [
    (re.compile(r"Accepted (\S+) for (\S+) from (\S+)"), lambda m: ("ssh_ok", "info", f"SSH-Anmeldung: {m[2]} von {m[3]}", m[2], m[3], {"method": m[1]})),
    (re.compile(r"Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(\S+) from (\S+)"),
     lambda m: ("ssh_fail", "notice", f"SSH-Fehlversuch: {m[1]} von {m[2]}", m[1], m[2], {})),
    (re.compile(r"Invalid user (\S*) from (\S+)"), lambda m: ("ssh_fail", "notice", f"SSH: unbekannter Benutzer {m[1] or '(leer)'} von {m[2]}", m[1], m[2], {"invalid": True})),
    (re.compile(r"^\s*(\S+) : (?:\d+ incorrect password attempts?|user NOT in sudoers|a password is required)"),
     lambda m: ("sudo_fail", "warning", f"sudo abgelehnt für {m[1]}", m[1], "", {})),
    (re.compile(r"pam_unix\((?:sudo|su|su-l):auth\): authentication failure;.*?\bruser=(\S*)"),
     lambda m: ("sudo_fail", "notice", f"Falsches Passwort bei sudo/su ({m[1] or 'unbekannt'})", m[1], "", {})),
    (re.compile(r"FAILED SU \(to (\S+)\) (\S+)"), lambda m: ("sudo_fail", "warning", f"su zu {m[1]} abgelehnt für {m[2]}", m[2], "", {"target": m[1]})),
    (re.compile(r"^\s*(\S+) : .*?COMMAND=(.*)$"), lambda m: ("sudo", "info", f"sudo von {m[1]}: {m[2][:120]}", m[1], "", {"command": m[2][:300]})),
    (re.compile(r"new user: name=([^,\s]+)"), lambda m: ("account_created", "notice", f"Konto angelegt: {m[1]}", m[1], "", {})),
    (re.compile(r"delete user '([^']+)'"), lambda m: ("account_deleted", "notice", f"Konto gelöscht: {m[1]}", m[1], "", {})),
    (re.compile(r"add(?:ing)? (?:user )?'?([^'\s]+)'? to (?:shadow )?group '?([^'\s]+)'?"),
     lambda m: ("group_add", "warning" if m[2].lower() in ADMIN_GROUPS else "info", f"{m[1]} zur Gruppe „{m[2]}“ hinzugefügt", m[1], "",
                {"group": m[2], "admin": m[2].lower() in ADMIN_GROUPS})),
]


def from_journal(e: dict) -> dict | None:
    msg = _s(e.get("msg"), 500)
    for rx, fn in _J:
        m = rx.search(msg)
        if m:
            kind, sev, title, user, addr, detail = fn(m)
            if kind == "group_add" and "shadow" in m.group(0) and not detail.get("admin"):
                return None
            return _ev(kind, sev, title, e.get("at"), _s(user, 120), _addr(addr), program=_s(e.get("comm"), 40), line=msg[:300], **detail)
    return None


_SYSLOG_FAIL = re.compile(r"(login fail|failed login|authentication fail|auth(?:entication)? error|invalid (?:user|password)|"
                          r"failed password|bad password|login incorrect|access denied)", re.I)
_SYSLOG_OK = re.compile(r"(logged in|login success|accepted password|user .* login)", re.I)
_IP = re.compile(r"\b(?:from|src|source|client|rhost|ip)[=: ]+\[?(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]{3,})\]?", re.I)
_USR = re.compile(r"\b(?:(?:user(?:name)?|account)[=: ]+|for (?:invalid )?(?:user )?)'?\"?([\w.@\\-]{1,64})", re.I)


_SYSLOG_HEAD = re.compile(r"^(?:\w{3}\s+\d+\s+[\d:]{8}\s+|\d{4}-\d\d-\d\dT\S+\s+)?(?:(\S+)\s+)?([\w./-]+)(?:\[\d+\])?:\s+(.*)$")


_SSH_NOISE = re.compile(r"(Connection (closed|reset)|Disconnected from|Received disconnect|Disconnecting|pam_unix\(sshd:session\)|"
                        r"Close session|Server listening|banner exchange|Timeout before authentication)", re.I)


def from_syslog(e: dict) -> dict | None:
    line = str(e.get("line") or "")[:2048]
    ip = _addr(e.get("ip"))
    if not line or not ip:
        return None
    pri = None
    m = re.match(r"<(\d{1,3})>(?:1 )?", line)
    if m:
        pri, line = int(m.group(1)), line[m.end():]
    lvl = pri % 8 if pri is not None and pri < 192 else 6
    text = _s(line, 500)
    # Linux-Server ohne Agent (rsyslog-Weiterleitung): Zeilen von sshd/sudo/su… wie das Journal auswerten
    h = _SYSLOG_HEAD.match(text)
    if h:
        prog = h.group(2).rsplit("/", 1)[-1]
        if prog in ("sshd", "sshd-session", "sudo", "su", "useradd", "userdel", "usermod", "gpasswd", "groupadd", "passwd"):
            j = from_journal({"msg": h.group(3), "comm": prog, "at": e.get("at")})
            if j:
                return j | {"source_ip": ip}
            if prog in ("sshd", "sshd-session") and _SSH_NOISE.match(h.group(3)):
                return None                            # Verbindungsauf-/abbau ist nur Rauschen
    sev = "critical" if lvl <= 2 else "warning" if lvl == 3 else "notice" if lvl in (4, 5) else "info"
    kind = "syslog"
    um, am = _USR.search(text), _IP.search(text)
    if _SYSLOG_FAIL.search(text):
        kind, sev = "logon_fail", "notice"
    elif _SYSLOG_OK.search(text) and um:
        kind = "logon_ok"
    title = text[:160] if kind == "syslog" else f"{KINDS[kind][0]} auf {ip}" + (f": {um.group(1)}" if um else "")
    return _ev(kind, sev, title, e.get("at"), um.group(1) if um and kind != "syslog" else "",
               _addr(am.group(1)) if am else "", line=text, level=lvl, facility=(pri // 8) if pri is not None else None) | {"source_ip": ip}


def normalize(item) -> dict | None:
    if not isinstance(item, dict):
        return None
    try:
        src = item.get("src")
        return from_windows(item) if src == "win" else from_journal(item) if src == "journal" else from_syslog(item) if src == "syslog" else None
    except (ValueError, TypeError, KeyError, IndexError):
        return None


# --------------------------------------------------------------------------- Annehmen

def ingest(agent: dict, items: list, status: dict | None = None, syslog: dict | None = None) -> dict:
    org = agent["organization_id"]
    s = settings(org)
    if not s["enabled"]:
        return {"ok": True, "accepted": 0, "enabled": False}
    events = [e for e in (normalize(i) for i in items[:MAX_BATCH]) if e]
    if not (s["syslog"] and agent.get("probe_enabled")):
        events = [e for e in events if not e.get("source_ip")]
    status = status if isinstance(status, dict) else {}
    with db.tx() as con:
        if events:
            with con.cursor() as cur:
                cur.executemany("""INSERT INTO siem_events (organization_id, agent_id, source_ip, at, kind, severity, user_name,
                                   remote_addr, title, detail) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                                [(org, agent["id"], e.get("source_ip", ""), e["at"], e["kind"], e["severity"], e["user_name"],
                                  e["remote_addr"], e["title"], json.dumps(e["detail"])) for e in events])
        con.execute("""INSERT INTO siem_sources (agent_id, organization_id, source, ok, error, syslog, total)
                       VALUES (%s, %s, %s, %s, %s, %s, %s)
                       ON CONFLICT (agent_id) DO UPDATE SET organization_id = EXCLUDED.organization_id, source = EXCLUDED.source,
                         last_at = now(), ok = EXCLUDED.ok, error = EXCLUDED.error, syslog = EXCLUDED.syslog,
                         total = siem_sources.total + EXCLUDED.total""",
                    (agent["id"], org, _s(status.get("source"), 20), bool(status.get("ok", True)), _s(status.get("error"), 300),
                     json.dumps(syslog if isinstance(syslog, dict) else {}), len(events)))
        evaluate(con, agent, s)
    return {"ok": True, "accepted": len(events), "more": len(items) >= 300}


# --------------------------------------------------------------------------- Regeln

def _local(dt: datetime):
    from .maintenance import local_tz
    return dt.astimezone(local_tz())


def evaluate(con: Connection, agent: dict, s: dict | None = None) -> int:
    """Gleicht die SIEM-Probleme eines Agenten ab (beim Empfang und jede Minute durch den Worker)."""
    s = s or settings(agent["organization_id"], con)
    con.execute("SELECT pg_advisory_xact_lock(7211, %s)", (int(agent["id"]) % 2_000_000_000,))
    if not s["enabled"]:
        return health.sync(con, agent, {}, prefix="siem:", default_close="SIEM ausgeschaltet – Problem geschlossen.")
    r, desired = s["rules"], {}
    now = datetime.now(timezone.utc)

    def rows(sql: str, *p):
        return con.execute(sql, (agent["id"], *p)).fetchall()

    def tag(ip: str) -> str:
        return f":{ip}" if ip else ""

    def where(ip: str) -> str:
        return f" (Gerät {ip})" if ip else ""

    exploited = con.execute("""SELECT count(*) AS n FROM threat_matches m JOIN threats t ON t.id = m.threat_id
                               WHERE m.agent_id = %s AND m.certainty = 'affected' AND t.exploited""", (agent["id"],)).fetchone()["n"]
    hint = f" Achtung: auf diesem Gerät sind {exploited} aktiv ausgenutzte Lücken offen (Sicherheitslage)." if exploited else ""

    if r["brute"]:
        n, mins = max(3, int(s["brute_count"])), max(1, int(s["brute_minutes"]))
        for x in rows(f"""SELECT source_ip, count(*) AS n, count(DISTINCT user_name) AS users,
                                 (array_agg(remote_addr ORDER BY id DESC) FILTER (WHERE remote_addr <> ''))[1:3] AS addrs
                          FROM siem_events WHERE agent_id = %s AND kind IN ('logon_fail','ssh_fail') AND at > now() - interval '{mins} minutes'
                          GROUP BY source_ip HAVING count(*) >= %s""", n):
            addrs = ", ".join(dict.fromkeys(x["addrs"] or []))
            desired[f"siem:brute{tag(x['source_ip'])}"] = (
                "critical" if exploited else "warning", "Viele Fehlanmeldungen" + where(x["source_ip"]),
                f"{x['n']} fehlgeschlagene Anmeldungen in {mins} Minuten ({x['users']} Benutzernamen)" + (f", zuletzt von {addrs}" if addrs else "") + "." + hint)
    if r["breach"]:
        for x in rows("""SELECT o.source_ip, o.remote_addr, o.user_name, o.at,
                                (SELECT count(*) FROM siem_events f WHERE f.agent_id = o.agent_id AND f.source_ip = o.source_ip
                                   AND f.kind IN ('logon_fail','ssh_fail') AND f.remote_addr = o.remote_addr
                                   AND f.at BETWEEN o.at - interval '10 minutes' AND o.at) AS fails
                         FROM siem_events o WHERE o.agent_id = %s AND o.kind IN ('logon_ok','ssh_ok') AND o.remote_addr <> ''
                           AND o.at > now() - interval '24 hours' ORDER BY o.id DESC LIMIT 200"""):
            if x["fails"] >= 5:
                key = f"siem:breach{tag(x['source_ip'])}"
                if key not in desired:
                    desired[key] = ("critical", "Anmeldung nach vielen Fehlversuchen" + where(x["source_ip"]),
                                    f"{x['user_name'] or 'Ein Konto'} hat sich am {_local(x['at']):%d.%m. um %H:%M} von {x['remote_addr']} angemeldet – "
                                    f"nach {x['fails']} Fehlversuchen von derselben Adresse. Bitte prüfen, ob das gewollt war." + hint)
    single = [("cleared", "log_cleared", "critical", "Protokoll gelöscht", "24 hours"),
              ("malware", "malware", "critical", "Schadsoftware gefunden", "24 hours"),
              ("av", "av_disabled", "warning", "Virenschutz abgeschaltet", "12 hours"),
              ("lockout", "lockout", "warning", "Konto gesperrt", "1 hour"),
              ("account", "account_created", "info", "Konto angelegt", "24 hours"),
              ("account", "account_deleted", "info", "Konto gelöscht", "24 hours"),
              ("service", "service_installed", "info", "Neuer Dienst installiert", "24 hours")]
    for rule, kind, sev, title, span in single:
        if not r[rule]:
            continue
        for x in rows(f"""SELECT source_ip, count(*) AS n, (array_agg(title ORDER BY id DESC))[1] AS last, max(at) AS at
                          FROM siem_events WHERE agent_id = %s AND kind = %s AND at > now() - interval '{span}' GROUP BY source_ip""", kind):
            more = f" ({x['n']}× in den letzten {span.split()[0]} Stunden{'' if span != '1 hour' else ''})" if x["n"] > 1 else ""
            desired[f"siem:{kind}{tag(x['source_ip'])}"] = (sev, title + where(x["source_ip"]),
                                                             f"{x['last']} – {_local(x['at']):%d.%m. %H:%M}{more}.".replace("1 Stunden", "1 Stunde"))
    if r["admin"]:
        for x in rows("""SELECT source_ip, count(*) AS n, (array_agg(title ORDER BY id DESC))[1] AS last, max(at) AS at FROM siem_events
                         WHERE agent_id = %s AND kind = 'group_add' AND (detail->>'admin')::boolean AND at > now() - interval '24 hours'
                         GROUP BY source_ip"""):
            desired[f"siem:admin{tag(x['source_ip'])}"] = ("warning", "Neues Mitglied in Admin-Gruppe" + where(x["source_ip"]),
                                                           f"{x['last']} – {_local(x['at']):%d.%m. %H:%M}" + (f" ({x['n']}×)" if x["n"] > 1 else "") + ".")
    if r["sudo"]:
        for x in rows("""SELECT source_ip, count(*) AS n, string_agg(DISTINCT nullif(user_name, ''), ', ') AS users FROM siem_events
                         WHERE agent_id = %s AND kind = 'sudo_fail' AND at > now() - interval '10 minutes'
                         GROUP BY source_ip HAVING count(*) >= 3"""):
            desired[f"siem:sudo{tag(x['source_ip'])}"] = ("warning", "sudo/su mehrfach abgelehnt" + where(x["source_ip"]),
                                                          f"{x['n']} abgelehnte sudo/su-Versuche in 10 Minuten" +
                                    (f" ({x['users']})" if x["users"] else "") + ".")
    if r["night"]:
        f, t = int(s["night_from"]) % 24, int(s["night_to"]) % 24
        hits = []
        for x in rows("""SELECT user_name, at FROM siem_events WHERE agent_id = %s AND kind IN ('logon_ok','ssh_ok') AND source_ip = ''
                         AND at > now() - interval '12 hours' ORDER BY id DESC LIMIT 100"""):
            h = _local(x["at"]).hour
            if (f <= h or h < t) if f > t else (f <= h < t):
                hits.append(x)
        if hits:
            desired["siem:night"] = ("info", "Anmeldung in der Nacht", f"{hits[0]['user_name']} hat sich um {_local(hits[0]['at']):%H:%M} angemeldet"
                                     + (f" ({len(hits)} nächtliche Anmeldungen in 12 Stunden)" if len(hits) > 1 else "") + ".")
    src = con.execute("SELECT * FROM siem_sources WHERE agent_id = %s", (agent["id"],)).fetchone()
    a = con.execute("SELECT online, status, last_seen_at, agent_version FROM agents WHERE id = %s", (agent["id"],)).fetchone()
    if r["silent"] and src and a and a["online"] and a["status"] == "active" and a["last_seen_at"] and now - a["last_seen_at"] < timedelta(minutes=10):
        if now - src["last_at"] > timedelta(minutes=30):
            desired["siem:silent"] = ("warning", "Gerät liefert keine Sicherheitsereignisse",
                                      f"Der Agent ist online, hat aber seit {_local(src['last_at']):%d.%m. %H:%M} keine Ereignisse geschickt.")
        elif not src["ok"] and src["error"]:
            desired["siem:source"] = ("info", "Sicherheitsereignisse unvollständig", f"Der Agent kann nicht alles lesen: {src['error']}")
        sl = src["syslog"] or {}
        if s["syslog"] and agent.get("probe_enabled") and sl.get("error"):
            desired["siem:syslog"] = ("info", "Syslog-Empfang nicht möglich", f"Der Agent kann keine Syslog-Meldungen empfangen: {sl['error']}")
    # Titel wie bei den übrigen Problemen: „Gerät · Problem“ (Syslog-Quellen nennen ihr Gerät schon im Titel)
    desired = {k: (sev, t if "(Gerät " in t else f"{agent['name']} · {t}", m) for k, (sev, t, m) in desired.items()}
    return health.sync(con, agent, desired, prefix="siem:", default_close="Wieder unauffällig.")


def run_once() -> dict:
    """Worker, jede Minute: Regeln für alle sammelnden Agenten (Zeitfenster laufen ab), alte Ereignisse löschen."""
    done = 0
    orgs = {r["id"]: r for r in db.all_("SELECT id, siem_enabled FROM organizations")}
    agents = db.all_("""SELECT a.* FROM agents a WHERE a.id IN (SELECT agent_id FROM siem_sources)
                        OR a.id IN (SELECT agent_id FROM siem_events WHERE agent_id IS NOT NULL GROUP BY agent_id)
                        OR EXISTS (SELECT 1 FROM alerts l WHERE l.organization_id = a.organization_id AND l.closed_at IS NULL
                                   AND l.alert_key LIKE 'agent:' || a.id || ':siem:%%')""")
    cache: dict[int, dict] = {}
    for a in agents:
        if a["organization_id"] not in orgs:
            continue
        s = cache.setdefault(a["organization_id"], settings(a["organization_id"]))
        try:
            with db.tx() as con:
                done += evaluate(con, a, s)
        except Exception:
            log.exception("SIEM-Regeln für Agent %s fehlgeschlagen", a["id"])
    removed = 0
    with db.tx() as con:
        for org_id in orgs:
            days = max(1, min(365, int(settings(org_id, con)["retention_days"])))
            removed += con.execute("DELETE FROM siem_events WHERE organization_id = %s AND received_at < now() - make_interval(days => %s)",
                                   (org_id, days)).rowcount
    return {"changes": done, "removed": removed}


# --------------------------------------------------------------------------- Live-Zentrale

def live(org_id: int, since: int = 0, *, minutes: int = 60) -> dict:
    """Alles für die Live-Zentrale in einer Antwort – wird alle paar Sekunden abgefragt."""
    s = settings(org_id)
    minutes = max(15, min(1440, minutes))
    since = max(0, since)
    events = db.all_("""SELECT e.id, e.agent_id, e.source_ip, e.at, e.kind, e.severity, e.user_name, e.remote_addr, e.title
                        FROM siem_events e WHERE e.organization_id = %s AND e.id > %s ORDER BY e.id DESC LIMIT %s""",
                     (org_id, since, 60 if since == 0 else 200))
    last_id = max([e["id"] for e in events], default=since)
    if since == 0 and not events:
        last_id = (db.one("SELECT max(id) AS m FROM siem_events WHERE organization_id = %s", (org_id,)) or {}).get("m") or 0
    agents = db.all_("""SELECT a.id, a.name, a.platform, a.online, a.status, a.probe_enabled, src.last_at, src.ok, src.error, src.syslog,
                               coalesce(c.n, 0) AS n, coalesce(c.fails, 0) AS fails, coalesce(c.bad, 0) AS bad
                        FROM agents a LEFT JOIN siem_sources src ON src.agent_id = a.id
                        LEFT JOIN (SELECT agent_id, count(*) AS n, count(*) FILTER (WHERE kind IN ('logon_fail','ssh_fail','sudo_fail')) AS fails,
                                          count(*) FILTER (WHERE severity IN ('warning','critical')) AS bad
                                   FROM siem_events WHERE organization_id = %s AND at > now() - make_interval(mins => %s) AND source_ip = ''
                                   GROUP BY agent_id) c ON c.agent_id = a.id
                        WHERE a.organization_id = %s AND a.status = 'active' ORDER BY a.name""", (org_id, minutes, org_id))
    alerts = db.all_("""SELECT id, alert_key, severity, title, last_message, opened_at, acked_at FROM alerts
                        WHERE organization_id = %s AND closed_at IS NULL AND alert_key LIKE 'agent:%%:siem:%%'
                        ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, opened_at DESC""", (org_id,))
    level: dict[int, str] = {}
    rank = {"info": 1, "warning": 2, "critical": 3}
    for al in alerts:
        try:
            aid = int(al["alert_key"].split(":")[1])
        except (IndexError, ValueError):
            continue
        al["agent_id"] = aid
        if rank.get(al["severity"], 0) > rank.get(level.get(aid, ""), 0):
            level[aid] = al["severity"]
    now = datetime.now(timezone.utc)
    devices = []
    for a in agents:
        collecting = a["last_at"] is not None and now - a["last_at"] < timedelta(minutes=30)
        state = level.get(a["id"]) or ("ok" if collecting else "idle" if a["last_at"] is None else "silent")
        if state == "info":
            state = "ok"
        devices.append({"id": a["id"], "name": a["name"], "platform": a["platform"], "online": a["online"], "state": state,
                        "collecting": collecting, "events": a["n"], "fails": a["fails"], "bad": a["bad"], "probe": a["probe_enabled"],
                        "error": a["error"] or "", "last": a["last_at"].isoformat() if a["last_at"] else None})
    net = db.all_("""SELECT source_ip AS ip, agent_id, count(*) AS n, count(*) FILTER (WHERE kind = 'logon_fail') AS fails,
                            count(*) FILTER (WHERE severity IN ('warning','critical')) AS bad
                     FROM siem_events WHERE organization_id = %s AND source_ip <> '' AND at > now() - make_interval(mins => %s)
                     GROUP BY source_ip, agent_id ORDER BY count(*) DESC LIMIT 24""", (org_id, minutes))
    names = {r["ip"]: r["name"] for r in db.all_("SELECT ip, coalesce(nullif(label, ''), nullif(hostname, ''), ip) AS name FROM assets WHERE organization_id = %s AND ip = ANY(%s)",
                                                  (org_id, [n["ip"] for n in net]))} if net else {}
    for n in net:
        n["name"] = names.get(n["ip"], n["ip"])
    bucket = 1 if minutes <= 60 else 5 if minutes <= 360 else 15
    tl = db.all_("""SELECT floor(extract(epoch FROM at) / %s)::bigint AS b, severity, count(*) AS n FROM siem_events
                    WHERE organization_id = %s AND at > now() - make_interval(mins => %s) GROUP BY 1, 2""", (bucket * 60, org_id, minutes))
    start = int(now.timestamp() // (bucket * 60)) - minutes // bucket + 1
    timeline = [{"t": (start + i) * bucket * 60, "info": 0, "notice": 0, "warning": 0, "critical": 0} for i in range(minutes // bucket)]
    for x in tl:
        i = x["b"] - start
        if 0 <= i < len(timeline):
            timeline[i][x["severity"]] += x["n"]
    k = db.one("""SELECT count(*) AS total, count(*) FILTER (WHERE kind IN ('logon_fail','ssh_fail')) AS fails,
                         count(*) FILTER (WHERE kind IN ('logon_ok','ssh_ok')) AS logons,
                         count(*) FILTER (WHERE severity IN ('warning','critical')) AS bad,
                         count(*) FILTER (WHERE at > now() - interval '5 minutes') AS recent
                  FROM siem_events WHERE organization_id = %s AND at > now() - make_interval(mins => %s)""", (org_id, minutes))
    top_addr = db.all_("""SELECT remote_addr AS v, count(*) AS n FROM siem_events WHERE organization_id = %s AND remote_addr <> ''
                          AND kind IN ('logon_fail','ssh_fail') AND at > now() - make_interval(mins => %s)
                          GROUP BY 1 ORDER BY 2 DESC LIMIT 5""", (org_id, minutes))
    top_user = db.all_("""SELECT user_name AS v, count(*) AS n FROM siem_events WHERE organization_id = %s AND user_name <> ''
                          AND kind IN ('logon_fail','ssh_fail','sudo_fail') AND at > now() - make_interval(mins => %s)
                          GROUP BY 1 ORDER BY 2 DESC LIMIT 5""", (org_id, minutes))
    def ev(e):
        return {"id": e["id"], "agent_id": e["agent_id"], "ip": e["source_ip"], "at": e["at"].isoformat(), "kind": e["kind"],
                "label": KINDS.get(e["kind"], (e["kind"], ""))[0], "group": KINDS.get(e["kind"], ("", "other"))[1],
                "severity": e["severity"], "user": e["user_name"], "addr": e["remote_addr"], "title": e["title"]}
    crit = sum(1 for a in alerts if a["severity"] == "critical")
    warn = sum(1 for a in alerts if a["severity"] == "warning")
    return {"enabled": s["enabled"], "minutes": minutes, "last_id": last_id, "now": now.isoformat(),
            "state": "critical" if crit else "warning" if warn else "ok",
            "kpi": {"events": k["total"], "per_min": round(k["recent"] / 5, 1), "fails": k["fails"], "logons": k["logons"], "bad": k["bad"],
                    "alerts": len(alerts), "critical": crit, "warning": warn,
                    "devices": sum(1 for d in devices if d["collecting"]), "devices_total": len(devices)},
            "events": [ev(e) for e in reversed(events)], "devices": devices, "network": net, "timeline": timeline,
            "top": {"addr": top_addr, "user": top_user},
            "alerts": [{"id": a["id"], "agent_id": a.get("agent_id"), "severity": a["severity"], "title": a["title"], "message": a["last_message"],
                        "opened": a["opened_at"].isoformat(), "ack": a["acked_at"] is not None} for a in alerts[:30]]}


def search(org_id: int, *, q: str = "", kind: str = "", severity: str = "", agent_id: int | None = None, before: int | None = None,
           limit: int = 100) -> list[dict]:
    sql, p = ["organization_id = %s"], [org_id]
    if q:
        sql.append("(title ILIKE %s OR user_name ILIKE %s OR remote_addr ILIKE %s OR source_ip ILIKE %s)")
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        p += [like] * 4
    if kind in KINDS:
        sql.append("kind = %s"); p.append(kind)
    elif kind in {g for _, g in KINDS.values()}:
        sql.append("kind = ANY(%s)"); p.append([k for k, (_, g) in KINDS.items() if g == kind])
    if severity in SEVERITIES:
        sql.append("severity = ANY(%s)"); p.append(list(SEVERITIES[SEVERITIES.index(severity):]))
    if agent_id:
        sql.append("agent_id = %s"); p.append(agent_id)
    if before:
        sql.append("id < %s"); p.append(before)
    return db.all_(f"SELECT * FROM siem_events WHERE {' AND '.join(sql)} ORDER BY id DESC LIMIT %s", (*p, max(1, min(500, limit))))
