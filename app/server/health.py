"""0.9.7: Problemerkennung wie bei Zabbix – was auf einem Gerät genau nicht stimmt.

Der Agent liefert nur Fakten (gestoppte Autostart-Dienste, Virenschutz/Firewall roh, Startzeit, Uhrzeit). Bewertet wird
hier am Server – so lassen sich Regeln verbessern, ohne dass jedes Gerät ein neues Agent-Paket braucht.

Jedes Problem ist ein normaler Alarm (Tabelle ``alerts``) mit dem Schlüssel ``agent:<id>:<art>`` und einer der Stufen
info, warning oder critical. Damit gelten Bestätigen, Eskalation, Wartungsfenster, Tickets und Benachrichtigung wie
bei allen anderen Alarmen.

Arten:
  svc:<name>     Autostart-Dienst läuft nicht (Windows) bzw. systemd-Unit fehlgeschlagen (Linux)
  sec:av         kein aktiver Virenschutz / Echtzeitschutz aus
  sec:sig        Virensignaturen veraltet
  sec:fw         Windows-Firewall-Profil ausgeschaltet
  updates        Updates ausstehend (Info, Warnung bei Sicherheitsupdates > 14 Tage)
  upd:reboot     Neustart ausstehend (Info, Warnung > 7 Tage)
  upd:check      Update-Prüfung fehlgeschlagen
  restart        Gerät wurde neu gestartet (geplant: Info, unerwartet: Warnung) – schließt nach 30 Minuten
  clock          Systemzeit weicht vom Server ab
  nodata         Agent verbunden, liefert aber keine Messwerte
  vuln:<programm> bekannte Sicherheitslücke in installierter Software (ausgenutzt: Warnung, sonst Info) – siehe threats.py
"""
from __future__ import annotations

import fnmatch
import re
from datetime import datetime, timedelta, timezone

from psycopg import Connection
from psycopg.types.json import Jsonb

from . import db

# Windows-Dienste, die auf „Automatisch“ stehen, sich aber planmäßig selbst beenden (wie die Ausnahmeliste bei Zabbix)
DEFAULT_EXCLUDE = [
    "RemoteRegistry", "MMCSS", "gupdate", "gupdatem", "GoogleUpdater*", "edgeupdate", "edgeupdatem",
    "MicrosoftEdgeElevationService", "MapsBroker", "sppsvc", "clr_optimization_*", "SysmonLog", "KDService",
    "tzautoupdate", "WMPNetworkSvc", "TrustedInstaller", "BITS", "wuauserv", "UsoSvc", "DoSvc", "WaaSMedicSvc",
    "AdobeARMservice", "MozillaMaintenance", "brave*", "OneSyncSvc_*", "CDPUserSvc_*", "SgrmBroker", "uhssvc",
    "OneDrive Updater Service", "Intel(R) TPM Provisioning Service", "GoogleChromeElevationService", "sedsvc",
]
CHECKS = {
    "updates": "Updates und Neustart ausstehend",
    "services": "Autostart-Dienste, die nicht laufen",
    "restart": "Neustarts erkennen (geplant und unerwartet)",
    "clock": "Systemzeit weicht ab",
    "nodata": "Agent liefert keine Messwerte",
    "security": "Virenschutz und Windows-Firewall",
    "vulns": "Bekannte Sicherheitslücken in installierter Software",
}
DEFAULTS = {**{k: True for k in CHECKS}, "clock_seconds": 60, "exclude_defaults": True, "exclude": []}

SECURITY_DAYS = 14          # Sicherheitsupdates länger als … Tage ausstehend → Warnung
REBOOT_DAYS = 7             # Neustart länger als … Tage ausstehend → Warnung
SIGNATURE_DAYS = 3          # Virensignaturen älter als … Tage → Warnung
RESTART_SHOW = 1800         # „neu gestartet“ bleibt so lange sichtbar
RESTART_GAP = 900           # zwischen Abmeldung und Start höchstens … s → „Neustart“ (sonst „ausgeschaltet und eingeschaltet“)
RESTART_DECIDE = 600        # so lange auf den Gesundheitsbericht warten, ob Windows ein unerwartetes Herunterfahren meldet
NODATA_AFTER = 600          # keine Messwerte seit … s bei verbundenem Agenten → Problem
BOOT_GRACE = 600            # nach dem Start … s keine neuen Dienst-Probleme (verzögerter Autostart)
MAX_SERVICES = 25           # höchstens so viele Dienst-Probleme je Gerät
MAX_REPORT = 200
NAME_RE = re.compile(r"^[^\x00-\x1f\x7f]{1,120}$")       # Windows-Dienstnamen dürfen fast alles enthalten ($, Klammern …)
PROFILE_DE = {"Domain": "Domäne", "Private": "Privat", "Public": "Öffentlich"}


# --------------------------------------------------------------------------- Einstellungen

def settings(org_id: int, con: Connection | None = None) -> dict:
    q = "SELECT health_settings FROM organizations WHERE id = %s"
    row = con.execute(q, (org_id,)).fetchone() if con is not None else db.one(q, (org_id,))
    raw = (row or {}).get("health_settings") or {}
    out = {**DEFAULTS, **{k: v for k, v in raw.items() if k in DEFAULTS}}
    out["exclude"] = [str(x) for x in (out.get("exclude") or []) if isinstance(x, str)][:200]
    try:
        out["clock_seconds"] = max(10, min(int(out["clock_seconds"]), 3600))
    except (TypeError, ValueError):
        out["clock_seconds"] = DEFAULTS["clock_seconds"]
    return out


def save_settings(org_id: int, values: dict) -> dict:
    cur = settings(org_id)
    new = {k: bool(values.get(k, cur[k])) for k in CHECKS}
    new["exclude_defaults"] = bool(values.get("exclude_defaults", cur["exclude_defaults"]))
    try:
        new["clock_seconds"] = max(10, min(int(values.get("clock_seconds", cur["clock_seconds"])), 3600))
    except (TypeError, ValueError):
        new["clock_seconds"] = cur["clock_seconds"]
    excl = values.get("exclude", cur["exclude"])
    if isinstance(excl, str):
        excl = excl.replace(",", "\n").splitlines()
    clean: list[str] = []
    for x in excl:
        x = str(x).strip()
        if x and len(x) <= 120 and x not in clean:
            clean.append(x)
    new["exclude"] = clean[:200]
    with db.tx() as con:
        con.execute("UPDATE organizations SET health_settings = %s WHERE id = %s", (Jsonb(new), org_id))
    return new


def add_exclusion(org_id: int, name: str) -> dict:
    cur = settings(org_id)
    if name not in cur["exclude"]:
        cur["exclude"].append(name)
    return save_settings(org_id, cur)


def excluded(name: str, cfg: dict) -> bool:
    patterns = list(cfg.get("exclude") or []) + (DEFAULT_EXCLUDE if cfg.get("exclude_defaults", True) else [])
    low = name.lower()
    return any(fnmatch.fnmatchcase(low, p.lower()) for p in patterns)


# --------------------------------------------------------------------------- Probleme abgleichen

def sync(con: Connection, agent: dict, desired: dict[str, tuple[str, str, str]], *, prefix: str | None = None,
         keys: set[str] | None = None, closing: dict[str, str] | None = None, default_close: str = "") -> int:
    """Gleicht die offenen Probleme eines Agenten mit dem Soll ab: neue öffnen, Stufe anpassen, erledigte schließen.

    ``desired``: {art: (stufe, titel, meldung)}; verwaltet werden alle offenen Alarme mit ``prefix`` bzw. aus ``keys``.
    """
    from .events import add_event
    base = f"agent:{agent['id']}:"
    if prefix is not None:
        rows = con.execute("""SELECT * FROM alerts WHERE organization_id = %s AND closed_at IS NULL AND alert_key LIKE %s""",
                           (agent["organization_id"], base + prefix + "%")).fetchall()
    else:
        rows = con.execute("""SELECT * FROM alerts WHERE organization_id = %s AND closed_at IS NULL AND alert_key = ANY(%s)""",
                           (agent["organization_id"], [base + k for k in (keys or set())])).fetchall()
    have = {r["alert_key"][len(base):]: r for r in rows}
    changes = 0
    for k, r in have.items():
        if k in desired:
            continue
        msg = (closing or {}).get(k) or default_close or f"{r['title']}: erledigt."
        add_event(con, org_id=agent["organization_id"], agent_id=agent["id"],
                  event_type="problem_info_ok" if r["severity"] == "info" else "problem_ok",
                  message=msg[:500], alert_key=base + k, title=r["title"])
        changes += 1
    for k, (sev, title, msg) in desired.items():
        r = have.get(k)
        if r is None or r["severity"] != sev:
            add_event(con, org_id=agent["organization_id"], agent_id=agent["id"], event_type=f"problem_{sev}",
                      message=msg[:500], alert_key=base + k, title=title[:200])
            changes += 1
        elif r["last_message"] != msg[:500]:
            con.execute("UPDATE alerts SET last_message = %s, updated_at = now() WHERE id = %s", (msg[:500], r["id"]))
    return changes


def _local(dt: datetime) -> str:
    from .maintenance import local_tz
    return dt.astimezone(local_tz()).strftime("%d.%m. %H:%M")


def _days(n: int) -> str:
    return "1 Tag" if n == 1 else f"{n} Tagen"


def _version(v: str) -> tuple[int, ...]:
    try:
        return tuple(int(x) for x in re.findall(r"\d+", v or "")[:3])
    except ValueError:
        return ()


# --------------------------------------------------------------------------- Updates und Neustart ausstehend

def evaluate_updates(con: Connection, agent: dict, cfg: dict, now: datetime | None = None) -> int:
    now = now or datetime.now(timezone.utc)
    name = agent["name"]
    st = agent.get("update_status") or {}
    desired: dict[str, tuple[str, str, str]] = {}
    if cfg["updates"] and st and agent.get("status") == "active":
        pending, security = int(st.get("pending") or 0), int(st.get("security") or 0)
        if pending > 0 or security > 0:
            total = max(pending, security)
            since = agent.get("security_since")
            old = bool(security and since and since < now - timedelta(days=SECURITY_DAYS))
            msg = f"{name}: {total} Update{'s' if total != 1 else ''} ausstehend"
            if security:
                msg += f", davon {security} Sicherheitsupdate{'s' if security != 1 else ''}"
            if old:
                msg += f" – Sicherheitsupdates seit {_days((now - since).days)} offen"
            desired["updates"] = ("warning" if old else "info", f"{name} · Updates", msg + ".")
        if st.get("reboot_required"):
            since = agent.get("reboot_since")
            old = bool(since and since < now - timedelta(days=REBOOT_DAYS))
            msg = f"{name}: Neustart erforderlich, um Updates abzuschließen"
            if since:
                msg += f" (seit {_days(max(0, (now - since).days))})" if (now - since).days >= 1 else " (seit heute)"
            desired["upd:reboot"] = ("warning" if old else "info", f"{name} · Neustart ausstehend", msg + ".")
        if st.get("error"):
            desired["upd:check"] = ("info", f"{name} · Update-Prüfung", f"{name}: Update-Prüfung fehlgeschlagen – {st['error']}")
    return sync(con, agent, desired, keys={"updates", "upd:reboot", "upd:check"},
                closing={"updates": f"{name}: Alle Updates installiert.", "upd:reboot": f"{name}: Neustart ist erledigt.",
                         "upd:check": f"{name}: Update-Prüfung funktioniert wieder."})


# --------------------------------------------------------------------------- Messwerte: Neustart und Uhrzeit

def on_metrics(con: Connection, agent: dict, info: dict, clock: float | None, now: datetime | None = None) -> None:
    """Aus metrics.ingest (gleiche Transaktion): Neustart über die Startzeit erkennen, Uhrzeitabweichung bewerten."""
    now = now or datetime.now(timezone.utc)
    cfg = settings(agent["organization_id"], con)
    up = info.get("uptime")
    if isinstance(up, int):
        boot = now - timedelta(seconds=up)
        old = agent.get("boot_at")
        if old is None or abs((boot - old).total_seconds()) > 300:
            con.execute("UPDATE agents SET boot_at = %s WHERE id = %s", (boot, agent["id"]))
            if old is not None and boot > old + timedelta(seconds=300) and cfg["restart"]:
                _restart_detected(con, agent, old, boot, now)
    if isinstance(clock, (int, float)):
        skew = int(round(clock - now.timestamp()))
        con.execute("UPDATE agents SET clock_skew = %s WHERE id = %s", (skew, agent["id"]))
        thr = cfg["clock_seconds"]
        open_ = con.execute("SELECT 1 FROM alerts WHERE organization_id = %s AND alert_key = %s AND closed_at IS NULL",
                            (agent["organization_id"], f"agent:{agent['id']}:clock")).fetchone()
        desired = {}
        if cfg["clock"] and (abs(skew) > thr or (open_ and abs(skew) > thr // 2)):
            desired["clock"] = ("warning", f"{agent['name']} · Systemzeit",
                                f"{agent['name']}: Systemzeit geht {_fmt_skew(skew)} {'vor' if skew > 0 else 'nach'} "
                                f"(erlaubt ± {thr} s) – Zeitsynchronisation (NTP) prüfen.")
        sync(con, agent, desired, keys={"clock"}, closing={"clock": f"{agent['name']}: Systemzeit stimmt wieder."})


def _fmt_skew(sec: int) -> str:
    sec = abs(sec)
    if sec < 120:
        return f"{sec} s"
    m, s = divmod(sec, 60)
    if m < 120:
        return f"{m} min {s} s" if s else f"{m} min"
    h, m = divmod(m, 60)
    return f"{h} h {m} min"


def _restart_detected(con: Connection, agent: dict, old_boot: datetime, boot: datetime, now: datetime) -> None:
    notice = con.execute(
        """SELECT created_at FROM events WHERE agent_id = %s AND event_type = 'agent_shutdown'
             AND created_at > %s AND created_at <= %s ORDER BY created_at DESC LIMIT 1""",
        (agent["id"], old_boot, boot + timedelta(seconds=120))).fetchone()
    health = dict(agent.get("health") or {})
    if notice:
        if (boot - notice["created_at"]).total_seconds() <= RESTART_GAP:
            _set_restart(con, agent, "info", f"{agent['name']}: Wurde um {_local(boot)} neu gestartet (angekündigt).")
        health.pop("restart", None)
    elif agent.get("platform") == "windows" and _version(agent.get("agent_version") or "") >= (0, 9, 7):
        # Windows weiß es genauer (Ereignis 41/6008) – auf den nächsten Gesundheitsbericht warten
        health["restart"] = {"boot": boot.timestamp(), "detected": now.timestamp()}
    else:
        _set_restart(con, agent, "warning", _unexpected(agent, boot))
        health.pop("restart", None)
    con.execute("UPDATE agents SET health = %s WHERE id = %s", (Jsonb(health), agent["id"]))
    agent["health"] = health


def _unexpected(agent: dict, boot: datetime, evidence: str = "") -> str:
    return (f"{agent['name']}: Unerwarteter Neustart um {_local(boot)} – ohne vorherige Abmeldung"
            + (f"; {evidence}" if evidence else " (Absturz, Stromausfall oder hartes Ausschalten?)") + ".")


def _set_restart(con: Connection, agent: dict, sev: str, msg: str) -> None:
    sync(con, agent, {"restart": (sev, f"{agent['name']} · Neustart", msg)}, keys={"restart"})


# --------------------------------------------------------------------------- Gesundheitsbericht des Agenten

def _clean_report(payload: dict) -> dict:
    stopped = []
    for s in (payload.get("stopped") or [])[:MAX_REPORT]:
        if isinstance(s, dict) and isinstance(s.get("name"), str) and NAME_RE.match(s["name"]):
            stopped.append({"name": s["name"], "display": str(s.get("display") or "")[:120],
                            "state": str(s.get("state") or "stopped")[:20], "start": str(s.get("start") or "")[:20]})
    sec = payload.get("security") if isinstance(payload.get("security"), dict) else None
    if sec is not None:
        d = sec.get("defender") if isinstance(sec.get("defender"), dict) else None
        sec = {
            "defender": {"am": bool(d.get("am")), "rtp": bool(d.get("rtp")), "av": bool(d.get("av")),
                         "age": int(d["age"]) if isinstance(d.get("age"), int) and 0 <= d["age"] < 65535 else None,
                         "mode": str(d.get("mode") or "")[:40]} if d else None,
            "av": [{"name": str(p.get("name") or "")[:80], "state": int(p.get("state") or 0)}
                   for p in (sec.get("av") or [])[:10] if isinstance(p, dict) and isinstance(p.get("state"), int)],
            "fwp": [{"name": str(p.get("name") or "")[:80], "state": int(p.get("state") or 0)}
                    for p in (sec.get("fwp") or [])[:10] if isinstance(p, dict) and isinstance(p.get("state"), int)],
            "firewall": [{"name": str(f.get("name") or "")[:20], "on": bool(f.get("on"))}
                         for f in (sec.get("firewall") or [])[:5] if isinstance(f, dict) and isinstance(f.get("on"), bool)],
        }
    boot = payload.get("boot")
    return {"stopped": stopped, "security": sec,
            "boot": float(boot) if isinstance(boot, (int, float)) else None,
            "unclean_boot": payload.get("unclean_boot") if isinstance(payload.get("unclean_boot"), bool) else None,
            "unclean_text": str(payload.get("unclean_text") or "")[:200]}


def store_report(agent: dict, payload: dict) -> dict:
    """POST /agent/v1/health – speichert den Bericht und gleicht Dienst- und Sicherheitsprobleme ab."""
    rep = _clean_report(payload if isinstance(payload, dict) else {})
    now = datetime.now(timezone.utc)
    with db.tx() as con:
        row = con.execute("SELECT * FROM agents WHERE id = %s FOR UPDATE", (agent["id"],)).fetchone()
        if not row:
            raise ValueError("Agent unbekannt.")
        prev = row.get("health") or {}
        fresh = bool(row.get("health_at") and (now - row["health_at"]).total_seconds() < 1200)
        health = {**rep, "prev_stopped": [s["name"] for s in prev.get("stopped") or []] if fresh else []}
        if prev.get("restart"):
            health["restart"] = prev["restart"]
        con.execute("UPDATE agents SET health = %s, health_at = now() WHERE id = %s", (Jsonb(health), row["id"]))
        row = {**row, "health": health, "health_at": now}
        if row.get("shutdown_at") is not None:
            return {"ok": True, "problems": 0}           # Gerät fährt gerade herunter: Dienste stoppen planmäßig
        cfg = settings(row["organization_id"], con)
        n = evaluate_services(con, row, cfg, now)
        n += evaluate_security(con, row, cfg)
        n += decide_restart(con, row, now)
    return {"ok": True, "problems": n}


def in_boot_grace(agent: dict, now: datetime) -> bool:
    up = (agent.get("last_metrics") or {}).get("uptime")
    if isinstance(up, int) and agent.get("metrics_at") and \
            up + (now - agent["metrics_at"]).total_seconds() < BOOT_GRACE:
        return True
    since = agent.get("online_since")
    return since is not None and (now - since).total_seconds() < BOOT_GRACE


def evaluate_services(con: Connection, agent: dict, cfg: dict, now: datetime) -> int:
    health = agent.get("health") or {}
    desired: dict[str, tuple[str, str, str]] = {}
    if cfg["services"] and agent.get("status") == "active":
        from .metrics import effective_services
        watched = {s.lower() for s in effective_services(con, agent)}
        prev = set(health.get("prev_stopped") or [])
        grace = in_boot_grace(agent, now)
        open_keys = {r["alert_key"].split(":", 2)[2] for r in con.execute(
            "SELECT alert_key FROM alerts WHERE organization_id = %s AND closed_at IS NULL AND alert_key LIKE %s",
            (agent["organization_id"], f"agent:{agent['id']}:svc:%"))}
        for s in health.get("stopped") or []:
            name = s["name"]
            key = f"svc:{name}"
            if excluded(name, cfg) or name.lower() in watched:
                continue                          # ausgenommen bzw. schon über „Überwachte Dienste“ gemeldet
            if key not in open_keys and (grace or name not in prev):
                continue                          # erst melden, wenn zwei Berichte nacheinander es bestätigen
            shown = s["display"] if s["display"] and s["display"] != name else ""
            if s["state"] == "failed" or agent.get("platform") == "linux":
                msg = f"{agent['name']}: systemd-Unit „{name}“ ist fehlgeschlagen" + (f" ({shown})." if shown else ".")
            else:
                state = "" if s["state"] in ("stopped", "") else f", Zustand {s['state']}"
                msg = (f"{agent['name']}: Autostart-Dienst „{shown or name}“ läuft nicht"
                       + (f" ({name}{state})." if shown else f" ({state[2:]})." if state else "."))
            desired[key] = ("warning", f"{agent['name']} · Dienst {s['display'] or name}", msg)
            if len(desired) >= MAX_SERVICES:
                break
    return sync(con, agent, desired, prefix="svc:", default_close=f"{agent['name']}: Dienst läuft wieder bzw. wird nicht mehr geprüft.")


def _product(p: dict) -> tuple[bool, bool]:
    """SecurityCenter2 productState → (aktiv, Signaturen veraltet)."""
    st = int(p.get("state") or 0)
    return ((st >> 12) & 0xF) == 1, (st & 0xF0) == 0x10


def security_findings(agent: dict) -> dict[str, tuple[str, str, str]]:
    sec = (agent.get("health") or {}).get("security")
    if not isinstance(sec, dict):
        return {}
    name = agent["name"]
    out: dict[str, tuple[str, str, str]] = {}
    d = sec.get("defender") or None
    passive = bool(d and re.match(r"(?i)(passive|edr|sidebyside|sbs)", d.get("mode") or ""))
    av = sec.get("av") or []
    if av:
        active = [p for p in av if _product(p)[0]]
        if not active:
            names = ", ".join(p["name"] for p in av if p["name"]) or "Virenschutz"
            out["sec:av"] = ("critical", f"{name} · Virenschutz", f"{name}: Kein Virenschutz aktiv – {names} ausgeschaltet.")
        elif all(_product(p)[1] for p in active):
            out["sec:sig"] = ("warning", f"{name} · Virensignaturen",
                              f"{name}: Virensignaturen veraltet ({', '.join(p['name'] for p in active)}).")
        defender_active = any("defender" in p["name"].lower() for p in active)
    else:
        defender_active = bool(d and d.get("am") and not passive)
        if defender_active and not d.get("rtp"):
            out["sec:av"] = ("critical", f"{name} · Virenschutz", f"{name}: Echtzeitschutz von Microsoft Defender ist ausgeschaltet.")
    if d and defender_active and not passive and "sec:sig" not in out and isinstance(d.get("age"), int) and d["age"] > SIGNATURE_DAYS:
        out["sec:sig"] = ("warning", f"{name} · Virensignaturen",
                          f"{name}: Virensignaturen von Microsoft Defender sind {_days(d['age'])} alt.")
    third_party_fw = any(_product(p)[0] and "windows" not in p["name"].lower() for p in sec.get("fwp") or [])
    off = [PROFILE_DE.get(f["name"], f["name"]) for f in sec.get("firewall") or [] if f.get("on") is False]
    if off and not third_party_fw:
        out["sec:fw"] = ("warning", f"{name} · Firewall",
                         f"{name}: Windows-Firewall ist ausgeschaltet (Profil {', '.join(off)}).")
    return out


def evaluate_security(con: Connection, agent: dict, cfg: dict) -> int:
    desired = security_findings(agent) if cfg["security"] and agent.get("status") == "active" else {}
    return sync(con, agent, desired, prefix="sec:",
                closing={"sec:av": f"{agent['name']}: Virenschutz ist wieder aktiv.",
                         "sec:sig": f"{agent['name']}: Virensignaturen sind aktuell.",
                         "sec:fw": f"{agent['name']}: Windows-Firewall ist wieder eingeschaltet."})


def decide_restart(con: Connection, agent: dict, now: datetime, force: bool = False) -> int:
    """Unangekündigter Neustart unter Windows: Ereignis 41/6008 im Bericht → unerwartet, sonst planmäßig."""
    health = dict(agent.get("health") or {})
    pend = health.get("restart")
    if not isinstance(pend, dict):
        return 0
    boot = datetime.fromtimestamp(float(pend.get("boot") or 0), timezone.utc)
    rep_boot = health.get("boot")
    newer = bool(agent.get("health_at") and agent["health_at"].timestamp() >= float(pend.get("detected") or 0) - 1)
    known = (newer and isinstance(rep_boot, (int, float)) and abs(rep_boot - boot.timestamp()) < 180
             and health.get("unclean_boot") is not None)
    if not known and not force:
        return 0
    if known and not health.get("unclean_boot"):
        sev, msg = "info", f"{agent['name']}: Wurde um {_local(boot)} neu gestartet (ordnungsgemäß heruntergefahren, Abmeldung kam nicht an)."
    else:
        sev, msg = "warning", _unexpected(agent, boot, health.get("unclean_text") or ("Windows meldet ein unerwartetes Herunterfahren"
                                                                                       if known else ""))
    health.pop("restart", None)
    con.execute("UPDATE agents SET health = %s WHERE id = %s", (Jsonb(health), agent["id"]))
    agent["health"] = health
    _set_restart(con, agent, sev, msg)
    return 1


# --------------------------------------------------------------------------- Worker

_last_updates = [0.0]
UPDATES_EVERY = 300


def evaluate_all_updates(now: datetime | None = None) -> int:
    now = now or datetime.now(timezone.utc)
    n = 0
    with db.tx() as con:
        cfgs: dict[int, dict] = {}
        for a in con.execute("""SELECT * FROM agents a WHERE a.update_status IS NOT NULL OR EXISTS (
                                  SELECT 1 FROM alerts x WHERE x.agent_id = a.id AND x.closed_at IS NULL
                                    AND x.alert_key IN ('agent:' || a.id || ':updates', 'agent:' || a.id || ':upd:reboot',
                                                        'agent:' || a.id || ':upd:check'))""").fetchall():
            n += evaluate_updates(con, a, cfgs.setdefault(a["organization_id"], settings(a["organization_id"], con)), now)
    return n


def tick(now: datetime | None = None) -> int:
    """Vom Worker jede Minute: keine Messwerte, Neustart-Anzeige beenden, ausstehende Neustart-Entscheidungen,
    abgeschaltete Prüfungen aufräumen; alle 5 Minuten zusätzlich Updates."""
    now = now or datetime.now(timezone.utc)
    n = 0
    with db.tx() as con:
        rows = con.execute("SELECT * FROM agents WHERE status = 'active' OR id IN (SELECT agent_id FROM alerts "
                           "WHERE closed_at IS NULL AND agent_id IS NOT NULL AND kind = 'agent')").fetchall()
        cfgs: dict[int, dict] = {}
        open_by_agent: dict[int, list[dict]] = {}
        for r in con.execute("""SELECT id, agent_id, alert_key, severity, opened_at, updated_at FROM alerts
                                WHERE closed_at IS NULL AND kind = 'agent' AND agent_id IS NOT NULL""").fetchall():
            open_by_agent.setdefault(r["agent_id"], []).append(r)
        for a in rows:
            cfg = cfgs.setdefault(a["organization_id"], settings(a["organization_id"], con))
            mine = open_by_agent.get(a["id"], [])
            kinds = {r["alert_key"].split(":", 2)[2] for r in mine}
            active = a["status"] == "active"
            # keine Messwerte, obwohl verbunden
            want_nodata = None
            if cfg["nodata"] and active and a["online"] and a.get("shutdown_at") is None \
                    and _version(a.get("agent_version") or "") >= (0, 9, 0):
                ref = a.get("metrics_at") or a.get("online_since")
                if ref is not None and (now - ref).total_seconds() > NODATA_AFTER:
                    mins = int((now - ref).total_seconds() // 60)
                    want_nodata = ("warning", f"{a['name']} · Keine Messwerte",
                                   f"{a['name']}: Agent ist verbunden, liefert aber seit {mins} min keine Messwerte"
                                   f"{'' if a.get('metrics_at') else ' (noch nie)'}.")
            if want_nodata or "nodata" in kinds:
                n += sync(con, a, {"nodata": want_nodata} if want_nodata else {}, keys={"nodata"},
                          closing={"nodata": f"{a['name']}: Messwerte kommen wieder an."
                                   if a["online"] else f"{a['name']}: Agent ist offline – siehe Meldung „Agent offline“."})
            # Neustart-Entscheidung (Windows) nach Wartezeit erzwingen
            pend = (a.get("health") or {}).get("restart")
            if isinstance(pend, dict) and now.timestamp() - float(pend.get("detected") or 0) > RESTART_DECIDE:
                n += decide_restart(con, a, now, force=True)
            # „neu gestartet“ nach 30 Minuten schließen
            for r in mine:
                if r["alert_key"].endswith(":restart") and (now - r["opened_at"]).total_seconds() > RESTART_SHOW \
                        and (now - r["updated_at"]).total_seconds() > RESTART_SHOW:
                    n += sync(con, a, {}, keys={"restart"},
                              closing={"restart": f"{a['name']}: Neustart liegt über 30 Minuten zurück – Gerät läuft stabil."})
            # abgeschaltete Prüfungen bzw. deaktivierte Agenten: offene Probleme aufheben
            off = {k for k in CHECKS if not cfg[k]} | (set(CHECKS) if not active else set())
            if off & {"services"} and any(k.startswith("svc:") for k in kinds):
                n += sync(con, a, {}, prefix="svc:", default_close=f"{a['name']}: Prüfung der Autostart-Dienste ist ausgeschaltet.")
            if off & {"security"} and any(k.startswith("sec:") for k in kinds):
                n += sync(con, a, {}, prefix="sec:", default_close=f"{a['name']}: Prüfung von Virenschutz/Firewall ist ausgeschaltet.")
            if off & {"vulns"} and any(k.startswith("vuln:") for k in kinds):
                n += sync(con, a, {}, prefix="vuln:", default_close=f"{a['name']}: Prüfung auf Sicherheitslücken ist ausgeschaltet.")
            if off & {"restart"} and "restart" in kinds:
                n += sync(con, a, {}, keys={"restart"}, default_close="Neustart-Erkennung ist ausgeschaltet.")
            if off & {"clock"} and "clock" in kinds:
                n += sync(con, a, {}, keys={"clock"}, default_close="Prüfung der Systemzeit ist ausgeschaltet.")
            if off & {"updates"} and kinds & {"updates", "upd:reboot", "upd:check"}:
                n += evaluate_updates(con, a, cfg, now)
    if now.timestamp() - _last_updates[0] >= UPDATES_EVERY:
        _last_updates[0] = now.timestamp()
        n += evaluate_all_updates(now)
    return n


def recheck_org(org_id: int) -> int:
    """Nach dem Speichern der Einstellungen: Dienste und Sicherheit sofort neu bewerten (mit dem letzten Bericht)."""
    now = datetime.now(timezone.utc)
    n = 0
    with db.tx() as con:
        cfg = settings(org_id, con)
        for a in con.execute("SELECT * FROM agents WHERE organization_id = %s AND health IS NOT NULL", (org_id,)).fetchall():
            n += evaluate_services(con, a, cfg, now) + evaluate_security(con, a, cfg)
            n += evaluate_updates(con, a, cfg, now)
    from . import threats
    return n + threats.apply_alerts(org_id) + tick(now)


# --------------------------------------------------------------------------- Anzeige

def findings(agent: dict) -> list[tuple[str, str]]:
    """Kurzübersicht für die Agentenseite: (Stufe, Text) aus dem letzten Bericht – unabhängig von Alarmen."""
    out: list[tuple[str, str]] = []
    h = agent.get("health") or {}
    for s in h.get("stopped") or []:
        out.append(("warning", f"Dienst {s['display'] or s['name']} ({s['name']}) läuft nicht"))
    for _k, (sev, _t, msg) in security_findings(agent).items():
        out.append((sev, msg.split(": ", 1)[-1]))
    if agent.get("clock_skew") is not None and abs(agent["clock_skew"]) > 5:
        out.append(("info", f"Uhrzeit weicht {_fmt_skew(agent['clock_skew'])} ab"))
    return out
