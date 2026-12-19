"""Agent-Metriken (0.9.0): Annahme, Zeitreihen, Verdichtung und Trigger.

Ablauf
- Der Agent sendet etwa jede Minute ``/agent/v1/metrics`` mit Zahlenwerten (CPU, RAM, Laufwerke, Netzwerk)
  und dem Zustand der für ihn überwachten Dienste. Zeitstempel setzt der Server (keine Uhrabweichung).
- Rohwerte bleiben 7 Tage, Stundenwerte (Mittel/Min/Max) 90 Tage, Tageswerte 2 Jahre.
- Trigger werten direkt bei der Annahme aus: Ein Zustand gilt erst, wenn **alle** Werte über die
  eingestellte Dauer die Schwelle reißen (wie ``min(…,10m) > 90`` bei Zabbix). Zurück auf normal geht es
  erst mit Abstand zur Schwelle (Hysterese) – so entsteht pro Statuswechsel genau ein Ereignis.
- Ein Agent ohne Daten ändert keine Trigger-Zustände (fehlende Daten sind kein Beweis).
"""
from __future__ import annotations

import math
import re
from datetime import datetime, timedelta, timezone

from psycopg import Connection
from psycopg.types.json import Jsonb

from . import db, maintenance
from .events import add_event

METRICS_SECONDS = 60
MIN_INTERVAL = 30                    # Schutz vor Flut: höchstens alle 30 s ein Messpunkt je Agent
SERVICE_GRACE = 300                  # nach dem Hochfahren / Wiederverbinden 5 min keine neuen Dienst-Meldungen
IDLE_STATES = ("on_demand", "disabled")  # gestoppt, aber planmäßig (Start „Manuell/Bei Bedarf“ bzw. „Deaktiviert“)
MAX_KEYS = 80
MAX_SERVICES = 50
RAW_DAYS, HOURLY_DAYS, DAILY_DAYS = 7, 90, 730
HYSTERESIS = 3.0                     # Prozentpunkte unter der Schwelle, bevor „wieder normal“ gilt
COVERAGE_SLACK = 75                  # Sekunden Toleranz, damit die Dauer als „vollständig gemessen“ gilt

PCT_KEYS = ("cpu", "mem", "swap")
KEY_RE = re.compile(r"^(cpu|mem|swap|load1|net_rx|net_tx|disk:[^\x00-\x1f]{1,64}|svc:[A-Za-z0-9_.@:\- ]{1,120})$")
SERVICE_RE = re.compile(r"^[A-Za-z0-9_.@:\- ]{1,120}$")
METRIC_LABELS = {"cpu": "CPU-Auslastung", "mem": "Arbeitsspeicher", "disk": "Laufwerk", "service": "Dienst",
                 "swap": "Auslagerung (Swap)", "load": "Systemlast je CPU"}
METRIC_KEY = {"swap": "swap", "load": "load1"}       # 0.9.7: Metrik → Schlüssel in den Messwerten
SEVERITY_ORDER = {None: 0, "warning": 1, "critical": 2}


class MetricsError(ValueError):
    pass


# --------------------------------------------------------------------------- Annahme

def _num(v) -> float | None:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    v = float(v)
    return v if math.isfinite(v) else None


def clean_payload(agent: dict, payload: dict) -> tuple[dict, dict, dict]:
    """→ (Zahlenwerte für die Zeitreihe, Dienstzustände, Zusatzinfos). Unbekanntes wird verworfen."""
    values: dict[str, float] = {}
    raw = payload.get("values") if isinstance(payload.get("values"), dict) else {}
    for k, v in list(raw.items())[:MAX_KEYS]:
        n = _num(v)
        if n is None or not isinstance(k, str) or not KEY_RE.match(k) or k.startswith("svc:"):
            continue
        if k in PCT_KEYS or k.startswith("disk:"):
            n = min(100.0, max(0.0, n))
        elif k in ("net_rx", "net_tx"):
            n = max(0.0, min(n, 1e12))
        elif k == "load1":
            n = max(0.0, min(n, 1000.0))
        values[k] = round(n, 3)
    watched = set(agent.get("watched_services") or [])
    services: dict[str, str] = {}
    svc = payload.get("services") if isinstance(payload.get("services"), dict) else {}
    start_types = {s.get("name"): s.get("start") for s in ((agent.get("inventory") or {}).get("services") or [])
                   if isinstance(s, dict)}
    for name, state in list(svc.items())[:MAX_SERVICES]:
        if name in watched and isinstance(state, str):
            services[name] = state[:20].lower() or "unknown"
            if services[name] == "stopped" and start_types.get(name) in ("manual", "disabled"):
                # ältere Agenten melden den Starttyp nur im Inventar
                services[name] = "on_demand" if start_types[name] == "manual" else "disabled"
            if services[name] not in ("unknown", "invalid") + IDLE_STATES:
                # „unbekannt“ ist fehlende Daten; „bei Bedarf“/„deaktiviert“ ist planmäßig – beides keine Störung
                values[f"svc:{name}"] = 1.0 if services[name] == "running" else 0.0
    info: dict = {}
    up = _num(payload.get("uptime"))
    if up is not None and 0 <= up < 10 * 365 * 86400:
        info["uptime"] = int(up)
    disks = payload.get("disks") if isinstance(payload.get("disks"), dict) else {}
    info["disks"] = {}
    for mount, d in list(disks.items())[:20]:
        if isinstance(mount, str) and isinstance(d, dict) and len(mount) <= 64:
            total, free = _num(d.get("total")), _num(d.get("free"))
            if total is not None and free is not None:
                info["disks"][mount] = {"total": int(total), "free": int(free)}
    return values, services, info


def ingest(agent: dict, payload: dict) -> dict:
    payload = payload if isinstance(payload, dict) else {}
    with db.tx() as con:
        row = con.execute("SELECT * FROM agents WHERE id = %s FOR UPDATE", (agent["id"],)).fetchone()
        if not row:
            raise MetricsError("Agent unbekannt.")
        watched = effective_services(con, row)
        row = {**row, "watched_services": watched}
        if row["metrics_at"] and (datetime.now(timezone.utc) - row["metrics_at"]).total_seconds() < MIN_INTERVAL:
            return {"accepted": False, "next_seconds": METRICS_SECONDS, "services": watched}
        values, services, info = clean_payload(row, payload)
        if not values:
            return {"accepted": False, "next_seconds": METRICS_SECONDS, "services": watched}
        con.execute("INSERT INTO metric_samples (agent_id, ts, data) VALUES (%s, now(), %s) ON CONFLICT DO NOTHING",
                    (row["id"], Jsonb(values)))
        con.execute("UPDATE agents SET last_metrics = %s, metrics_at = now() WHERE id = %s",
                    (Jsonb({"values": values, "services": services, **info}), row["id"]))
        evaluate(con, row, uptime=info.get("uptime"),
                 idle={f"svc:{n}" for n, st in services.items() if st in IDLE_STATES})
        from . import health                     # 0.9.7: Neustart erkennen, Uhrzeitabweichung
        health.on_metrics(con, row, info, _num(payload.get("clock")))
    return {"accepted": True, "next_seconds": METRICS_SECONDS, "services": watched}


# --------------------------------------------------------------------------- Trigger

def _subject_label(metric: str, subject: str) -> str:
    if metric == "disk":
        return f"Laufwerk {subject.split(':', 1)[1]}"
    if metric == "service":
        return f"Dienst {subject.split(':', 1)[1]}"
    return METRIC_LABELS[metric]


def _num_de(v: float, digits: int = 2) -> str:
    return f"{v:.{digits}f}".replace(".", ",")


def _fmt_value(metric: str, v: float | None) -> str:
    if v is None:
        return "–"
    if metric == "service":
        return "läuft" if v >= 1 else "läuft nicht"
    if metric == "load":
        return _num_de(v)
    return f"{v:.0f} %"


def fmt_duration(sec: int) -> str:
    if sec <= 0:
        return "sofort"
    if sec % 3600 == 0:
        return f"{sec // 3600} h"
    if sec % 60 == 0:
        return f"{sec // 60} min"
    return f"{sec} s"


def _subjects(metric: str, latest: dict, watched: list[str]) -> list[str]:
    if metric in ("cpu", "mem"):
        return [metric] if metric in latest else []
    if metric in METRIC_KEY:
        return [METRIC_KEY[metric]] if METRIC_KEY[metric] in latest else []
    if metric == "disk":
        return [k for k in latest if k.startswith("disk:")]
    return [f"svc:{s}" for s in watched]


def _matches(t: dict, subject: str) -> bool:
    return t["selector"] == "*" or subject.split(":", 1)[-1].lower() == t["selector"].lower()


def resolve(triggers: list[dict], agent_id: int, metric: str, subject: str) -> dict | None:
    """Der spezifischste Trigger gewinnt: Agent > Vorlage > Organisation, jeweils mit Auswahl vor „alle“."""
    best, best_rank = None, -1
    for t in triggers:
        if t["metric"] != metric or not _matches(t, subject):
            continue
        if t["agent_id"] is not None and t["agent_id"] != agent_id:
            continue
        scope = 4 if t["agent_id"] is not None else 2 if t.get("template_id") is not None else 0
        rank = scope + (1 if t["selector"] != "*" else 0)
        if rank > best_rank:
            best, best_rank = t, rank
    return best


def _breach(metric: str, value: float, threshold: float) -> bool:
    return value < threshold if metric == "service" else value >= threshold


def _cleared(metric: str, value: float | None, threshold: float) -> bool:
    if value is None:
        return False
    return value >= threshold if metric == "service" else value < threshold - HYSTERESIS


def assess(t: dict, subject: str, samples: list[tuple[datetime, dict]], current: str | None,
           now: datetime | None = None) -> tuple[str | None, float | None]:
    """→ (Schweregrad oder None, aktueller Wert). ``samples`` aufsteigend nach Zeit."""
    now = now or datetime.now(timezone.utc)
    metric, dur = t["metric"], int(t["duration_seconds"])
    latest = samples[-1][1].get(subject) if samples else None
    window = [(ts, d) for ts, d in samples if ts > now - timedelta(seconds=dur + 30)] if dur else samples[-1:]
    covered = bool(window) and (dur == 0 or window[0][0] <= now - timedelta(seconds=max(0, dur - COVERAGE_SLACK)))

    def breached(thr) -> bool:
        if thr is None or not covered:
            return False
        vals = [d.get(subject) for _, d in window]
        return all(v is not None and _breach(metric, v, thr) for v in vals)

    target = "critical" if breached(t["crit_threshold"]) else "warning" if breached(t["warn_threshold"]) else None
    if current and SEVERITY_ORDER[target] < SEVERITY_ORDER[current]:
        thr_cur = t["crit_threshold"] if current == "critical" else t["warn_threshold"]
        if thr_cur is not None and not _cleared(metric, latest, thr_cur):
            target = current
        elif current == "critical" and target is None and t["warn_threshold"] is not None \
                and not _cleared(metric, latest, t["warn_threshold"]):
            target = "warning"
    return target, latest


def _message(agent: dict, t: dict, subject: str, severity: str | None, value: float | None) -> str:
    label = _subject_label(t["metric"], subject)
    if severity is None:
        if t["metric"] == "service":
            return f"{agent['name']}: {label} läuft wieder."
        return f"{agent['name']}: {label} wieder normal ({_fmt_value(t['metric'], value)})."
    if t["metric"] == "service":
        return f"{agent['name']}: {label} läuft nicht (seit {fmt_duration(int(t['duration_seconds']))})."
    thr = t["crit_threshold"] if severity == "critical" else t["warn_threshold"]
    level = "kritisch" if severity == "critical" else "Warnung"
    if t["metric"] == "load":
        return (f"{agent['name']}: Systemlast {_fmt_value('load', value)} je CPU-Kern "
                f"({level} ab {_num_de(thr, 1)}, seit {fmt_duration(int(t['duration_seconds']))}).")
    what = "belegt" if t["metric"] in ("disk", "swap") else "ausgelastet" if t["metric"] == "cpu" else "belegt"
    return (f"{agent['name']}: {label} {_fmt_value(t['metric'], value)} {what} "
            f"({level} ab {thr:.0f} %, seit {fmt_duration(int(t['duration_seconds']))}).")


def _event_type(severity: str | None) -> str:
    return {"critical": "metric_critical", "warning": "metric_warning"}.get(severity, "metric_ok")


def agent_templates(con: Connection, agent: dict) -> list[dict]:
    """Vorlagen eines Agenten: manuell zugewiesene + automatisch nach Plattform (Windows/Linux)."""
    return con.execute(
        """SELECT t.* FROM agent_templates t WHERE t.organization_id = %s
             AND ((t.auto_platform <> '' AND t.auto_platform = %s)
                  OR EXISTS (SELECT 1 FROM agent_template_links l WHERE l.template_id = t.id AND l.agent_id = %s))
           ORDER BY t.id""", (agent["organization_id"], agent.get("platform") or "", agent["id"])).fetchall()


def effective_services(con: Connection, agent: dict) -> list[str]:
    """Überwachte Dienste = eigene Auswahl des Agenten + Dienste aus seinen Vorlagen."""
    own = con.execute("SELECT watched_services FROM agents WHERE id = %s", (agent["id"],)).fetchone()
    out = list((own or {}).get("watched_services") or [])
    for t in agent_templates(con, agent):
        out += [s for s in (t["services"] or []) if s not in out]
    return out[:MAX_SERVICES]


def org_triggers(con: Connection, org_id: int, agent: dict | int | None = None) -> list[dict]:
    if agent is None:
        return con.execute("SELECT * FROM metric_triggers WHERE organization_id = %s ORDER BY id", (org_id,)).fetchall()
    if isinstance(agent, int):
        agent = con.execute("SELECT * FROM agents WHERE id = %s AND organization_id = %s", (agent, org_id)).fetchone()
        if not agent:
            return []
    tids = [t["id"] for t in agent_templates(con, agent)]
    return con.execute("""SELECT * FROM metric_triggers WHERE organization_id = %s
                            AND ((agent_id IS NULL AND template_id IS NULL) OR agent_id = %s OR template_id = ANY(%s))
                          ORDER BY id""", (org_id, agent["id"], tids)).fetchall()


def in_service_grace(agent: dict, uptime: int | None, now: datetime) -> bool:
    """Gerät gerade erst (wieder) da? Viele Dienste starten verzögert – noch keine neuen Dienst-Meldungen.
    Die Betriebszeit allein reicht nicht: Beim Windows-Schnellstart läuft sie nach dem Herunterfahren weiter."""
    if uptime is not None and uptime < SERVICE_GRACE:
        return True
    since = agent.get("online_since")
    if since is not None and (now - since).total_seconds() < SERVICE_GRACE:
        return True
    return agent.get("shutdown_at") is not None          # Abmeldung läuft: Dienste werden gerade beendet


def evaluate(con: Connection, agent: dict, now: datetime | None = None, uptime: int | None = None,
             idle: set[str] | None = None) -> list[tuple]:
    """Wertet alle Trigger des Agenten aus und schreibt Zustandswechsel als Ereignisse. → Liste der Wechsel."""
    now = now or datetime.now(timezone.utc)
    grace = in_service_grace(agent, uptime, now)
    triggers = org_triggers(con, agent["organization_id"], agent)
    max_dur = max([int(t["duration_seconds"]) for t in triggers] + [0])
    samples = [(r["ts"], r["data"]) for r in con.execute(
        "SELECT ts, data FROM metric_samples WHERE agent_id = %s AND ts > %s ORDER BY ts",
        (agent["id"], now - timedelta(seconds=max_dur + 120)))]
    states = {(r["trigger_id"], r["subject"]): r for r in con.execute(
        "SELECT * FROM trigger_states WHERE agent_id = %s", (agent["id"],))}
    changes = []
    seen = set()
    if samples:
        latest = samples[-1][1]
        watched = effective_services(con, agent)
        for metric in ("cpu", "mem", "swap", "load", "disk", "service"):
            for subject in _subjects(metric, latest, watched):
                t = resolve(triggers, agent["id"], metric, subject)
                if not t or not t["enabled"]:
                    continue
                key = (t["id"], subject)
                seen.add(key)
                st = states.get(key)
                cur = st["severity"] if st else None
                sev, value = assess(t, subject, samples, cur, now)
                if metric == "service" and subject in (idle or ()):
                    sev = None                               # planmäßig gestoppt (bei Bedarf/deaktiviert) → keine Störung
                elif metric == "service" and grace and cur is None and sev is not None:
                    sev = None                               # Schonfrist: neue Dienst-Störung noch nicht melden
                if sev == cur:
                    if st:
                        con.execute("UPDATE trigger_states SET value = %s, updated_at = now() WHERE trigger_id = %s AND agent_id = %s AND subject = %s",
                                    (value, t["id"], agent["id"], subject))
                    continue
                if sev is None:
                    con.execute("DELETE FROM trigger_states WHERE trigger_id = %s AND agent_id = %s AND subject = %s",
                                (t["id"], agent["id"], subject))
                else:
                    con.execute("""INSERT INTO trigger_states (trigger_id, agent_id, subject, severity, value)
                                   VALUES (%s, %s, %s, %s, %s)
                                   ON CONFLICT (trigger_id, agent_id, subject) DO UPDATE
                                   SET severity = EXCLUDED.severity, value = EXCLUDED.value, since = now(), updated_at = now()""",
                                (t["id"], agent["id"], subject, sev, value))
                add_event(con, org_id=agent["organization_id"], agent_id=agent["id"], event_type=_event_type(sev),
                          message=(f"{agent['name']}: {_subject_label('service', subject)} startet nur bei Bedarf "
                                   f"bzw. ist deaktiviert – gestoppt ist hier normal, Meldung aufgehoben."
                                   if sev is None and subject in (idle or ()) else _message(agent, t, subject, sev, value)),
                          old_status=cur or "ok", new_status=sev or "ok",
                          alert_key=f"metric:{agent['id']}:{t['id']}:{subject}",
                          title=f"{agent['name']} · {_subject_label(t['metric'], subject)}")
                changes.append((t["id"], subject, cur, sev))
    # Zustände, die nicht mehr gelten (Trigger deaktiviert/ersetzt, Laufwerk/Dienst nicht mehr überwacht)
    if samples:
        for key, st in states.items():
            if key in seen:
                continue
            con.execute("DELETE FROM trigger_states WHERE trigger_id = %s AND agent_id = %s AND subject = %s",
                        (st["trigger_id"], agent["id"], st["subject"]))
            label = _subject_label(_metric_of(st["subject"]), st["subject"])
            add_event(con, org_id=agent["organization_id"], agent_id=agent["id"], event_type="metric_ok",
                      message=f"{agent['name']}: {label} wird nicht mehr überwacht – Meldung aufgehoben.",
                      old_status=st["severity"], new_status="ok",
                      alert_key=f"metric:{agent['id']}:{st['trigger_id']}:{st['subject']}")
            changes.append((st["trigger_id"], st["subject"], st["severity"], None))
    return changes


def _metric_of(subject: str) -> str:
    if subject.startswith("disk:"):
        return "disk"
    if subject.startswith("svc:"):
        return "service"
    if subject == "load1":
        return "load"
    return subject if subject in METRIC_LABELS else "cpu"


def active_problems(org_id: int) -> list[dict]:
    return db.all_(
        """SELECT s.*, t.metric, t.warn_threshold, t.crit_threshold, t.duration_seconds, a.name AS agent_name, a.hostname,
                  a.online AS agent_online, a.status AS agent_status
           FROM trigger_states s JOIN metric_triggers t ON t.id = s.trigger_id JOIN agents a ON a.id = s.agent_id
           WHERE a.organization_id = %s ORDER BY s.severity DESC, s.since""", (org_id,))


def problem_label(p: dict) -> str:
    return _subject_label(p["metric"], p["subject"])


def problem_summary(p: dict) -> str:
    if p["metric"] == "service":
        return "läuft nicht"
    thr = p["crit_threshold"] if p["severity"] == "critical" else p["warn_threshold"]
    if thr is None:
        return _fmt_value(p["metric"], p["value"])
    if p["metric"] == "load":
        return f"{_fmt_value('load', p['value'])} je Kern (Schwelle {_num_de(thr, 1)})"
    return f"{_fmt_value(p['metric'], p['value'])} (Schwelle {thr:.0f} %)"


# --------------------------------------------------------------------------- Trigger verwalten

def validate_trigger(metric: str, selector: str, warn: str, crit: str, duration_min: str, severity: str = "critical") -> dict:
    if metric not in METRIC_LABELS:
        raise MetricsError("Unbekannte Metrik.")
    selector = (selector or "").strip() or "*"
    if len(selector) > 120 or (selector != "*" and not SERVICE_RE.match(selector.replace("\\", "").replace("/", "_"))):
        raise MetricsError("Ungültige Auswahl (Laufwerk oder Dienstname).")
    if metric in ("cpu", "mem", "swap", "load"):
        selector = "*"
    if metric == "disk" and selector != "*":
        selector = selector.rstrip("\\") if len(selector) > 1 else selector
    try:
        dur = int(round(float(str(duration_min).replace(",", ".") or "0") * 60))
    except ValueError as exc:
        raise MetricsError("Dauer bitte in Minuten angeben.") from exc
    if not 0 <= dur <= 86400:
        raise MetricsError("Die Dauer muss zwischen 0 und 1440 Minuten liegen.")
    if metric == "service":
        w, c = (1.0, None) if severity == "warning" else (None, 1.0)
        return {"metric": metric, "selector": selector, "warn_threshold": w, "crit_threshold": c, "duration_seconds": dur}

    def pct(v: str) -> float | None:
        v = (v or "").strip().replace(",", ".").rstrip("%").strip()
        if not v:
            return None
        try:
            f = float(v)
        except ValueError as exc:
            raise MetricsError("Schwellwerte bitte als Zahl angeben." if metric == "load" else
                               "Schwellwerte bitte als Zahl in Prozent angeben.") from exc
        if metric == "load":
            if not 0.1 <= f <= 100:
                raise MetricsError("Die Systemlast je CPU-Kern muss zwischen 0,1 und 100 liegen.")
            return f
        if not 1 <= f <= 100:
            raise MetricsError("Schwellwerte müssen zwischen 1 und 100 % liegen.")
        return f

    w, c = pct(warn), pct(crit)
    if w is None and c is None:
        raise MetricsError("Bitte mindestens eine Schwelle (Warnung oder Kritisch) angeben.")
    if w is not None and c is not None and c <= w:
        raise MetricsError("Die kritische Schwelle muss über der Warnschwelle liegen.")
    return {"metric": metric, "selector": selector, "warn_threshold": w, "crit_threshold": c, "duration_seconds": dur}


def save_trigger(org_id: int, values: dict, *, agent_id: int | None, enabled: bool, actor: str,
                 trigger_id: int | None = None, template_id: int | None = None) -> int:
    from psycopg import errors
    try:
        with db.tx() as con:
            if agent_id is not None and not con.execute("SELECT 1 FROM agents WHERE id = %s AND organization_id = %s",
                                                        (agent_id, org_id)).fetchone():
                raise MetricsError("Agent nicht gefunden.")
            if template_id is not None and not con.execute("SELECT 1 FROM agent_templates WHERE id = %s AND organization_id = %s",
                                                           (template_id, org_id)).fetchone():
                raise MetricsError("Vorlage nicht gefunden.")
            if trigger_id is None:
                return int(con.execute(
                    """INSERT INTO metric_triggers (organization_id, agent_id, template_id, metric, selector, warn_threshold,
                                                    crit_threshold, duration_seconds, enabled, created_by)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id""",
                    (org_id, agent_id, template_id, values["metric"], values["selector"], values["warn_threshold"],
                     values["crit_threshold"], values["duration_seconds"], enabled, actor)).fetchone()["id"])
            n = con.execute(
                """UPDATE metric_triggers SET warn_threshold = %s, crit_threshold = %s, duration_seconds = %s, enabled = %s,
                          updated_at = now() WHERE id = %s AND organization_id = %s""",
                (values["warn_threshold"], values["crit_threshold"], values["duration_seconds"], enabled, trigger_id, org_id)).rowcount
            if n != 1:
                raise MetricsError("Trigger nicht gefunden.")
            return trigger_id
    except errors.UniqueViolation as exc:
        raise MetricsError("Für diese Metrik, Auswahl und diesen Geltungsbereich gibt es bereits einen Trigger – bitte den bestehenden bearbeiten.") from exc


def get_trigger(org_id: int, trigger_id: int) -> dict | None:
    return db.one("SELECT * FROM metric_triggers WHERE id = %s AND organization_id = %s", (trigger_id, org_id))


def delete_trigger(org_id: int, trigger_id: int) -> dict | None:
    """Löscht den Trigger; offene Meldungen daraus werden mit „aufgehoben“ abgeschlossen."""
    with db.tx() as con:
        open_states = con.execute(
            """SELECT s.*, a.name AS agent_name, a.organization_id FROM trigger_states s JOIN agents a ON a.id = s.agent_id
               JOIN metric_triggers t ON t.id = s.trigger_id WHERE t.id = %s AND t.organization_id = %s""",
            (trigger_id, org_id)).fetchall()
        t = con.execute("DELETE FROM metric_triggers WHERE id = %s AND organization_id = %s RETURNING *",
                        (trigger_id, org_id)).fetchone()
        for st in open_states if t else []:
            add_event(con, org_id=org_id, agent_id=st["agent_id"], event_type="metric_ok",
                      message=f"{st['agent_name']}: {_subject_label(t['metric'], st['subject'])} – Schwellwert gelöscht, Meldung aufgehoben.",
                      old_status=st["severity"], new_status="ok",
                      alert_key=f"metric:{st['agent_id']}:{trigger_id}:{st['subject']}")
        return t


def list_triggers(org_id: int) -> list[dict]:
    return db.all_("""SELECT t.*, a.name AS agent_name, tp.name AS template_name,
                             (SELECT count(*) FROM trigger_states s WHERE s.trigger_id = t.id) AS active
                      FROM metric_triggers t LEFT JOIN agents a ON a.id = t.agent_id
                      LEFT JOIN agent_templates tp ON tp.id = t.template_id
                      WHERE t.organization_id = %s
                      ORDER BY (t.agent_id IS NOT NULL), (t.template_id IS NOT NULL), lower(tp.name), lower(a.name),
                               array_position(ARRAY['cpu','mem','swap','load','disk','service'], t.metric), t.selector""",
                   (org_id,))


def set_watched_services(org_id: int, agent_id: int, names: list[str]) -> list[str]:
    clean = []
    for n in names:
        n = n.strip()
        if not n:
            continue
        if not SERVICE_RE.match(n):
            raise MetricsError(f"Ungültiger Dienstname: {n[:40]}")
        if n not in clean:
            clean.append(n)
    if len(clean) > MAX_SERVICES:
        raise MetricsError(f"Höchstens {MAX_SERVICES} Dienste je Agent.")
    with db.tx() as con:
        con.execute("UPDATE agents SET watched_services = %s, updated_at = now() WHERE id = %s AND organization_id = %s",
                    (clean, agent_id, org_id))
    return clean


# --------------------------------------------------------------------------- Zeitreihen für Graphen

RANGES = {"24h": (timedelta(hours=24), "raw"), "7d": (timedelta(days=7), "h"), "30d": (timedelta(days=30), "h"),
          "1y": (timedelta(days=365), "d")}


def _hourly_live_sql() -> str:
    return """SELECT date_trunc('hour', s.ts, 'UTC') AS bucket, kv.key,
                     avg((kv.value)::text::float8) AS av, min((kv.value)::text::float8) AS mn, max((kv.value)::text::float8) AS mx
              FROM metric_samples s, jsonb_each(s.data) kv
              WHERE s.agent_id = %s AND s.ts >= %s AND jsonb_typeof(kv.value) = 'number'
              GROUP BY 1, 2"""


def series(agent_id: int, rng: str = "24h", now: datetime | None = None) -> dict:
    """→ {'range', 'level', 'from', 'to', 'points': [{'t': unix, 'v': {key: wert | [mittel, min, max]}}]}"""
    span, level = RANGES.get(rng, RANGES["24h"])
    now = now or datetime.now(timezone.utc)
    start = now - span
    points: dict[float, dict] = {}
    if level == "raw":
        for r in db.all_("SELECT ts, data FROM metric_samples WHERE agent_id = %s AND ts >= %s ORDER BY ts", (agent_id, start)):
            points[r["ts"].timestamp()] = {k: v for k, v in r["data"].items() if isinstance(v, (int, float))}
    else:
        state = db.one("SELECT done_until FROM metric_rollup_state WHERE level = %s", (level,))
        done = state["done_until"] if state else start
        for r in db.all_("SELECT bucket, data FROM metric_rollups WHERE agent_id = %s AND level = %s AND bucket >= %s AND bucket < %s ORDER BY bucket",
                         (agent_id, level, start, done)):
            points[r["bucket"].timestamp()] = r["data"]
        if level == "h":
            for r in db.all_(_hourly_live_sql(), (agent_id, max(done, start))):
                points.setdefault(r["bucket"].timestamp(), {})[r["key"]] = [round(r["av"], 2), r["mn"], r["mx"]]
        else:
            tz = maintenance.local_tz().key
            hourly = db.one("SELECT done_until FROM metric_rollup_state WHERE level = 'h'")
            h_done = hourly["done_until"] if hourly else done
            rows = db.all_(
                f"""SELECT date_trunc('day', bucket, %s) AS day, key, avg(av) AS av, min(mn) AS mn, max(mx) AS mx FROM (
                        SELECT r.bucket, kv.key, (kv.value->>0)::float8 AS av, (kv.value->>1)::float8 AS mn, (kv.value->>2)::float8 AS mx
                        FROM metric_rollups r, jsonb_each(r.data) kv WHERE r.agent_id = %s AND r.level = 'h' AND r.bucket >= %s
                        UNION ALL
                        SELECT bucket, key, av, mn, mx FROM ({_hourly_live_sql()}) live
                    ) x GROUP BY 1, 2""", (tz, agent_id, done, agent_id, max(h_done, done)))
            for r in rows:
                points.setdefault(r["day"].timestamp(), {})[r["key"]] = [round(r["av"], 2), r["mn"], r["mx"]]
    return {"range": rng if rng in RANGES else "24h", "level": level, "from": start.timestamp(), "to": now.timestamp(),
            "points": [{"t": t, "v": points[t]} for t in sorted(points)]}


# --------------------------------------------------------------------------- Verdichtung (Worker)

_ROLLUP_LOCK = 7_340_090


def rollup(now: datetime | None = None) -> dict:
    """Stunden- und Tageswerte bilden und Altdaten löschen. Mehrere Worker: nur einer arbeitet."""
    now = now or datetime.now(timezone.utc)
    out = {"hours": 0, "days": 0, "deleted": 0}
    tz = maintenance.local_tz().key
    with db.tx() as con:
        if not con.execute("SELECT pg_try_advisory_xact_lock(%s) AS ok", (_ROLLUP_LOCK,)).fetchone()["ok"]:
            return out
        hour_end = con.execute("SELECT date_trunc('hour', %s::timestamptz, 'UTC') AS t", (now,)).fetchone()["t"]
        st = con.execute("SELECT done_until FROM metric_rollup_state WHERE level = 'h'").fetchone()
        start = st["done_until"] if st else con.execute(
            "SELECT date_trunc('hour', min(ts), 'UTC') AS t FROM metric_samples").fetchone()["t"]
        if start is not None and start < hour_end:
            out["hours"] = con.execute(
                """INSERT INTO metric_rollups (agent_id, level, bucket, data)
                   SELECT agent_id, 'h', bucket, jsonb_object_agg(key, jsonb_build_array(round(av::numeric, 2), mn, mx))
                   FROM (SELECT s.agent_id, date_trunc('hour', s.ts, 'UTC') AS bucket, kv.key,
                                avg((kv.value)::text::float8) AS av, min((kv.value)::text::float8) AS mn, max((kv.value)::text::float8) AS mx
                         FROM metric_samples s, jsonb_each(s.data) kv
                         WHERE s.ts >= %s AND s.ts < %s AND jsonb_typeof(kv.value) = 'number'
                         GROUP BY 1, 2, 3) x
                   GROUP BY agent_id, bucket
                   ON CONFLICT (agent_id, level, bucket) DO UPDATE SET data = EXCLUDED.data""", (start, hour_end)).rowcount
        if start is not None or st:
            con.execute("""INSERT INTO metric_rollup_state (level, done_until) VALUES ('h', %s)
                           ON CONFLICT (level) DO UPDATE SET done_until = GREATEST(metric_rollup_state.done_until, EXCLUDED.done_until)""",
                        (hour_end,))
        day_end = con.execute("SELECT date_trunc('day', %s::timestamptz, %s) AS t", (now, tz)).fetchone()["t"]
        dst = con.execute("SELECT done_until FROM metric_rollup_state WHERE level = 'd'").fetchone()
        dstart = dst["done_until"] if dst else con.execute(
            "SELECT date_trunc('day', min(bucket), %s) AS t FROM metric_rollups WHERE level = 'h'", (tz,)).fetchone()["t"]
        if dstart is not None and dstart < day_end:
            out["days"] = con.execute(
                """INSERT INTO metric_rollups (agent_id, level, bucket, data)
                   SELECT agent_id, 'd', day, jsonb_object_agg(key, jsonb_build_array(round(av::numeric, 2), mn, mx))
                   FROM (SELECT r.agent_id, date_trunc('day', r.bucket, %s) AS day, kv.key,
                                avg((kv.value->>0)::float8) AS av, min((kv.value->>1)::float8) AS mn, max((kv.value->>2)::float8) AS mx
                         FROM metric_rollups r, jsonb_each(r.data) kv
                         WHERE r.level = 'h' AND r.bucket >= %s AND r.bucket < %s
                         GROUP BY 1, 2, 3) x
                   GROUP BY agent_id, day
                   ON CONFLICT (agent_id, level, bucket) DO UPDATE SET data = EXCLUDED.data""", (tz, dstart, day_end)).rowcount
            con.execute("""INSERT INTO metric_rollup_state (level, done_until) VALUES ('d', %s)
                           ON CONFLICT (level) DO UPDATE SET done_until = GREATEST(metric_rollup_state.done_until, EXCLUDED.done_until)""",
                        (day_end,))
        out["deleted"] += con.execute("DELETE FROM metric_samples WHERE ts < %s", (now - timedelta(days=RAW_DAYS),)).rowcount
        out["deleted"] += con.execute("DELETE FROM metric_rollups WHERE level = 'h' AND bucket < %s",
                                      (now - timedelta(days=HOURLY_DAYS),)).rowcount
        out["deleted"] += con.execute("DELETE FROM metric_rollups WHERE level = 'd' AND bucket < %s",
                                      (now - timedelta(days=DAILY_DAYS),)).rowcount
    return out
