"""Vorlagen für Gerätetypen (0.9.1): Dienste und Schwellwerte gebündelt, einmal pflegen – auf viele Agenten anwenden.

Zuweisung automatisch nach Plattform (z. B. „alle Linux-Agenten“) oder manuell pro Agent. Es gilt immer der genaueste
Schwellwert: Agent > Vorlage > Organisation (jeweils mit bestimmtem Laufwerk/Dienst vor „alle“).
"""
from __future__ import annotations

from psycopg import errors

from . import db
from .metrics import SERVICE_RE, MetricsError, validate_trigger

PLATFORMS = {"": "nur manuell zuweisen", "windows": "automatisch für alle Windows-Agenten",
             "linux": "automatisch für alle Linux-Agenten"}

EXAMPLES = [
    {"name": "Windows-Server", "description": "Dienste und engere Schwellwerte für Windows-Server.", "auto_platform": "",
     "services": ["EventLog", "W32Time", "WinDefend", "LanmanServer"],
     "triggers": [("disk", "C:", "80", "90", "5"), ("cpu", "*", "85", "95", "15"), ("mem", "*", "90", "96", "15")]},
    {"name": "Linux-Server", "description": "SSH, Zeitplanung und Systemlaufwerk für Linux-Server.", "auto_platform": "",
     "services": ["ssh", "cron"],
     "triggers": [("disk", "/", "80", "90", "5"), ("cpu", "*", "85", "95", "15")]},
    {"name": "Arbeitsplatz", "description": "Lockerere Schwellwerte für Arbeitsplatz-PCs (keine Dienste).", "auto_platform": "",
     "services": [], "triggers": [("cpu", "*", "95", "", "30"), ("mem", "*", "95", "", "30")]},
]


def validate(name: str, description: str, auto_platform: str, services_text: str) -> dict:
    name = name.strip()[:80]
    if not name:
        raise MetricsError("Bitte einen Namen angeben (z. B. „Windows-Server“).")
    if auto_platform not in PLATFORMS:
        raise MetricsError("Unbekannte Zuweisung.")
    services = []
    for s in services_text.replace(",", "\n").splitlines():
        s = s.strip()
        if not s:
            continue
        if not SERVICE_RE.match(s):
            raise MetricsError(f"Ungültiger Dienstname: {s[:40]}")
        if s not in services:
            services.append(s)
    if len(services) > 50:
        raise MetricsError("Höchstens 50 Dienste je Vorlage.")
    return {"name": name, "description": description.strip()[:300], "auto_platform": auto_platform, "services": services}


def save(org_id: int, v: dict, actor: str, template_id: int | None = None) -> int:
    try:
        with db.tx() as con:
            if template_id is None:
                n = con.execute("SELECT count(*) AS n FROM agent_templates WHERE organization_id = %s", (org_id,)).fetchone()["n"]
                if n >= 50:
                    raise MetricsError("Höchstens 50 Vorlagen je Organisation.")
                return int(con.execute(
                    """INSERT INTO agent_templates (organization_id, name, description, auto_platform, services, created_by)
                       VALUES (%s, %s, %s, %s, %s, %s) RETURNING id""",
                    (org_id, v["name"], v["description"], v["auto_platform"], v["services"], actor)).fetchone()["id"])
            if con.execute("""UPDATE agent_templates SET name = %s, description = %s, auto_platform = %s, services = %s,
                              updated_at = now() WHERE id = %s AND organization_id = %s""",
                           (v["name"], v["description"], v["auto_platform"], v["services"], template_id, org_id)).rowcount != 1:
                raise MetricsError("Vorlage nicht gefunden.")
            return template_id
    except errors.UniqueViolation as exc:
        raise MetricsError(f"Eine Vorlage „{v['name']}“ gibt es bereits.") from exc


def get(org_id: int, template_id: int) -> dict | None:
    return db.one("SELECT * FROM agent_templates WHERE id = %s AND organization_id = %s", (template_id, org_id))


def delete(org_id: int, template_id: int) -> dict | None:
    with db.tx() as con:
        return con.execute("DELETE FROM agent_templates WHERE id = %s AND organization_id = %s RETURNING *",
                           (template_id, org_id)).fetchone()


def list_templates(org_id: int) -> list[dict]:
    return db.all_(
        """SELECT t.*,
                  (SELECT count(*) FROM metric_triggers m WHERE m.template_id = t.id) AS trigger_count,
                  (SELECT count(*) FROM agents a WHERE a.organization_id = t.organization_id
                     AND ((t.auto_platform <> '' AND a.platform = t.auto_platform)
                          OR EXISTS (SELECT 1 FROM agent_template_links l WHERE l.template_id = t.id AND l.agent_id = a.id))) AS agent_count
           FROM agent_templates t WHERE t.organization_id = %s ORDER BY lower(t.name)""", (org_id,))


def agents_with_state(org_id: int, template: dict) -> list[dict]:
    """Alle Agenten der Organisation mit Kennzeichen, ob die Vorlage gilt (manuell/automatisch)."""
    return db.all_(
        """SELECT a.id, a.name, a.hostname, a.platform,
                  EXISTS (SELECT 1 FROM agent_template_links l WHERE l.template_id = %s AND l.agent_id = a.id) AS linked,
                  (%s <> '' AND a.platform = %s) AS auto
           FROM agents a WHERE a.organization_id = %s ORDER BY lower(a.name)""",
        (template["id"], template["auto_platform"], template["auto_platform"], org_id))


def set_template_agents(org_id: int, template_id: int, agent_ids: list[int]) -> None:
    with db.tx() as con:
        valid = [r["id"] for r in con.execute("SELECT id FROM agents WHERE organization_id = %s AND id = ANY(%s)",
                                              (org_id, agent_ids))]
        con.execute("DELETE FROM agent_template_links WHERE template_id = %s", (template_id,))
        for aid in valid:
            con.execute("INSERT INTO agent_template_links (agent_id, template_id) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                        (aid, template_id))


def set_agent_templates(org_id: int, agent_id: int, template_ids: list[int]) -> None:
    with db.tx() as con:
        valid = [r["id"] for r in con.execute("SELECT id FROM agent_templates WHERE organization_id = %s AND id = ANY(%s)",
                                              (org_id, template_ids))]
        con.execute("DELETE FROM agent_template_links WHERE agent_id = %s", (agent_id,))
        for tid in valid:
            con.execute("INSERT INTO agent_template_links (agent_id, template_id) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                        (agent_id, tid))


def templates_for_agent(org_id: int, agent: dict) -> list[dict]:
    """Alle Vorlagen mit Kennzeichen „gilt für diesen Agenten“ (manuell oder automatisch)."""
    return db.all_(
        """SELECT t.*, EXISTS (SELECT 1 FROM agent_template_links l WHERE l.template_id = t.id AND l.agent_id = %s) AS linked,
                  (t.auto_platform <> '' AND t.auto_platform = %s) AS auto
           FROM agent_templates t WHERE t.organization_id = %s ORDER BY lower(t.name)""",
        (agent["id"], agent.get("platform") or "", org_id))


def create_examples(org_id: int, actor: str) -> int:
    from .metrics import save_trigger
    n = 0
    for ex in EXAMPLES:
        try:
            tid = save(org_id, validate(ex["name"], ex["description"], ex["auto_platform"], "\n".join(ex["services"])), actor)
        except MetricsError:
            continue                      # gibt es schon
        for metric, sel, warn, crit, dur in ex["triggers"]:
            save_trigger(org_id, validate_trigger(metric, sel, warn, crit, dur), agent_id=None, enabled=True,
                         actor=actor, template_id=tid)
        n += 1
    return n
