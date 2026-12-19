"""0.9.4: Software-Inventar und Update-Status der Agenten – Speichern, Suchen, Warnungen."""
from __future__ import annotations

from psycopg.types.json import Jsonb

from . import db
from .health import REBOOT_DAYS, SECURITY_DAYS  # noqa: F401  (Anzeige in der Software-Übersicht)

MAX_ITEMS = 5000


def _s(v, n: int) -> str:
    return str(v or "").replace("\x00", "")[:n]


def store_software(agent: dict, payload: dict) -> int:
    items = payload.get("items")
    if not isinstance(items, list):
        raise ValueError("Liste „items“ erwartet.")
    rows = []
    for it in items[:MAX_ITEMS]:
        if isinstance(it, dict) and it.get("name"):
            rows.append((agent["id"], _s(it["name"], 200), _s(it.get("version"), 80), _s(it.get("publisher"), 120),
                         _s(it.get("installed"), 20)))
    h = _s(payload.get("hash"), 64)
    with db.tx() as con:
        con.execute("DELETE FROM agent_software WHERE agent_id = %s", (agent["id"],))
        if rows:
            with con.cursor() as cur:
                cur.executemany("INSERT INTO agent_software (agent_id, name, version, publisher, installed) VALUES (%s, %s, %s, %s, %s)", rows)
        con.execute("""UPDATE agents SET software_hash = %s, software_at = now(), software_count = %s, software_refresh = false
                       WHERE id = %s""", (h, len(rows), agent["id"]))
    return len(rows)


def store_updates(agent: dict, payload: dict) -> dict:
    st = payload.get("status") if isinstance(payload.get("status"), dict) else payload
    clean = {
        "source": _s(st.get("source"), 40), "pending": max(0, int(st.get("pending") or 0)),
        "security": max(0, int(st.get("security") or 0)), "reboot_required": bool(st.get("reboot_required")),
        "titles": [_s(t, 200) for t in (st.get("titles") or [])[:60] if isinstance(t, str)],
        "last_installed": _s(st.get("last_installed"), 40) or None, "last_installed_text": _s(st.get("last_installed_text"), 60),
        "error": _s(st.get("error"), 300), "checked_at": _s(st.get("checked_at"), 40),
    }
    with db.tx() as con:
        con.execute(
            """UPDATE agents SET update_status = %s, updates_at = now(),
                   security_since = CASE WHEN %s > 0 THEN COALESCE(security_since, now()) END,
                   reboot_since = CASE WHEN %s THEN COALESCE(reboot_since, now()) END
               WHERE id = %s""",
            (Jsonb(clean), clean["security"], clean["reboot_required"], agent["id"]))
        from . import health
        row = con.execute("SELECT * FROM agents WHERE id = %s", (agent["id"],)).fetchone()
        health.evaluate_updates(con, row, health.settings(row["organization_id"], con))
    return clean


def evaluate() -> int:
    """Updates und Neustart ausstehend bewerten – seit 0.9.7 in ``health`` (sofort als Info, später als Warnung)."""
    from . import health
    return health.evaluate_all_updates()


def software_for(agent_id: int) -> list[dict]:
    return db.all_("SELECT name, version, publisher, installed FROM agent_software WHERE agent_id = %s ORDER BY lower(name), version",
                   (agent_id,))


def search(org_id: int, q: str, limit: int = 500) -> list[dict]:
    q = (q or "").strip()
    if len(q) < 2:
        return []
    like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_").lower() + "%"
    return db.all_("""SELECT s.name, s.version, s.publisher, a.id AS agent_id, a.name AS agent_name, a.hostname, a.online
                      FROM agent_software s JOIN agents a ON a.id = s.agent_id
                      WHERE a.organization_id = %s AND (lower(s.name) LIKE %s OR lower(s.publisher) LIKE %s)
                      ORDER BY lower(s.name), s.version, lower(a.name) LIMIT %s""", (org_id, like, like, limit))


def overview(org_id: int) -> list[dict]:
    return db.all_("""SELECT id, name, hostname, platform, online, update_status, updates_at, security_since, reboot_since,
                             software_count, software_at
                      FROM agents WHERE organization_id = %s AND status = 'active' ORDER BY lower(name)""", (org_id,))
