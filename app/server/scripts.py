"""0.9.4: Skriptbibliothek – Skripte zentral ablegen und auf Geräten ausführen.

Sicherheitsregeln
- **Aus, bis ein Org-Admin es einschaltet** (pro Organisation). Ausführen und Bearbeiten nur Techniker/Org-Admins.
- Jeder Auftrag wird vom Server **einzeln signiert** (Ed25519, eigener Schlüssel dieser Neacon-Installation). Der Agent
  merkt sich den öffentlichen Schlüssel beim ersten Kontakt und führt nur Aufträge aus, die damit signiert, für ihn
  bestimmt und nicht abgelaufen sind. Unter Linux prüft ein eigener Root-Dienst die Signatur ein zweites Mal – der
  eingeschränkte Agent-Benutzer kann sich so keine Root-Rechte verschaffen.
- Windows: Skripte laufen als SYSTEM, Linux: als root. Ausgabe (max. 64 KB) und Rückgabewert landen im Protokoll,
  jeder Lauf im Audit-Log. Auf einem Gerät lässt sich die Ausführung lokal sperren (Setup /NOSCRIPTS=1 bzw.
  install.sh --no-scripts).
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import time

from psycopg.types.json import Jsonb

from . import db
from .security import decrypt, encrypt

SHELLS = {"powershell": ("PowerShell", "windows"), "cmd": ("Eingabeaufforderung (cmd)", "windows"),
          "bash": ("Bash", "linux"), "sh": ("sh", "linux")}
MAX_BODY = 64 * 1024
MAX_OUTPUT = 64 * 1024
MIN_AGENT = (0, 9, 4)
GRACE_MINUTES = 15            # so lange darf ein Agent nach Ablauf der Laufzeit noch anfangen (offline, Neustart …)

# Früher fest eingebaute Beispiele – seit 0.9.5 Teil des Skriptkatalogs (app/server/script_catalog.py)
EXAMPLE_KEYS = ["win-systeminfo", "win-print-spooler", "win-network-check", "lx-disk-usage", "lx-updates-install"]


class ScriptError(ValueError):
    pass


def _version(v: str) -> tuple:
    try:
        return tuple(int(x) for x in (v or "0").split(".")[:3])
    except ValueError:
        return (0,)


# --------------------------------------------------------------------------- Signaturschlüssel

def _private_key():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    row = db.one("SELECT value FROM platform_settings WHERE key = 'script_signing_key'")
    if row and row["value"]:
        return Ed25519PrivateKey.from_private_bytes(base64.b64decode(decrypt(row["value"])))
    key = Ed25519PrivateKey.generate()
    raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    with db.tx() as con:
        con.execute("""INSERT INTO platform_settings (key, value) VALUES ('script_signing_key', %s)
                       ON CONFLICT (key) DO NOTHING""", (encrypt(base64.b64encode(raw).decode()),))
    return _private_key() if row is None else key


def public_key() -> str:
    """Öffentlicher Schlüssel (Base64) – bekommt jeder Agent im Heartbeat und merkt ihn sich."""
    from cryptography.hazmat.primitives import serialization
    return base64.b64encode(_private_key().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign(payload: dict) -> dict:
    raw = canonical(payload)
    return {"script": raw.decode("utf-8"), "sig": base64.b64encode(_private_key().sign(raw)).decode()}


# --------------------------------------------------------------------------- Bibliothek

def validate(name: str, description: str, shell: str, body: str, timeout) -> dict:
    name = " ".join(str(name or "").split())[:80]
    if not name:
        raise ScriptError("Bitte einen Namen angeben.")
    if shell not in SHELLS:
        raise ScriptError("Unbekannte Skriptsprache.")
    body = str(body or "").replace("\r\n", "\n")
    if not body.strip():
        raise ScriptError("Das Skript ist leer.")
    if len(body.encode("utf-8")) > MAX_BODY:
        raise ScriptError("Skript zu lang (höchstens 64 KB).")
    try:
        timeout = int(timeout or 300)
    except (TypeError, ValueError) as exc:
        raise ScriptError("Laufzeit bitte in Sekunden angeben.") from exc
    if not 5 <= timeout <= 3600:
        raise ScriptError("Laufzeit: 5 Sekunden bis 60 Minuten.")
    return {"name": name, "description": str(description or "").strip()[:300], "shell": shell, "body": body, "timeout": timeout}


def save(org_id: int, data: dict, actor: str, script_id: int | None = None) -> int:
    with db.tx() as con:
        if con.execute("SELECT 1 FROM scripts WHERE organization_id = %s AND lower(name) = lower(%s) AND id IS DISTINCT FROM %s",
                       (org_id, data["name"], script_id)).fetchone():
            raise ScriptError("Es gibt bereits ein Skript mit diesem Namen.")
        if script_id:
            n = con.execute("""UPDATE scripts SET name = %s, description = %s, shell = %s, body = %s, timeout_seconds = %s,
                                   updated_by = %s, updated_at = now() WHERE id = %s AND organization_id = %s""",
                            (data["name"], data["description"], data["shell"], data["body"], data["timeout"], actor, script_id,
                             org_id)).rowcount
            if not n:
                raise ScriptError("Skript nicht gefunden.")
            return script_id
        return int(con.execute(
            """INSERT INTO scripts (organization_id, name, description, shell, body, timeout_seconds, created_by, updated_by)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING id""",
            (org_id, data["name"], data["description"], data["shell"], data["body"], data["timeout"], actor, actor)).fetchone()["id"])


def add_examples(org_id: int, actor: str) -> int:
    return len(adopt(org_id, EXAMPLE_KEYS, actor)[0])


# --------------------------------------------------------------------------- Katalog

def adopt(org_id: int, keys: list[str], actor: str) -> tuple[list[dict], list[str]]:
    """Katalogeinträge als Skripte in die Bibliothek übernehmen. → (übernommen [{key, id, name}], übersprungen [Namen])."""
    from .script_catalog import BY_KEY
    added, skipped = [], []
    for key in dict.fromkeys(keys):
        e = BY_KEY.get(key)
        if not e:
            continue
        data = validate(e["name"], e["description"], e["shell"], e["body"], e["timeout"])
        with db.tx() as con:
            if con.execute("SELECT 1 FROM scripts WHERE organization_id = %s AND (catalog_key = %s OR lower(name) = lower(%s))",
                           (org_id, key, data["name"])).fetchone():
                skipped.append(e["name"])
                continue
        sid = save(org_id, data, actor)
        with db.tx() as con:
            con.execute("UPDATE scripts SET catalog_key = %s WHERE id = %s", (key, sid))
        added.append({"key": key, "id": sid, "name": data["name"]})
    return added, skipped


def catalog_state(org_id: int) -> dict[str, dict]:
    """Katalogschlüssel → übernommenes Skript (id, name, ``outdated`` = Katalog hat eine neuere Fassung)."""
    from .script_catalog import BY_KEY
    out = {}
    for r in db.all_("SELECT id, name, body, timeout_seconds, catalog_key FROM scripts WHERE organization_id = %s AND catalog_key <> ''",
                     (org_id,)):
        e = BY_KEY.get(r["catalog_key"])
        if e:
            out[r["catalog_key"]] = {"id": r["id"], "name": r["name"],
                                     "outdated": r["body"] != e["body"] or r["timeout_seconds"] != e["timeout"]}
    return out


def refresh_from_catalog(org_id: int, script_id: int, actor: str) -> dict:
    """Übernommenes Skript auf den aktuellen Katalogstand bringen (eigene Änderungen werden überschrieben)."""
    from .script_catalog import BY_KEY
    s = get(org_id, script_id)
    e = BY_KEY.get((s or {}).get("catalog_key") or "")
    if not s or not e:
        raise ScriptError("Dieses Skript stammt nicht aus dem Katalog.")
    data = validate(s["name"], e["description"], e["shell"], e["body"], e["timeout"])
    save(org_id, data, actor, script_id)
    return data


def delete(org_id: int, script_id: int) -> dict | None:
    with db.tx() as con:
        return con.execute("DELETE FROM scripts WHERE id = %s AND organization_id = %s RETURNING name, body",
                           (script_id, org_id)).fetchone()


def list_scripts(org_id: int) -> list[dict]:
    return db.all_("""SELECT s.*, (SELECT max(created_at) FROM script_runs r WHERE r.script_id = s.id) AS last_run
                      FROM scripts s WHERE organization_id = %s ORDER BY lower(name)""", (org_id,))


def get(org_id: int, script_id: int) -> dict | None:
    return db.one("SELECT * FROM scripts WHERE id = %s AND organization_id = %s", (script_id, org_id))


def enabled(org_id: int) -> bool:
    row = db.one("SELECT scripts_enabled FROM organizations WHERE id = %s", (org_id,))
    return bool(row and row["scripts_enabled"])


# --------------------------------------------------------------------------- Ausführen

def eligible(agent: dict, shell: str) -> str:
    """'' = kann ausführen, sonst Grund."""
    if agent["status"] != "active":
        return "deaktiviert"
    if agent["platform"] != SHELLS[shell][1]:
        return f"nur {SHELLS[shell][1].capitalize()}"
    if _version(agent["agent_version"]) < MIN_AGENT:
        return "Agent zu alt (ab 0.9.4)"
    st = agent.get("scripts_state") or ""
    if st and st != "ok":
        return st
    return ""


def run(org_id: int, script: dict, agent_ids: list[int], actor: str, ticket_id: int | None = None) -> list[int]:
    if not enabled(org_id):
        raise ScriptError("Skripte sind für diese Organisation ausgeschaltet (Org-Admin: Skripte → Einschalten).")
    if not agent_ids:
        raise ScriptError("Bitte mindestens ein Gerät auswählen.")
    if len(agent_ids) > 200:
        raise ScriptError("Höchstens 200 Geräte auf einmal.")
    body_hash = hashlib.sha256(script["body"].encode("utf-8")).hexdigest()
    run_ids = []
    with db.tx() as con:
        agents = con.execute("SELECT * FROM agents WHERE organization_id = %s AND id = ANY(%s)", (org_id, agent_ids)).fetchall()
        if len(agents) != len(set(agent_ids)):
            raise ScriptError("Gerät nicht gefunden.")
        for a in agents:
            why = eligible(a, script["shell"])
            if why:
                raise ScriptError(f"„{a['name']}“: {why}.")
        for a in agents:
            minutes = script["timeout_seconds"] // 60 + 1 + GRACE_MINUTES
            run_id = int(con.execute(
                """INSERT INTO script_runs (organization_id, script_id, script_name, agent_id, ticket_id, started_by, body_sha256)
                   VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id""",
                (org_id, script["id"], script["name"], a["id"], ticket_id, actor, body_hash)).fetchone()["id"])
            job_id = int(con.execute(
                """INSERT INTO agent_jobs (organization_id, agent_id, kind, payload, created_by, expires_at)
                   VALUES (%s, %s, 'script', '{}', %s, now() + make_interval(mins => %s)) RETURNING id, expires_at""",
                (org_id, a["id"], actor, minutes)).fetchone()["id"])
            expires = db_time(con, job_id)
            payload = {"v": 1, "kind": "script", "job_id": job_id, "run_id": run_id, "agent_id": a["id"],
                       "shell": script["shell"], "body": script["body"], "timeout": script["timeout_seconds"],
                       "name": script["name"], "expires": expires}
            con.execute("UPDATE agent_jobs SET payload = %s WHERE id = %s", (Jsonb(sign(payload)), job_id))
            con.execute("UPDATE script_runs SET job_id = %s WHERE id = %s", (job_id, run_id))
            if ticket_id:
                from . import tickets
                tickets.system_note(con, ticket_id, f"Skript „{script['name']}“ auf {a['name']} gestartet – {actor}")
            run_ids.append(run_id)
    return run_ids


def db_time(con, job_id: int) -> int:
    r = con.execute("SELECT extract(epoch FROM expires_at)::bigint AS t FROM agent_jobs WHERE id = %s", (job_id,)).fetchone()
    return int(r["t"])


def update_from_agent(con, job: dict, data: dict) -> dict:
    """Agent meldet Start bzw. Ergebnis eines Skriptlaufs (aufgerufen aus agent_jobs.update in derselben Transaktion)."""
    state = str(data.get("state", ""))
    run_row = con.execute("SELECT * FROM script_runs WHERE job_id = %s FOR UPDATE", (job["id"],)).fetchone()
    if state == "running":
        con.execute("UPDATE agent_jobs SET state = 'running', started_at = COALESCE(started_at, now()) WHERE id = %s", (job["id"],))
        if run_row:
            con.execute("UPDATE script_runs SET state = 'läuft' WHERE id = %s", (run_row["id"],))
        return {"ok": True, "state": "running"}
    output = str(data.get("output") or "")
    if len(output.encode("utf-8", "replace")) > MAX_OUTPUT:
        output = output.encode("utf-8", "replace")[-MAX_OUTPUT:].decode("utf-8", "ignore")
        output = "… (gekürzt)\n" + output
    code = data.get("exit_code")
    code = int(code) if isinstance(code, int) and -2**31 <= code < 2**31 else None
    refused = bool(data.get("refused"))
    run_state = "abgelehnt" if refused else ("fertig" if state == "done" and code == 0 else "fehler")
    con.execute("UPDATE agent_jobs SET state = %s, finished_at = now(), error = %s, result = %s WHERE id = %s",
                ("done" if state == "done" else "failed", str(data.get("error") or "")[:300], Jsonb({"exit_code": code}), job["id"]))
    if run_row:
        err = str(data.get("error") or "")
        con.execute("""UPDATE script_runs SET state = %s, exit_code = %s, output = %s, finished_at = now() WHERE id = %s""",
                    (run_state, code, (output if not err else (err + ("\n\n" + output if output else "")))[:MAX_OUTPUT + 200],
                     run_row["id"]))
        if run_row["ticket_id"]:
            from . import tickets
            tickets.system_note(con, run_row["ticket_id"], f"Skript „{run_row['script_name']}“: {run_state}"
                                                           + (f" (Rückgabewert {code})" if code is not None else ""))
    return {"ok": True, "state": state, "run_state": run_state}


def sync_expired() -> int:
    with db.tx() as con:
        return con.execute("""UPDATE script_runs r SET state = 'abgelaufen', finished_at = now(),
                                  output = 'Der Agent hat den Auftrag nicht rechtzeitig ausgeführt (offline?).'
                              FROM agent_jobs j WHERE j.id = r.job_id AND j.state IN ('expired', 'cancelled')
                                AND r.state IN ('wartet', 'läuft')""").rowcount


def runs(org_id: int, *, script_id: int | None = None, agent_id: int | None = None, limit: int = 50) -> list[dict]:
    where, args = ["r.organization_id = %s"], [org_id]
    if script_id:
        where.append("r.script_id = %s")
        args.append(script_id)
    if agent_id:
        where.append("r.agent_id = %s")
        args.append(agent_id)
    return db.all_(f"""SELECT r.id, r.script_id, r.script_name, r.agent_id, r.started_by, r.state, r.exit_code, r.created_at,
                              r.finished_at, a.name AS agent_name FROM script_runs r LEFT JOIN agents a ON a.id = r.agent_id
                       WHERE {' AND '.join(where)} ORDER BY r.id DESC LIMIT %s""", (*args, limit))


def get_run(org_id: int, run_id: int) -> dict | None:
    return db.one("""SELECT r.*, a.name AS agent_name, s.shell FROM script_runs r LEFT JOIN agents a ON a.id = r.agent_id
                     LEFT JOIN scripts s ON s.id = r.script_id WHERE r.id = %s AND r.organization_id = %s""", (run_id, org_id))


def report_capability(agent: dict, info) -> None:
    """Heartbeat: kann der Agent Skripte ausführen? ('ok', 'lokal gesperrt', 'Root-Dienst fehlt', …)"""
    if not isinstance(info, str):
        return
    state = re.sub(r"[^\w äöüÄÖÜß.()-]", "", info)[:60]
    if state != (agent.get("scripts_state") or ""):
        with db.tx() as con:
            con.execute("UPDATE agents SET scripts_state = %s WHERE id = %s", (state, agent["id"]))


def now() -> int:
    return int(time.time())
