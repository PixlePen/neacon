"""Persönliche API-Tokens (z. B. für Neacon Desktop oder Skripte).

- Format ``nct_<43 Zeichen>``; gespeichert wird nur der SHA-256-Hash, angezeigt wird das Token genau einmal.
- Ein Token handelt immer im Namen seines Benutzers und hat höchstens dessen Rechte – eingeschränkt auf
  eine Organisation (optional) und den Umfang ``read`` (nur lesen), ``check`` (zusätzlich „Jetzt prüfen“)
  oder ``import`` (zusätzlich neue Hosts aus Netzwerkscans anlegen – niemals ändern oder löschen).
- Tokens funktionieren nur für ``/api/v1``, nie für die Web-Oberfläche oder die Verwaltung.
"""
from __future__ import annotations

import secrets

from . import authz, db
from .security import token_hash

PREFIX = "nct_"
SCOPES = {"read": "Nur lesen", "check": "Lesen + „Jetzt prüfen“",
          "import": "Lesen, prüfen + Hosts aus Netzwerkscans anlegen"}
SCOPE_PERMS = {"read": frozenset({authz.VIEW, authz.THREATS, authz.SIEM}), "check": frozenset({authz.VIEW, authz.THREATS, authz.SIEM, authz.CHECK, authz.ACK}),
               "import": frozenset({authz.VIEW, authz.THREATS, authz.SIEM, authz.CHECK, authz.ACK, authz.ASSET_IMPORT})}
EXPIRY_DAYS = {"30": 30, "90": 90, "365": 365, "0": None}
MAX_PER_USER = 25


class TokenError(ValueError):
    pass


def create(user_id: int, name: str, org_id: int | None, scope: str, days: int | None) -> tuple[int, str]:
    name = name.strip()[:80]
    if not name:
        raise TokenError("Bitte einen Namen angeben (z. B. „Neacon Desktop Büro-PC“).")
    if scope not in SCOPES:
        raise TokenError("Unbekannter Umfang.")
    if org_id is not None and not any(o["id"] == org_id for o in authz.memberships(user_id)):
        raise TokenError("Du bist kein Mitglied dieser Organisation.")
    raw = PREFIX + secrets.token_urlsafe(32)
    with db.tx() as con:
        n = con.execute("SELECT count(*) AS n FROM api_tokens WHERE user_id = %s AND revoked_at IS NULL", (user_id,)).fetchone()["n"]
        if n >= MAX_PER_USER:
            raise TokenError(f"Höchstens {MAX_PER_USER} aktive Tokens pro Benutzer.")
        tid = con.execute(
            """INSERT INTO api_tokens (user_id, organization_id, name, token_hash, prefix, scope, expires_at)
               VALUES (%s, %s, %s, %s, %s, %s, CASE WHEN %s::int IS NULL THEN NULL ELSE now() + make_interval(days => %s::int) END)
               RETURNING id""",
            (user_id, org_id, name, token_hash(raw), raw[:10], scope, days, days)).fetchone()["id"]
    return int(tid), raw


def authenticate(raw: str, ip: str) -> tuple[dict, dict] | None:
    if not raw.startswith(PREFIX) or len(raw) > 100:
        return None
    row = db.one(
        """SELECT t.*, row_to_json(u.*) AS u FROM api_tokens t JOIN users u ON u.id = t.user_id
           WHERE t.token_hash = %s AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > now())
             AND u.status = 'active'""", (token_hash(raw),))
    if not row:
        return None
    user = row.pop("u")
    if not row["last_used_at"] or row["last_used_ip"] != ip:
        with db.tx() as con:
            con.execute("UPDATE api_tokens SET last_used_at = now(), last_used_ip = %s WHERE id = %s", (ip[:64], row["id"]))
    else:
        with db.tx() as con:
            con.execute("UPDATE api_tokens SET last_used_at = now() WHERE id = %s AND last_used_at < now() - interval '1 minute'", (row["id"],))
    return row, user


def list_for_user(user_id: int) -> list[dict]:
    return db.all_(
        """SELECT t.*, o.name AS org_name FROM api_tokens t LEFT JOIN organizations o ON o.id = t.organization_id
           WHERE t.user_id = %s AND t.revoked_at IS NULL ORDER BY t.id DESC""", (user_id,))


def revoke(user_id: int, token_id: int) -> bool:
    with db.tx() as con:
        return con.execute("UPDATE api_tokens SET revoked_at = now() WHERE id = %s AND user_id = %s AND revoked_at IS NULL",
                           (token_id, user_id)).rowcount == 1


def revoke_all(user_id: int) -> int:
    with db.tx() as con:
        return con.execute("UPDATE api_tokens SET revoked_at = now() WHERE user_id = %s AND revoked_at IS NULL", (user_id,)).rowcount
