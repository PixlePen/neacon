"""Benutzerkonten: anlegen, Einladungs-/Reset-Links, Zwei-Faktor zurücksetzen."""
from __future__ import annotations

import logging

from psycopg import Connection

from . import audit, db, mailer, repo
from .config import get_settings
from .security import new_token, token_hash

log = logging.getLogger(__name__)
LINK_HOURS = 72


def create_link(user_id: int, purpose: str, created_by: dict | None, con: Connection | None = None) -> str:
    token = new_token(32)

    def run(c: Connection) -> None:
        c.execute("UPDATE user_tokens SET used_at = now() WHERE user_id = %s AND used_at IS NULL", (user_id,))
        c.execute(
            """INSERT INTO user_tokens (user_id, purpose, token_hash, created_by, expires_at)
               VALUES (%s, %s, %s, %s, now() + make_interval(hours => %s))""",
            (user_id, purpose, token_hash(token), created_by["id"] if created_by else None, LINK_HOURS),
        )

    if con is not None:
        run(con)
    else:
        with db.tx() as c:
            run(c)
    return f"{get_settings().public_url}/setup/{token}"


def try_mail_link(email: str, link: str, purpose: str, org_name: str = "") -> bool:
    """Schickt den Link per Mail, falls SMTP eingerichtet ist. Fehler sind nicht fatal (Link wird ohnehin angezeigt)."""
    if not mailer.smtp_configured():
        return False
    what = "Einladung zu Neacon" + (f" ({org_name})" if org_name else "") if purpose == "invite" else "Neacon: neues Passwort setzen"
    body = (f"Hallo,\n\n"
            f"{'du wurdest zu Neacon eingeladen' + (' – Organisation ' + org_name if org_name else '') + '.' if purpose == 'invite' else 'für dein Neacon-Konto wurde ein neuer Einrichtungslink erstellt.'}\n\n"
            f"Über diesen Link legst du dein Passwort fest (gültig {LINK_HOURS} Stunden, nur einmal nutzbar):\n{link}\n\n"
            f"Falls du diese Nachricht nicht erwartet hast, ignoriere sie einfach.\n\n— Neacon · Nolden.Tech")
    try:
        mailer.send(what, body, [email])
        return True
    except Exception as exc:
        log.warning("Einladungsmail an %s fehlgeschlagen: %s", email, exc)
        return False


def invite_user(email: str, display_name: str, *, actor: dict, ip: str, org_id: int | None = None, role: str | None = None,
                platform_admin: bool = False) -> tuple[int, str]:
    """Legt einen Benutzer ohne Passwort an und erzeugt einen Einladungslink."""
    with db.tx() as con:
        uid = repo.create_user(email, display_name, is_platform_admin=platform_admin, con=con)
        if org_id and role:
            repo.set_membership(uid, org_id, role, con=con)
        link = create_link(uid, "invite", actor, con=con)
        audit.write("user.created", actor=actor, org_id=org_id, ip=ip, object_type="user", object_id=uid,
                    details={"email": email, "rolle": role, "plattform_admin": platform_admin}, con=con)
    return uid, link


def reset_mfa(user_id: int, actor: dict, ip: str) -> None:
    with db.tx() as con:
        con.execute("UPDATE users SET mfa_enabled=false, mfa_secret_enc=NULL, mfa_last_step=0 WHERE id=%s", (user_id,))
        con.execute("DELETE FROM recovery_codes WHERE user_id=%s", (user_id,))
        con.execute("DELETE FROM sessions WHERE user_id=%s", (user_id,))
        audit.write("auth.mfa_reset", actor=actor, ip=ip, object_type="user", object_id=user_id, con=con)


def set_status(user_id: int, status: str, actor: dict, ip: str) -> None:
    with db.tx() as con:
        con.execute("UPDATE users SET status=%s, updated_at=now() WHERE id=%s", (status, user_id))
        if status != "active":
            con.execute("DELETE FROM sessions WHERE user_id=%s", (user_id,))
        audit.write("user.disabled" if status != "active" else "user.enabled", actor=actor, ip=ip,
                    object_type="user", object_id=user_id, con=con)
