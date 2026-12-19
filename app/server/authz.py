"""Rollen und Rechte – Deny by Default.

Jede Anfrage auf Organisationsdaten wird über ``require_org`` aufgelöst: Ohne
Mitgliedschaft (oder mit zu schwacher Rolle) gibt es *keinen* Zugriff – auch
nicht für Plattform-Administratoren. Diese verwalten Organisationen und
Benutzer, sehen Kundendaten aber erst, wenn sie sich bewusst (protokolliert)
als Mitglied eintragen.
"""
from __future__ import annotations

from dataclasses import dataclass

from . import db

ROLES = ("org_admin", "technician", "member", "readonly")
ROLE_LABELS = {
    "org_admin": "Org-Admin",
    "technician": "Techniker",
    "member": "Anwender",
    "readonly": "Nur lesen",
}
ROLE_HINTS = {
    "org_admin": "Alles in dieser Organisation inkl. Mitglieder und Einstellungen",
    "technician": "Hosts und Dienste verwalten, Prüfungen auslösen",
    "member": "Status, Ereignisse und Wartungen ansehen",
    "readonly": "Nur lesen",
}

VIEW = "view"
MANAGE = "manage"          # Hosts/Dienste anlegen, ändern, löschen
CHECK = "check"            # „Jetzt prüfen“
MEMBERS = "members"        # Mitglieder und Org-Einstellungen
AUDIT = "audit"            # Audit-Log der Organisation
IMPORT = "import"
ASSET_IMPORT = "asset_import"   # neue Hosts aus Netzwerkscans anlegen (ohne Ändern/Löschen)
AGENTS = "agents"               # Agenten registrieren, einstellen, deaktivieren, entfernen
ACK = "ack"                     # Alarme bestätigen (mit Kommentar)
REMOTE = "remote"              # Fernwartung starten (MeshCentral)
THREATS = "threats"             # Sicherheitslage lesen (auch per API-Token, anders als AGENTS)
SIEM = "siem"                   # 1.1: Sicherheitsereignisse und Live-Zentrale lesen (auch per API-Token)
TICKETS = "tickets"             # alle Tickets der Organisation bearbeiten (Techniker-Sicht, interne Notizen)

PERMISSIONS: dict[str, frozenset[str]] = {
    "org_admin": frozenset({VIEW, MANAGE, CHECK, MEMBERS, AUDIT, IMPORT, ASSET_IMPORT, AGENTS, ACK, TICKETS, REMOTE, THREATS, SIEM}),
    "technician": frozenset({VIEW, MANAGE, CHECK, ASSET_IMPORT, AGENTS, ACK, TICKETS, REMOTE, THREATS, SIEM}),
    "member": frozenset({VIEW}),
    "readonly": frozenset({VIEW}),
}


class Forbidden(Exception):
    """Kein Zugriff. Wird als 404 beantwortet, damit fremde IDs nicht erratbar sind."""


class NotAllowed(Exception):
    """Mitglied der Organisation, aber die Rolle reicht für diese Aktion nicht (403)."""


@dataclass(frozen=True)
class OrgAccess:
    org_id: int
    org_name: str
    role: str

    def can(self, perm: str) -> bool:
        return perm in PERMISSIONS.get(self.role, frozenset())


def memberships(user_id: int) -> list[dict]:
    return db.all_(
        """SELECT m.organization_id AS id, o.name, m.role, o.status
           FROM memberships m JOIN organizations o ON o.id = m.organization_id
           WHERE m.user_id = %s AND o.status = 'active'
           ORDER BY lower(o.name)""",
        (user_id,),
    )


def require_org(user: dict, org_id: int, perm: str = VIEW) -> OrgAccess:
    row = db.one(
        """SELECT o.id, o.name, m.role FROM memberships m JOIN organizations o ON o.id = m.organization_id
           WHERE m.user_id = %s AND m.organization_id = %s AND o.status = 'active'""",
        (user["id"], org_id),
    )
    if not row:
        raise Forbidden()
    access = OrgAccess(int(row["id"]), row["name"], row["role"])
    if not access.can(perm):
        raise NotAllowed()
    return access


def require_platform_admin(user: dict) -> None:
    if not user.get("is_platform_admin"):
        raise Forbidden()


def mfa_required(user: dict) -> bool:
    """MFA ist Pflicht für Plattform-Admins sowie Org-Admins und Techniker (in irgendeiner Organisation)."""
    if user.get("is_platform_admin"):
        return True
    row = db.one("SELECT 1 AS x FROM memberships WHERE user_id = %s AND role IN ('org_admin','technician') LIMIT 1", (user["id"],))
    return row is not None
