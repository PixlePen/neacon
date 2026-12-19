"""Revisionsprotokoll (Audit-Log). Schreibt nie Passwörter, Tokens oder Codes."""
from __future__ import annotations

import json
import logging

from psycopg import Connection

from . import db

log = logging.getLogger(__name__)


def write(action: str, *, actor=None, org_id: int | None = None, object_type: str = "", object_id: object = "",
          outcome: str = "ok", ip: str = "", details: dict | None = None, con: Connection | None = None) -> None:
    actor_id = actor["id"] if actor else None
    label = actor["email"] if actor else "system"
    sql = """INSERT INTO audit_log (organization_id, actor_user_id, actor_label, action, object_type, object_id,
                                    outcome, ip, details)
             VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)"""
    params = (org_id, actor_id, label, action, object_type, str(object_id or ""), outcome, ip[:64],
              json.dumps(details or {}, ensure_ascii=False, default=str))
    try:
        if con is not None:
            con.execute(sql, params)
        else:
            with db.tx() as c:
                c.execute(sql, params)
    except Exception:
        log.exception("Audit-Eintrag konnte nicht geschrieben werden: %s", action)
        if con is not None:
            raise


ACTION_LABELS = {
    "auth.login": "Anmeldung",
    "auth.login_failed": "Anmeldung fehlgeschlagen",
    "auth.locked": "Konto gesperrt (Fehlversuche)",
    "auth.logout": "Abmeldung",
    "auth.mfa_enabled": "Zwei-Faktor aktiviert",
    "auth.mfa_failed": "Zwei-Faktor-Code falsch",
    "auth.mfa_reset": "Zwei-Faktor zurückgesetzt",
    "auth.recovery_used": "Wiederherstellungscode benutzt",
    "auth.password_changed": "Passwort geändert",
    "auth.password_set": "Passwort über Link gesetzt",
    "user.created": "Benutzer angelegt",
    "user.updated": "Benutzer geändert",
    "user.disabled": "Benutzer deaktiviert",
    "user.enabled": "Benutzer aktiviert",
    "user.link_created": "Einladungs-/Reset-Link erstellt",
    "org.created": "Organisation angelegt",
    "org.updated": "Organisation geändert",
    "member.added": "Mitglied hinzugefügt",
    "member.role_changed": "Rolle geändert",
    "member.removed": "Mitglied entfernt",
    "asset.created": "Host angelegt",
    "asset.updated": "Host geändert",
    "asset.deleted": "Host gelöscht",
    "asset.toggled": "Host pausiert/fortgesetzt",
    "monitor.created": "Dienst angelegt",
    "monitor.updated": "Dienst geändert",
    "monitor.deleted": "Dienst gelöscht",
    "monitor.toggled": "Dienst pausiert/fortgesetzt",
    "settings.updated": "Einstellungen geändert",
    "import.desktop": "Desktop-Daten importiert",
    "import.scan": "Hosts aus Netzwerkscan übernommen",
    "access.denied": "Zugriff verweigert",
    "channel.created": "Benachrichtigungskanal angelegt",
    "channel.updated": "Benachrichtigungskanal geändert",
    "channel.deleted": "Benachrichtigungskanal gelöscht",
    "channel.toggled": "Benachrichtigungskanal an/aus",
    "channel.tested": "Benachrichtigungskanal getestet",
    "maintenance.created": "Wartungsfenster angelegt",
    "maintenance.ended": "Wartungsfenster beendet",
    "maintenance.deleted": "Wartungsfenster gelöscht",
    "statuspage.updated": "Statusseite geändert",
    "statuspage.rotated": "Statusseiten-Link erneuert",
    "agent.code_created": "Agent-Registrierungscode erstellt",
    "agent.code_revoked": "Agent-Registrierungscode zurückgezogen",
    "agent.enrolled": "Agent registriert",
    "agent.enroll_failed": "Agent-Registrierung abgelehnt",
    "agent.updated": "Agent geändert",
    "agent.disabled": "Agent deaktiviert",
    "agent.enabled": "Agent aktiviert",
    "agent.deleted": "Agent entfernt",
    "agent.services": "Überwachte Dienste geändert",
    "trigger.created": "Schwellwert angelegt",
    "alert.acked": "Alarm bestätigt",
    "ticket.created": "Ticket angelegt",
    "remote.started": "Fernwartung gestartet",
    "agent.update_requested": "Agent-Aktualisierung angefordert",
    "agent.auto_update": "Automatische Agent-Aktualisierung geändert",
    "remote.ended": "Fernwartung beendet",
    "remote.settings": "Fernwartung ein-/ausgeschaltet",
    "remote.linked": "Fernwartungsgerät zugeordnet",
    "remote.download": "Fernwartungs-Agent heruntergeladen",
    "agent.pilot": "Testgerät für Agent-Updates gewählt",
    "script.saved": "Skript gespeichert",
    "script.deleted": "Skript gelöscht",
    "script.run": "Skript ausgeführt",
    "script.finished": "Skriptlauf beendet",
    "script.settings": "Skripte ein-/ausgeschaltet",
    "agent.remote_installer": "Fernwartung über Agent mitinstalliert",
    "ticket.updated": "Ticket geändert",
    "ticket.moved": "Ticket zugeordnet",
    "ticket.settings": "Ticket-Einstellungen geändert",
    "ticket.contact_deleted": "Bekannter Absender entfernt",
    "settings.mail_test": "Support-Postfach getestet",
    "settings.mail_fetch": "Support-Postfach von Hand abgerufen",
    "template.created": "Vorlage angelegt",
    "agent.scan_started": "Netzwerkscan über Agent gestartet",
    "agent.scan_finished": "Netzwerkscan über Agent beendet",
    "agent.scan_cancelled": "Netzwerkscan abgebrochen",
    "template.updated": "Vorlage geändert",
    "template.assigned": "Vorlage zugewiesen",
    "template.deleted": "Vorlage gelöscht",
    "agent.templates": "Vorlagen eines Agenten geändert",
    "trigger.updated": "Schwellwert geändert",
    "trigger.deleted": "Schwellwert gelöscht",
    "agent.rotated": "Agent-Zugangsdaten erneuert",
    "token.created": "API-Token erstellt",
    "token.revoked": "API-Token widerrufen",
    "threat.dismissed": "Sicherheitsmeldungen ausgeblendet",
    "threat.restored": "Sicherheitsmeldungen wieder eingeblendet",
}
