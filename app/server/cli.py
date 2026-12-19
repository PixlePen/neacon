"""Verwaltungsbefehle: ``python -m app.server.cli <befehl>`` (im Container: ``docker compose exec api neacon-admin …``).

  check                         Konfiguration und Datenbank prüfen
  migrate                       Datenbank-Migrationen einspielen
  create-admin E-MAIL [NAME]    ersten Plattform-Admin anlegen → gibt Einrichtungslink aus
  link E-MAIL                   neuen Einrichtungs-/Reset-Link für ein Konto erzeugen
  reset-mfa E-MAIL              Zwei-Faktor eines Kontos zurücksetzen (Notfall)
  create-org NAME [ADMIN-E-MAIL]  Organisation anlegen, optional Org-Admin zuordnen
  import-desktop SICHERUNG.zip ORG-ID   Hosts/Dienste aus einer Neacon-Desktop-Sicherung übernehmen
  selfcheck                     Selbstüberwachung jetzt ausführen und anzeigen
  backup-done DATEI BYTES       (von backup.sh) Sicherung melden
  backup-tested ok|fail DATEI TEXT   (von backup-test.sh) Ergebnis des Sicherungstests melden
"""
from __future__ import annotations

import sys
from pathlib import Path

from ..config import APP_VERSION
from . import accounts, audit, db, repo
from .config import ConfigError, get_settings

CLI_ACTOR = {"id": None, "email": "cli"}


def _out(text: str) -> None:
    print(text, flush=True)


def cmd_check(_args: list[str]) -> int:
    st = get_settings()
    _out(f"Neacon Server {APP_VERSION}")
    _out(f"  Öffentliche Adresse: {st.public_url}")
    _out(f"  Erlaubte Hosts:      {', '.join(sorted(st.allowed_hosts))}")
    _out(f"  Sichere Cookies:     {'ja' if st.cookie_secure else 'NEIN (nur ohne HTTPS sinnvoll)'}")
    db.migrate()
    _out(f"  Datenbank:           ok (Schema {db.schema_version()})")
    ov = repo.platform_overview()
    _out(f"  Organisationen: {ov['orgs']} · Benutzer: {ov['users']} · Hosts: {ov['assets']} · Dienste: {ov['monitors']}")
    alive = [w for w in ov["workers"] if w["alive"]]
    _out(f"  Worker aktiv:        {len(alive)}")
    from . import mesh
    ms = mesh.status()
    _out(f"  Fernwartung:         {ms['message'] if ms['ok'] or ms['message'] == 'nicht eingerichtet' else 'noch nicht erreichbar (beim ersten Start bis zu 2 Minuten) – ' + ms['message'][:120]}")
    _print_selfcheck(skip=("mesh",))
    return 0


def _print_selfcheck(skip: tuple = ()) -> list[dict]:
    from . import selfcheck
    res = selfcheck.run()
    mark = {"ok": "ok  ", "info": "info", "warn": "WARN", "crit": "KRIT"}
    _out("  Selbstüberwachung:")
    for r in res:
        if r["key"] not in skip:
            _out(f"    [{mark[r['state']]}] {r['label']}: {r['message']}")
    return res


def cmd_selfcheck(_args: list[str]) -> int:
    res = _print_selfcheck()
    from . import selfcheck
    return {"ok": 0, "info": 0, "warn": 1, "crit": 2}[selfcheck.overall(res)]


def cmd_backup_done(args: list[str]) -> int:
    from . import selfcheck
    if len(args) < 2 or not args[1].isdigit():
        _out("Aufruf: backup-done DATEI BYTES")
        return 2
    selfcheck.record_backup(args[0], int(args[1]))
    return 0


def cmd_backup_tested(args: list[str]) -> int:
    from . import selfcheck
    if len(args) < 2 or args[0] not in ("ok", "fail"):
        _out("Aufruf: backup-tested ok|fail DATEI [TEXT]")
        return 2
    selfcheck.record_backup_test(args[0] == "ok", " ".join(args[2:]) if len(args) > 2 else "", args[1])
    audit.write("backup.tested", actor=CLI_ACTOR, details={"ok": args[0] == "ok", "datei": args[1][:200]})
    return 0


def cmd_migrate(_args: list[str]) -> int:
    applied = db.migrate()
    _out(f"Migrationen eingespielt: {applied}" if applied else "Datenbank ist aktuell.")
    return 0


def cmd_create_admin(args: list[str]) -> int:
    if not args:
        _out("Aufruf: create-admin E-MAIL [NAME]")
        return 2
    email, name = args[0], " ".join(args[1:])
    db.migrate()
    existing = repo.get_user_by_email(email)
    if existing:
        with db.tx() as con:
            con.execute("UPDATE users SET is_platform_admin = true, status = 'active' WHERE id = %s", (existing["id"],))
            audit.write("user.updated", actor=CLI_ACTOR, object_type="user", object_id=existing["id"],
                        details={"plattform_admin": True, "quelle": "CLI"}, con=con)
        link = accounts.create_link(existing["id"], "reset" if existing["password_hash"] else "invite", None)
        _out(f"{email} ist jetzt Plattform-Admin.")
    else:
        _uid, link = accounts.invite_user(email, name, actor=CLI_ACTOR, ip="cli", platform_admin=True)
        _out(f"Plattform-Admin {email} angelegt.")
    _out("")
    _out("Einrichtungslink (72 h gültig, einmalig):")
    _out(f"  {link}")
    _out("")
    _out("Danach: Passwort setzen → anmelden → Zwei-Faktor einrichten.")
    return 0


def cmd_link(args: list[str]) -> int:
    if not args:
        _out("Aufruf: link E-MAIL")
        return 2
    u = repo.get_user_by_email(args[0])
    if not u:
        _out("Benutzer nicht gefunden.")
        return 1
    link = accounts.create_link(u["id"], "reset" if u["password_hash"] else "invite", None)
    audit.write("user.link_created", actor=CLI_ACTOR, object_type="user", object_id=u["id"], details={"quelle": "CLI"})
    _out(link)
    return 0


def cmd_reset_mfa(args: list[str]) -> int:
    if not args:
        _out("Aufruf: reset-mfa E-MAIL")
        return 2
    u = repo.get_user_by_email(args[0])
    if not u:
        _out("Benutzer nicht gefunden.")
        return 1
    accounts.reset_mfa(u["id"], CLI_ACTOR, "cli")
    _out(f"Zwei-Faktor für {u['email']} zurückgesetzt. Bei der nächsten Anmeldung muss es neu eingerichtet werden.")
    return 0


def cmd_create_org(args: list[str]) -> int:
    if not args:
        _out("Aufruf: create-org NAME [ADMIN-E-MAIL]")
        return 2
    name, admin = args[0], (args[1] if len(args) > 1 else None)
    oid = repo.create_organization(name)
    audit.write("org.created", actor=CLI_ACTOR, org_id=oid, details={"name": name, "quelle": "CLI"})
    _out(f"Organisation „{name}“ angelegt (ID {oid}).")
    if admin:
        u = repo.get_user_by_email(admin)
        if not u:
            _out(f"Benutzer {admin} existiert nicht – bitte zuerst anlegen.")
            return 1
        repo.set_membership(u["id"], oid, "org_admin")
        _out(f"{admin} ist Org-Admin.")
    return 0


def cmd_import_desktop(args: list[str]) -> int:
    from .importer import ImportError_, import_desktop_backup

    if len(args) != 2 or not args[1].isdigit():
        _out("Aufruf: import-desktop SICHERUNG.zip ORG-ID")
        return 2
    if not repo.get_organization(int(args[1])):
        _out("Organisation nicht gefunden.")
        return 1
    try:
        stats = import_desktop_backup(Path(args[0]), int(args[1]))
    except ImportError_ as exc:
        _out(f"Import nicht möglich: {exc}")
        return 1
    audit.write("import.desktop", actor=CLI_ACTOR, org_id=int(args[1]), details=stats)
    _out(f"Importiert: {stats['hosts']} Hosts, {stats['services']} Dienste "
         f"(übersprungen: {stats['hosts_skipped']} Hosts, {stats['services_skipped']} Dienste).")
    return 0


COMMANDS = {"check": cmd_check, "migrate": cmd_migrate, "create-admin": cmd_create_admin, "link": cmd_link,
            "reset-mfa": cmd_reset_mfa, "create-org": cmd_create_org, "import-desktop": cmd_import_desktop,
            "selfcheck": cmd_selfcheck, "backup-done": cmd_backup_done, "backup-tested": cmd_backup_tested}


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] not in COMMANDS:
        _out(__doc__ or "")
        return 2
    try:
        return COMMANDS[argv[0]](argv[1:])
    except ConfigError as exc:
        _out(f"Konfigurationsfehler: {exc}")
        return 3
    except repo.Conflict as exc:
        _out(str(exc))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
