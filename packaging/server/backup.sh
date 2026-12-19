#!/usr/bin/env bash
# Sicherung: Datenbank (pg_dump) + .env (enthält den Schlüssel für 2FA-Geheimnisse und SMTP-Passwort!)
# Ergebnis: backups/neacon-JJJJMMTT-HHMMSS.tar.gz (chmod 600). Behält die letzten 14 Sicherungen.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
KEEP="${NEACON_BACKUP_KEEP:-14}"
STAMP="$(date +%Y%m%d-%H%M%S)"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
umask 077
mkdir -p backups
docker compose exec -T db pg_dump -U neacon -d neacon --format=custom --no-owner > "$WORK/neacon.dump"
[ -s "$WORK/neacon.dump" ] || { echo "Sicherung fehlgeschlagen: leerer Dump" >&2; exit 1; }
cp .env "$WORK/env"
sed -n 's/^APP_VERSION = "\(.*\)"/\1/p' ../../app/config.py > "$WORK/VERSION"
FILES="neacon.dump env VERSION"
# 0.9.3: Fernwartung (MeshCentral-Gerätegruppen und -Schlüssel) – ohne sie müssten alle Geräte neu verbunden werden
if docker compose ps --status running --services 2>/dev/null | grep -qx meshcentral; then
  if docker compose exec -T meshcentral tar -C /opt/meshcentral -czf - meshcentral-data > "$WORK/meshcentral.tar.gz" 2>/dev/null \
     && [ -s "$WORK/meshcentral.tar.gz" ]; then
    FILES="$FILES meshcentral.tar.gz"
  else
    echo "Warnung: Fernwartungs-Daten konnten nicht gesichert werden." >&2
  fi
fi
tar -C "$WORK" -czf "backups/neacon-$STAMP.tar.gz" $FILES
chmod 600 "backups/neacon-$STAMP.tar.gz"
ls -1t backups/neacon-*.tar.gz | tail -n +"$((KEEP + 1))" | xargs -r rm -f
echo "Sicherung erstellt: $(pwd)/backups/neacon-$STAMP.tar.gz"
# 0.9.5: der Selbstüberwachung melden (Alter der letzten Sicherung)
docker compose exec -T api neacon-admin backup-done "neacon-$STAMP.tar.gz" "$(stat -c %s "backups/neacon-$STAMP.tar.gz")" >/dev/null 2>&1 || true
echo "Tipp: Ordner backups/ zusätzlich außerhalb der VM sichern (z. B. Proxmox Backup Server / NAS)."
