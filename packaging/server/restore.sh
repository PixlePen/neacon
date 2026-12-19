#!/usr/bin/env bash
# Wiederherstellung: ./restore.sh backups/neacon-JJJJMMTT-HHMMSS.tar.gz [--with-env]
#   --with-env  übernimmt auch die gesicherte .env (nötig auf einer NEUEN VM, sonst sind 2FA/SMTP nicht entschlüsselbar)
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
FILE="${1:?Aufruf: restore.sh SICHERUNG.tar.gz [--with-env]}"; WITH_ENV="${2:-}"
[ -f "$FILE" ] || { echo "Datei nicht gefunden: $FILE" >&2; exit 1; }
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
tar -C "$WORK" -xzf "$FILE"
echo "Sicherung von Neacon $(cat "$WORK/VERSION"). ALLE aktuellen Server-Daten werden ersetzt."
read -rp "Fortfahren? Tippe WIEDERHERSTELLEN: " ok
[ "$ok" = "WIEDERHERSTELLEN" ] || { echo "Abgebrochen."; exit 1; }
if [ "$WITH_ENV" = "--with-env" ]; then
  [ -f .env ] && cp .env ".env.vor-restore-$(date +%s)"
  install -m 600 "$WORK/env" .env
fi
docker compose stop api worker
docker compose up -d db
for _ in $(seq 1 30); do docker compose exec -T db pg_isready -U neacon -d neacon >/dev/null 2>&1 && break; sleep 1; done
docker compose exec -T db psql -U neacon -d postgres -v ON_ERROR_STOP=1 \
  -c "DROP DATABASE IF EXISTS neacon WITH (FORCE);" -c "CREATE DATABASE neacon OWNER neacon;"
docker compose exec -T db pg_restore -U neacon -d neacon --no-owner --exit-on-error < "$WORK/neacon.dump"
if [ -f "$WORK/meshcentral.tar.gz" ]; then
  echo "Stelle Fernwartungs-Daten (MeshCentral) wieder her …"
  docker compose stop meshcentral >/dev/null 2>&1 || true
  docker compose run --rm -T --no-deps --entrypoint sh meshcentral -c \
    'rm -rf /opt/meshcentral/meshcentral-data/* /opt/meshcentral/meshcentral-data/.neacon-account && tar -C /opt/meshcentral -xzf -' \
    < "$WORK/meshcentral.tar.gz"
fi
docker compose up -d
echo "Wiederhergestellt. Status: neacon status"
