#!/usr/bin/env bash
# Neacon Server – Verwaltung:  neacon <befehl>
set -euo pipefail
NEACON_DIR="/opt/neacon/packaging/server"
cd "$NEACON_DIR"
dc() { docker compose "$@"; }

case "${1:-help}" in
  status)  dc ps; dc exec -T api neacon-admin check ;;
  logs)    shift; dc logs -f --tail=200 "$@" ;;
  start)   dc up -d ;;
  stop)    dc stop ;;
  restart) dc restart ;;
  admin)   shift; dc exec api neacon-admin "$@" ;;
  import)
    [ $# -eq 3 ] && [ -f "$2" ] || { echo "Aufruf: neacon import SICHERUNG.zip ORG-ID"; exit 2; }
    dc exec -T api sh -c 'cat > /tmp/import.zip && neacon-admin import-desktop /tmp/import.zip "$1"; rc=$?; rm -f /tmp/import.zip; exit $rc' _ "$3" < "$2" ;;
  backup)  ./backup.sh ;;
  backup-test) shift; ./backup-test.sh "$@" ;;
  selfcheck) dc exec -T api neacon-admin selfcheck ;;
  restore) shift; ./restore.sh "$@" ;;
  update)  ./update.sh ;;
  backup-cron)
    { echo "15 3 * * * root $NEACON_DIR/backup.sh >> /var/log/neacon-backup.log 2>&1"
      echo "45 3 * * 0 root $NEACON_DIR/backup-test.sh >> /var/log/neacon-backup.log 2>&1"; } > /etc/cron.d/neacon-backup
    chmod 644 /etc/cron.d/neacon-backup
    echo "Tägliche Sicherung um 03:15 und sonntags um 03:45 ein Sicherungstest eingerichtet (/etc/cron.d/neacon-backup)." ;;
  ca-cert) dc exec -T caddy cat /data/caddy/pki/authorities/local/root.crt ;;
  set-domain)
    # neacon set-domain neacon.example.de [intern|oeffentlich|proxy]
    NEW="${2:-}"; MODE="${3:-intern}"
    [[ "$NEW" =~ ^[A-Za-z0-9.-]+$ ]] || { echo "Aufruf: neacon set-domain NEUE-ADRESSE [intern|oeffentlich|proxy]"; exit 2; }
    SITE="$NEW"; TLS="tls internal"; TRUST=""; CERT="interne CA"
    case "$MODE" in
      oeffentlich) TLS=""; CERT="Let's Encrypt" ;;
      proxy) SITE="http://$NEW"; TLS=""; TRUST="private_ranges"; CERT="vom Reverse-Proxy (z. B. Nginx Proxy Manager → http://<diese-IP>:80)" ;;
      intern) ;;
      *) echo "Modus: intern | oeffentlich | proxy"; exit 2 ;;
    esac
    grep -q '^NEACON_TRUSTED_PROXIES=' .env || echo "NEACON_TRUSTED_PROXIES=" >> .env
    sed -i "s#^NEACON_DOMAIN=.*#NEACON_DOMAIN=${SITE}#; s#^NEACON_PUBLIC_URL=.*#NEACON_PUBLIC_URL=https://${NEW}#; s/^NEACON_CADDY_TLS=.*/NEACON_CADDY_TLS=${TLS}/; s/^NEACON_TRUSTED_PROXIES=.*/NEACON_TRUSTED_PROXIES=${TRUST}/" .env
    dc up -d && dc restart caddy
    echo "Neacon ist jetzt unter https://${NEW} erreichbar (Zertifikat: ${CERT})." ;;
  *) cat <<HELP
neacon status | logs [dienst] | start | stop | restart
neacon admin check | create-admin E-MAIL | link E-MAIL | reset-mfa E-MAIL | create-org NAME [E-MAIL]
neacon import DESKTOP-SICHERUNG.zip ORG-ID
neacon set-domain ADRESSE [intern|oeffentlich|proxy]
neacon backup | backup-test [DATEI.tar.gz] | restore DATEI.tar.gz [--with-env] | backup-cron | update | ca-cert
neacon selfcheck   (Selbstüberwachung: Worker, Speicher, Sicherung, Fernwartung, Postfach, Benachrichtigungen)
HELP
  ;;
esac
