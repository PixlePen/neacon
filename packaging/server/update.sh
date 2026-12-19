#!/usr/bin/env bash
# Update: neuen Quellcode nach /opt/neacon kopieren (oder git pull), dann ./update.sh
# Sichert vorher automatisch, baut neu und startet. Migrationen laufen beim Start automatisch.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
NEW="$(sed -n 's/^APP_VERSION = "\(.*\)"/\1/p' ../../app/config.py)"
echo "Aktualisiere auf Neacon $NEW …"
# 0.9.10: Platz prüfen, BEVOR etwas geändert wird – ein voller Datenträger bricht den Bau ab und hält die Datenbank an
free_mb() {
  local min="" d a
  for d in / /var/lib/docker /var/lib/containerd "$PWD"; do
    [ -d "$d" ] || continue
    a="$(df -Pm "$d" 2>/dev/null | awk 'NR==2{print $4}')"
    [ -n "$a" ] && { [ -z "$min" ] || [ "$a" -lt "$min" ]; } && min="$a"
  done
  echo "${min:-0}"
}
# Nur Bau-Zwischenspeicher und unbenutzte ältere Neacon-Images; laufende Container, Volumes und fremde Images bleiben
cleanup_docker() {
  local keep img
  keep="$(docker ps -a --format '{{.Image}}' 2>/dev/null || true)"
  docker builder prune -af >/dev/null 2>&1 || true
  docker image prune -f >/dev/null 2>&1 || true
  for img in $(docker image ls --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep -E '^neacon-(server|meshcentral):' || true); do
    grep -qxF "$img" <<<"$keep" || docker image rm "$img" >/dev/null 2>&1 || true
  done
}
NEED_MB="${NEACON_UPDATE_MIN_MB:-2500}"
FREE="$(free_mb)"
if [ "$FREE" -lt "$NEED_MB" ]; then
  echo "Wenig Speicherplatz (${FREE} MB frei) – räume alte Images und Bau-Reste auf …"
  cleanup_docker
  FREE="$(free_mb)"
fi
if [ "$FREE" -lt "$NEED_MB" ]; then
  echo "ABBRUCH: nur ${FREE} MB frei, gebraucht werden etwa ${NEED_MB} MB. Es wurde nichts geändert, Neacon läuft weiter." >&2
  echo "Datenträger vergrößern (Proxmox-LXC, auf dem Proxmox-Host: pct resize <ID> rootfs +10G) und erneut: neacon update" >&2
  exit 1
fi
# Neue Pflichtwerte in .env VOR dem ersten docker-compose-Aufruf (auch die Sicherung liest compose.yaml)
# 0.9.3: Zugangsdaten für die Fernwartung (MeshCentral) einmalig erzeugen
if ! grep -q '^NEACON_MESH_PASSWORD=.' .env; then
  sed -i '/^NEACON_MESH_PASSWORD=/d' .env
  echo "NEACON_MESH_PASSWORD=$(openssl rand -hex 24)" >> .env
  echo "Fernwartung: Zugang für MeshCentral erzeugt."
fi
if ! grep -q '^NEACON_MESH_LOGIN_KEY=.' .env; then
  sed -i '/^NEACON_MESH_LOGIN_KEY=/d' .env
  echo "NEACON_MESH_LOGIN_KEY=$(openssl rand -hex 16)" >> .env
fi
./backup.sh
# 0.8.2: Betrieb hinter Reverse-Proxy beibehalten (früher per Hand in der Caddyfile eingetragen)
if ! grep -q '^NEACON_TRUSTED_PROXIES=' .env; then
  if grep -q '^NEACON_DOMAIN=http://' .env; then
    echo "NEACON_TRUSTED_PROXIES=private_ranges" >> .env
    echo "Hinweis: Betrieb hinter Reverse-Proxy erkannt – echte Client-IPs bleiben erhalten (NEACON_TRUSTED_PROXIES)."
  else
    echo "NEACON_TRUSTED_PROXIES=" >> .env
  fi
fi
OLD="$(sed -n 's/^NEACON_VERSION=//p' .env | tail -n 1)"
sed -i "s/^NEACON_VERSION=.*/NEACON_VERSION=$NEW/" .env
if ! docker compose build --pull; then
  # Bau fehlgeschlagen: alte Version wieder eintragen, damit ein Neustart nicht ins Leere läuft
  sed -i "s/^NEACON_VERSION=.*/NEACON_VERSION=$OLD/" .env
  echo "ABBRUCH: Bauen fehlgeschlagen. Neacon $OLD läuft unverändert weiter." >&2
  exit 1
fi
docker compose up -d
docker compose restart caddy >/dev/null
cleanup_docker
# Verwaltungsbefehl „neacon“ aktualisieren
if [ -w /usr/local/bin ]; then
  install -m 0755 neacon.sh /usr/local/bin/neacon
  sed -i "s#^NEACON_DIR=.*#NEACON_DIR=\"$(pwd)\"#" /usr/local/bin/neacon
fi
echo "Warte auf den Start (Datenbank-Migrationen laufen automatisch) …"
for _ in $(seq 1 60); do
  docker compose exec -T api python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/readyz',timeout=3)" >/dev/null 2>&1 && break
  sleep 2
done
# 0.9.5: Sicherung vor dem Update der Selbstüberwachung melden (der alte Container kannte den Befehl noch nicht)
LAST="$(ls -1t backups/neacon-*.tar.gz 2>/dev/null | head -n 1 || true)"
[ -n "$LAST" ] && docker compose exec -T api neacon-admin backup-done "$(basename "$LAST")" "$(stat -c %s "$LAST")" >/dev/null 2>&1 || true
# 0.9.5: vorhandene Zeitplanung um den wöchentlichen Sicherungstest ergänzen
if [ -f /etc/cron.d/neacon-backup ] && ! grep -q backup-test /etc/cron.d/neacon-backup && [ -w /etc/cron.d ]; then
  echo "45 3 * * 0 root $(pwd)/backup-test.sh >> /var/log/neacon-backup.log 2>&1" >> /etc/cron.d/neacon-backup
  echo "Zeitplan ergänzt: sonntags 03:45 Sicherungstest."
fi
docker compose exec -T api neacon-admin check
