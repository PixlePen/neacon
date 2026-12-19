#!/usr/bin/env bash
# Neacon Server – Erstinstallation auf Debian 12/13 (z. B. VM unter Proxmox)
#   sudo ./install.sh                         (fragt Domain und Admin-E-Mail ab)
#   sudo ./install.sh neacon.lan admin@nolden.tech
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"

say()  { printf '\033[1;36m▸\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31m✗ %s\033[0m\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || fail "Bitte mit sudo bzw. als root ausführen."
[ -f compose.yaml ] && [ -d ../../app ] || fail "install.sh muss im Ordner packaging/server des Neacon-Quellcodes liegen."

DOMAIN="${1:-}"; ADMIN="${2:-}"
[ -n "$DOMAIN" ] || read -rp "Adresse für Neacon (z. B. neacon.lan oder neacon.nolden.tech): " DOMAIN
[ -n "$ADMIN" ]  || read -rp "E-Mail des ersten Plattform-Admins: " ADMIN
[[ "$DOMAIN" =~ ^[A-Za-z0-9.-]+$ ]] || fail "Ungültige Adresse: $DOMAIN"
[[ "$ADMIN" =~ ^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$ ]] || fail "Ungültige E-Mail: $ADMIN"

# 1) Docker Engine + Compose-Plugin aus dem offiziellen Docker-Repository
if ! command -v docker >/dev/null || ! docker compose version >/dev/null 2>&1; then
  say "Installiere Docker Engine …"
  apt-get update -qq
  apt-get install -y -qq ca-certificates curl gnupg openssl >/dev/null
  install -m 0755 -d /etc/apt/keyrings
  . /etc/os-release
  curl -fsSL "https://download.docker.com/linux/debian/gpg" -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian ${VERSION_CODENAME} stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update -qq
  apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >/dev/null
  systemctl enable --now docker >/dev/null
fi
command -v openssl >/dev/null || apt-get install -y -qq openssl >/dev/null

# 2) Konfiguration mit zufälligen Geheimnissen
if [ -f .env ]; then
  say ".env existiert bereits – Geheimnisse bleiben unverändert."
  CUR="$(sed -n 's/^NEACON_DOMAIN=//p' .env)"
  if [ -n "$CUR" ] && [ "$CUR" != "$DOMAIN" ]; then
    printf '\033[1;33m!\033[0m In .env steht die Adresse %s, angegeben wurde %s.\n' "$CUR" "$DOMAIN"
    read -rp "Adresse auf $DOMAIN umstellen? [J/n] " sw || true
    if [[ ! "${sw:-j}" =~ ^[nN] ]]; then
      sed -i "s/^NEACON_DOMAIN=.*/NEACON_DOMAIN=${DOMAIN}/; s#^NEACON_PUBLIC_URL=.*#NEACON_PUBLIC_URL=https://${DOMAIN}#" .env
      say "Adresse auf $DOMAIN umgestellt."
    fi
  fi
else
  say "Erzeuge .env …"
  TLS="tls internal"
  if [[ "$DOMAIN" == *.* && "$DOMAIN" != *.lan && "$DOMAIN" != *.local && "$DOMAIN" != *.home* && "$DOMAIN" != *.internal ]]; then
    read -rp "Ist $DOMAIN öffentlich erreichbar (Let's-Encrypt-Zertifikat)? [j/N] " pub || true
    [[ "${pub:-n}" =~ ^[jJyY] ]] && TLS=""
  fi
  IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
  umask 077
  cat > .env <<ENV
NEACON_DOMAIN=${DOMAIN}
NEACON_PUBLIC_URL=https://${DOMAIN}
NEACON_ALLOWED_HOSTS=${IP}
NEACON_CADDY_TLS=${TLS}
NEACON_SECRET_KEY=$(openssl rand -base64 48 | tr -d '\n')
POSTGRES_PASSWORD=$(openssl rand -hex 24)
NEACON_MESH_PASSWORD=$(openssl rand -hex 24)
NEACON_MESH_LOGIN_KEY=$(openssl rand -hex 16)
NEACON_INSTANCE_NAME=Neacon Server
NEACON_RETENTION_DAYS=30
NEACON_WORKER_CONCURRENCY=8
NEACON_COOKIE_SECURE=true
TZ=Europe/Berlin
NEACON_VERSION=$(sed -n 's/^APP_VERSION = "\(.*\)"/\1/p' ../../app/config.py)
ENV
  chmod 600 .env
fi
mkdir -p backups && chmod 700 backups

# 3) Bauen und starten
say "Baue und starte Neacon (dauert beim ersten Mal 1–3 Minuten) …"
docker compose build --pull
docker compose up -d

say "Warte auf den Start …"
for _ in $(seq 1 60); do
  docker compose exec -T api python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/readyz',timeout=3)" >/dev/null 2>&1 && break
  sleep 2
done
docker compose exec -T api neacon-admin check || fail "Neacon antwortet nicht – siehe: docker compose logs api"

# 4) Ersten Admin anlegen
say "Lege Plattform-Admin an …"
docker compose exec -T api neacon-admin create-admin "$ADMIN"

install -m 0755 neacon.sh /usr/local/bin/neacon 2>/dev/null || true
sed -i "s#^NEACON_DIR=.*#NEACON_DIR=\"$(pwd)\"#" /usr/local/bin/neacon 2>/dev/null || true

cat <<DONE

$(printf '\033[1;32m✓ Neacon Server läuft.\033[0m')
  1. Den Einrichtungslink oben im Browser öffnen, Passwort setzen, Zwei-Faktor einrichten.
  2. Wiederherstellungscodes sicher aufbewahren.
  3. Tägliche Sicherung einrichten:  neacon backup-cron
  Verwaltung: neacon status | logs | backup | restore DATEI | update | admin …
$( [ "${TLS:-x}" = "tls internal" ] && echo "  Hinweis: Interne CA – der Browser warnt beim ersten Aufruf. Root-Zertifikat: neacon ca-cert" )
DONE
