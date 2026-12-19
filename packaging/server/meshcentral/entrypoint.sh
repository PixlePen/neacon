#!/bin/sh
# Startet MeshCentral mit einer aus .env erzeugten Konfiguration und dem Dienstkonto für Neacon.
set -eu
cd /opt/meshcentral
: "${NEACON_PUBLIC_URL:?NEACON_PUBLIC_URL fehlt}"
: "${NEACON_MESH_PASSWORD:?NEACON_MESH_PASSWORD fehlt (neacon update erzeugt es)}"
: "${NEACON_MESH_LOGIN_KEY:?NEACON_MESH_LOGIN_KEY fehlt (neacon update erzeugt es)}"
USER_NAME="${NEACON_MESH_USER:-neacon}"
node /usr/local/lib/neacon-mesh-mkconfig.js
MC="node node_modules/meshcentral"
if [ ! -f meshcentral-data/.neacon-account ]; then
  echo "Neacon: lege Dienstkonto in MeshCentral an …"
  $MC --createaccount "$USER_NAME" --pass "$NEACON_MESH_PASSWORD" --domain mesh --email "neacon@neacon.invalid" --name "Neacon Server" || true
  $MC --adminaccount "$USER_NAME" --domain mesh || true
  touch meshcentral-data/.neacon-account
fi
# Passwort bei jedem Start mit .env abgleichen (z. B. nach Wiederherstellung auf neuer VM)
$MC --resetaccount "$USER_NAME" --domain mesh --pass "$NEACON_MESH_PASSWORD" >/dev/null 2>&1 || true
exec $MC
