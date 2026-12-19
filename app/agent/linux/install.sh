#!/usr/bin/env bash
# Neacon Agent – Installation unter Linux (Debian/Ubuntu und andere systemd-Systeme)
#   sudo ./install.sh --server https://neacon.example.de --code NEAC-XXXX-XXXX-XXXX [--ca root.crt]
#   sudo ./install.sh … --remote        zusätzlich Fernwartung (MeshCentral-Agent) installieren
#   sudo ./install.sh --remote          nur Fernwartung nachinstallieren (Agent schon registriert)
#   sudo ./install.sh --upgrade         nur Programmdateien erneuern (für die signierte Selbstaktualisierung)
#   sudo ./install.sh … --no-scripts    Skripte aus Neacon auf diesem Gerät nie ausführen
#   sudo ./install.sh --uninstall
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"

say()  { printf '\033[1;36m▸\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31m✗ %s\033[0m\n' "$*" >&2; exit 1; }

PREFIX=/opt/neacon-agent
CONF=/etc/neacon-agent
SERVER=""; CODE=""; CA=""; UNINSTALL=0; REMOTE=0; UPGRADE=0; NOSCRIPTS=0
ROOTCONF=/etc/neacon-agent-root
RDIR=/opt/neacon-agent-remote
while [ $# -gt 0 ]; do
  case "$1" in
    --server) SERVER="${2:-}"; shift 2 ;;
    --code) CODE="${2:-}"; shift 2 ;;
    --ca) CA="${2:-}"; shift 2 ;;
    --uninstall) UNINSTALL=1; shift ;;
    --remote) REMOTE=1; shift ;;
    --upgrade) UPGRADE=1; shift ;;
    --no-scripts) NOSCRIPTS=1; shift ;;
    *) fail "Unbekannte Option: $1" ;;
  esac
done
[ "$(id -u)" -eq 0 ] || fail "Bitte mit sudo bzw. als root ausführen."

agent() { (cd "$PREFIX" && runuser -u neacon-agent -- env NEACON_AGENT_DIR="$CONF" /usr/bin/python3 -m app.agent "$@"); }

install_files() {
  say "Kopiere Programmdateien nach $PREFIX …"
  rm -rf "$PREFIX.new" && mkdir -p "$PREFIX.new"
  cp -r app "$PREFIX.new/"
  find "$PREFIX.new" -name '__pycache__' -prune -exec rm -rf {} +
  chown -R root:root "$PREFIX.new" && chmod -R u=rwX,go=rX "$PREFIX.new"
  rm -rf "$PREFIX" && mv "$PREFIX.new" "$PREFIX"
  install -d -m 700 -o neacon-agent -g neacon-agent "$CONF"
  install -m 644 app/agent/linux/neacon-agent.service /etc/systemd/system/neacon-agent.service
  install -m 644 app/agent/linux/neacon-agent-update.path /etc/systemd/system/neacon-agent-update.path
  install -m 644 app/agent/linux/neacon-agent-update.service /etc/systemd/system/neacon-agent-update.service
  # 0.9.4: Skripte – Auftragsordner (Agent schreibt), Root-Dienst prüft Signatur und führt aus
  install -d -m 700 -o neacon-agent -g neacon-agent "$CONF/runner" "$CONF/runner/in" "$CONF/runner/out"
  install -d -m 755 "$ROOTCONF"
  [ "$NOSCRIPTS" -eq 1 ] && touch "$ROOTCONF/no-scripts"
  install -m 644 app/agent/linux/neacon-agent-runner.path /etc/systemd/system/neacon-agent-runner.path
  install -m 644 app/agent/linux/neacon-agent-runner.service /etc/systemd/system/neacon-agent-runner.service
  systemctl daemon-reload
  systemctl enable --now neacon-agent-update.path neacon-agent-runner.path >/dev/null 2>&1 || true
}

pin_script_key() {
  # Als root direkt beim Server abfragen (nicht über den Agent-Prozess) und nur beim ersten Mal ablegen
  [ -f "$ROOTCONF/script.pub" ] && return 0
  (cd "$PREFIX" && NEACON_AGENT_DIR="$CONF" /usr/bin/python3 -s -m app.agent script-key --write "$ROOTCONF/script.pub") || true
}

install_remote() {
  say "Installiere Fernwartung (MeshCentral) …"
  local tmp; tmp="$(mktemp -d)"; chown neacon-agent "$tmp"
  agent remote-install --dir "$tmp" || { rm -rf "$tmp"; fail "Fernwartung konnte nicht geladen werden."; }
  [ -x "$RDIR/meshagent" ] && (cd "$RDIR" && ./meshagent -fulluninstall >/dev/null 2>&1) || true
  install -d -m 700 "$RDIR"
  install -m 755 "$tmp/meshagent" "$RDIR/meshagent"
  sed '/^StartupType=/d' "$tmp/meshagent.msh" > "$RDIR/meshagent.msh"
  echo "StartupType=1" >> "$RDIR/meshagent.msh"     # systemd
  chmod 600 "$RDIR/meshagent.msh"
  rm -rf "$tmp"
  (cd "$RDIR" && ./meshagent -fullinstall --copy-msh=1) || fail "Installation der Fernwartung fehlgeschlagen."
  printf '\033[1;32m✓ Fernwartung installiert.\033[0m Das Gerät erscheint in etwa einer Minute unter „Fernwartung“.\n'
}

if [ "$UNINSTALL" -eq 1 ]; then
  say "Entferne Neacon Agent …"
  [ -d "$PREFIX" ] && agent unenroll || true
  [ -x "$RDIR/meshagent" ] && (cd "$RDIR" && ./meshagent -fulluninstall) || true
  rm -rf "$RDIR"
  systemctl disable --now neacon-agent neacon-agent-update.path neacon-agent-runner.path 2>/dev/null || true
  rm -f /etc/systemd/system/neacon-agent.service /etc/systemd/system/neacon-agent-update.path /etc/systemd/system/neacon-agent-update.service \
        /etc/systemd/system/neacon-agent-runner.path /etc/systemd/system/neacon-agent-runner.service
  systemctl daemon-reload
  rm -rf "$PREFIX" "$CONF" "$ROOTCONF" /var/lib/neacon-agent-root
  id neacon-agent >/dev/null 2>&1 && userdel neacon-agent || true
  say "Neacon Agent entfernt."
  exit 0
fi

# 1.1: SIEM – Lesezugriff auf das Journal (nur Lesen; gesammelt wird erst, wenn die Organisation das SIEM einschaltet)
journal_group() {
  getent group systemd-journal >/dev/null 2>&1 && usermod -aG systemd-journal neacon-agent 2>/dev/null || true
}

if [ "$UPGRADE" -eq 1 ]; then
  [ -f "$CONF/agent.json" ] || fail "--upgrade nur für bereits registrierte Agenten."
  [ -d app/agent ] || fail "install.sh muss im entpackten Ordner neacon-agent liegen."
  install_files
  pin_script_key
  journal_group
  systemctl restart neacon-agent
  printf '\033[1;32m✓ Neacon Agent aktualisiert.\033[0m\n'
  exit 0
fi

if [ "$REMOTE" -eq 1 ] && [ -z "$CODE" ] && [ -f "$CONF/agent.json" ] && [ -d "$PREFIX" ]; then
  install_remote
  exit 0
fi

[ -n "$SERVER" ] || read -rp "Adresse des Neacon Servers (https://…): " SERVER
[ -n "$CODE" ] || read -rp "Registrierungscode (NEAC-…): " CODE
[[ "$SERVER" =~ ^https:// ]] || fail "Die Server-Adresse muss mit https:// beginnen."
[ -d app/agent ] || fail "install.sh muss im entpackten Ordner neacon-agent liegen."

say "Installiere Abhängigkeiten …"
if command -v apt-get >/dev/null; then
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 python3-psutil python3-dnspython python3-cryptography iputils-ping >/dev/null
elif command -v dnf >/dev/null; then
  dnf install -y -q python3 python3-psutil python3-dns python3-cryptography iputils >/dev/null
else
  say "Hinweis: Paketverwaltung unbekannt – benötigt werden python3 (≥ 3.10), psutil, dnspython, ping."
fi
/usr/bin/python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' || fail "Python 3.10 oder neuer wird benötigt."

id neacon-agent >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin neacon-agent
journal_group

install_files

say "Registriere beim Neacon Server …"
CA_ARGS=()
if [ -n "$CA" ]; then
  install -m 644 -o neacon-agent "$CA" "$CONF/ca.crt"
  CA_ARGS=(--ca "$CONF/ca.crt")
fi
agent enroll --server "$SERVER" --code "$CODE" "${CA_ARGS[@]}" --force
rm -f "$ROOTCONF/script.pub"        # neue Registrierung → Schlüssel dieses Servers neu festhalten
pin_script_key

systemctl daemon-reload
systemctl enable --now neacon-agent >/dev/null
sleep 2
systemctl is-active --quiet neacon-agent || fail "Dienst startet nicht – siehe: journalctl -u neacon-agent"
printf '\033[1;32m✓ Neacon Agent läuft.\033[0m Status: systemctl status neacon-agent · Protokoll: journalctl -u neacon-agent -f\n'
[ "$REMOTE" -eq 1 ] && install_remote
exit 0
