#!/usr/bin/env bash
# Agent-Pakete signieren und für die Selbstaktualisierung in den Server legen.
#   packaging/release/build_agent_release.sh <privat.key>
# Voraussetzung: dist/Neacon-Agent-Setup-<version>.exe (build_agent_windows.sh)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
KEY="${1:?Aufruf: build_agent_release.sh <privat.key>}"
VERSION="$(python3 -c "import re; print(re.search(r'APP_VERSION = \"([^\"]+)\"', open('$ROOT/app/config.py').read()).group(1))")"
OUT="$ROOT/app/server/agent_release"
EXE="$ROOT/dist/Neacon-Agent-Setup-$VERSION.exe"
[ -f "$EXE" ] || { echo "Fehlt: $EXE" >&2; exit 1; }
rm -f "$OUT"/*.exe "$OUT"/*.tar.gz "$OUT"/agent-update.json
cp "$EXE" "$OUT/"
TGZ="$OUT/neacon-agent-$VERSION-linux.tar.gz"
( cd "$ROOT" && NEACON_DATABASE_URL=x NEACON_SECRET_KEY=x python3 -c "
import sys; from app.server.agent_api import linux_package
open(sys.argv[1], 'wb').write(linux_package())" "$TGZ" )
python3 "$ROOT/packaging/release/neacon_release.py" sign-agent "$KEY" "$OUT/$(basename "$EXE")" "$TGZ" "$VERSION" > "$OUT/agent-update.json"
PUB="$(python3 -c "import re; print(re.search(r'UPDATE_PUBLIC_KEY = \"([^\"]+)\"', open('$ROOT/app/config.py').read()).group(1))")"
python3 "$ROOT/packaging/release/neacon_release.py" verify "$PUB" "$OUT/agent-update.json"
ls -la "$OUT"
