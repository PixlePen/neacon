#!/usr/bin/env bash
# Baut den Neacon Agent für Windows (x64) von Linux aus → dist/Neacon-Agent-Setup-<version>.exe
# Nutzt die (signaturgeprüfte) Python-Laufzeit aus dem Desktop-Build-Cache.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
HERE="$ROOT/packaging/agent/windows"
BUILD="$ROOT/build/agent-windows"
DIST="$ROOT/dist"
VERSION="$(python3 -c "import re; print(re.search(r'APP_VERSION = \"([^\"]+)\"', open('$ROOT/app/config.py').read()).group(1))")"
STAGE="$BUILD/NeaconAgent"
EMBED="$ROOT/build/windows/cache/embed/x/cp313"

echo "==> Neacon Agent $VERSION für Windows bauen"
[ -f "$EMBED/python313.dll" ] || { echo "!! Python-Laufzeit fehlt – zuerst packaging/windows/build_windows.sh ausführen" >&2; exit 1; }
rm -rf "$BUILD" && mkdir -p "$STAGE" "$BUILD/art" "$DIST"
cp -r "$EMBED/." "$STAGE/"
for f in python313.dll python.exe pythonw.exe python3.dll; do
  out="$(osslsigncode verify -in "$STAGE/$f" 2>&1 || true)"
  grep -q "O=Python Software Foundation" <<<"$out" || { echo "!! Signatur fehlt: $f" >&2; exit 1; }
done
rm -f "$STAGE/pythonw.exe"
printf 'python313.zip\n.\nLib\\site-packages\nimport site\n' > "$STAGE/python313._pth"

echo "==> Abhängigkeiten (psutil, dnspython)"
python3 -m pip install --quiet --no-deps --only-binary=:all: --platform win_amd64 --python-version 3.13 \
  --implementation cp --abi cp313 --abi abi3 --abi none --target "$STAGE/Lib/site-packages" -r "$HERE/requirements-agent-windows.txt"
rm -rf "$STAGE/Lib/site-packages/bin"
find "$STAGE/Lib/site-packages" -type d -name "__pycache__" -prune -exec rm -rf {} +

echo "==> Agent-Code (ohne Server, ohne Desktop)"
mkdir -p "$STAGE/app/agent"
for f in __init__.py config.py checks.py scanner.py models.py state.py snmp.py snmp_check.py snmp_trap.py; do install -m 644 "$ROOT/app/$f" "$STAGE/app/$f"; done
( cd "$ROOT/app/agent" && find . -maxdepth 1 -name "*.py" -exec install -m 644 {} "$STAGE/app/agent/{}" \; )
python3 -m compileall -q -j 0 --invalidation-mode unchecked-hash "$STAGE/app" "$STAGE/Lib/site-packages" >/dev/null || true
printf '@echo off\r\nrem Neacon Agent - Befehle: enroll, status, inventory, unenroll (als Administrator)\r\n"%%~dp0python.exe" -I -m app.agent %%*\r\n' > "$STAGE/neacon-agent.cmd"

echo "==> Dienst kompilieren"
python3 "$ROOT/packaging/branding/make_icon.py" "$ROOT/NoldenTechIcon.ico" "$BUILD/art/neacon.ico" "$BUILD/art/logo.png"
python3 "$ROOT/packaging/branding/make_installer_art.py" "$BUILD/art/logo.png" "$BUILD/art"
IFS=. read -r V1 V2 V3 <<<"$VERSION"
sed -e "s/@V1@/$V1/g; s/@V2@/$V2/g; s/@V3@/$V3/g; s/@VERSION@/$VERSION/g; s/@YEAR@/$(date +%Y)/g" "$HERE/service.rc.in" > "$BUILD/art/service.rc"
( cd "$BUILD/art" && x86_64-w64-mingw32-windres -c 65001 service.rc -O coff -o service.res )
x86_64-w64-mingw32-gcc -O2 -s -municode -mwindows -Wall -Wextra -o "$STAGE/NeaconAgentService.exe" "$HERE/service.c" "$BUILD/art/service.res" -ladvapi32 -luser32
file "$STAGE/NeaconAgentService.exe"

echo "==> Installer (NSIS)"
makensis -V2 -DVERSION="$VERSION" -DSRCDIR="$STAGE" -DARTDIR="$BUILD/art" -DOUTFILE="$DIST/Neacon-Agent-Setup-$VERSION.exe" "$HERE/agent.nsi"
ls -la "$DIST/Neacon-Agent-Setup-$VERSION.exe"
