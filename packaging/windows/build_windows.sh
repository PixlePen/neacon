#!/usr/bin/env bash
# Baut Neacon für Windows (x64) – plattformübergreifend von Linux aus.
#
# Ergebnis in dist/:
#   Neacon-Setup-<version>.exe     Installer (pro Benutzer, ohne Adminrechte)
#   Neacon-<version>-portable.zip  Portable Version (entpacken, Neacon.exe starten)
#
# Voraussetzungen (Debian/Ubuntu):
#   sudo apt install nsis gcc-mingw-w64-x86-64 binutils-mingw-w64-x86-64 osslsigncode
#   python3 -m pip install pillow
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HERE="$ROOT/packaging/windows"
BUILD="$ROOT/build/windows"
DIST="$ROOT/dist"
VERSION="$(python3 -c "import re,sys; print(re.search(r'APP_VERSION = \"([^\"]+)\"', open('$ROOT/app/config.py').read()).group(1))")"
PYEMBED_VERSION="3.13.0"   # PyPI-Paket python-embed (enthält die offizielle Embeddable-Distribution 3.13.x)
STAGE="$BUILD/Neacon"
CACHE="$BUILD/cache"

echo "==> Neacon $VERSION für Windows bauen"
rm -rf "$STAGE" "$BUILD/art"
mkdir -p "$STAGE" "$CACHE" "$BUILD/art" "$DIST"

# ---------------------------------------------------------------- 1. Python-Laufzeit
if [ ! -f "$CACHE/python_embed-$PYEMBED_VERSION.tar.gz" ]; then
  python3 -m pip download --no-deps --no-binary :all: --no-build-isolation "python-embed==$PYEMBED_VERSION" -d "$CACHE" >/dev/null
fi
rm -rf "$CACHE/embed" && mkdir -p "$CACHE/embed"
if [ -n "${PYEMBED_ZIP:-}" ]; then
  # Eigene, neuere offizielle Embeddable-Distribution von python.org verwenden, z. B.
  #   PYEMBED_ZIP=~/Downloads/python-3.13.9-embed-amd64.zip bash build_windows.sh
  # Muss Python 3.13 (x64) sein; die Authenticode-Signatur wird unten geprüft.
  echo "   verwende $PYEMBED_ZIP"
  python3 -I -c "import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" "$PYEMBED_ZIP" "$STAGE"
  [ -f "$STAGE/python313.dll" ] || { echo "!! PYEMBED_ZIP ist keine Python-3.13-Embeddable-Distribution" >&2; exit 1; }
else
  tar -xzf "$CACHE/python_embed-$PYEMBED_VERSION.tar.gz" -C "$CACHE/embed"
  python3 -I -c "import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" \
    "$CACHE/embed/python_embed-$PYEMBED_VERSION/src3.13/python_embed/data.zip" "$CACHE/embed/x"
  cp -r "$CACHE/embed/x/cp313/." "$STAGE/"
fi

echo "==> Signaturen der Python-Laufzeit prüfen (Python Software Foundation)"
for f in python313.dll python.exe pythonw.exe python3.dll; do
  out="$(osslsigncode verify -in "$STAGE/$f" 2>&1 || true)"
  cur="$(grep -m1 'Current message digest' <<<"$out" | awk -F: '{print $2}' | tr -d ' ')"
  calc="$(grep -m1 'Calculated message digest' <<<"$out" | awk -F: '{print $2}' | tr -d ' ')"
  if [ -z "$cur" ] || [ "$cur" != "$calc" ] || ! grep -q "O=Python Software Foundation" <<<"$out"; then
    echo "!! Signaturprüfung fehlgeschlagen: $f" >&2; exit 1
  fi
done
echo "   ok – $(strings -el "$STAGE/python313.dll" | grep -A1 '^FileVersion$' | tail -1)"

# Suchpfad: Standardbibliothek, Programmordner (app\), site-packages
cat > "$STAGE/python313._pth" <<PTH
python313.zip
.
Lib\\site-packages
import site
PTH

# ---------------------------------------------------------------- 2. Abhängigkeiten
echo "==> Abhängigkeiten (win_amd64, cp313) installieren"
python3 -m pip install --quiet --no-deps --only-binary=:all: --platform win_amd64 --python-version 3.13 \
  --implementation cp --abi cp313 --abi none --target "$STAGE/Lib/site-packages" -r "$HERE/requirements-windows.txt"
python3 -m pip download --quiet --no-deps --no-binary :all: --no-build-isolation "proxy_tools==0.1.0" -d "$CACHE" >/dev/null
tar -xzf "$CACHE/proxy_tools-0.1.0.tar.gz" -C "$CACHE"
cp -r "$CACHE/proxy_tools-0.1.0/proxy_tools" "$STAGE/Lib/site-packages/"
# Nicht benötigte Teile entfernen (Plattformen/Tests von pywebview, pythonnet-Laufzeit für Mono, bin-Skripte)
rm -rf "$STAGE/Lib/site-packages/bin" "$STAGE/Lib/site-packages/webview/js/"*.map 2>/dev/null || true
find "$STAGE/Lib/site-packages" -type d -name "__pycache__" -prune -exec rm -rf {} +
# Pillow wird nur für das Tray-Symbol (PNG laden, zeichnen) gebraucht – optionale Codecs entfernen (~11 MB)
rm -f "$STAGE/Lib/site-packages/PIL/"_avif*.pyd "$STAGE/Lib/site-packages/PIL/"_webp*.pyd \
      "$STAGE/Lib/site-packages/PIL/"_imagingft*.pyd "$STAGE/Lib/site-packages/PIL/"_imagingcms*.pyd
find "$STAGE/Lib/site-packages/webview/platforms" -maxdepth 1 -type f \( -name "cocoa.py" -o -name "gtk.py" -o -name "qt.py" -o -name "android.py" \) -delete

# ---------------------------------------------------------------- 3. Anwendung
echo "==> Anwendung kopieren"
mkdir -p "$STAGE/app"
( cd "$ROOT/app" && find . -type f ! -path "*/__pycache__/*" ! -path "./server/*" ! -path "./agent/*" ! -name "*.pyc" -exec install -D -m 644 {} "$STAGE/app/{}" \; )
cp "$ROOT/README.md" "$STAGE/README.md"
cp "$HERE/HINWEISE.txt" "$STAGE/HINWEISE.txt"

echo "==> Bytecode vorkompilieren"
python3 -m compileall -q -j 0 --invalidation-mode unchecked-hash "$STAGE/app" "$STAGE/Lib/site-packages" >/dev/null || true

# ---------------------------------------------------------------- 4. Branding
echo "==> Icon und Installer-Grafiken erzeugen"
python3 "$ROOT/packaging/branding/make_icon.py" "$ROOT/NoldenTechIcon.ico" "$BUILD/art/neacon.ico" "$BUILD/art/logo.png"
python3 "$ROOT/packaging/branding/make_installer_art.py" "$BUILD/art/logo.png" "$BUILD/art"
cp "$HERE/HINWEISE.txt" "$BUILD/art/HINWEISE.txt"
# UTF-8 mit BOM, damit NSIS Umlaute korrekt anzeigt
printf '\xEF\xBB\xBF' | cat - "$HERE/HINWEISE.txt" > "$BUILD/art/HINWEISE.txt"

# ---------------------------------------------------------------- 5. Neacon.exe
echo "==> Neacon.exe kompilieren"
IFS=. read -r V1 V2 V3 <<<"$VERSION"
sed -e "s/@V1@/$V1/g; s/@V2@/$V2/g; s/@V3@/$V3/g; s/@VERSION@/$VERSION/g; s/@YEAR@/$(date +%Y)/g" \
  "$HERE/neacon.rc.in" > "$BUILD/art/neacon.rc"
sed -e "s/@MANIFEST_VERSION@/$VERSION.0/" "$HERE/neacon.exe.manifest" > "$BUILD/art/neacon.exe.manifest"
# Manifest prüfen: ein fehlerhaftes Manifest führt unter Windows zum Fehler
# „Side-by-Side-Konfiguration ungültig“ (Wine ignoriert das).
python3 -I - "$BUILD/art/neacon.exe.manifest" <<'PYCHECK'
import sys, xml.etree.ElementTree as ET
path = sys.argv[1]
raw = open(path, encoding="utf-8").read()
assert raw.startswith('<?xml version="1.0"'), "XML-Deklaration ungültig"
assert "@" not in raw, "Platzhalter nicht ersetzt"
ns = {"a": "urn:schemas-microsoft-com:asm.v1"}
root = ET.fromstring(raw.encode("utf-8"))
assert root.get("manifestVersion") == "1.0", "manifestVersion muss 1.0 sein"
ids = root.findall(".//a:assemblyIdentity", ns)
own = ids[0].get("version")
assert len(own.split(".")) == 4 and all(p.isdigit() for p in own.split(".")), f"Assembly-Version ungültig: {own}"
cc = [i for i in ids if i.get("name") == "Microsoft.Windows.Common-Controls"]
assert cc and cc[0].get("version") == "6.0.0.0", "Common-Controls muss Version 6.0.0.0 sein"
print("   Manifest ok – Version", own)
PYCHECK
( cd "$BUILD/art" && x86_64-w64-mingw32-windres -c 65001 neacon.rc -O coff -o neacon.res )
x86_64-w64-mingw32-gcc -O2 -s -municode -mwindows -Wall -Wextra \
  -o "$STAGE/Neacon.exe" "$HERE/launcher.c" "$BUILD/art/neacon.res" -lshell32
file "$STAGE/Neacon.exe"

# ---------------------------------------------------------------- 6. Pakete
echo "==> Installer bauen (NSIS)"
makensis -V2 -DVERSION="$VERSION" -DSRCDIR="$STAGE" -DARTDIR="$BUILD/art" \
  -DOUTFILE="$DIST/Neacon-Setup-$VERSION.exe" "$HERE/installer.nsi"

echo "==> Portable ZIP bauen"
rm -f "$DIST/Neacon-$VERSION-portable.zip"
( cd "$BUILD" && python3 -I -c "
import os, sys, zipfile
with zipfile.ZipFile(sys.argv[1], 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for root, _, files in os.walk('Neacon'):
        for f in files:
            p = os.path.join(root, f); z.write(p, p)
" "$DIST/Neacon-$VERSION-portable.zip" )

( cd "$DIST" && sha256sum "Neacon-Setup-$VERSION.exe" "Neacon-$VERSION-portable.zip" > "SHA256SUMS-$VERSION.txt" )
echo "==> Fertig:"
ls -lh "$DIST"
