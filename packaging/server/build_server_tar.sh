#!/usr/bin/env bash
# Baut das Server-Paket dist/Neacon-Server-<version>.tar.gz (Quellcode + Betriebsskripte, ohne Desktop-Builds).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="$(python3 -c "import re; print(re.search(r'APP_VERSION = \"([^\"]+)\"', open('$ROOT/app/config.py').read()).group(1))")"
OUT="$ROOT/dist/Neacon-Server-$VERSION.tar.gz"
mkdir -p "$ROOT/dist"
cd "$ROOT"
tar --owner=root --group=root --mode='u+rwX,go+rX,go-w' --sort=name \
    --exclude='__pycache__' --exclude='*.pyc' \
    -czf "$OUT" app packaging/server docs/SERVER.md docs/HANDBUCH-ADMIN.md docs/HANDBUCH-TECHNIKER.md docs/HANDBUCH-KUNDE.md README.md CHANGELOG.md
echo "$OUT ($(du -h "$OUT" | cut -f1))"
