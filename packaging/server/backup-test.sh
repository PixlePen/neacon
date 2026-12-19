#!/usr/bin/env bash
# 0.9.5: Sicherungstest – spielt eine Sicherung probeweise in eine Wegwerf-Datenbank ein und vergleicht sie mit dem Betrieb.
# Aufruf: neacon backup-test [DATEI.tar.gz]   (ohne Datei: die neueste Sicherung)
# Der laufende Betrieb wird dabei nicht verändert. Ergebnis erscheint auch unter Plattform → Verwaltung.
set -uo pipefail
cd "$(dirname "$(readlink -f "$0")")" || exit 1
FILE="${1:-$(ls -1t backups/neacon-*.tar.gz 2>/dev/null | head -n 1)}"
TESTDB="neacon_backuptest"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"; docker compose exec -T db dropdb -U neacon --if-exists "$TESTDB" >/dev/null 2>&1' EXIT
umask 077
FAIL=0; REPORT=""; ERRS=""
say()  { echo "$*"; REPORT="${REPORT}${*}"$'\n'; }
fail() { say "FEHLER: $*"; ERRS="${ERRS}${*}"$'\n'; FAIL=1; }

finish() {
  local name; name="$(basename "${FILE:-keine}")"
  if [ "$FAIL" -eq 0 ]; then
    echo; echo "Ergebnis: Sicherung ist vollständig und lässt sich einspielen."
    docker compose exec -T api neacon-admin backup-tested ok "$name" "$REPORT" >/dev/null 2>&1 || true
    exit 0
  fi
  echo; echo "Ergebnis: Sicherungstest FEHLGESCHLAGEN."
  docker compose exec -T api neacon-admin backup-tested fail "$name" "${ERRS}${REPORT}" >/dev/null 2>&1 || true
  exit 1
}

if [ -z "$FILE" ] || [ ! -f "$FILE" ]; then fail "Keine Sicherung gefunden (backups/neacon-*.tar.gz). Erst: neacon backup"; finish; fi
AGE_H=$(( ( $(date +%s) - $(stat -c %Y "$FILE") ) / 3600 ))
say "Sicherung: $FILE ($(du -h "$FILE" | cut -f1), vor ${AGE_H} h erstellt)"

# 1. Archiv lesbar und vollständig?
if ! tar -tzf "$FILE" > "$WORK/list" 2>/dev/null; then fail "Archiv ist beschädigt (tar kann es nicht lesen)."; finish; fi
for f in neacon.dump env VERSION; do grep -qx "$f" "$WORK/list" || fail "$f fehlt im Archiv."; done
tar -C "$WORK" -xzf "$FILE" || { fail "Entpacken fehlgeschlagen."; finish; }
say "Archiv: ok ($(tr '\n' ' ' < "$WORK/list"))"
say "Neacon-Version der Sicherung: $(cat "$WORK/VERSION" 2>/dev/null || echo '?')"

# 2. Schlüssel: ohne den passenden NEACON_SECRET_KEY sind 2FA-Geheimnisse und Passwörter in der Sicherung wertlos
key_of() { sed -n 's/^NEACON_SECRET_KEY=//p' "$1" | tail -n 1; }
if [ -z "$(key_of "$WORK/env")" ]; then fail "NEACON_SECRET_KEY fehlt in der gesicherten .env."
elif [ "$(key_of "$WORK/env")" != "$(key_of .env)" ]; then say "Hinweis: NEACON_SECRET_KEY der Sicherung unterscheidet sich vom aktuellen – Wiederherstellung nur mit --with-env sinnvoll."
else say "Schlüssel (.env): ok"; fi

# 3. Datenbank probeweise einspielen
docker compose exec -T db dropdb -U neacon --if-exists "$TESTDB" >/dev/null 2>&1
if ! docker compose exec -T db createdb -U neacon "$TESTDB"; then fail "Test-Datenbank konnte nicht angelegt werden."; finish; fi
if ! docker compose exec -T db pg_restore -U neacon -d "$TESTDB" --no-owner --exit-on-error < "$WORK/neacon.dump" 2> "$WORK/restore.err"; then
  fail "pg_restore: $(head -c 400 "$WORK/restore.err")"; finish
fi
say "Datenbank: eingespielt"
q() { docker compose exec -T db psql -U neacon -d "$1" -Atc "$2" 2>/dev/null; }
say "Schema der Sicherung: $(q "$TESTDB" 'SELECT max(version) FROM schema_migrations') (Betrieb: $(q neacon 'SELECT max(version) FROM schema_migrations'))"
printf '%-22s %10s %10s\n' "Tabelle" "Sicherung" "Betrieb"
for t in organizations users agents assets monitors tickets scripts events metric_samples; do
  a=$(q "$TESTDB" "SELECT count(*) FROM $t"); b=$(q neacon "SELECT count(*) FROM $t")
  printf '%-22s %10s %10s\n' "$t" "${a:--}" "${b:--}"
  REPORT="${REPORT}$(printf '%s: %s / %s' "$t" "${a:--}" "${b:--}")"$'\n'
  case "$t" in organizations|users)
    if [ -z "$a" ] || [ "$a" = "0" ]; then [ "${b:-0}" != "0" ] && fail "Tabelle $t ist in der Sicherung leer."; fi ;;
  esac
done

# 4. Fernwartung
if grep -qx meshcentral.tar.gz "$WORK/list"; then
  if tar -tzf "$WORK/meshcentral.tar.gz" > "$WORK/mesh.list" 2>/dev/null && grep -q 'meshcentral-data/.*\.key$' "$WORK/mesh.list"; then say "Fernwartung (MeshCentral): ok"
  else fail "meshcentral.tar.gz ist beschädigt oder enthält keine Schlüssel."; fi
elif docker compose ps --status running --services 2>/dev/null | grep -qx meshcentral; then
  say "Hinweis: Die Sicherung enthält keine Fernwartungs-Daten (MeshCentral läuft aber)."
fi
[ "$AGE_H" -gt 48 ] && say "Hinweis: Die Sicherung ist älter als zwei Tage – läuft neacon backup-cron?"
finish
