# Verifikation 0.7.0 (09.10.2026)

## Automatisierte Tests – 81 OK
- Desktop: 64 Tests (unverändert grün nach Auslagerung der Entprellung nach `app/state.py`)
- Server: 17 Tests gegen PostgreSQL 16
  - Anmeldung, Passwortrichtlinie, Sperre nach Fehlversuchen, TOTP (RFC-6238-Testvektoren), Replay-Schutz, Wiederherstellungscodes
  - Mandantentrennung: Benutzer A sieht/ändert keine Hosts, Dienste, Ereignisse, JSON-/REST-Endpunkte von Organisation B (404); unzureichende Rolle → 403
  - Plattform-Admin ohne Mitgliedschaft sieht keine Kundendaten
  - CSRF-Pflicht, Host-Header-Prüfung
  - Worker: Leases, keine Doppelprüfung, Entprellung, Ereignisse + Outbox in einer Transaktion
  - Import einer Desktop-Sicherung inkl. Überspringen vorhandener IPs

## End-to-End im Browser (Chromium)
1. Direkt (HTTP, Entwicklungsmodus): Einrichtungslink → Passwort → Anmeldung → Pflicht-2FA → 10 Codes →
   Organisation anlegen → Host + HTTP-Dienst → Worker prüft (online, HTTP 200) → Einladung „Nur lesen“ → Verwaltung, Einstellungen, Audit, Konto. Keine JavaScript-Fehler.
2. **Hinter Caddy 2 mit `tls internal`** (wie im Compose-Betrieb): gleicher Ablauf über HTTPS;
   Cookie `__Host-neacon_session` mit `Secure`, `HttpOnly`, `SameSite=Lax`; HSTS und CSP gesetzt;
   HTTP → HTTPS (308); fremder Host-Header wird von der API mit 400 abgewiesen.
3. Desktop 0.7.0 (`--server`): Dashboard, Hosts, Dienste, Ereignisse, Host anlegen, Detailseite – keine JS-Fehler, keine 4xx/5xx.

## Deployment
- `docker compose config` mit `.env.example` gültig (auch aus dem entpackten Server-Archiv)
- Caddyfile mit Caddy 2.6 validiert (Let's Encrypt und `tls internal`)
- Alle Shell-Skripte mit ShellCheck (Stufe warning) ohne Befund
- **Nicht** in dieser Umgebung möglich: Image-Build und Start der Container (Docker Hub gesperrt).
  Erster echter Compose-Start erfolgt auf der Debian-VM.

## Release
- `Neacon-Setup-0.7.0.exe` und portable ZIP gebaut; Server-Code nicht enthalten
- `update.json` mit Ed25519 signiert und gegen den eingebauten öffentlichen Schlüssel geprüft
