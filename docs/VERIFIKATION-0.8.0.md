# Verifikation 0.8.0 (09.10.2026)

## Automatisierte Tests – 103 OK
- Desktop 64 + Desktop-Serververbindung 8 (Statuswechsel-Erkennung, Verbindungsverlust/-rückkehr, Konfiguration, Seiten, CSRF, Pfadprüfung)
- Server 17 (0.7) + 14 (0.8):
  - Wartung: wöchentliche Wiederholung über die Zeitumstellung, Validierung, Unterdrückung der Zustellung, Markierung im Ereignis
  - Kanäle: Validierung, verschlüsselte Speicherung, Auswahl nach Ereignisart, Bündelung, Wiederholung mit Backoff,
    Formate (Neacon-JSON mit HMAC, ntfy, Teams, Slack), SSRF-Sperren (Loopback, Link-Local, privat ohne Freigabe)
  - Tokens: Umfang lesen/prüfen, Organisations-Beschränkung, kein Schreiben, keine Web-/Admin-Nutzung,
    keine Plattform-Rechte, Widerruf, Passwortbestätigung, einmalige Anzeige
  - Statusseite: nur freigegebene Ziele, keine IP-Adressen, JSON, Link erneuern
  - Rechte: Nur-lesen sieht Wartung, darf sie nicht anlegen und keine Benachrichtigungen sehen
- Migration 0.7.0 → 0.8.0 auf bestehender Datenbank mit Daten geprüft

## End-to-End (Chromium, hinter Caddy 2 mit interner CA)
Admin richtet ein → Schwellen und „interne Ziele“ gesetzt → Organisation, 3 Hosts, 1 Dienst →
Webhook (signiert) + ntfy angelegt → Test zugestellt → Statusseite mit allen Zielen → wöchentliche Wartung für
den Drucker → API-Token „prüfen“ erstellt.
- Per Token über HTTPS „Jetzt prüfen“ ausgelöst → Ausfall bestätigt → Webhook-Ziel war absichtlich aus →
  Zustellung beim 2. Versuch erfolgreich; Wiederherstellung ebenfalls zugestellt; alle Signaturen gültig
- ntfy-Kanal „wieder ok“ abgewählt → keine Zustellung dafür (korrekt)
- Drucker im Wartungsfenster: offline, aber ohne Meldung, in Listen als „Wartung“ markiert
- Neacon Desktop 0.8.0 mit Server verbunden (Adresse, Token, Stammzertifikat der internen CA):
  Übersicht mit Organisation, Störung und Wartung; „Prüfen“ aus der App ausgelöst; Hinweisbanner auf lokalen Seiten
- Keine JavaScript-Fehler

## Nicht in dieser Umgebung geprüft
- Zustellung an ntfy.sh und Microsoft Teams (kein Internetzugang) – Format durch Tests abgedeckt
- Docker-Image-Build (Docker Hub gesperrt); Tray/Windows-Benachrichtigung unter Windows → Test auf deinem PC
