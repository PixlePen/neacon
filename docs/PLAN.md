# Neacon — gemeinsamer Projektplan

## Verbindliche Vorgabe

Dieses Projekt richtet sich ab jetzt nach `Masterpromt.md`.

Name der Anwendung: **Neacon**

Produktidee laut Vorgabe: eine installierbare lokale Netzwerk-Inventar- und Live-Monitoring-Anwendung für Homelabs und kleine Netzwerke.

## Aktueller Bestand

Tech-Stack:

- Python
- FastAPI
- Uvicorn
- SQLite
- einfaches serverseitig gerendertes HTML/CSS ohne zusätzliches UI-Framework
- unittest für Basistests

Vorhandene Projektdateien:

```text
Masterpromt.md
Produktbeschreibung.md
NoldenTechIcon.ico
README.md
requirements.txt
app/
tests/
docs/PLAN.md
```

## Zielbild

Neacon soll lokal installierbar sein und ohne Cloudkonto funktionieren. Es soll Geräte und Dienste im eigenen oder ausdrücklich autorisierten Netzwerk erfassen, überwachen und Änderungen protokollieren.

## Sicherheitsleitplanken

- sichtbar vor Scans auf Autorisierung hinweisen
- keine Exploits
- keine Passwortversuche
- keine Stealth-Techniken
- keine aggressiven Scans
- Subnetzgröße begrenzen
- Portanzahl begrenzen
- serverseitige Eingabevalidierung
- standardmäßig lokal starten: `127.0.0.1`
- keine Zugangsdaten speichern

## MVP 0.1 — umgesetzt/gestartet

- lokales Dashboard
- Hosts manuell hinzufügen
- IP-Validierung serverseitig
- TCP-Portliste konfigurierbar
- Mindest-Prüfintervall von 60 Sekunden
- Statusfelder `online`, `offline`, `unknown`
- Host-Detailansicht
- Verlauf der Prüfungen
- Ereignisse bei Statuswechseln
- SQLite-Persistenz
- sichere Subnetzbegrenzung auf maximal 256 Adressen
- Portbegrenzung auf maximal 32 Ports
- automatische Checks gespeicherter Hosts per Hintergrund-Worker (max. 2 gleichzeitig)
- sauberes Starten/Stoppen über den FastAPI-Lifespan
- einfache Live-Aktualisierung per `/api/hosts` alle 10 Sekunden
- Markdown-Export für Scans

## MVP 0.2.1 — Hintergrund-Worker umgesetzt

- Scheduler wird über FastAPI-Lifespan gestartet und beendet.
- Alle 5 Sekunden werden fällige Hosts ermittelt; mindestens 60 Sekunden Prüfintervall.
- Höchstens zwei aktive Prüfungen, keine unbegrenzte Queue.
- Manuelle Einzelchecks können nicht gleichzeitig mit demselben automatischen Check laufen.
- Status, Verlauf, Statuswechsel und technische Fehler werden persistiert.
- SQLite-Verbindungen werden nach der Transaktion zuverlässig geschlossen.
- Unit-Tests für Intervalle, Worker, Fehlerfälle und Concurrency ergänzt.

**Betriebsgrenze:** nur ein Uvicorn-Prozess (keine über Prozessgrenzen gültige Host-Sperre). Subnetzscans bleiben manuell.

## 0.3.0 — Desktop-Programm unter der Marke Nolden.Tech (umgesetzt)

- Windows-Installer (NSIS, pro Benutzer, ohne Adminrechte) und portable ZIP
- eingebettete, signaturgeprüfte Python-3.13-Laufzeit, eigener Starter `Neacon.exe` mit Icon und Versionsinfo
- Programmfenster über WebView2 (pywebview), Fallback Edge-App-Modus → Browser, Absturzschutz
- komplett neue Oberfläche im Stil von nolden.tech (Farben, Schriften, Terminal-Motiv, Matrix/Scanlines)
- Hosts bearbeiten, pausieren, löschen; Suche und Filter
- Hintergrund-Scans mit Fortschritt, Abbruch und Pflicht-Bestätigung der Autorisierung
- globales Ereignisprotokoll, KPI-Dashboard, Latenz-Diagramm, Heartbeat-Leisten
- CSV- und Markdown-Export des Inventars
- Windows-Ping korrigiert (`-n`/`-w`, sprachunabhängige Auswertung, keine Konsolenfenster)
- Sicherheit: CSRF-Token, Host-Header-/Origin-Prüfung, CSP, CSV-Injection-Schutz
- Datenordner `%LOCALAPPDATA%\Nolden.Tech\Neacon`, DB-Migrationen, Verlaufsbegrenzung

## 0.4.0 — Hintergrundbetrieb & Entprellung (umgesetzt)

- Tray-Symbol, Fenster schließen ≠ beenden, „Neacon beenden“ in Tray und Oberfläche
- Entprellung (3/2, einstellbar), minütliche Bestätigungsprüfungen, ein Ereignis pro bestätigtem Wechsel
- Windows-Benachrichtigungen bei bestätigtem Ausfall/Wiederherstellung
- Einstellungen in der Oberfläche; „< 1 ms“-Anzeige
- Instanz-IPC (Fenster nach vorn holen, `--quit` für Installer)

Siehe `docs/ZIELARCHITEKTUR.md` für die Etappen 0.5.0 – 1.0.0.

## 0.5.0 — Dienstprüfungen & E-Mail (umgesetzt)

- HTTP(S)-, TLS- und DNS-Monitore mit Entprellung und Zustand „Warnung“
- E-Mail über SMTP mit Outbox (Ereignis und Zustellung getrennt), DPAPI-geschütztes Passwort
- Fix 0.4.1: Fenster über Handle nach vorn holen

## 0.6.0 — Sicherung & signierte Updates (umgesetzt)

- Backup/Restore mit Integritätsprüfung, automatische Tagessicherung
- Ed25519-signierter Update-Feed, SHA-256-geprüfter Download, Installer-Start
- Python-Laufzeit: Build-Option `PYEMBED_ZIP` (3.13.2 bleibt Standard)

## 0.7.0 — Neacon Server: Organisationen, Benutzer, MFA (umgesetzt)

- Separater Linux-Servermodus (`app/server/`): FastAPI + PostgreSQL 16, Docker Compose mit Caddy, API, Worker
- Organisationen mit strikter Mandantentrennung, Rollen Org-Admin/Techniker/Mitglied/Nur lesen, deny-by-default
- Anmeldung mit Argon2id, Pflicht-TOTP für Admins/Techniker, Wiederherstellungscodes, Sperren, Audit-Log
- Worker mit Leases (`FOR UPDATE SKIP LOCKED`), gleiche Entprellung wie Desktop, E-Mail-Outbox pro Organisation
- Import von Desktop-Sicherungen, REST-API `/api/v1`, Installation/Backup/Restore/Update per Skript
- Desktop 0.7.0 bleibt eigenständig (gemeinsame Zustandslogik `app/state.py`)

## 0.8.0 — Benachrichtigungen, Wartung, Statusseite, Desktop-Verbindung (umgesetzt)

- Kanäle ntfy, Teams, Webhook (HMAC, Slack/Discord) mit Outbox, SSRF-Schutz und Test
- Wartungsfenster (einmalig/wöchentlich, Org/Host/Dienst), Statusseite pro Organisation
- Persönliche API-Tokens (lesen/prüfen), `/api/v1/overview`
- Desktop: Betriebsart „Mit Neacon Server verbinden“ (Tray + Windows-Benachrichtigungen)

## 0.8.1 / 0.8.2 — Desktop-Begleiter & Neacon Agent (umgesetzt)

- Desktop verbunden: reduziertes Menü, Server-Oberfläche im Fenster, Scan → Server
- Neacon Agent: Registrierung, Identität, Heartbeat, Inventar, Standort-Probe, Verwaltung, keine Fernbefehle

## Nächster kleiner Umsetzungsschritt

0.9.0 (Vorschlag): Netzwerkscan über den Agenten, Agent-Selbstupdate (signiert), Inventar-Historie/Änderungen,
Warnungen aus dem Inventar (Platte fast voll), danach Fernwartung über eine bestehende Lösung. Ursprünglich: Standort-Probe – Neacon Desktop (bzw. ein Linux-Dienst) als Probe im Kundennetz:
Enrollment-Code, gerätegebundene Identität, ausgehendes HTTPS, freigegebene Zielnetze,
Prüfungen und Netzwerkscan vor Ort, Ergebnisse an den Server; „Probe offline“ ≠ „alle Hosts offline“.

## Spätere Schritte

### MVP 0.2

- Host bearbeiten direkt auf Detailseite
- Host löschen/deaktivieren
- CSV-Export
- HTTP-Titel auslesen
- TLS-Zertifikatsablauf prüfen
- bessere Ereignisfilter

### MVP 0.3

- Dockerfile
- Docker Compose mit persistentem Volume
- `.env.example` ohne Geheimnisse
- Backup-/Restore-Hinweise für SQLite

### MVP 0.4

- optionale nmap-Integration für Service-Erkennung
- weiterhin nicht aggressiv und nur nutzerbestätigt
- klare Rate-Limits

### MVP 0.5

- tshark/Wireshark-Zusammenfassungen
- nur lokale/autorisiert ausgewählte Interfaces
- pcap-Ablage lokal
- Top IPs, DNS-Anfragen, ARP/ICMP-Übersicht

## GitHub-Auftritt

Repository-Vorschlag:

```text
neacon
```

Beschreibung:

```text
Local-first network inventory and live monitoring for homelabs and small networks.
```

Topics:

```text
python, fastapi, network-monitoring, homelab, inventory, sysadmin, sqlite, nolden-tech
```
