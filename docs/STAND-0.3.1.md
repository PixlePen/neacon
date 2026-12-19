# Neacon – Projektstand 0.3.1 (08.10.2026)

Lokales Netzwerk-Inventar und Live-Monitoring für Homelabs und kleine Netzwerke – Marke Nolden.Tech.

**Status: auf Windows verifiziert** (08.10.2026, PC-WS01): Setup, eigenes WebView2-Fenster, Windows-Ping, Online/Offline-Status, max. 2 parallele Prüfungen, Netzwerkscan 10.0.0.0/24 mit Übernahme ins Inventar.

**Projektordner:** `<Projektordner>` (Quellcode `Neacon\`, Releases `releases\0.3.1\`, Zielarchitektur `Neacon\docs\ZIELARCHITEKTUR.md`, Verifikation `Neacon\docs\VERIFIKATION-0.3.1.md`).

## Auslieferung
- Windows-Setup `Neacon-Setup-0.3.1.exe` (NSIS, pro Benutzer, ohne Adminrechte, `%LOCALAPPDATA%\Programs\Neacon`)
- Startmenü (Nolden.Tech → Neacon), Desktop-Verknüpfung, optional Autostart (minimiert), Eintrag in „Apps & Features“
- Deinstallation fragt, ob Daten gelöscht werden; Updates per Drüberinstallieren, Daten bleiben
- Portable ZIP + SHA256SUMS
- Eingebettete, signaturgeprüfte Python-3.13.2-Laufzeit; eigener Starter `Neacon.exe` (Icon, Versionsinfo, DPI-Manifest)
- Daten: `%LOCALAPPDATA%\Nolden.Tech\Neacon` (`neacon.sqlite3`, `neacon.log`)

## Programm
- Eigenes Fenster über WebView2 (pywebview); Fallback Edge-App-Modus → Standardbrowser; Absturzschutz und einmalige .NET/WebView2-Prüfung pro Version
- Nur eine Instanz; zweiter Start holt das Fenster nach vorn
- Server nur auf 127.0.0.1, Port 8765 oder frei; Modus `--server` ohne Fenster (Linux/Homelab)

## Funktionen
- Dashboard: KPIs (online, offline, unbekannt, Verfügbarkeit 24 h, Ø Antwortzeit), Host-Liste mit Heartbeat-Leiste, Live-Ereignislog, Aktualisierung alle 5 s
- Hosts: anlegen, bearbeiten, pausieren, löschen, Suche, Statusfilter, Notizen, eigene Ports (max. 32) und Intervall (≥ 60 s)
- Host-Detail: Latenz-Diagramm mit Ausfallmarkierung, Verfügbarkeit, Prüfverlauf, Ereignisse, „Jetzt prüfen“
- Monitoring: Ping + TCP-Connect, automatischer Hintergrund-Worker (max. 2 parallel), Ereignisse für Ausfall/Wiederherstellung
- Netzwerkscan: Hintergrund-Job mit Fortschritt und Abbruch, max. 256 Adressen, Pflicht-Bestätigung der Autorisierung, Übernahme ins Inventar ohne Überschreiben
- Ereignisprotokoll mit Filtern
- Export: Inventar als CSV/Markdown, Scans als Markdown
- System & Info: Version, Pfade, Backup-Anleitung, Grundsätze

## Design
nolden.tech-Look: #06100c, Grün #41ff8a, Gold #f4d06f, Inter + JetBrains Mono (lokal eingebettet), Pill-Buttons, Eyebrow-Labels, Terminal-Karten, nummerierte Kacheln, Matrix-Hintergrund und Scanlines (abschaltbar). Branded Installer.

## Sicherheit
CSRF-Token pro Start, Host-Header-/Origin-Prüfung (DNS-Rebinding), Content-Security-Policy, keine externen Ressourcen, serverseitige Validierung, CSV-Injection-Schutz, keine Zugangsdaten, kein offensives Scannen.

## Technik
Python 3.13, FastAPI, Uvicorn, SQLite (WAL, Migrationen, Verlauf max. 2000 Prüfungen/Host), serverseitiges HTML + Vanilla-JS. 28 Tests. Build von Linux: `packaging/windows/build_windows.sh` (manifest-geprüft), GitHub-Action vorhanden.

## Bekannte Lücken / offen
- Schließen des Fensters beendet das Monitoring (kein Tray) → 0.4.0
- Antwortzeiten < 1 ms werden als „1.0 ms“ angezeigt → als „< 1 ms“ darstellen
- Keine Entprellung: ein einzelner Fehlschlag setzt sofort „offline“ → 0.4.0
- Setup nicht code-signiert (SmartScreen-Warnung)
- Icon-Quelle nur 32 px
- Keine Benachrichtigungen, keine HTTP/TLS/DNS-Checks, keine Gruppen/Tags, kein Update-Mechanismus, nur Deutsch
- Eingebettetes Python 3.13.2 (Feb. 2025) – aktualisieren (laut Zielarchitektur 0.6.0)

## Versionen
- 0.2.1: FastAPI-Web-App mit Worker, Scanner, Tests
- 0.3.0: Desktop-Programm, Installer, neue Oberfläche, neue Funktionen
- 0.3.1: Fix Side-by-Side-Fehler (fehlerhaftes Manifest), Manifest-Prüfung im Build – auf Windows verifiziert
