# Neacon

**Selbst gehostete Plattform für IT-Überwachung, Fernwartung, Tickets und Sicherheit – für Homelabs und kleine Unternehmen.
Von [Nolden.Tech](https://www.nolden.tech).**

> bauen · testen · verstehen · verbessern

Monitoring wie bei Zabbix, Tickets und Fernwartung wie bei NinjaOne – in einer Oberfläche, im eigenen Netz, mit strikter
Mandantentrennung. Ohne Cloud-Konto, die Daten bleiben bei dir.

![Dashboard mit aktuellen Problemen](docs/screenshots/01-dashboard.jpg)

## Bestandteile

| | |
|---|---|
| **Neacon Server** | Linux, Docker Compose (FastAPI, PostgreSQL, Worker, Caddy). Organisationen, Benutzer mit Rollen, 2FA, Audit-Log, REST-API |
| **Neacon Agent** | Windows-Dienst und Linux/systemd. Inventar, Messwerte, Dienste, Updates, Sicherheitsereignisse; Standort-Probe für Netzwerkgeräte. Nur ausgehend per HTTPS |
| **Neacon Desktop** | Windows-App: eigenständiges Monitoring für ein Netz oder Begleiter des Servers (Status im Tray, SIEM, Sicherheitslage) |

## Funktionen

- **Überwachung** – Hosts (Ping/Ports), Dienste (HTTP, TLS-Zertifikate, DNS), SNMP v2c/v3 für Switches, Drucker und USV,
  Messwerte mit Graphen bis ein Jahr, Schwellwerte mit Dauer und Hysterese, Abhängigkeiten, Wartungsfenster
- **Problemerkennung** – Problemliste wie bei Zabbix: Dienste, Updates und Neustarts, Virenschutz/Firewall, Uhrzeit,
  unerwartete Neustarts; Alarme mit Bestätigung und Eskalation; E-Mail, ntfy, Teams, signierte Webhooks
- **Tickets** – Status, Priorität, SLA, interne Notizen, Kundenportal, E-Mail-Eingang über IMAP/SMTP, Ticket aus Alarm
- **Fernwartung** – über MeshCentral: Bildschirm, Terminal, Dateien mit zeitlich begrenzten Sitzungen und Protokoll
- **Skripte** – PowerShell/Bash-Bibliothek mit geprüftem Katalog; jeder Auftrag einzeln Ed25519-signiert
- **Sicherheitslage** – aktuelle Schwachstellen aus CISA KEV, BSI/CERT-Bund und EUVD, abgeglichen mit der installierten
  Software (Windows) und den Paketen von Fedora, Debian und Ubuntu
- **SIEM mit Live-Zentrale** – Sicherheitsereignisse aus dem Windows-Ereignisprotokoll, dem Linux-Journal und Syslog;
  Regeln gegen Brute-Force, gelöschte Protokolle, neue Admins, Schadsoftware; Lagekarte in Echtzeit
- **Betrieb** – Agenten aktualisieren sich selbst (nur signierte Pakete, gestaffelt), Sicherung mit automatischem
  Wiederherstellungstest, Selbstüberwachung des Servers

| | |
|---|---|
| ![SIEM Live-Zentrale](docs/screenshots/02-siem.jpg) | ![Sicherheitslage](docs/screenshots/03-sicherheitslage.jpg) |
| ![Messwerte eines Agenten](docs/screenshots/04-messwerte.jpg) | ![Ticket](docs/screenshots/05-ticket.jpg) |

<sub>Screenshots mit Beispieldaten einer erfundenen Firma.</sub>

## Installation

- **Server:** siehe **[docs/SERVER.md](docs/SERVER.md)** – Debian/Ubuntu-VM oder LXC, ein Installationsskript, `neacon update` für Updates.
- **Agent:** im Server unter *Agenten → Registrierungscode erzeugen* – dort stehen die fertigen Befehle für Windows und Linux.
- **Desktop:** Setup aus den [Releases](../../releases).
- Handbücher: [Administration](docs/HANDBUCH-ADMIN.md) · [Techniker](docs/HANDBUCH-TECHNIKER.md) · [Kunden](docs/HANDBUCH-KUNDE.md) · [Changelog](CHANGELOG.md)

Fertige Pakete (Setup, Agent, Server-Archiv) gibt es unter **Releases**. Das Server-Archiv bringt die signierten
Agent-Pakete mit; wer selbst baut, legt sie unter `app/server/agent_release/` ab (siehe README dort).

## Entstehung

Konzept, Anforderungen, Betrieb und Tests im Alltag: Dennis Nolden. Der Code ist mit Unterstützung durch KI (Claude)
entstanden. Neacon läuft seit Oktober 2026 im eigenen Betrieb.

## Desktop-App im Detail

| Bereich | Was Neacon Desktop kann |
|---|---|
| **Dashboard** | KPI-Kacheln (online, offline, unbekannt, Verfügbarkeit 24 h, Ø Antwortzeit), Host-Übersicht mit Heartbeat-Leiste, Live-Ereignisprotokoll im Terminal-Stil – aktualisiert alle 5 s |
| **Hosts** | anlegen, bearbeiten, pausieren, löschen; Suche und Statusfilter; Notizen; eigene Ports und Prüfintervalle |
| **Host-Detail** | Latenz-Diagramm mit markierten Ausfällen, Verfügbarkeit, Verlauf, Ereignisse, „Jetzt prüfen“ |
| **Netzwerkscan** | Hintergrund-Scan mit Fortschrittsanzeige und Abbrechen, sichtbarer Autorisierungshinweis mit Pflicht-Bestätigung, gefundene Hosts werden übernommen (ohne bestehende Angaben zu überschreiben) |
| **Ereignisse** | globales Protokoll mit Filtern (Ausfälle, Wiederherstellungen, Änderungen …) |
| **Export** | Inventar als CSV (Excel-tauglich, gegen Formel-Injection geschützt) und Markdown, Scans als Markdown |
| **Dienste** | HTTP(S) mit Statuscode/Suchtext, TLS-Zertifikatsablauf mit Vorwarnung, DNS-Auflösung (auch über bestimmten Server) – optional einem Host zugeordnet |
| **E-Mail** | SMTP-Benachrichtigung bei Ausfall, Warnung und Wiederherstellung – gebündelt, mit Wiederholung, Passwort per DPAPI verschlüsselt |
| **Sicherung** | manuell und täglich automatisch, Wiederherstellung mit Integritätsprüfung und automatischer Sicherheitskopie, Umzug per Upload |
| **Updates** | signaturgeprüft (Ed25519 + SHA-256), nur HTTPS, kein Downgrade, Installation per Klick |
| **Hintergrundbetrieb** | Tray-Symbol: Fenster schließen ≠ beenden, Monitoring läuft weiter; Status im Tray, roter Punkt bei Ausfall; Windows-Benachrichtigungen |
| **Entprellung** | erst nach 3 Fehlschlägen offline, nach 2 Erfolgen wieder online (einstellbar), minütliche Bestätigungsprüfungen, Status „Instabil“/„Erholt“ |
| **Server-Verbindung** | optional mit einem Neacon Server verbinden: Status aller Organisationen im Tray und als Windows-Benachrichtigung |
| **Desktop** | eigenes Programmfenster (WebView2), eigenes Icon in der Taskleiste, nur eine Instanz, optionaler Autostart |

## Desktop: Installation unter Windows

1. `Neacon-Setup-<version>.exe` ausführen.
2. Installation läuft **pro Benutzer** – keine Administratorrechte nötig.
   Ziel: `%LOCALAPPDATA%\Programs\Neacon`
3. Neacon über Startmenü → **Nolden.Tech → Neacon** oder die Desktop-Verknüpfung starten.

**Schließen vs. Beenden:** Das Fenster zu schließen (✕) blendet Neacon nur aus – das Monitoring läuft im Infobereich (Tray, ggf. unter „^“) weiter. Komplett beenden: Tray-Symbol → **Neacon beenden** oder *System & Info* → **Neacon beenden**. Das Verhalten lässt sich unter *System & Info → Einstellungen* ändern.

Alternativ: `Neacon-<version>-portable.zip` entpacken und `Neacon.exe` starten.

**Systemvoraussetzungen:** Windows 10/11 (64 Bit). Python muss nicht installiert sein – die Laufzeit ist eingebettet. Für das Programmfenster wird die Microsoft Edge WebView2 Runtime genutzt (auf Windows 10/11 in der Regel vorhanden). Fehlt sie, öffnet Neacon sich automatisch in Edge im App-Modus bzw. im Standardbrowser.

**Daten:** `%LOCALAPPDATA%\Nolden.Tech\Neacon` (`neacon.sqlite3`, `neacon.log`).
Updates: einfach das neue Setup ausführen – die Daten bleiben erhalten.
Deinstallation: „Apps & Features“ oder Startmenü → „Neacon deinstallieren“ (fragt, ob die Daten mit gelöscht werden sollen).

**Backup:** *System & Info → Sicherung & Wiederherstellung* (täglich automatisch, Ablage unter `%LOCALAPPDATA%\Nolden.Tech\Neacon\backups`).

**Updates:** *System & Info → Nach Updates suchen*. Veröffentlichen neuer Versionen: siehe `docs/RELEASE.md`.

### Hinweis zu SmartScreen

Das Setup ist (noch) nicht mit einem Code-Signing-Zertifikat signiert. Windows SmartScreen zeigt deshalb beim ersten Start „Der Computer wurde durch Windows geschützt“ → **Weitere Informationen → Trotzdem ausführen**. Für eine öffentliche Verteilung empfiehlt sich ein Code-Signing-Zertifikat (z. B. über Azure Trusted Signing); das Build-Skript lässt sich dafür um `osslsigncode sign` erweitern.

## Was Neacon bewusst nicht ist

Neacon ist ein Admin- und Monitoring-Werkzeug, **kein offensives Pentest-Tool**. Nicht enthalten: Exploits, Passwortversuche, Stealth-Techniken, aggressive Portscans, Scans fremder Netze ohne Erlaubnis.

*Only scan networks you own or are authorized to assess.*

Sicherheitsleitplanken im Code:

- Scans max. 256 Adressen und 32 Ports, immer nur ein Scan gleichzeitig
- automatische Prüfungen frühestens alle 60 s, höchstens 2 parallel
- Server lauscht ausschließlich auf `127.0.0.1`
- Schutz gegen DNS-Rebinding (Host-Header-Prüfung) und CSRF (Token pro Programmstart, Origin-Prüfung)
- Content-Security-Policy, keine externen Ressourcen (Schriften und Grafiken sind lokal eingebettet)
- serverseitige Validierung aller Eingaben, Fehlermeldungen ohne interne Details
- keine Speicherung von Zugangsdaten

## Entwicklung

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python -m app.desktop             # Programmfenster (bzw. Browser-Fallback)
python -m app.desktop --server    # nur lokaler Webserver, z. B. auf einem Homelab-Server
```

Weitere Optionen: `--port`, `--data-dir`, `--browser`, `--minimized` (nur Tray), `--quit` (laufende Instanz beenden), `--debug`.
Direkt mit Uvicorn (nur **ein** Prozess, kein `--workers`): `uvicorn app.main:app --host 127.0.0.1 --port 8080`.

Demo-Daten für Screenshots: `NEACON_DATA_DIR=./demo python -m tools.demo_data`

### Tests

```bash
python -m unittest discover -s tests -v
```

Die Server-Tests laufen zusätzlich, wenn eine leere PostgreSQL-Testdatenbank angegeben ist
(sie wird bei jedem Lauf zurückgesetzt):

```bash
NEACON_TEST_DATABASE_URL=postgresql://neacon:neacon@127.0.0.1:5432/neacon_test python -m unittest discover -s tests
```

### Windows-Build (von Linux aus)

```bash
sudo apt install nsis gcc-mingw-w64-x86-64 binutils-mingw-w64-x86-64 osslsigncode
pip install pillow
bash packaging/windows/build_windows.sh
```

Das Skript:

1. lädt die offizielle Python-3.13-Embeddable-Distribution und **prüft deren Authenticode-Signatur** (Python Software Foundation),
2. installiert die gepinnten Windows-Wheels aus `packaging/windows/requirements-windows.txt`,
3. kompiliert `Neacon.exe` (kleiner C-Starter mit Icon, Versionsinfo und DPI-Manifest),
4. erzeugt Icon und Installer-Grafiken im Nolden.Tech-Stil,
5. baut `dist/Neacon-Setup-<version>.exe` (NSIS), die portable ZIP und `SHA256SUMS`.

Höher aufgelöstes Logo verwenden: `packaging/branding/logo_master.png` (≥ 256 px, quadratisch, transparent) ablegen und neu bauen.

## Projektstruktur

```text
app/
  config.py          Version, Marke, Datenordner, erlaubte Hosts
  main.py            Routen, Seiten, API, Sicherheit (CSRF, Host-Prüfung, CSP)
  monitor.py         Hintergrund-Scheduler (max. 2 parallele Prüfungen)
  scanjobs.py        Netzwerkscans als Hintergrund-Job mit Fortschritt
  scanner.py         Ping (Windows/Linux) und TCP-Checks, Netz-/Portgrenzen
  storage.py         SQLite-Schema inkl. Migrationen, Statistiken, Exporte
  templates.py       Seitengerüst, Sidebar, Icons, Formulare
  desktop.py         Desktop-Start: Server-Thread, Fenster, Tray, Fallbacks, Single-Instance, --quit
  tray.py            Tray-Symbol, Status, Windows-Benachrichtigungen
  checks.py          Dienstprüfungen HTTP(S), TLS, DNS inkl. Eingabevalidierung
  services.py        Datenzugriff und Entprellung für Dienste
  web_services.py    Seiten und API für Dienste
  notify.py          E-Mail über SMTP mit Outbox und Wiederholung
  backup.py          Sicherung, Wiederherstellung, automatische Sicherung
  updater.py         signaturgeprüfte Updates (Feed, Download, Installer)
  web_system.py      Systemseite: Sicherung und Updates
  agent/             Neacon Agent: Registrierung, Heartbeat, Inventar, Standort-Probe (Windows/Linux)
  remote.py          Betriebsart „Mit Neacon Server verbinden“ (API-Token, Abfrage, Benachrichtigungen)
  web_server.py      Seite „Neacon Server“ im Desktop
  runtime.py         Brücke Oberfläche ↔ Desktop (Fenster zeigen, Beenden)
  static/            CSS, JavaScript, Logo, Schriften (Inter, JetBrains Mono)
  state.py           gemeinsame Entprellung (Desktop und Server)
  server/            Neacon Server: Konfiguration, DB/Migrationen, Sicherheit, Rechte, Worker, Web, API, CLI
packaging/
  branding/          Icon- und Installer-Grafik-Generator
  windows/           Starter (C), Manifest, NSIS-Installer, Build-Skript, gepinnte Abhängigkeiten
  server/            Dockerfile, compose.yaml, Caddyfile, install/backup/restore/update-Skripte
  release/           Release-Werkzeug (Schlüssel, Feed signieren)
tests/               Unit- und Web-Tests
tools/demo_data.py   Demo-Daten
docs/PLAN.md         Projektplan
```

---

## Lizenz

© 2026 Dennis Nolden · [Nolden.Tech](https://www.nolden.tech) · info@nolden.tech – **alle Rechte vorbehalten**.
Der Quellcode ist zum Ansehen veröffentlicht; Nutzung, Weitergabe oder Veränderung nur mit schriftlicher Erlaubnis.
Siehe [LICENSE](LICENSE). Enthaltene Fremdkomponenten stehen unter ihren eigenen Lizenzen: [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
