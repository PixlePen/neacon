# Neacon – Handbuch für Administratoren

Für Plattform-Admins (Betreiber des Neacon-Servers). Technische Einzelheiten zu jedem Thema stehen in `SERVER.md`.

## 1. Was läuft wo

Neacon Server läuft auf einer Linux-VM oder einem LXC (z. B. Proxmox) in Docker-Containern:

| Container | Aufgabe |
|---|---|
| `caddy` | HTTPS, leitet `/mesh/` an die Fernwartung und alles andere an Neacon |
| `api` | Weboberfläche, REST-API, Agent-API |
| `worker` | Prüfungen, Benachrichtigungen, Support-Postfach, Selbstüberwachung |
| `db` | PostgreSQL 16 (nur internes Netz) |
| `meshcentral` | Fernwartung (nur über Neacon erreichbar) |
| `guacd` | Bildschirm über RDP für Linux mit Wayland (ab 0.9.6, nur intern) |

Alles liegt unter `/opt/neacon`, die Einstellungen in `/opt/neacon/packaging/server/.env`, Sicherungen in
`/opt/neacon/packaging/server/backups/`. Verwaltet wird mit dem Befehl `neacon`.

## 2. Einrichtung in fünf Schritten

1. **Installieren:** `sudo bash install.sh` (siehe `SERVER.md`, Abschnitt 2). Am Ende steht der Einrichtungslink für
   den ersten Plattform-Admin – öffnen, Passwort setzen, Zwei-Faktor einrichten, Wiederherstellungscodes sicher ablegen.
2. **Adresse:** `neacon set-domain neacon.example.de oeffentlich|intern|proxy`. Hinter Nginx Proxy Manager:
   Modus `proxy` und beim Proxy-Host *Websockets Support* einschalten.
3. **E-Mail:** *Plattform → Einstellungen → SMTP* eintragen und *Testmail* senden. Ohne SMTP gibt es keine
   Einladungs-, Alarm- und Selbstüberwachungs-Mails.
4. **Sicherung:** `neacon backup-cron` – täglich 03:15 Sicherung, sonntags 03:45 Sicherungstest. Den Ordner
   `backups/` zusätzlich außerhalb der VM sichern (Proxmox Backup Server, NAS).
5. **Organisationen und Benutzer:** *Plattform → Verwaltung → Organisation anlegen*, dann in der Organisation
   *Mitglieder → Einladen* mit passender Rolle (Org-Admin, Techniker, Anwender, Nur lesen).

Optional: *Plattform → Support-Postfach* (Tickets per Mail), *Fernwartung* (läuft nach `neacon update` automatisch).

**Problemerkennung (ab 0.9.7):** je Organisation unter *Schwellwerte → Problemerkennung* – Prüfungen einzeln an/aus,
Ausnahmeliste für Dienste, erlaubte Uhrzeitabweichung. Info-Meldungen (ausstehende Updates, Neustart ausstehend, geplanter
Neustart) gehen nur an Kanäle mit Häkchen *Info* bzw. an E-Mail-Empfänger mit *Auch Info-Meldungen* – Standard ist aus.

## 3. Täglicher Blick: Selbstüberwachung

*Plattform → Verwaltung* zeigt oben die **Selbstüberwachung** (alle 5 Minuten aktualisiert):

| Prüfung | Warnung | Was tun |
|---|---|---|
| Monitoring-Worker | kein Worker seit 60 s | `neacon logs worker`, `neacon restart` |
| Speicherplatz | unter 15 % frei (kritisch unter 5 %) | alte Sicherungen löschen/auslagern, `docker image prune`, Platte vergrößern |
| Sicherung | älter als 26 h (kritisch 72 h) | `neacon backup-cron` eingerichtet? `/var/log/neacon-backup.log` |
| Sicherungstest | fehlgeschlagen | `neacon backup-test` von Hand, Meldung lesen |
| Fernwartung | nicht erreichbar | `neacon logs meshcentral` |
| Support-Postfach | Abruf fehlgeschlagen | *Support-Postfach → Verbindung testen* (Passwort geändert?) |
| Benachrichtigungen | Zustellung fehlgeschlagen | *Benachrichtigungen* der Organisation, SMTP prüfen |

Ändert sich etwas zum Schlechten oder wieder zum Guten, bekommen alle Plattform-Admins eine E-Mail.
Auf der Konsole: `neacon status` (inkl. Selbstüberwachung) bzw. `neacon selfcheck`.

## 4. Sicherung, Test, Wiederherstellung

- `neacon backup` – Datenbank, `.env` (Schlüssel!) und Fernwartungs-Daten in `backups/neacon-….tar.gz`.
- `neacon backup-test` – spielt die neueste Sicherung probeweise ein und vergleicht sie mit dem Betrieb. Ändert nichts.
- `neacon restore DATEI.tar.gz` – ersetzt **alle** Daten. Auf einer neuen VM zusätzlich `--with-env`.

> Die Sicherung enthält `NEACON_SECRET_KEY`. Wer sie hat, kann gespeicherte Passwörter (SMTP, Postfach) entschlüsseln.
> Sicherungen deshalb wie Passwörter behandeln.

## 5. Update

```bash
sudo tar -xzf Neacon-Server-0.9.11.tar.gz -C /opt/neacon
sudo neacon update
```
`neacon update` sichert vorher automatisch, baut neu, spielt Datenbank-Migrationen ein und zeigt am Ende `neacon status`.
Agenten aktualisieren sich danach selbst – gestaffelt: erst das Testgerät jeder Organisation, die übrigen 24 h später.

## 6. Benutzer & Sicherheit

- **Zwei-Faktor** ist Pflicht für Plattform-Admins, Org-Admins und Techniker. Handy verloren:
  `neacon admin reset-mfa E-MAIL`. Passwort vergessen: `neacon admin link E-MAIL`.
- Plattform-Admins sehen Kundendaten erst nach einem **protokollierten Beitritt** zur Organisation.
- Konto sperren statt löschen: *Plattform → Benutzer → Status*. Alle Rechteänderungen stehen im Audit-Log
  (*Plattform → Audit-Log*).
- **Skripte** sind pro Organisation aus, bis ein Org-Admin sie einschaltet. Jeder Auftrag ist signiert.
- **Fernwartung** kann ein Org-Admin für seine Organisation ausschalten.

**Sicherheitslage (ab 0.9.9):** Der Worker ruft stündlich öffentliche Meldungen von CISA, BSI und EUVD ab. An/aus unter
*Plattform → Einstellungen*; es werden keine Geräte- oder Softwaredaten übertragen.

## 7. Wenn etwas klemmt

`SERVER.md`, Abschnitt *Fehlersuche*. Die wichtigsten Befehle:

| Befehl | Zweck |
|---|---|
| `neacon status` | Container, Datenbank, Worker, Fernwartung, Selbstüberwachung |
| `neacon logs worker` / `api` / `meshcentral` | Protokolle live |
| `neacon restart` | alle Container neu starten |
| `neacon admin check` | Konfiguration prüfen |
