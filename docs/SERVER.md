# Neacon Server – Installation & Betrieb

Neacon Server ist der zentrale Betriebsmodus von Neacon: **eine Installation, mehrere Organisationen
(Kunden, Standorte, das eigene Homelab), mehrere Benutzer mit Rollen und Zwei-Faktor-Anmeldung.**
Die Windows-App *Neacon Desktop* bleibt eigenständig und wird weiterhin gepflegt.

```
Browser ──HTTPS──▶ Caddy ──▶ API (FastAPI, Web-Oberfläche + /api/v1)
                                 │
                                 ▼
                           PostgreSQL 16  ◀── Worker (Ping/Ports, HTTP/TLS/DNS, E-Mail-Outbox)
```

| Dienst  | Aufgabe                                                                          |
|---------|----------------------------------------------------------------------------------|
| caddy   | HTTPS (Let's Encrypt oder interne CA), Weiterleitung von HTTP auf HTTPS           |
| api     | Anmeldung, Oberfläche, REST-API – hat **keinen** Zugang zum Monitoring-Netz nötig |
| worker  | führt Prüfungen aus, schreibt Ereignisse, versendet E-Mails; mehrfach startbar    |
| db      | PostgreSQL, nur im internen Docker-Netz erreichbar                               |

## 1. VM vorbereiten (Proxmox)

Empfehlung für bis zu ~500 Hosts/Dienste:

- Debian 12 oder 13, **2 vCPU, 2 GB RAM, 20 GB Disk**
- Netzwerkkarte im Netz/VLAN, das überwacht werden soll (der Worker pingt von hier aus)
- feste IP oder DHCP-Reservierung, DNS-Name z. B. `neacon.lan` im Router/Pi-hole eintragen
- Proxmox: QEMU Guest Agent aktivieren, VM in die Proxmox-Sicherung aufnehmen

### Alternative: LXC-Container

Läuft auch in einem **unprivilegierten** LXC (spart RAM). Proxmox empfiehlt für Docker offiziell eine VM,
weil Docker im LXC von Kernel/AppArmor des Hosts abhängt – für Kundeninstallationen daher die VM.

- Vorlage Debian 12/13, unprivilegiert, 2 Kerne, 2 GB RAM, 20 GB Disk
- *Optionen → Features:* **Nesting** und **keyctl** aktivieren (`pct set <ID> --features nesting=1,keyctl=1`)
- Proxmox aktuell halten (Docker-im-LXC-Probleme werden über pve-container/lxc-Updates behoben)

## 2. Installieren

```bash
# Quellcode auf die VM kopieren (z. B. per scp oder git) nach /opt/neacon
sudo mkdir -p /opt/neacon && sudo tar -xzf Neacon-Server-0.7.0.tar.gz -C /opt/neacon
cd /opt/neacon/packaging/server
sudo ./install.sh neacon.lan admin@nolden.tech
```

Das Skript

1. installiert Docker Engine + Compose aus dem offiziellen Docker-Repository,
2. erzeugt `.env` mit **zufälligem Schlüssel und Datenbank-Passwort** (Rechte 600),
3. baut das Image, startet alle Dienste und prüft die Datenbank,
4. legt den ersten **Plattform-Admin** an und gibt einen **Einrichtungslink** (72 h, einmalig) aus,
5. installiert den Befehl `neacon` für die Verwaltung.

Link öffnen → Passwort setzen (mind. 12 Zeichen) → anmelden → **Zwei-Faktor einrichten**
(Authenticator-App, z. B. Aegis, 2FAS, Microsoft/Google Authenticator) → die **10 Wiederherstellungscodes**
im Passwortmanager ablegen.

### Zertifikat

| Situation                           | `.env`                         | Ergebnis                                |
|-------------------------------------|--------------------------------|-----------------------------------------|
| nur im LAN (`neacon.lan`)           | `NEACON_CADDY_TLS=tls internal`| eigene CA; Browser warnt einmalig       |
| öffentliche Domain, Port 80/443 frei| `NEACON_CADDY_TLS=`            | Let's-Encrypt-Zertifikat automatisch    |

Bei der internen CA das Root-Zertifikat mit `neacon ca-cert > neacon-root.crt` exportieren und auf den
eigenen Geräten als vertrauenswürdig importieren – danach gibt es keine Warnung mehr.

### Hinter einem Reverse-Proxy (z. B. Nginx Proxy Manager)

Holt schon ein vorhandener Proxy die Zertifikate, nimmt Neacon nur noch HTTP von ihm an:

```bash
sudo neacon set-domain neacon.example.de proxy
```

Im Proxy einen Host `neacon.example.de` → `http://<IP der VM/des LXC>:80` anlegen (Let's Encrypt, „Force SSL“, HSTS).
Wichtig: Auch intern über den Proxy zugreifen (DNS/hosts auf den Proxy), sonst landet man bei unverschlüsseltem
HTTP und die sichere Anmeldung funktioniert nicht. `NEACON_TRUSTED_PROXIES=private_ranges` sorgt dafür, dass
Neacon die echte Besucher-IP sieht (Sperre nach Fehlversuchen, Audit-Log). Tipp: Mit einer *Access List* im Proxy
die Verwaltung auf das eigene Netz/VPN beschränken und nur `/status/` sowie `/agent/` öffentlich lassen.

Zugriff über die IP statt den Namen: IP in `NEACON_ALLOWED_HOSTS` eintragen (macht `install.sh` automatisch).
Andere Host-Header werden abgewiesen.

## 3. Erste Schritte in der Oberfläche

1. **Verwaltung → Organisation anlegen** (z. B. „Nolden.Tech Homelab“, „Kunde Müller“). Der Admin tritt
   automatisch bei – dieser Schritt wird protokolliert.
2. **Hosts** und **Dienste** anlegen – oder unter **Organisation → Aus Neacon Desktop importieren** eine
   Desktop-Sicherung (*System & Info → Jetzt sichern*) hochladen.
3. **Organisation → Mitglieder**: Kollegen oder Kunden einladen. Der Einrichtungslink wird angezeigt und –
   falls SMTP eingerichtet ist – per E-Mail verschickt.
4. **Verwaltung → Einstellungen**: SMTP-Server, Schwellen für Ausfall/Wiederherstellung und ob
   Benachrichtigungen an interne Ziele (Home Assistant, eigener ntfy) gehen dürfen.
5. **Benachrichtigungen** pro Organisation: E-Mail-Empfänger, ntfy, Teams, Webhooks.

## 4. Rollen & Rechte

| Rolle        | Sehen | Hosts/Dienste verwalten | Jetzt prüfen | Alarme bestätigen, Tickets bearbeiten, Fernwartung | Wartung planen | Agenten, Schwellwerte, Vorlagen, Scan | Mitglieder, Benachrichtigungen, Statusseite | Audit-Log | Import |
|--------------|:-----:|:-----------------------:|:------------:|:-------------------------------------:|:--------------:|:-------------------------------------:|:-------------------------------------------:|:---------:|:------:|
| Org-Admin    |  ✓    |           ✓             |      ✓       |                   ✓                   |       ✓        |                  ✓                    |                      ✓                      |     ✓     |   ✓    |
| Techniker    |  ✓    |           ✓             |      ✓       |                   ✓                   |       ✓        |                  ✓                    |                                             |           |        |
| Anwender     |  ✓    |                         |              |      (eigene Tickets melden)          |                |                                       |                                             |           |        |
| Nur lesen    |  ✓    |                         |              |      (eigene Tickets melden)          |                |                                       |                                             |           |        |

- **Mandantentrennung:** Jede Abfrage ist an die Organisation gebunden. Wer nicht Mitglied ist, bekommt
  „nicht gefunden“ – auch Plattform-Admins sehen Kundendaten erst nach einem (protokollierten) Beitritt.
- **Zwei-Faktor ist Pflicht** für Plattform-Admins, Org-Admins und Techniker.
- Gleiche private IPs in verschiedenen Organisationen sind erlaubt (z. B. zweimal `192.168.178.1`).

## 4a. Benachrichtigungen (ab 0.8)

Gemeldet werden nur **bestätigte** Wechsel (Ausfall, Warnung, wieder in Ordnung) – pro Kanal wählbar.
Mehrere Ereignisse werden gebündelt, fehlgeschlagene Zustellungen bis zu 5-mal wiederholt (1 min → 1 h).
„Test“ schickt sofort eine Testnachricht; *Letzte Zustellungen* zeigt, was wohin ging.

| Kanal | Einrichtung |
|---|---|
| **ntfy (Push aufs Handy)** | App „ntfy“ installieren, ein schwer erratbares Thema abonnieren (z. B. `neacon-7f3a9c1e`), in Neacon Server-Adresse (Standard `https://ntfy.sh`) und Thema eintragen. Optional Zugangstoken für geschützte Themen. |
| **Microsoft Teams** | Im Teams-Kanal *Workflows → „Post to a channel when a webhook request is received“*, die erzeugte URL eintragen. Nachrichten kommen als Karte mit Link zu Neacon. |
| **Webhook** | Beliebige HTTPS-Adresse. Formate: *Neacon-JSON* (siehe unten), *Slack-kompatibel*, *Discord*. |
| **E-Mail** | Empfänger pro Organisation, Versand über den SMTP-Server der Plattform. |

**Neacon-JSON** (`POST`, `Content-Type: application/json`):

```json
{"source": "neacon", "version": "0.8.0", "organization": {"id": 1, "name": "Homelab"},
 "title": "Ausfall: NAS", "url": "https://neacon.example/o/1/",
 "events": [{"id": 9, "type": "outage", "severity": "critical", "message": "Ausfall bestätigt …",
             "old_status": "online", "new_status": "offline", "created_at": "2026-10-09T17:16:12+00:00",
             "target": {"type": "asset", "id": 2, "name": "NAS", "ip": "192.168.1.5"}}]}
```

Mit hinterlegtem Geheimnis kommen die Header `X-Neacon-Timestamp` und
`X-Neacon-Signature: sha256=<HMAC-SHA256(geheimnis, timestamp + "." + body)>` mit – so kann der Empfänger
prüfen, dass die Nachricht wirklich von Neacon stammt (Zeitstempel nicht älter als 5 min akzeptieren).

**Sicherheit:** Adressen, Geheimnisse und ntfy-Themen werden verschlüsselt gespeichert. Ziele im internen Netz
(z. B. `http://homeassistant.local:8123/api/webhook/…`) sind standardmäßig gesperrt und werden unter
*Verwaltung → Einstellungen* freigegeben – sonst könnten Org-Admins den Worker Anfragen an interne Systeme
schicken lassen. Loopback und Link-Local (Cloud-Metadaten) bleiben immer gesperrt; Weiterleitungen werden
nicht verfolgt.

## 4b. Wartungsfenster (ab 0.8)

Unter **Wartung** planen Techniker und Org-Admins Zeiträume für die ganze Organisation, einen Host (inkl. seiner
Dienste) oder einen einzelnen Dienst – einmalig oder **jede Woche** zur gleichen Uhrzeit (auch über die
Zeitumstellung). Prüfungen laufen weiter, Ausfälle werden im Verlauf markiert, aber **nicht gemeldet**.
Auf Host- und Dienstseiten gibt es zusätzlich den Knopf **„Wartung 1 h“**.

## 4c. Statusseite (ab 0.8)

Unter **Statusseite** eine öffentliche Seite für Kunden, Kollegen oder Mitbewohner einschalten und auswählen,
welche Hosts/Dienste erscheinen. Gezeigt werden nur Anzeigename, Zustand, Verfügbarkeit der letzten 30 Tage,
geplante Wartungen und Ereignisse der letzten 7 Tage – **keine IP-Adressen, Ports oder Fehlermeldungen**.
Der Link (`https://…/status/<zufällig>`) ist nicht erratbar und kann jederzeit neu erzeugt werden.
Maschinenlesbar unter `…/status/<link>.json`.

## 4d. API-Tokens und REST-API (ab 0.8)

Unter **Konto → API-Tokens** erstellt jeder Benutzer persönliche Tokens (Bestätigung mit Passwort), z. B. für
Neacon Desktop, Skripte oder Home Assistant. Ein Token
- hat höchstens die Rechte seines Benutzers, optional beschränkt auf eine Organisation,
- hat den Umfang *Nur lesen*, *Lesen + „Jetzt prüfen“* oder *Lesen, prüfen + Hosts aus Netzwerkscans anlegen*
  (nur neue Hosts, vorhandene werden nie geändert; Rolle Techniker oder Org-Admin nötig) – Ändern und Löschen geht nie per Token,
- gilt nur für `/api/v1`, nie für die Web-Oberfläche oder die Verwaltung,
- läuft nach 30/90/365 Tagen ab (oder nie) und kann jederzeit widerrufen werden; gespeichert wird nur ein Hash.

```bash
curl -H "Authorization: Bearer nct_…" https://neacon.example/api/v1/overview
```

| Endpunkt | Inhalt |
|---|---|
| `GET /api/v1/overview` | alle Organisationen mit Zusammenfassung, aktuellen Problemen und laufenden Wartungen |
| `GET /api/v1/organizations` | Organisationen und eigene Rolle |
| `GET /api/v1/organizations/{id}/summary` · `/assets` · `/monitors` · `/events` · `/maintenance` | Details |
| `GET /api/v1/organizations/{id}/threats` | Sicherheitslage: Treffer im Bestand, neueste ausgenutzte Lücken (Techniker, Org-Admin; ab 0.9.11) |
| `POST /api/v1/organizations/{id}/assets/{host}/check` · `/monitors/{dienst}/check` | Prüfung anfordern (Umfang „prüfen“) |
| `POST /api/v1/organizations/{id}/assets/import` | bis zu 1024 neue Hosts anlegen, vorhandene IPs werden übersprungen (Umfang „Hosts anlegen“) |

**Neacon Desktop verbinden:** In der Windows-App unter **Neacon Server** Adresse und Token eintragen, bei interner
CA das Stammzertifikat (`neacon ca-cert`) einfügen und „Mit Neacon Server verbinden“ wählen. Die App zeigt dann
den Status aller Organisationen im Tray und meldet Störungen als Windows-Benachrichtigung. Die Seitenleiste zeigt nur
noch Server-Übersicht, **Server-Oberfläche** (eigenes Fenster, dafür „Stammzertifikat in Windows eintragen“ klicken),
**Netzwerkscan** und System & Info. Scan-Treffer lassen sich direkt in eine Organisation übertragen – ideal, um nach
einem Umzug ein Netz schnell neu zu erfassen.

## 4e. Neacon Agent (ab 0.8.2)

Der **Neacon Agent** ist ein schlanker Dienst für Windows und Linux. Er
- meldet sich alle 30 s beim Server (**Heartbeat**) und liefert **Inventar** (Betriebssystem, CPU, RAM,
  Laufwerke, Netzwerkadapter),
- prüft als **Standort-Probe** Hosts und Dienste direkt im Netz vor Ort – auch dort, wo der Server nicht hinkommt
  (Kundennetz hinter Firewall, anderer Standort),
- verbindet sich **nur ausgehend per HTTPS** zum Server – beim Kunden muss kein Port geöffnet werden,
- prüft nur in den freigegebenen Netzen; **Skripte** führt er erst aus, wenn ein Org-Admin die Skriptbibliothek
  einschaltet, und nur mit Signatur des eigenen Servers (siehe 4k).

**Einrichten**
1. *Agenten → Agent hinzufügen* (Techniker oder Org-Admin): optional Name, „Als Standort-Probe nutzen“ →
   **Registrierungscode** `NEAC-XXXX-XXXX-XXXX` (24 h gültig, einmalig, an die Organisation gebunden).
2. Installieren:
   - **Windows:** `Neacon-Agent-Setup-<version>.exe` als Administrator, Server-Adresse und Code eingeben.
     Unbeaufsichtigt (GPO/RMM): `Neacon-Agent-Setup-<version>.exe /S /SERVER=https://… /CODE=NEAC-…`.
     Läuft als Dienst „Neacon Agent“; Protokoll unter `%ProgramData%\Nolden.Tech\Neacon Agent\agent.log`.
   - **Linux** (Debian/Ubuntu, systemd) – das Paket liefert der Server selbst:
     ```bash
     curl -fsSL https://neacon.example.de/agent/download/neacon-agent-linux.tar.gz | tar xz
     sudo ./neacon-agent/install.sh --server https://neacon.example.de --code NEAC-XXXX-XXXX-XXXX
     ```
     Dienst `neacon-agent` unter eigenem Benutzer mit nur `CAP_NET_RAW` (für Ping), stark eingeschränkt (systemd-Härtung).
     Protokoll: `journalctl -u neacon-agent -f` · Entfernen: `sudo ./neacon-agent/install.sh --uninstall`.
3. Beim Host bzw. Dienst unter *Bearbeiten → Geprüft von* den Agenten wählen.

**Identität & Sicherheit**
- Nach der Registrierung hat jeder Agent eine eigene ID und ein eigenes Geheimnis. Der Server speichert nur den
  SHA-256-Hash; auf dem Gerät liegt es unter Windows DPAPI-verschlüsselt in einem nur für SYSTEM/Administratoren
  lesbaren Ordner, unter Linux mit Rechten 600.
- **Deaktivieren** sperrt den Agenten sofort, **Entfernen** löscht ihn – seine Prüfziele übernimmt dann wieder der Server.
- **Freigegebene Netze** (Standard: private Netze): Hosts außerhalb prüft der Agent nicht, der Server nimmt dafür auch
  keine Ergebnisse an – so kann ein Agent nicht als Scanner missbraucht werden.
- Ergebnisse werden nur für dem Agenten zugewiesene Ziele seiner Organisation angenommen, höchstens alle 20 s je Ziel.
- Registrierungen, Änderungen, Sperren und Entfernen stehen im Audit-Log.

**Herunterfahren (ab 0.9.1):** Fährt ein Gerät herunter, startet neu, geht in den Ruhezustand oder wird der Dienst
beendet, meldet der Agent das vorher. Das Gerät steht dann auf „Heruntergefahren“/„Ruhezustand“, es gibt **keine**
Benachrichtigung – auch nicht für den Host desselben Geräts (automatisch über die IP verknüpft, sichtbar unter
„Als Host erfasst“) und dessen Dienste. Beim Start steht „Gerät gestartet“ im Protokoll.

**Ausfall eines Agenten:** Meldet sich ein Agent länger als 2½ Minuten nicht, gibt es **eine** Meldung
„Agent offline“ (über alle Kanäle wie ein Ausfall). Seine Hosts und Dienste werden **nicht** als ausgefallen gewertet,
sondern als „Probe offline“ markiert, bis er zurück ist („Agent wieder verbunden“).

## 4f. Leistungsdaten, Dienste & Schwellwerte (ab 0.9.0)

**Messwerte.** Agenten ab 0.9.0 senden jede Minute CPU, Arbeitsspeicher, die Belegung jedes Laufwerks, den
Netzwerkdurchsatz und die Laufzeit seit dem Start. Die Agentenseite zeigt die aktuellen Werte und Graphen für
24 Stunden, 7 Tage, 30 Tage und 1 Jahr. Aufbewahrung: Rohwerte 7 Tage, Stundenwerte 90 Tage, Tageswerte 2 Jahre
(die Verdichtung erledigt der Worker alle 10 Minuten). Speicherbedarf grob 1,5 MB pro Agent und Woche.

**Überwachte Dienste.** Auf der Agentenseite unter *Überwachte Dienste → Auswahl ändern* Dienste aus der Liste des
Geräts anhaken (Windows-Dienstname bzw. systemd-Unit). Der Agent fragt nur den Zustand ab; „unbekannt“ (z. B. keine
Rechte) gilt nicht als Störung, „nicht vorhanden“ schon.

**Schwellwerte** (Menü *Schwellwerte*). Jede Organisation startet mit:

| Metrik | Warnung | Kritisch | Dauer |
|---|---|---|---|
| CPU-Auslastung | 90 % | 98 % | 10 min |
| Arbeitsspeicher | 90 % | 97 % | 10 min |
| Laufwerke (alle) | 85 % | 95 % | 5 min |
| Überwachte Dienste | – | läuft nicht | 2 min |

- Eine Meldung kommt erst, wenn **alle** Messwerte während der Dauer die Schwelle reißen; fehlen Messwerte (Agent
  offline, Lücke), passiert nichts. „Wieder normal“ erst 3 Prozentpunkte unter der Schwelle.
- **Ausnahmen:** einen Schwellwert für einen bestimmten Agenten und/oder ein bestimmtes Laufwerk/einen Dienst anlegen.
  Es gilt der genaueste: Agent + Auswahl → Agent → Organisation + Auswahl → Organisation. Ein *deaktivierter* genauerer
  Schwellwert schaltet die Meldung für diesen Bereich ab.
- Meldungen gehen über dieselben Kanäle wie Ausfälle (kritisch = „Ausfall“-Haken, Warnung = „Warnung“-Haken,
  wieder normal = „Wiederhergestellt“-Haken) und respektieren Wartungsfenster – auch solche nur für einen Agenten.

## 4g. SNMP, Abhängigkeiten, Alarme, Vorlagen, Scan über Agent (ab 0.9.1)

**SNMP-Geräte** (*Dienste → Dienst hinzufügen → SNMP*): Host/IP, Geräteprofil (Allgemein, Switch/Router, Drucker,
USV), Version v2c (Community) oder v3 (Benutzer, SHA/SHA-256 + AES – empfohlen). Am Gerät SNMP nur **lesend**
freigeben, möglichst nur für die IP des Neacon-Servers bzw. des Agenten. Bewertung: USV auf Batterie/Akku schwach =
Störung; Toner unter Schwelle, Druckerfehler, überwachter Port nicht verbunden, USV-Last hoch = Warnung; keine Antwort
oder Zugang falsch = Störung. Liegt das Gerät hinter einer Firewall beim Kunden, unter „Geprüft von“ den Agenten wählen.

**Abhängigkeiten**: Beim Host *Bearbeiten → Hängt ab von*. Ist der übergeordnete Host gestört (oder wird gerade als
gestört bestätigt), wird der Ausfall dahinter gespeichert, aber nicht gemeldet und als „nicht erreichbar · …“ angezeigt.

**Alarme** (*Alarme*): offene Probleme mit Stufe, Dauer und Status. *Bestätigen* (Techniker/Org-Admin) mit Kommentar.
Unter *Benachrichtigungen* kann jeder Kanal auf „Eskalation nach 5/15/30/60/240 min unbestätigt“ gestellt werden – er
meldet dann nur Alarme, die so lange niemand bestätigt hat, plus die Entwarnung. API:
`GET /api/v1/organizations/{id}/alerts`, `POST …/alerts/{alert_id}/ack` mit `{"comment": "…"}` (Token-Umfang „prüfen“).

**Vorlagen** (*Vorlagen*): Name, Zuweisung (manuell oder automatisch für alle Windows-/Linux-Agenten), Dienste, eigene
Schwellwerte (*Schwellwerte → Gilt für: Vorlage …*). Zuweisen auch auf der Agentenseite unter *Vorlagen*.

**Netzwerkscan über den Agenten**: Agentenseite → *Netzwerkscan über diesen Agenten* (nur bei Standort-Probe, Agent ab
0.9.1). Netz höchstens /24 und vollständig innerhalb der freigegebenen Netze; der Agent holt den Auftrag mit dem
nächsten Heartbeat (≤ 30 s). Treffer per Häkchen als Hosts übernehmen (Rolle mit „Hosts anlegen“-Recht).

## 4h. Tickets & Support-Postfach (ab 0.9.2)

**Support-Postfach einrichten** (*Plattform → Support-Postfach*, nur Plattform-Admin). Für Nolden.Tech:

| Feld | Wert |
|---|---|
| Adresse / Benutzername | `support@nolden.tech` |
| Passwort | das Postfach-Passwort (wird verschlüsselt gespeichert, nie angezeigt) |
| IMAP | `mail.nolden.tech`, Port `993`, SSL/TLS, Ordner `INBOX` |
| SMTP | `mail.nolden.tech`, Port `587`, STARTTLS |
| Ticket-Eingang | Organisation **Nolden.Tech** |

*Verbindung testen* prüft IMAP und SMTP sofort. Danach Häkchen „aktivieren“ setzen – der Worker ruft jede Minute ab.
Startpunkt ist der Moment des Aktivierens: **ältere Mails werden nicht importiert**, alles danach schon. Ältere
Mails (z. B. eine Testmail vor dem Einrichten) holt *Letzte 24 h nachholen*; *Jetzt abrufen* wartet nicht auf die Minute. Neacon
verändert, verschiebt oder löscht im Postfach nichts (die Mails bleiben ganz normal im Mailprogramm sichtbar).

**Wohin geht eine Mail?**
1. Antwort auf ein Ticket (Ticketnummer `NT-2026-00042` im Betreff oder Antwort auf eine Neacon-Mail) → Kommentar im
   Ticket; ein gelöstes oder „wartet auf Kunde“-Ticket geht wieder auf *Offen*. Zitierter Text wird abgeschnitten.
   Antwort auf ein **geschlossenes** Ticket → neues Ticket mit Bezug.
2. Absender als *bekannter Absender* gemerkt → dessen Organisation.
3. Absender-Domain steht bei einer Organisation (*Tickets → Einstellungen → E-Mail-Domains*) → diese Organisation.
4. Absender ist Benutzer genau einer Organisation → diese Organisation.
5. Sonst (z. B. private gmx-/web.de-Adresse) → **Ticket-Eingang** mit Kennzeichen *Eingang*. Dort im Ticket
   *Kunde zuordnen* → Organisation wählen, „Absender merken“ angehakt lassen – künftige Mails landen direkt richtig.

Ignoriert (nur im Protokoll): Abwesenheitsnotizen, Unzustellbar-Meldungen, Newsletter/Listen, als Spam markierte Mails,
Mails von der eigenen Adresse. Grenzen: 10 neue Tickets und 5 Eingangsbestätigungen pro Absender und Tag, Mails bis
25 MB, Anhänge bis 10 MB je Datei (max. 5 pro Nachricht, 50 MB je Ticket). Ausgehende Mails werden bei Fehlern mit
wachsendem Abstand bis zu sechsmal wiederholt (*Versendete Mails* zeigt den Stand).

**Arbeiten mit Tickets** (*Tickets*, Techniker/Org-Admin): Ansichten *Offen*, *Mir zugewiesen*, *Eingang*,
*Gelöst & geschlossen*; *Alle Tickets* (links unter *Support*) zeigt alle betreuten Organisationen. Im Ticket:
*Antwort an Kunde* (geht per Mail an den Melder) oder *Interne Notiz* (nur Techniker), Status nach dem Senden, rechts
Status, Priorität, Zuständig, betroffenes Gerät. Techniker können auch per Mail antworten – ihre Antwort wird als
Support-Antwort gespeichert und an den Kunden weitergeleitet. Gelöste Tickets schließen sich nach 7 Tagen.

**Anwender** (Rolle Anwender/Nur lesen) sehen nur **ihre eigenen** Tickets: *Störung melden* mit Beschreibung, Gerät,
Dringlichkeit (normal / dringend) und Bildschirmfotos; *Problem ist gelöst* bzw. *wieder öffnen*. Interne Notizen
sehen sie nie.

**Einstellungen je Organisation** (*Tickets → Einstellungen*, Org-Admin): E-Mail-Domains (keine Freemail-Domains,
jede Domain nur bei einer Organisation), bekannte Absender, **Ticket bei kritischen Alarmen automatisch** (Standard aus –
sonst Knopf *Ticket* auf der Seite *Alarme*), Reaktions-/Lösungszeiten je Priorität (Standard: kritisch 1 h/8 h,
hoch 4 h/24 h, normal 8 h/72 h, niedrig 24 h/168 h). Überschrittene Reaktionszeit wird einmal gemeldet.

**Benachrichtigungen:** Jeder Kanal hat das neue Häkchen *Tickets* (neues Ticket, Kundenantwort, überfällig) –
für vorhandene Kanäle ist es eingeschaltet. Wer Tickets nicht aufs Handy will, nimmt es beim ntfy-Kanal heraus.

## 4i. Fernwartung mit MeshCentral (ab 0.9.3)

Neacon bringt **MeshCentral** (Open Source, Apache 2.0) als eigenen Container mit. Es ist nur über Neacon erreichbar:
unter `https://<deine Adresse>/mesh/` – die MeshCentral-Anmeldeseite selbst ist gesperrt (Login-Schlüssel), Techniker
starten Sitzungen ausschließlich aus Neacon und brauchen kein MeshCentral-Konto.

**Einrichtung:** `neacon update` erzeugt in `.env` die Zugangsdaten (`NEACON_MESH_PASSWORD`, `NEACON_MESH_LOGIN_KEY`),
baut den Container und ergänzt die Caddy-Route `/mesh/`. Der erste Start dauert bis zu 2 Minuten (Zertifikate).
**Hinter Nginx Proxy Manager:** beim Proxy-Host *Websockets Support* einschalten – sonst verbinden sich keine Geräte.
Status: *Plattform → Einstellungen → Fernwartung* bzw. `neacon status`.

**Gerät anbinden**
- Windows: `Neacon-Agent-Setup` ausführen und **„Fernwartung mitinstallieren“** anhaken – auch auf schon registrierten
  Geräten (Setup erneut starten, Felder leer lassen). Unbeaufsichtigt: `… /S /SERVER=https://… /CODE=NEAC-… /MESH=1`.
- Linux: `sudo ./neacon-agent/install.sh --server https://… --code NEAC-… --remote`, nachträglich `sudo ./neacon-agent/install.sh --remote`.
- Ohne Neacon Agent: *Fernwartung → Installieren → Ohne Neacon Agent* (Programm ist fest an die Organisation gebunden).
- Das Gerät erscheint nach etwa einer Minute unter *Fernwartung* und wird über den Hostnamen automatisch dem Neacon-Agent
  zugeordnet. Jede Organisation hat in MeshCentral eine eigene Gerätegruppe – Geräte sind nie organisationsübergreifend sichtbar.

**Sitzung** (Techniker, Org-Admin): Knopf *Fernwartung starten* auf der Agentenseite, im Ticket (betroffenes Gerät oder
Auswahl) oder unter *Fernwartung → Verbinden*. Es öffnet sich ein neuer Tab mit **Bildschirm, Terminal und Dateien**. Der
MeshCentral-Agent läuft als SYSTEM bzw. root, Terminal und Dateien haben also Administrator-/root-Rechte. Der Benutzer
am Gerät **sieht einen Hinweis mit Symbolleiste**, solange jemand verbunden ist, muss aber nicht zustimmen.
Eine Sitzung gilt 60 Minuten (`NEACON_REMOTE_MINUTES`), *Beenden* sperrt den Link sofort. Jede Sitzung steht im
Sitzungsprotokoll, im Audit-Log und – wenn aus einem Ticket gestartet – als Vermerk im Ticket.
Ein Org-Admin kann die Fernwartung für seine Organisation **ausschalten** (laufende Sitzungen werden beendet).

**Windows 11 mit Smart App Control:** blockiert den Fernwartungs-Agenten (er ist nur mit einem von MeshCentral selbst
erzeugten Zertifikat signiert). Erkennbar im Ereignisprotokoll *Microsoft → Windows → CodeIntegrity* („NeaconFernwartung.exe
… did not meet the Enterprise signing level“). Abhilfe: Smart App Control auf dem Gerät ausschalten (nach aktuellen
Windows-Updates wieder einschaltbar) und das Setup erneut mit „Fernwartung mitinstallieren“ ausführen.

**Sicherung:** `neacon backup` sichert die MeshCentral-Daten mit (Gerätegruppen und Schlüssel). Ohne sie müssten alle
Geräte nach einer Wiederherstellung neu angebunden werden.

## 4j. Software, Updates, Agent-Selbstaktualisierung, SNMP-Bandbreite und -Traps (ab 0.9.4)

**Software-Inventar** (Agentenseite → *Updates & Software*, Übersicht unter *Agenten → Software & Updates*): Agenten ab
0.9.4 melden installierte Programme (Windows: Registry, Linux: dpkg/rpm) einige Minuten nach dem Start und dann alle
6 Stunden, gesendet wird nur bei Änderungen. *Neu einlesen* fordert sofort an. Die Suche findet ein Programm auf allen
Geräten der Organisation (z. B. „Chrome“, „openssl“).

**Update-Status:** ausstehende Updates (davon Sicherheitsupdates), „Neustart nötig“, letzte Installation. Windows fragt
Windows Update ab (nur Suche – installiert wird nichts), Linux nutzt apt (Simulation) bzw. dnf (Zwischenspeicher).
**Warnung** (Alarm + Benachrichtigung wie eine Warnung), wenn Sicherheitsupdates länger als 14 Tage oder ein Neustart
länger als 7 Tage ausstehen; die Entwarnung kommt, sobald alles erledigt ist.

**Selbstaktualisierung der Agenten:** Der Server enthält die neuen Agent-Pakete, signiert mit dem Release-Schlüssel von
Nolden.Tech. Ein Agent installiert nur, was diese Signatur trägt, neuer ist als er selbst und dessen Prüfsumme stimmt –
der Server allein kann Agenten also nichts unterschieben.
- **Gestaffelt:** Zuerst aktualisiert sich pro Organisation und System (Windows/Linux) ein **Testgerät** – wählbar über
  der Agentenliste, sonst das am längsten registrierte Gerät. Die übrigen folgen **24 Stunden** nachdem das Testgerät die
  neue Version meldet. Über der Agentenliste steht, wie weit die Staffelung ist.
- Pro Organisation abschaltbar (*Automatisch aktualisieren: an/aus*, Org-Admin); „… aktualisieren“ bzw. der Knopf auf der
  Agentenseite geht immer sofort.
- Windows: das signierte Setup läuft unbeaufsichtigt, die Registrierung bleibt. Linux: ein eigener Root-Dienst
  (`neacon-agent-update`) prüft Signatur und Prüfsumme erneut und installiert dann.
- **Einmalig von Hand:** Agenten bis 0.9.3 können sich noch nicht selbst aktualisieren – einmal das neue Setup
  ausführen (Windows, Felder leer lassen) bzw. unter Linux
  `curl -fsSL https://<server>/agent/download/neacon-agent-linux.tar.gz | tar xz && sudo ./neacon-agent/install.sh --upgrade`.

**SNMP-Bandbreite:** Switch-Profil liest die Byte-Zähler (64 Bit, sonst 32 Bit) und zeigt pro Port Empfangen/Gesendet;
Graph „Bandbreite gesamt“ oder pro Port (Auswahl über dem Graphen). Werte entstehen ab der zweiten Abfrage.

**SNMP-Traps:** Jeder Agent mit **Standort-Probe** empfängt Traps auf **UDP 162** (v1, v2c, Inform) und leitet sie an den
Server weiter – am Server muss kein Port geöffnet werden. Am Switch/an der USV als Trap-Ziel die IP des Agenten-Rechners
eintragen, Community wie bei der SNMP-Prüfung. Angenommen wird ein Trap nur von der Adresse einer eingerichteten
SNMP-Prüfung **derselben Organisation mit derselben Community**; dann erscheint er im Trap-Protokoll der Prüfung, als
Ereignis (Benachrichtigung wie eine Warnung, je Gerät und Trap-Art höchstens alle 5 Minuten) und die Prüfung läuft sofort
erneut. Windows: das Setup legt die Firewall-Regel „Neacon Agent SNMP-Traps“ an (nur Domäne/Privat). Linux: der Dienst
darf Port 162 öffnen (`CAP_NET_BIND_SERVICE`). Empfang direkt am Server nur bei Bedarf: `NEACON_TRAP_PORT=1162` in `.env`
und in `compose.yaml` beim Worker `ports: ["162:1162/udp"]`.

## 4k. Skriptbibliothek (ab 0.9.4)

*Skripte* (Techniker, Org-Admin): PowerShell, cmd (Windows) und Bash/sh (Linux) zentral ablegen und auf einem oder
mehreren Geräten ausführen. **Standard: aus** – ein Org-Admin schaltet Skripte pro Organisation ein (*Skripte →
Einschalten*); Ausschalten bricht wartende Aufträge ab.

- **Rechte auf dem Gerät:** Windows als SYSTEM, Linux als root, ohne Benutzeroberfläche. Zeitlimit pro Skript
  (5 s bis 60 min), danach wird der Prozessbaum beendet. Ausgabe (stdout + stderr, bis 64 KB) und Rückgabewert im
  Protokoll; Offline-Geräte holen den Auftrag nach, solange er gilt (Laufzeit + 15 Minuten).
- **Sicherheit:** Jeder Auftrag ist vom Server signiert (eigener Schlüssel dieser Installation, Ed25519), gilt nur für
  das eine Gerät und läuft ab. Der Agent hält den Schlüssel beim ersten Kontakt fest und lehnt Aufträge mit anderem
  Schlüssel ab. Unter Linux legt der Agent (ohne Root-Rechte) den Auftrag nur ab; der Root-Dienst `neacon-agent-runner`
  prüft die Signatur selbst gegen den bei der Installation hinterlegten Schlüssel (`/etc/neacon-agent-root/script.pub`).
- **Lokal sperren:** Windows-Setup mit `/NOSCRIPTS=1`, Linux `install.sh … --no-scripts`. Die Geräteliste zeigt dann
  „lokal gesperrt“.
- **Wichtig:** Wer den Neacon Server kontrolliert, kann auf Geräten mit eingeschalteten Skripten Befehle ausführen –
  Server, `.env` und Admin-Zugänge (2FA!) entsprechend schützen. Wird der Server neu aufgesetzt (neuer Schlüssel),
  Agenten neu registrieren.

## 4l. Dienste ohne Fehlalarm, Skriptkatalog, Selbstüberwachung, Sicherungstest (ab 0.9.5)

**Überwachte Dienste – kein Alarm beim Herunterfahren und Hochfahren**
- Der Agent meldet zu jedem Dienst den Starttyp. Dienste mit Start „Manuell/Bei Bedarf“ (z. B. *Netman*, viele
  Windows-Hilfsdienste, unter Linux „static“-Units) oder „Deaktiviert“ gelten gestoppt als **„bei Bedarf, gerade nicht
  aktiv“** und lösen keine Meldung aus. In der Dienst-Auswahl steht der Starttyp gleich dabei.
- In den **ersten 5 Minuten nach dem Hochfahren** bzw. nachdem sich ein Agent wieder verbunden hat (auch nach
  Windows-Schnellstart, bei dem die Betriebszeit weiterläuft) gibt es keine neuen Dienst-Meldungen; danach gilt wieder
  die eingestellte Dauer (Standard 2 Minuten).
- Agenten bis 0.9.4 kennen den Starttyp noch nicht; sie holen sich 0.9.5 über die gestaffelte Selbstaktualisierung
  (Testgerät sofort, die übrigen 24 h später – oder *Jetzt aktualisieren*). Bis dahin gilt nur die 5-Minuten-Schonfrist.

**Skriptkatalog** (*Skripte → Skriptkatalog*)
- 46 geprüfte Skripte für Windows (PowerShell 5.1) und Linux (Bash) in den Kategorien Sicherheit, Updates, Diagnose,
  Hardware, Netzwerk, Wartung & Aufräumen, Docker und Neustart – z. B. Defender-Status und -Prüfung, Windows-Updates
  suchen/installieren, BitLocker, lokale Administratoren, fehlgeschlagene Anmeldungen, Ereignisprotokoll-Fehler,
  Abstürze, SMART, Akku, Netzwerk zurücksetzen, Temp aufräumen, DISM/SFC, fehlgeschlagene systemd-Units,
  Journal-Fehler, apt/dnf/zypper, Zertifikatsablauf, offene Ports, Docker-Status.
- **Übernehmen** legt das Skript in der eigenen Bibliothek an – dort lässt es sich anpassen und läuft wie jedes Skript nur
  auf Auftrag, signiert und protokolliert. Ändert sich ein Katalogskript mit einem Update, bietet die Skriptseite
  *Auf Katalogstand bringen* an.
- Prüf-Skripte enden mit **Rückgabewert 1, wenn sie etwas Auffälliges finden** – der Lauf erscheint dann rot.
  Skripte, die etwas verändern, sind im Katalog mit „ändert das Gerät“ markiert.
- Die Beispielskripte aus 0.9.4 werden automatisch ihrem Katalogeintrag zugeordnet.

**Selbstüberwachung** (*Plattform → Verwaltung*, `neacon selfcheck`)
- Der Worker prüft alle 5 Minuten: läuft ein Worker, freier Speicherplatz (Warnung unter 15 %, kritisch unter 5 %),
  Alter der letzten Sicherung (Warnung ab 26 h, kritisch ab 72 h), Ergebnis des letzten Sicherungstests, Fernwartung,
  Support-Postfach und ob Benachrichtigungen zugestellt werden.
- Wechselt eine Prüfung auf Warnung/kritisch oder wieder zurück, bekommen **alle Plattform-Admins eine E-Mail**
  (SMTP unter *Einstellungen*).

**Sicherungstest** (`neacon backup-test [DATEI]`)
- Spielt die neueste (oder die angegebene) Sicherung probeweise in eine Wegwerf-Datenbank ein, prüft Archiv, Schlüssel
  und Fernwartungs-Daten und vergleicht die wichtigsten Tabellen mit dem Betrieb. Der laufende Betrieb wird nicht
  verändert. `neacon backup-cron` richtet zusätzlich einen **wöchentlichen Test (sonntags 03:45)** ein; bestehende
  Zeitpläne ergänzt `neacon update` automatisch.

## 4m. Bildschirm über RDP für Linux mit Wayland (ab 0.9.6)

Unter Wayland kann der MeshCentral-Agent den Bildschirm nicht abgreifen („KVM Child process has unexpectedly exited“) –
Terminal und Dateien gehen, das Bild nicht. Für **GNOME** (z. B. Fedora Workstation, Ubuntu) gibt es deshalb den Knopf
**Bildschirm (RDP)** neben *Fernwartung* (Agentenseite, Ticket, Geräteliste – nur bei Linux-Geräten).

**So funktioniert es**
1. Neacon schaltet über den Fernwartungs-Agenten (root) die **GNOME-Bildschirmfreigabe** für die angemeldete Sitzung ein –
   mit einem Einmal-Passwort und eigenem Zertifikat. Ist niemand angemeldet, wird stattdessen die **GNOME-Remote-Anmeldung**
   eingeschaltet (Anmeldebildschirm). Der RDP-Port wird in der Firewall (firewalld) nach außen gesperrt – erreichbar ist er
   nur über den Tunnel.
2. Das Bild läuft im Browser: Neacon → **guacd** (Apache Guacamole, eigener Container) → Tunnel über MeshCentral → Gerät.
   Am Gerät muss **kein Port geöffnet** werden.
3. Am Gerät erscheint oben rechts das GNOME-Symbol **„Bildschirm wird geteilt“**, solange jemand verbunden ist.
4. **Beenden** (oder Ablauf nach 60 Minuten) schaltet die Freigabe wieder aus, löscht das Passwort und entfernt die
   Firewall-Regel. Jede Sitzung steht im Sitzungsprotokoll (Kennzeichen „RDP“), im Audit-Log und ggf. im Ticket.

**Bedienung:** Maus, Tastatur (deutsches Layout, `NEACON_RDP_KEYBOARD` in `.env` änderbar), Vollbild, Text aus der
Zwischenablage des Technikers wird beim Zurückkehren ins Fenster übernommen. Die Auflösung passt sich dem Browserfenster an.

**Voraussetzungen am Gerät:** GNOME mit `gnome-remote-desktop` (bei Fedora Workstation vorinstalliert), Fernwartung
installiert (`install.sh --remote`), `openssl`. Hat der Benutzer die Bildschirmfreigabe selbst eingerichtet
(*Einstellungen → System → Remote Desktop*), ändert Neacon sie nicht und meldet das.
**KDE Plasma (ab 0.9.8):** Paket `krdp` installieren (`sudo dnf install krdp`). Neacon startet KRdp nur für die Sitzung im
Konto des angemeldeten Benutzers (`systemd-run --user`, Einheit `neacon-krdp`) mit Einmal-Passwort, auf `127.0.0.1` und einem
freien Port 3390–3399 – ohne Rückfrage am Gerät (KDE-Schnittstelle `--plasma`). Ältere KRdp-Versionen ohne `--address`/`--plasma`:
der Benutzer muss die Freigabe bestätigen, der Port wird per firewalld gesperrt. Ohne angemeldeten Benutzer kein Bild unter KDE.
X11-Sitzungen nutzen einfach die normale Fernwartung.

## 4n. Problemerkennung wie bei Zabbix (ab 0.9.7)

Das Dashboard zeigt oben die **Aktuellen Probleme** – was genau auf welchem Gerät nicht stimmt, seit wann, und ob sich
jemand kümmert. Filter nach Stufe (Kritisch, Warnung, **Info**), „Bestätigte ausblenden“, „Stille ausblenden“; direkt in
der Zeile: Bestätigen, Ticket anlegen, Fernwartung starten, Dienst ausnehmen. Die Liste aktualisiert sich alle 5 Sekunden.
Jede Agentenseite hat dazu die Karte **Probleme dieses Geräts**.

**Was erkannt wird** (zusätzlich zu Ausfällen, Diensten aus der Auswahl und Schwellwerten):

| Problem | Stufe | Quelle |
|---|---|---|
| Updates ausstehend („5 Updates, davon 2 Sicherheitsupdates“) | Info, **Warnung** wenn Sicherheitsupdates > 14 Tage offen | Update-Status (ab Agent 0.9.4) |
| Neustart ausstehend | Info, **Warnung** nach 7 Tagen | Update-Status |
| Update-Prüfung fehlgeschlagen | Info | Update-Status |
| Autostart-Dienst läuft nicht (Windows) / systemd-Unit fehlgeschlagen (Linux) | Warnung | Gesundheitsbericht (Agent 0.9.7) |
| Unerwarteter Neustart (ohne Abmeldung; Windows: Ereignis 41/6008) | Warnung, schließt nach 30 min | Laufzeit + Ereignisprotokoll |
| Geplanter Neustart (angekündigt, max. 15 min Pause) | Info, schließt nach 30 min | Laufzeit + Abmeldung |
| Systemzeit weicht ab (Standard ± 60 s) | Warnung | Uhrzeit des Agenten (0.9.7) |
| Agent verbunden, liefert aber keine Messwerte (> 10 min) | Warnung | Server |
| Kein Virenschutz aktiv / Defender-Echtzeitschutz aus | Kritisch | Sicherheitscenter, Defender (Windows) |
| Virensignaturen veraltet (> 3 Tage) | Warnung | Sicherheitscenter, Defender |
| Windows-Firewall-Profil ausgeschaltet (ohne Drittanbieter-Firewall) | Warnung | Firewall-Profile |
| Auslagerung/Swap belegt (80/95 % für 10 min) | Warnung/Kritisch | neuer Standard-Schwellwert |
| Systemlast je CPU-Kern (1,5/3 für 15 min, nur Linux) | Warnung/Kritisch | neuer Standard-Schwellwert |

**Autostart-Dienste:** gemeldet wird ein Dienst mit Start „Automatisch“ (auch verzögert), der nicht läuft – erst wenn zwei
Berichte (5 Minuten Abstand) das bestätigen, nicht in den ersten 10 Minuten nach dem Start und nicht während des
Herunterfahrens. Dienste mit **Auslöser-Start** (starten nur bei Bedarf) zählen nicht. Bekannte Dienste, die sich
planmäßig selbst beenden (z. B. `edgeupdate`, `gupdate`, `sppsvc`, `MapsBroker`), sind ausgenommen. Eigene Ausnahmen:
*Schwellwerte → Problemerkennung* (ein Name pro Zeile, `*` als Platzhalter) oder in der Problemliste **Ausnehmen**.
Dienste, die schon unter *Überwachte Dienste* stehen, werden dort gemeldet, nicht doppelt.

**Einstellungen** (*Schwellwerte → Problemerkennung*, Techniker/Org-Admin): jede Prüfung einzeln abschaltbar, erlaubte
Uhrzeitabweichung, Ausnahmeliste. Abgeschaltete Prüfungen heben offene Probleme sofort auf.

**Info-Stufe:** erscheint in der Problemliste und unter *Alarme*, wird aber nur gemeldet, wenn beim Kanal das Häkchen
**Info** bzw. bei den E-Mail-Empfängern **Auch Info-Meldungen** gesetzt ist (Standard: aus). Info-Probleme eskalieren nie
und lösen kein automatisches Ticket aus.

**Neacon Desktop** (verbunden) zeigt Warnungen und kritische Probleme aus der Problemerkennung in der Server-Übersicht;
Info nicht.

**Datenschutz:** Der Agent meldet nur Dienstnamen, Produktnamen und Zustände des Virenschutzes, Firewall-Profile, Startzeit
und Uhrzeit – keine Dateien, Benutzer oder Inhalte.

## 4o. Sicherheitslage (ab 0.9.9)

*Sicherheitslage* (Techniker, Org-Admin) zeigt aktuelle Sicherheitslücken und vergleicht sie mit den installierten Programmen.

| Quelle | Inhalt | Abruf |
|---|---|---|
| **CISA KEV** | nachweislich ausgenutzte Lücken (US-Behörde CISA) | stündlich; Ersatzadresse auf GitHub |
| **BSI / CERT-Bund** | deutsche Sicherheitshinweise, Stufe niedrig bis kritisch | stündlich |
| **EUVD (ENISA)** | Lücken mit CVSS ab 9 und ausgenutzte Lücken | stündlich |

**Betrifft dich.** Bei **Windows-Geräten** (Agent ab 0.9.4) wird jedes installierte Programm verglichen:
- **Betroffen** – Programm, Hersteller und Version passen eindeutig. Das ergibt ein Problem in der Problemliste: *Warnung* bei
  ausgenutzten Lücken, *Info* bei nur kritischen. Es schließt sich nach der Aktualisierung, sobald der Agent das Inventar neu meldet
  (alle 6 Stunden oder *Agentenseite → Neu einlesen*).
- **Möglicherweise betroffen** – das Programm ist im Einsatz, die Meldung nennt aber keine vergleichbare Version. Kein Alarm.
  Gezeigt werden nur Meldungen der letzten 180 Tage (BSI-Hinweise: 30 Tage).
- **Ausblenden** gilt für die aktuellen Meldungen zu einem Programm in dieser Organisation. Neue Lücken erscheinen wieder.

**Neacon Desktop (ab 0.9.11):** Mit dem Server verbunden zeigt die App denselben Stand unter *Sicherheitslage*.

**Erster Start:** Der Worker beginnt etwa 30 Sekunden nach dem Update. Die Versionsangaben zu rund 1.850 ausgenutzten Lücken lädt er
in kleinen Portionen nach (je nach Leitung etwa 10 bis 40 Minuten) und meldet Treffer erst danach, gebündelt.

**Netz:** Der Worker braucht ausgehend HTTPS zu `www.cisa.gov`, `raw.githubusercontent.com`, `wid.cert-bund.de`,
`euvdservices.enisa.europa.eu` und `cveawg.mitre.org`. Übertragen werden keine Geräte- oder Softwaredaten. Abschalten:
*Plattform → Einstellungen → Meldungen aus dem Internet*.

**Linux-Pakete (ab 0.9.10).** Für Geräte mit **Fedora**, **Debian** (auch Proxmox VE) und **Ubuntu** vergleicht Neacon jedes installierte Paket
mit den Sicherheitsupdates der Distribution. Entscheidend ist die Paketversion, in der die Distribution die Lücke behoben hat. Je Gerät stehen
dort die betroffenen Pakete, die CVE-Nummern und der Befehl zum Aktualisieren. Ein Problem (Warnung) entsteht nur, wenn eine Lücke **aktiv
ausgenutzt** wird; alle übrigen Sicherheitsupdates meldet wie bisher der Update-Status. Abruf alle 6 Stunden, nur für Distributionsversionen,
die im Einsatz sind; Ubuntu lädt beim ersten Mal rund 100 Seiten über einige Minuten verteilt. Zusätzlich nötig (HTTPS):
`dl.fedoraproject.org`, `deb.debian.org`, `security.debian.org`, `security-tracker.debian.org`, `ubuntu.com`.
Nicht geprüft werden Pakete aus Fremdquellen (z. B. RPM Fusion, Proxmox-eigene Pakete), Flatpak/Snap, Container, Ubuntu-Pro-Updates (ESM), andere
Distributionen sowie Lücken, für die es noch kein Update gibt.

**Grenzen:** Windows selbst wird nicht verglichen; dafür gibt es den Update-Status (4j). Programme ohne Eintrag in der Windows-Softwareliste (portable Programme, Store-Apps)
sieht Neacon nicht. „Keine Lücke gefunden“ heißt: keine in diesen Quellen bekannte – es ersetzt keinen Schwachstellenscanner.

## 4p. SIEM mit Live-Zentrale (ab 1.1)

**Einschalten:** Organisation → *SIEM* → *SIEM einschalten* (Techniker oder Org-Admin). Danach liefern Agenten ab 1.1 etwa jede Minute.
Gesammelt wird nur ab diesem Zeitpunkt. Ausschalten unter *SIEM → Einstellungen*; die Agenten hören beim nächsten Heartbeat auf.

| Quelle | Was | Voraussetzung |
|---|---|---|
| Windows | Sicherheitsprotokoll: 4624 (Typ 2/7/10/11), 4625, 4720, 4726, 4728/4732/4756, 4740, 1102 · System: 7045, 104 · Defender: 1116, 1117, 5001 | Agent 1.1 (läuft als SYSTEM) |
| Linux | Journal von sshd, sudo, su, useradd/userdel/usermod/gpasswd | Agent 1.1, Gruppe `systemd-journal` (setzt der Installer) |
| Syslog | UDP 514 (einstellbar) an der Standort-Probe, nur aus deren freigegebenen Netzen | *Syslog empfangen* in den SIEM-Einstellungen |

**Regeln** (einzeln abschaltbar) erzeugen Probleme mit dem Schlüssel `agent:<id>:siem:…` – Benachrichtigung, Eskalation, Bestätigen und Ticket
wie bei jedem Problem. Zeitfenster laufen ab, dann schließt sich das Problem selbst („Wieder unauffällig“).

**Speicher:** Tabelle `siem_events`, Aufbewahrung je Organisation (Standard 30 Tage), Löschung jede Minute durch den Worker. Grob 300 Byte
je Ereignis – 10 Geräte mit je 500 Ereignissen am Tag ergeben bei 30 Tagen etwa 45 MB.

**Server ohne Agent (Syslog über eine Standort-Probe)**
1. *SIEM → Einstellungen*: „Syslog empfangen“ einschalten (Port 514).
2. Agent mit Standort-Probe im selben Netz; das Netz des Servers muss unter *Freigegebene Netze* der Probe stehen.
3. Linux-Server (Debian, Ubuntu, Proxmox VE, Fedora) leiten ihre Anmelde-Meldungen weiter:
   `apt install rsyslog` (Fedora: `dnf install rsyslog`), dann `/etc/rsyslog.d/90-neacon.conf` mit
   `auth,authpriv.*  @<IP der Probe>:514` und `systemctl restart rsyslog`.
   SSH-, sudo-, su- und Kontomeldungen werden dann genauso ausgewertet wie beim Agenten.
4. Firewall, Switch, NAS: in deren Oberfläche Syslog-Server = IP der Probe, UDP 514.
5. Steht das Gerät mit gleicher IP in der Hostliste, zeigt die Lagekarte seinen Namen.
Windows-Server ohne Agent können kein Syslog senden – dort den Neacon Agent installieren.

**Fehlersuche**
- *Gerät liefert keine Sicherheitsereignisse*: Agent-Version prüfen (≥ 1.1), Agent neu starten. Unter Linux: `id neacon-agent` muss
  `systemd-journal` zeigen, sonst `sudo bash install.sh --upgrade` im Agent-Ordner.
- *Sicherheitsereignisse unvollständig*: der Agent nennt den Grund (z. B. fehlende Leserechte).
- *Syslog-Empfang nicht möglich*: Port belegt (anderer Syslog-Dienst auf der Probe) – anderen Port wählen und am Gerät eintragen.
- Windows-Firewall: das Agent-Setup legt die Regel „Neacon Agent Syslog“ (UDP 514, Domäne/Privat) an.

## 5. Sicherheit

- Passwörter mit **Argon2id**; Sperre nach 5 Fehlversuchen für 15 Minuten, zusätzlich Bremse pro IP
- TOTP-Codes nur einmal verwendbar; Wiederherstellungscodes nur als Hash gespeichert
- Sitzungen: zufälliges Token, in der DB nur als SHA-256; Cookie `__Host-…`, `Secure`, `HttpOnly`, `SameSite=Lax`;
  Ablauf nach 12 h Inaktivität bzw. spätestens 7 Tagen; „Alle anderen Sitzungen abmelden“ im Konto
- CSRF-Token auf jedem Formular, Prüfung von Host- und Origin-Header, strenge Content-Security-Policy, HSTS
- 2FA-Geheimnisse, SMTP- und Support-Postfach-Passwort verschlüsselt mit einem Schlüssel aus `NEACON_SECRET_KEY`
- Audit-Log für Anmeldungen, Rechteänderungen, Org-Beitritte, Einstellungen, Importe
- Container laufen ohne Root, schreibgeschützt, ohne Linux-Capabilities; die Datenbank hängt nur im internen Netz
- Fernwartung: MeshCentral läuft unter derselben Adresse wie Neacon (`/mesh/`). Eine Sicherheitslücke in MeshCentral
  beträfe damit auch Neacon – deshalb Container aktuell halten (`neacon update`). Wer das trennen möchte, kann
  MeshCentral später auf eine eigene Subdomain legen.
- Abhängigkeiten werden vor jedem Release geprüft (pip-audit, npm audit). Stand 0.9.5 siehe
  *Sicherheitsprüfung 0.9.5*: offen sind nur zwei von MeshCentral fest vorgegebene Pakete (compression, node-forge).

> **`.env` ist so wichtig wie die Datenbank.** Ohne den darin enthaltenen `NEACON_SECRET_KEY` lassen sich die
> 2FA-Geheimnisse nicht mehr entschlüsseln (alle müssten 2FA neu einrichten). Die Sicherung enthält deshalb
> beides – und muss entsprechend geschützt aufbewahrt werden.

## 6. Verwaltung (`neacon …`)

| Befehl                                   | Wirkung                                                   |
|------------------------------------------|-----------------------------------------------------------|
| `neacon status`                          | Container, Datenbankschema, Anzahl Organisationen/Worker   |
| `neacon logs [api\|worker\|db\|caddy]`     | Protokolle live                                           |
| `neacon admin create-admin E-MAIL`       | weiteren Plattform-Admin anlegen                          |
| `neacon admin link E-MAIL`               | neuer Einrichtungs-/Passwort-Link (z. B. Passwort vergessen)|
| `neacon admin reset-mfa E-MAIL`          | Zwei-Faktor zurücksetzen (Handy verloren)                 |
| `neacon admin create-org NAME [E-MAIL]`  | Organisation anlegen, optional mit Org-Admin              |
| `neacon import DATEI.zip ORG-ID`         | Desktop-Sicherung importieren (alternativ in der Oberfläche) |
| `neacon backup` / `neacon backup-cron`   | Sicherung jetzt / täglich 03:15 + sonntags Sicherungstest |
| `neacon backup-test [DATEI]`             | Sicherung probeweise einspielen und prüfen (Betrieb bleibt unberührt) |
| `neacon selfcheck`                       | Selbstüberwachung jetzt ausführen                         |
| `neacon restore DATEI [--with-env]`      | Wiederherstellung (alles wird ersetzt)                    |
| `neacon update`                          | Sicherung → neu bauen → starten (Migrationen automatisch) |
| `neacon ca-cert`                         | Root-Zertifikat der internen CA ausgeben                  |
| `neacon set-domain ADRESSE [intern\|oeffentlich\|proxy]` | Adresse ändern (z. B. von `neacon.lan` auf `neacon.nolden.tech`) und neu starten |

## 7. Sicherung & Wiederherstellung

`neacon backup` erzeugt `backups/neacon-JJJJMMTT-HHMMSS.tar.gz` mit Datenbank-Dump (`pg_dump`), `.env` und
Versionsnummer (ab 0.9.3 auch die Fernwartungs-Daten). Die letzten 14 bleiben erhalten. **Zusätzlich** den Ordner
`backups/` außerhalb der VM sichern (Proxmox Backup Server, NAS).

Eine Sicherung ist erst etwas wert, wenn sie sich einspielen lässt: `neacon backup-test` prüft das ohne Eingriff in den
Betrieb (wöchentlich automatisch mit `neacon backup-cron`). Das Ergebnis steht unter *Plattform → Verwaltung*.

Umzug auf eine neue VM: Quellcode nach `/opt/neacon` kopieren, `install.sh` ausführen, dann
`neacon restore backups/neacon-….tar.gz --with-env` und `neacon restart`.

## 8. Update

```bash
# neuen Quellcode über den alten kopieren (app/ und packaging/ ersetzen, .env und backups/ bleiben)
sudo tar -xzf Neacon-Server-1.1.0.tar.gz -C /opt/neacon
sudo neacon update
```

## 9. Fehlersuche

| Symptom                                  | Ursache / Lösung                                                   |
|------------------------------------------|--------------------------------------------------------------------|
| „Ungültiger Host-Header“                  | Aufruf über IP/Namen, der nicht in `NEACON_PUBLIC_URL`/`NEACON_ALLOWED_HOSTS` steht |
| Anmeldung klappt, sofort wieder abgemeldet | Aufruf über `http://` – Neacon Server braucht HTTPS (Caddy)       |
| Alle Hosts „offline“                     | VM steht im falschen VLAN, oder Firewall blockt ICMP: `neacon logs worker` |
| Status „Worker aktiv: 0“                 | `neacon logs worker`; Datenbank erreichbar? `neacon status`        |
| 2FA-Code wird abgelehnt                  | Uhrzeit von Handy und VM prüfen (`timedatectl`), Abweichung max. 30 s |
| `failed to write sysctl net.ipv4.ping_group_range` | Version vor 0.7.0-Fix 1: aktuelle `compose.yaml`/`Dockerfile` verwenden (GID-Bereich `10001 10001`) |
| Einrichtungslink abgelaufen              | `neacon admin link E-MAIL`                                         |
| Mails werden keine Tickets               | *Support-Postfach*: Status/Fehler oben, *Verbindung testen*; Ticket-Eingang gewählt? Nur Mails **nach** dem ersten Abruf zählen |
| Fernwartung: Gerät erscheint nicht       | NPM: *Websockets Support* an? `neacon logs meshcentral`; auf dem Gerät Dienst „Neacon Fernwartung“ läuft? |
| Linux: „KVM Child process has unexpectedly exited“ | Wayland-Sitzung – Knopf **Bildschirm (RDP)** nutzen (GNOME ab 0.9.6, KDE Plasma ab 0.9.8) |
| Fernwartung: „Method Not Allowed“ (bis 0.9.7) | Ab 0.9.8 behoben (Knöpfe sind Links). Vorher: Seite neu laden und erneut klicken |
| KDE: „KRdp ist nicht installiert“        | `sudo dnf install krdp` auf dem Gerät |
| KDE: „KRdp lauscht nicht“                | Im Benutzerkonto `journalctl --user -u neacon-krdp` ansehen; Plasma mit Wayland angemeldet? |
| Bildschirm (RDP): „guacd nicht erreichbar“ | `neacon logs guacd`; nach dem Update einmal `neacon restart` |
| Fernwartung: „nicht erreichbar“          | Erster Start dauert bis 2 min; `neacon logs meshcentral`; `.env` enthält `NEACON_MESH_PASSWORD`? |
| Dienst-Meldung nach Herunterfahren (bis 0.9.4) | Dienst mit Start „Bei Bedarf“ (z. B. Netman) – ab 0.9.5 behoben; vorher Dienst aus der Auswahl nehmen |
| Selbstüberwachung „Sicherung: noch keine“ | `neacon backup-cron` einrichten (bzw. `neacon backup` einmal ausführen) |
| Kunde bekommt keine Antwort-Mails        | *Support-Postfach → Versendete Mails* (Stand/Fehler); hat das Ticket eine Melder-Adresse? |
| Problem „Autostart-Dienst läuft nicht“ für einen Dienst, der sich planmäßig beendet | In der Problemliste **Ausnehmen** bzw. unter *Schwellwerte → Problemerkennung* eintragen |
| Keine Dienst-/Virenschutz-Probleme sichtbar | Agent ab 0.9.7 nötig (Agentenseite: „letzter Gesundheitsbericht“); Selbstaktualisierung abwarten oder „Jetzt aktualisieren“ |
| Update: „ABBRUCH: nur … MB frei“         | Datenträger vergrößern (LXC, auf dem Proxmox-Host: `pct resize <ID> rootfs +10G`), dann erneut `neacon update` |
| Sicherheitslage: Quelle „Fehler“         | Maus auf die Quelle zeigt den Grund. Darf der Worker per HTTPS ins Internet? `neacon logs worker` |
| Sicherheitslage: Programm aktualisiert, steht noch da | Agentenseite → *Neu einlesen*; der Abgleich folgt innerhalb weniger Minuten |
| „Systemzeit weicht ab“                   | Windows: `w32tm /resync`, Linux: `timedatectl` / chrony prüfen; Grenze unter *Problemerkennung* einstellbar |
| „Unerwarteter Neustart“ nach normalem Herunterfahren | Abmeldung kam nicht an (Netz schon weg). Windows prüft das Ereignisprotokoll und stuft dann auf Info herab |

## 10. Grenzen von 1.1

- Sicherheitslage: Windows-Programme sowie Pakete von Fedora, Debian und Ubuntu, siehe 4o.
- SIEM: ausgewählte Ereignisse (siehe 4p), keine frei definierbaren Regeln, kein Syslog über TCP/TLS, keine Weiterleitung an fremde SIEM-Systeme.
  Syslog-Zeilen werden nur grob gelesen (Stufe, Fehlanmeldung, Adresse, Benutzer). Die Live-Zentrale zeigt bis 24 Stunden; älteres über *Ereignisse*.
- Bildschirm (RDP) unter Linux arbeitet je nach Gerät nicht zuverlässig; Terminal und Dateien sind davon nicht betroffen.
- Fernwartung: nur Windows (64 Bit) und Linux (x86-64); kein macOS, kein ARM. Sitzungen laufen über Freigabelinks
  (Bildschirm, Terminal, Dateien) – weitere MeshCentral-Funktionen (z. B. Ereignisprotokoll, Neustart) sind nicht freigeschaltet.
- Die Fernwartung ist ein eigenes, abschaltbares Programm; Skripte führt der Agent nur signiert und nur bei eingeschalteter Skriptbibliothek aus.
- Tickets: ein Support-Postfach pro Instanz; Mails als Text (HTML wird in Text umgewandelt, eingebettete Bilder
  nicht übernommen); SLA-Zeiten rund um die Uhr (keine Geschäftszeiten); keine Zeiterfassung/Abrechnung.
- SNMP: Abfragen nicht mit SNMPv1, keine DES-Verschlüsselung; Traps nur v1/v2c (kein SNMPv3).
- Skripte: keine Zeitpläne und keine Parameter-Eingabe pro Lauf; Windows-Skripte laufen ohne Benutzeroberfläche.
- Keine Code-Signatur der Windows-Programme (Smart App Control blockiert die Fernwartung, siehe 4i).
- Bildschirm unter Linux mit Wayland: GNOME (auch am Anmeldebildschirm) und KDE Plasma (nur mit angemeldetem Benutzer), siehe 4m.
- Updates werden angezeigt; installiert wird nur auf Auftrag über die Katalogskripte „Windows-Updates installieren“
  bzw. „Updates einspielen (Linux)“ – ohne Zeitplan und ohne automatische Freigabe (kein Patch-Management).
- Keine Agenten für iOS/Android (Handy-Ortung/-Sperre: Apple „Wo ist?“ bzw. Google „Mein Gerät finden“).
- Ein API-Prozess trägt im Lasttest 200 Agenten mühelos (p95 unter 25 ms bei dreifacher Meldefrequenz); ab etwa
  500 Agenten pro Instanz steigen die Antwortzeiten spürbar.
- Problemerkennung: Virenschutz/Firewall nur unter Windows; unter Linux keine Erkennung eines unsauberen Herunterfahrens
  (dort zählt nur die Abmeldung des Agenten). Dienste, Virenschutz und Uhrzeit brauchen Agent 0.9.7.
- Endet ein Wartungsfenster, während ein Host noch ausgefallen ist, kommt keine nachträgliche Meldung – der Zustand ist
  im Dashboard sichtbar und die nächste Änderung wird wieder gemeldet.
