# Changelog

## 1.1.0 Fix 2 – SIEM (nur Server)

- SIEM-Probleme nennen in Problemliste und Alarmen das Gerät („SRV-DC01 · Viele Fehlanmeldungen“) wie alle anderen Probleme.

## 1.1.0 Fix 1 – SIEM (nur Server)

- Live-Zentrale fragt nach einer Ablehnung oder abgelaufener Anmeldung weiter nach (vorher blieb die Ansicht stehen).
- Syslog von Linux-Servern ohne Agent (rsyslog-Weiterleitung): SSH-, sudo-, su- und Kontomeldungen werden wie beim Agenten ausgewertet,
  Verbindungsauf- und -abbau von sshd wird nicht gespeichert.
- Regel „sudo/su abgelehnt“ getrennt je Syslog-Gerät.

## 1.1.0 – SIEM mit Live-Zentrale (Vorabversion, Desktop, Server und Agent)

**Neu: SIEM** – Sicherheitsereignisse der Geräte sammeln, auswerten und live zeigen. Je Organisation einschaltbar, **standardmäßig aus**.
- **Windows** (Agent): Ereignisprotokoll *Sicherheit* (Anmeldungen an Konsole/RDP/Entsperren, Fehlanmeldungen, Kontosperre, Konto angelegt
  oder gelöscht, Mitglied in Gruppe, Protokoll gelöscht), *System* (neuer Dienst, Protokoll gelöscht) und Microsoft Defender (Fund, Echtzeitschutz aus).
  Dienst- und Netzwerkanmeldungen werden bewusst nicht gesammelt.
- **Linux** (Agent): Journal von sshd, sudo, su und der Kontoverwaltung. Der Dienstbenutzer kommt dafür in die Gruppe `systemd-journal` (nur Lesen).
- **Syslog** von Firewall, Switch oder NAS: Standort-Proben empfangen auf Wunsch UDP 514 (einstellbar), nur aus ihren freigegebenen Netzen.
- Gelesen wird nur ab dem Einschalten; Lesezeichen erst nach erfolgreicher Übertragung gespeichert – nichts geht verloren, nichts doppelt.
- **Regeln** öffnen Probleme in der gewohnten Problemliste: viele Fehlanmeldungen, Anmeldung nach vielen Fehlversuchen (kritisch),
  Protokoll gelöscht (kritisch), Schadsoftware (kritisch), Virenschutz aus, neues Mitglied in Admin-Gruppe, sudo/su abgelehnt, Konto gesperrt,
  Gerät liefert keine Ereignisse, optional neue Konten, neue Dienste und Anmeldungen in der Nacht. Hat das Gerät eine aktiv ausgenutzte Lücke
  (Sicherheitslage), wird ein Angriff auf Anmeldungen als kritisch gemeldet.
- **Live-Zentrale** (`/o/<id>/siem`): Gesamtlage, Kennzahlen, Lagekarte mit allen Geräten und Syslog-Quellen – jedes Ereignis fliegt als
  Lichtpunkt zum Server, Geräte mit Problemen pulsieren gelb oder rot –, Ereignisstrom mit Filtern, Verlauf, Top-Herkunft und Top-Konten,
  offene Probleme und **Großbild** für den zweiten Monitor. Aktualisiert sich alle drei Sekunden.
- **Ereignissuche** mit Filter nach Art, Stufe, Gerät und Text; **Einstellungen** für Aufbewahrung (Standard 30 Tage), Schwellen, Syslog und Regeln.
- **Neacon Desktop** (mit Server verbunden): Menüpunkt **SIEM** mit derselben Live-Zentrale.
- **API:** `GET /api/v1/organizations/{id}/siem/live` – neues Nur-Lese-Recht „SIEM“ für Techniker und Org-Admin, auch per API-Token.
- **Agent 1.1.0** nötig (Selbstaktualisierung). Ältere Agenten laufen weiter und liefern einfach keine Ereignisse.

## 0.9.11 Fix 1 – Sicherheitslage per API-Token (17.12.2026, nur Server)

- **Behoben:** Neacon Desktop zeigte unter *Sicherheitslage* „Für diese Aktion fehlt die Berechtigung“. Die Abfrage verlangte ein Recht, das
  API-Tokens nie haben. Neues Nur-Lese-Recht „Sicherheitslage“ für alle Token-Umfänge – weiterhin nur mit der Rolle Techniker oder Org-Admin.

## 0.9.11 – Sicherheitslage in Neacon Desktop (17.12.2026, Desktop und Server)

- **Neacon Desktop** (mit Server verbunden): neuer Menüpunkt **Sicherheitslage** – betroffene Windows-Programme und Linux-Pakete mit Gerät,
  Version und Zielversion, mögliche Treffer, die zuletzt ausgenutzten Lücken und der Stand der Quellen. Ein Klick auf eine CVE-Nummer öffnet
  die Detailseite auf dem Server. Braucht Neacon Server ab 0.9.11 und die Rolle Techniker oder Org-Admin; das vorhandene Token genügt.
- **Neacon Server:** Endpunkt `GET /api/v1/organizations/{id}/threats`.
- Enthält alle Änderungen aus 0.9.9 und 0.9.10. Neacon Agent bleibt bei 0.9.8. 324 automatisierte Tests (vorher 312).

## 0.9.10 – Sicherheitslage auch für Linux, Update mit Platzprüfung (17.12.2026, nur Server)

**Neu: Linux-Geräte in der Sicherheitslage** (Fedora, Debian einschließlich Proxmox VE, Ubuntu)
- Geprüft wird die **Paketversion** gegen die Sicherheitsupdates der Distribution – also auch dann richtig, wenn die Distribution eine
  Lücke schließt, ohne die Programmversion zu ändern. Quellen: Update-Repository von Fedora, Debian Security Tracker, Ubuntu Security Notices.
- Je Gerät: Pakete mit Sicherheitsupdate, installierte und korrigierte Version, CVE-Nummern und der passende Befehl zum Aktualisieren.
- Enthält ein Paket eine **aktiv ausgenutzte** Lücke (CISA/EUVD), gibt es ein Problem je Gerät (Warnung) mit *Ticket* und *Fernwartung*.
- Die Detailseite einer Lücke zeigt betroffene Linux-Geräte. Geladen werden nur Distributionsversionen, die im Einsatz sind.
- Kein Agent-Update nötig – die Paketliste melden Agenten seit 0.9.4.

**Verbessert: `neacon update`**
- Prüft **vor** der ersten Änderung den freien Speicher, räumt bei Bedarf Bau-Reste und alte Neacon-Images auf und bricht sonst mit klarer
  Meldung ab. Nach jedem Update wird ebenfalls aufgeräumt. Volumes, laufende Container und fremde Images bleiben unberührt.
- Schlägt das Bauen fehl, steht in der `.env` wieder die laufende Version.

**Behoben**
- Sicherungstest meldete intakte Sicherungen mit Fernwartungsdaten als „beschädigt oder enthält keine Schlüssel“.

**Technik**
- Migration `0019`, Modul `distro.py`, neue Abhängigkeit `zstandard`. Versionsvergleich nach den Regeln von rpm und dpkg (gegen `dpkg` geprüft).
- 312 automatisierte Tests (vorher 294)

## 0.9.9 – Sicherheitslage: aktuelle Lücken und ob sie dich betreffen (17.12.2026, nur Server)

**Neu: Seite „Sicherheitslage“** (Techniker und Org-Admins)
- **Aktuelle Meldungen** aus drei öffentlichen Quellen, stündlich abgerufen: **CISA KEV** (nachweislich ausgenutzte Lücken),
  **BSI / CERT-Bund** (deutsche Sicherheitshinweise) und **EUVD** (EU-Datenbank, CVSS ab 9 und ausgenutzte Lücken).
  Ansichten *Aktiv ausgenutzt*, *Kritisch*, *BSI-Hinweise*, *Alle*, dazu Suche und Detailseite mit betroffenen Versionen und Links.
- **„Betrifft dich“:** Neacon vergleicht die Meldungen mit dem Software-Inventar der Windows-Geräte – Programm, Version,
  Gerät und ab welcher Version die Lücke behoben ist. Direkt in der Zeile: **Ticket** und **Fernwartung**.
- **Sicher oder nur möglich:** Nur wenn Programm, Hersteller und Version eindeutig passen, gilt ein Gerät als betroffen.
  Nennt die Meldung keine vergleichbare Version, steht das Programm unter *Möglicherweise betroffen* – ohne Alarm.
- **Problemliste und Alarme:** ausgenutzte Lücke in installierter Software = Warnung, nur kritische Lücke = Info. Ein Problem je
  Programm und Gerät; es schließt sich, sobald das Programm aktualisiert ist. Abschaltbar unter *Schwellwerte → Problemerkennung*.
- **Ausblenden** je Programm (mit *Wieder anzeigen*); neue Lücken im selben Programm erscheinen trotzdem.

**Datenschutz:** Der Server lädt nur öffentliche Listen und vergleicht sie in der eigenen Datenbank. Versionsangaben werden für
*alle* ausgenutzten Lücken geladen, nicht nur für eigene Programme – aus den Abrufen ist der Bestand nicht ablesbar.
Abschaltbar unter *Plattform → Einstellungen*.

**Behoben**
- Links und Befehle für das Windows-Setup richten sich nach der Version des Agent-Pakets, nicht nach der des Servers.

**Technik**
- Migration `0018` (`threats`, `threat_matches`, `threat_dismissals`), Module `threats.py`, `vuln_match.py`, `web/threats_views.py`
- Abruf nur von fünf festen Adressen per HTTPS, mit Größen- und Zeitgrenzen, im Hintergrund des Workers; fällt eine Quelle aus,
  laufen die anderen weiter. Die Selbstüberwachung meldet Quellen, die länger als 48 Stunden nicht erreichbar sind.
- Neacon Agent und Neacon Desktop bleiben bei 0.9.8. 294 automatisierte Tests (vorher 272); Abgleich zusätzlich mit dem
  echten KEV-Katalog (1.850 Lücken samt CVE-Einträgen) geprüft.

## 0.9.8 – Bildschirm für KDE Plasma, Fernwartung startet zuverlässig (18.10.2026)

**Behoben: „Method Not Allowed“ beim Start der Fernwartung**
- Die Knöpfe *Fernwartung* und *Bildschirm (RDP)* sind jetzt **Links statt Formulare**. Ein Formular, das in einem neuen Tab
  abgeschickt wird, kann der Browser verwerfen (Firefox, sich neu zeichnende Seiten, wiederhergestellte Tabs) – dann kam
  die Adresse ohne Daten an. Der Link trägt eine Signatur, die nur mit der eigenen Anmeldung gebildet werden kann
  (Schutz wie bisher gegen fremd ausgelöste Sitzungen); ein Link ohne gültige Signatur startet nichts und zeigt einen Hinweis.
- Gilt überall: Dashboard-Problemliste, Agentenseite, Ticket, Fernwartungsseite.

**Neu: Bildschirm (RDP) für KDE Plasma**
- Unter KDE Plasma mit Wayland startet Neacon **KRdp** (Paket `krdp`) nur für diese Sitzung in der Sitzung des angemeldeten
  Benutzers – mit Einmal-Passwort, eigenem Zertifikat und **nur auf 127.0.0.1** (über den MeshCentral-Tunnel erreichbar,
  kein Port nach außen). Dank KDE-eigener Schnittstelle (`--plasma`) ohne Rückfrage am Gerät; ältere KRdp-Versionen ohne
  diese Möglichkeit fragen den Benutzer, und der Port wird per firewalld nach außen gesperrt.
- *Beenden* bzw. Ablauf nach 60 Minuten beendet KRdp wieder. Eine vom Benutzer selbst eingerichtete KDE-Freigabe bleibt unberührt.
- Ohne angemeldeten Benutzer gibt es unter KDE kein Bild (die Anmeldung aus der Ferne bietet nur GNOME).

**Technik**
- Neacon Agent: nur Versionsnummer (Bildschirm läuft über den Fernwartungs-Agenten). 272 automatisierte Tests (vorher 269).
- Hinweis zur Versionsnummer: 0.9.8 statt „0.9.75“ – die Update-Prüfung vergleicht Zahlen, 0.9.75 wäre sonst „neuer“ als 0.9.8 bis 0.9.74.

## 0.9.7 Fix 1 – Fernwartung aus der Problemliste (17.10.2026, nur Server)

- **Behoben:** „Method Not Allowed“ unter `/o/…/remote/connect`. Die Problemliste zeichnete sich alle paar Sekunden neu –
  traf das den Moment des Klicks auf *Fernwartung*, verwarf Firefox das Formular und öffnete die Adresse ohne Daten.
  Die Liste wartet jetzt nach einem Klick und zeichnet nur noch neu, wenn sich etwas geändert hat.
- Wird eine Fernwartungs-, Bestätigen- oder Ticket-Adresse direkt geöffnet (Tab neu geladen, vom Browser wiederhergestellt),
  kommt statt der Fehlerseite ein Hinweis und die Sitzung kann neu gestartet werden.

## 0.9.7 – Problemerkennung wie bei Zabbix: was genau nicht stimmt (17.10.2026)

**Neu: Aktuelle Probleme auf dem Dashboard**
- Problemliste wie bei Zabbix: Stufe, Gerät, **was genau** nicht stimmt, seit wann, bestätigt von wem – Filter nach
  Kritisch/Warnung/**Info**, Bestätigte bzw. stille Probleme ausblendbar, Aktualisierung alle 5 Sekunden.
- Direkt in der Zeile: **Bestätigen**, **Ticket**, **Fernwartung**, Dienst **ausnehmen**.
- Agentenseite: neue Karte **Probleme dieses Geräts**.

**Neu: Erkennung** (Agent 0.9.7, bewertet am Server)
- **Updates und Neustart ausstehend sofort** als Info („5 Updates, davon 2 Sicherheitsupdates“, „Neustart erforderlich“),
  Warnung wie bisher nach 14 bzw. 7 Tagen; Update-Prüfung fehlgeschlagen.
- **Alle Autostart-Dienste**, die nicht laufen (Windows) bzw. fehlgeschlagene systemd-Units (Linux) – ohne Vorauswahl,
  ohne Dienste mit Auslöser-Start, mit Standard-Ausnahmeliste (z. B. `edgeupdate`, `sppsvc`) und eigenen Ausnahmen.
- **Neustarts:** unerwartet (ohne Abmeldung; Windows prüft Ereignis 41/6008) als Warnung, geplant als Info.
- **Systemzeit weicht ab** (Standard ± 60 s), **Agent liefert keine Messwerte**.
- **Windows-Sicherheit:** kein aktiver Virenschutz/Echtzeitschutz aus (kritisch), veraltete Virensignaturen,
  ausgeschaltetes Firewall-Profil (berücksichtigt Virenschutz/Firewall anderer Hersteller).
- **Auslagerung/Swap** und **Systemlast je CPU-Kern** (Linux) als neue Messwerte mit Standard-Schwellwerten.
- Einstellungen je Organisation unter *Schwellwerte → Problemerkennung* (jede Prüfung abschaltbar, Ausnahmeliste,
  erlaubte Uhrzeitabweichung).

**Neu: Stufe „Info“**
- Info-Probleme stehen in der Liste, melden sich aber nur bei Kanälen mit Häkchen **Info** bzw. E-Mail-Option
  **Auch Info-Meldungen** (Standard aus) – keine Mailflut. Info eskaliert nie und erzeugt kein automatisches Ticket.
- Neacon Desktop (verbunden) zeigt Warnungen/kritische Probleme der Problemerkennung in der Server-Übersicht.

**Behoben**
- Reihenfolge in der Alarmliste: kritische Alarme stehen jetzt vor Warnungen (vorher alphabetisch sortiert).

**Neacon Agent 0.9.7** (Selbstaktualisierung, gestaffelt)
- Gesundheitsbericht alle 5 Minuten (Autostart-Dienste, Virenschutz/Firewall alle 30 Minuten, Startzeit), Messwerte mit
  Swap, Last und Uhrzeit. Liest nur, ändert nichts.

**Technik**
- Migration `0017` (Stufe info, `on_info`, `notify_info`, `health_settings`, Agent-Gesundheit, Startzeit, Uhrzeitabweichung,
  neue Standard-Schwellwerte), Modul `health.py`, `web/health_views.py`, Agent `health.py`, Endpunkt `POST /agent/v1/health`,
  `GET /o/<id>/api/problems`
- 269 automatisierte Tests (vorher 252)

## 0.9.6 – Bildschirm über RDP für Linux mit Wayland (13.10.2026)

**Neu: Bildschirm (RDP)** für Linux-Geräte mit GNOME unter Wayland (z. B. Fedora 44 Workstation), wo die normale
Fernwartung nur Terminal und Dateien kann („KVM Child process has unexpectedly exited“).
- Knopf **Bildschirm (RDP)** neben *Fernwartung* – auf der Agentenseite, im Ticket und in der Geräteliste (nur Linux).
- Neacon schaltet über den Fernwartungs-Agenten die **GNOME-Bildschirmfreigabe nur für diese Sitzung** ein (Einmal-Passwort,
  eigenes Zertifikat, RDP-Port per firewalld nach außen gesperrt); ohne angemeldeten Benutzer die **GNOME-Remote-Anmeldung**.
  *Beenden* bzw. Ablauf nach 60 Minuten schaltet alles wieder ab.
- Das Bild läuft im Browser über **Apache Guacamole (guacd)**, getunnelt durch MeshCentral – am Gerät wird **kein Port
  geöffnet**. Maus, Tastatur (deutsches Layout), Vollbild, Zwischenablage, Auflösung passt sich dem Fenster an.
- Der Benutzer sieht das GNOME-Symbol „Bildschirm wird geteilt“. Eine vom Benutzer selbst eingerichtete Freigabe wird
  nicht angetastet. Sitzungsprotokoll mit Kennzeichen „RDP“, Audit-Log, Ticketvermerk.
- Zugriff auf den Bild-Tunnel nur für den Techniker, der die Sitzung gestartet hat: Anmeldung mit 2FA, Recht
  „Fernwartung“, Herkunftsprüfung und ein Sitzungsschlüssel, der nur im Browserfenster liegt.
- Selbstüberwachung prüft, ob guacd erreichbar ist.

**Neacon Server**
- Neuer Container **guacd** (`guacamole/guacd:1.6.0`, nur im internen Netz). `neacon update` holt ihn automatisch.
- Für den Neacon Agent ändert sich nichts – die Funktion nutzt den vorhandenen Fernwartungs-Agenten.

**Technik**
- Migration `0016`, Modul `rdp.py` (Gerätescript, Guacamole-Protokoll, Brücke zum MeshCentral-Relay), `static/rdp.js`,
  guacamole-common-js 1.5.0 (Apache 2.0) unter `static/vendor/`
- Ende-zu-Ende getestet: Browser → Neacon → guacd → Brücke → MeshCentral-Relay → Agent → Bildschirmdienst; das
  Gerätescript gegen nachgebaute GNOME-/systemd-Werkzeuge. 252 automatisierte Tests (vorher 243)

## 0.9.5 – Release-Kandidat: Dienste ohne Fehlalarm, Skriptkatalog, Selbstüberwachung, Sicherungstest (13.10.2026)

**Behoben: Dienst-Meldung beim Herunterfahren** („Dienst Netman läuft nicht seit 2 min“)
- Der Agent meldet den **Starttyp** jedes überwachten Dienstes. Dienste mit Start „Manuell/Bei Bedarf“ oder
  „Deaktiviert“ gelten gestoppt als „bei Bedarf, gerade nicht aktiv“ und lösen keine Meldung aus; offene Meldungen
  solcher Dienste werden aufgehoben. Die Dienst-Auswahl zeigt den Starttyp an.
- **5 Minuten Schonfrist** nach dem Hochfahren bzw. Wiederverbinden des Agenten – auch bei Windows-Schnellstart,
  bei dem die Betriebszeit weiterläuft. Während der Agent als heruntergefahren gemeldet ist, entstehen keine neuen
  Dienst-Meldungen.

**Neu: Skriptkatalog** – 46 geprüfte Skripte für Windows und Linux (Sicherheit, Updates, Diagnose, Hardware,
Netzwerk, Wartung, Docker, Neustart), per Klick in die eigene Bibliothek. Prüf-Skripte melden Auffälligkeiten mit
Rückgabewert 1 (rot im Protokoll), verändernde Skripte sind markiert. Neuere Katalogfassungen lassen sich übernehmen.
Alle Skripte sind syntaxgeprüft (PowerShell-Parser, bash -n, ShellCheck), die Linux-Skripte zusätzlich ausgeführt.

**Neu: Selbstüberwachung des Servers** – Worker, Speicherplatz, Alter der Sicherung, Sicherungstest, Fernwartung,
Support-Postfach und Zustellung der Benachrichtigungen; alle 5 Minuten, sichtbar unter *Plattform → Verwaltung* und mit
`neacon selfcheck`. Bei Verschlechterung oder Erholung E-Mail an alle Plattform-Admins.

**Neu: Sicherungstest** – `neacon backup-test` spielt die letzte Sicherung in eine Wegwerf-Datenbank ein und vergleicht
sie mit dem Betrieb; mit `neacon backup-cron` wöchentlich automatisch (bestehende Zeitpläne ergänzt das Update).

**Sicherheit & Qualität (Release-Kandidat)**
- Sicherheitsprüfung: alle Endpunkte ohne Anmeldung geprüft (nur Login, Gesundheitsprüfung, Agent-API mit eigenem
  Schlüssel), CSRF, Sicherheits-Header, SQL-Zusammensetzung, Geheimnisse. Abhängigkeiten: Windows-Agent auf
  cryptography 50.0.2 (drei Sicherheitsmeldungen in 48.0.1 behoben), MeshCentral-Container mit korrigiertem `qs`.
- Migrationspfad 0.8.2 → 0.9.5 und 0.9.4 → 0.9.5 mit Testdaten geprüft (keine Datenverluste, alle Seiten laden).
- Vollständiger Wiederherstellungstest (Sicherung → Schaden → Wiederherstellung → Vergleich).
- Lasttest: 200 simulierte Agenten bei dreifacher Meldefrequenz – keine Fehler, Antwortzeit p95 unter 25 ms.
- Handbücher für Administratoren, Techniker und Kunden (`docs/HANDBUCH-*.md`).

## 0.9.4 – Skripte, Software, Updates, Agent-Selbstaktualisierung, SNMP-Bandbreite & Traps (11.10.2026)

**Neu: Skriptbibliothek** (Menüpunkt *Skripte*)
- PowerShell-, cmd- und Bash-Skripte zentral ablegen und auf einem oder vielen Geräten ausführen – unter Windows als
  SYSTEM, unter Linux als root. Ausgabe, Rückgabewert und Prüfsumme jedes Laufs im Protokoll, alles im Audit-Log.
- **Aus, bis ein Org-Admin es einschaltet.** Ausführen und Bearbeiten nur Techniker/Org-Admins.
- Jeder Auftrag ist vom Server **einzeln signiert**, gilt nur für das eine Gerät und läuft ab. Der Agent merkt sich den
  Schlüssel des Servers beim ersten Kontakt; unter Linux prüft ein eigener Root-Dienst die Signatur ein zweites Mal.
- Auf einem Gerät lokal sperrbar: Setup `/NOSCRIPTS=1` bzw. `install.sh --no-scripts`.
- Beispielskripte per Klick (Systeminfo, Druckerwarteschlange, DNS/Netzwerk, Speicherplatz, Updates einspielen).


**Neu: Software-Inventar**
- Agenten melden installierte Programme (Windows-Registry, Linux dpkg/rpm) – auf der Agentenseite mit Filter, dazu
  **Suche über alle Geräte** („Wo ist noch Java 8 installiert?“) unter *Agenten → Software & Updates*.

**Neu: Update-Status**
- Ausstehende Updates (Windows Update bzw. apt/dnf), davon Sicherheitsupdates, „Neustart nötig“ und letzte Installation –
  pro Gerät und als Übersicht. **Warnung**, wenn Sicherheitsupdates länger als 14 Tage oder ein Neustart länger als
  7 Tage ausstehen. Neacon installiert dabei nichts.

**Neu: Agenten aktualisieren sich selbst – nur signiert**
- Der Server bringt die Agent-Pakete mit; ein Agent installiert nur, was mit dem Release-Schlüssel von Nolden.Tech
  signiert, neuer und unverändert ist.
- **Gestaffelt:** zuerst ein Testgerät pro Organisation und System (wählbar, sonst das am längsten registrierte), die
  übrigen Geräte 24 Stunden nachdem das Testgerät die neue Version meldet. Pro Organisation abschaltbar, „Jetzt
  aktualisieren“ geht immer.
- Linux: eigener Root-Dienst prüft Signatur und Prüfsumme ein zweites Mal, bevor er installiert.
- Agenten bis 0.9.3 einmalig von Hand aktualisieren (Setup bzw. `install.sh --upgrade`).

**Neu: SNMP-Bandbreite und -Traps**
- Switches: Empfangen/Gesendet pro Port (64-Bit-Zähler, Überlauf und Geräteneustart werden erkannt), Graph gesamt
  oder pro Port.
- **SNMP-Traps über den Agenten vor Ort:** Jeder Agent mit Standort-Probe empfängt auf UDP 162 (v1, v2c, Inform) und
  leitet an den Server weiter – am Server muss kein Port geöffnet werden. Angenommen werden nur Traps von eingerichteten
  SNMP-Geräten seiner Organisation mit passender Community; Trap-Protokoll, Benachrichtigung und sofortige Neuprüfung
  (z. B. Port getrennt, USV auf Batterie).

**Verbessert**
- Fernwartung: Eine neue Sitzung beendet die eigene, noch offene Sitzung auf demselben Gerät.
- Fernwartung: Linux-Hinweis „Ohne Neacon Agent“ korrigiert (`-fullinstall --copy-msh=1`).
- Fernwartung unter Linux mit **Wayland** geprüft: Bildschirm über MeshCentral-Freigabelinks nicht möglich (RDP-Weg
  braucht eigene MeshCentral-Konten) – bleibt für später vorgemerkt, Terminal und Dateien funktionieren.

**Technik**
- Migrationen `0013`/`0014`, Module `software.py`, `agent_updates.py`, `traps.py`, `scripts.py`, `snmp_trap.py`,
  `web/inventory_views.py`, `web/scripts_views.py`, Agent `software.py`, `selfupdate.py`, `scripts.py`; Agent-Endpunkte
  `/agent/v1/software|updates|self-update…|traps|script-key`; Release-Werkzeug `sign-agent`
- Linux-Agent: Dienste `neacon-agent-update` und `neacon-agent-runner` (root, path-gesteuert), `CAP_NET_BIND_SERVICE`
  für Port 162; Windows: Firewall-Regel „Neacon Agent SNMP-Traps“ (nur Domäne/Privat)
- Server-Empfang von Traps optional (`NEACON_TRAP_PORT`, Standard aus); APC-Traps „auf Batterie“/„Strom wieder da“ richtig zugeordnet
- 225 automatisierte Tests (vorher 201), Traps gegen net-snmp (`snmptrap`, `snmpinform`), Skripte echt als root

## 0.9.3 – Fernwartung mit MeshCentral (10.10.2026)

Vierter Schritt Richtung 1.0: Vom Alarm oder Ticket direkt auf das Gerät.

**Neu: Fernwartung** (Menüpunkt *Fernwartung*, Techniker und Org-Admins)
- **Bildschirm, Terminal und Dateien** auf Windows- und Linux-Geräten – mit Administrator- bzw. root-Rechten.
- Start per Knopf auf der **Agentenseite**, im **Ticket** (betroffenes Gerät oder Auswahl) oder in der Geräteliste;
  die Sitzung öffnet sich in einem neuen Tab.
- Der Benutzer am Gerät **sieht einen Hinweis mit Symbolleiste**, solange jemand verbunden ist (keine Zustimmung nötig).
- **Sitzungen sind zeitlich begrenzt** (60 Minuten) und jederzeit beendbar; Techniker brauchen kein eigenes
  MeshCentral-Konto. Jede Sitzung steht im **Sitzungsprotokoll**, im **Audit-Log** und als **Vermerk im Ticket**.
- **Pro Organisation abschaltbar** (Org-Admin); jede Organisation hat eine eigene Gerätegruppe.
- Geräte werden über den Hostnamen **automatisch dem Neacon-Agent zugeordnet**; Online-Status im Minutentakt.

**Neu: Mitinstallieren**
- Windows: Neacon-Agent-Setup mit Häkchen **„Fernwartung mitinstallieren“** bzw. `/MESH=1` (auch nachträglich).
- Linux: `install.sh … --remote` bzw. `install.sh --remote`.
- Für Rechner ohne Neacon Agent: Download direkt aus Neacon, fest an die Organisation gebunden.

**Neacon Server**
- Neuer Container **meshcentral** (MeshCentral 1.2.5), erreichbar unter `/mesh/`; MeshCentral-Anmeldeseite gesperrt
  (Login-Schlüssel), Hinweis bei jeder Sitzung serverseitig erzwungen.
- `neacon update` erzeugt die Zugangsdaten automatisch; `neacon backup`/`restore` sichern MeshCentral mit.
- Status unter *Plattform → Einstellungen* und in `neacon status`.

**Technik**
- Migration `0012` (Gerätegruppen, Fernwartungsgeräte, Sitzungen), Module `mesh.py`, `web/remote_views.py`,
  Agent-Endpunkte `GET /agent/v1/remote/agent|settings`, Agent-Befehl `remote-install`, neue Berechtigung „Fernwartung“
- Ende-zu-Ende gegen echtes MeshCentral 1.2.5 mit Linux-Agent getestet (Terminal als root, Dateien, Beenden sperrt den
  Link); 200 automatisierte Tests (vorher 192)

## 0.9.2 Fix 1 – Support-Postfach (10.10.2026, nur Server)

- **Startpunkt ist jetzt das Aktivieren**, nicht der erste Abruf: Eine Testmail direkt nach dem Speichern wird
  zuverlässig ein Ticket (vorher konnte sie bis zu eine Minute lang als „alt“ übersprungen werden).
- Neue Knöpfe unter *Support-Postfach*: **Jetzt abrufen** und **Letzte 24 h nachholen** (schon verarbeitete Mails
  werden an der Message-ID erkannt und nicht doppelt angelegt).
- Klare Statusmeldung, wenn eine Mail auf einen fehlenden Ticket-Eingang wartet oder der Abruf unerwartet scheitert.

## 0.9.2 – Tickets & Support-Postfach (10.10.2026)

Dritter Schritt Richtung 1.0: Aus Monitoring wird Support – Störungen kommen per Portal oder Mail rein und werden
nachvollziehbar bearbeitet.

**Neu: Tickets** (Menüpunkt *Tickets*)
- Ticketnummern **NT-2026-00042**, Status *Neu → Offen → In Bearbeitung → Wartet auf Kunde → Gelöst → Geschlossen*,
  Priorität *niedrig/normal/hoch/kritisch*, Zuständiger Techniker, betroffenes Gerät, Anhänge (Bilder, Logs).
- **Gespräch** mit *Antwort an Kunde* und *Interner Notiz* (nur Techniker), Systemeinträge für jede Änderung.
- Ansichten *Offen*, *Mir zugewiesen*, *Eingang*, *Gelöst & geschlossen*, Suche; **Alle Tickets** über alle betreuten
  Organisationen; Zähler im Menü.
- **Reaktions- und Lösungszeiten (SLA)** je Organisation und Priorität mit Anzeige „Reaktion in 2 h / überfällig“ und
  einmaliger Meldung bei Überschreitung. Gelöste Tickets schließen sich nach 7 Tagen.

**Neu: Anwenderportal**
- Anwender sehen nur **ihre eigenen** Tickets, melden Störungen mit Beschreibung, Gerät, Dringlichkeit und
  Bildschirmfotos, antworten, markieren „Problem ist gelöst“ oder öffnen wieder. Auch am Handy bedienbar.

**Neu: Tickets per E-Mail** (*Plattform → Support-Postfach*)
- Neacon ruft das Support-Postfach (IMAP) jede Minute ab und verschickt über SMTP – Antworten der Techniker gehen
  per Mail an den Kunden, Kundenantworten landen automatisch im richtigen Ticket (Ticketnummer oder Antwort-Bezug).
- **Zuordnung:** bekannter Absender → Domain der Organisation → Benutzerkonto; unbekannte und **private Adressen**
  landen im **Ticket-Eingang** und lassen sich mit einem Klick einem Kunden zuordnen – auf Wunsch dauerhaft gemerkt.
- Eingangsbestätigung mit Ticketnummer; Abwesenheitsnotizen, Unzustellbar-Meldungen, Newsletter und Spam werden
  ignoriert; Limits pro Absender verhindern Mail-Schleifen. Neacon verändert im Postfach nichts.
- Techniker können auch direkt per Mail antworten.

**Neu: Ticket aus Alarm**
- Knopf *Ticket* auf der Seite *Alarme*; optional pro Organisation **automatisch bei kritischen Alarmen**. Wird der
  Alarm behoben, vermerkt Neacon das im Ticket – das Ticket bleibt offen, bis es bearbeitet ist.

**Geändert**
- Benachrichtigungskanäle: neues Häkchen *Tickets* (neu, Kundenantwort, überfällig), mit Link direkt aufs Ticket.
- Audit-Log: Tickets angelegt/geändert/zugeordnet, Ticket-Einstellungen, Postfach-Test.

**Technik**
- Migration `0011` (Tickets, Kommentare, Anhänge, bekannte Absender, Mail-Protokoll und -Ausgang, SLA je Organisation)
- Neue Module `tickets.py`, `mailbox.py`, `web/tickets_views.py`; IMAP/SMTP nur mit Standardbibliothek und
  Zertifikatsprüfung; Worker: Ausgang alle 10 s, Abruf jede Minute, SLA/Auto-Schließen alle 5 min
- Ende-zu-Ende gegen echten IMAP-Server (Dovecot) und SMTP mit STARTTLS getestet; 189 automatisierte Tests (vorher 169)
- Windows-App und Agent: nur Versionsnummer, keine funktionalen Änderungen

## 0.9.1 – SNMP, Abhängigkeiten, Alarme, Vorlagen & Scan über den Agenten (10.10.2026)

Zweiter Schritt Richtung Zabbix-Tiefe: Netzwerkgeräte ohne Agent, weniger Alarmflut, klare Zuständigkeit.

**Neu: SNMP-Prüfungen (Switch, Router, Drucker, USV)**
- Neue Prüfart **SNMP** mit **v2c** und **v3** (SHA-1/SHA-256/MD5, Verschlüsselung AES-128) – nur lesend, Neacon ändert
  nichts am Gerät. Eigener, schlanker SNMP-Client, gegen net-snmp getestet.
- **Geräteprofile:** *Allgemein* (Name, Standort, Laufzeit), *Switch/Router* (Ports mit Status und Geschwindigkeit,
  Port-Übersicht wie die Gerätefront, Warnung wenn ein überwachter Port nicht verbunden ist), *Drucker* (Status,
  Füllstände je Toner/Verbrauchsmaterial, Papierstau, Klappe offen …), *USV* (Netz-/Batteriebetrieb, Akku %,
  Restlaufzeit, Last, Eingangsspannung – UPS-MIB und APC).
- **USV auf Batterie oder Akku schwach = Störung**, Toner/Last/Port = Warnung. Verlaufsgraphen der Werte.
- Prüfung zentral vom Server **oder über einen Agenten vor Ort** (Standort-Probe). Community und v3-Passwörter werden
  **verschlüsselt** gespeichert und nie angezeigt.

**Neu: Abhängigkeiten**
- Bei jedem Host „**Hängt ab von**“ (z. B. Router, Switch, Hypervisor). Fällt der übergeordnete Host aus, werden
  Ausfälle dahinter **nicht einzeln gemeldet**, sondern als „nicht erreichbar · Router“ angezeigt. Dienste eines Hosts
  hängen automatisch vom Host ab.
- Fängt ein abhängiger Host an zu fehlen, prüft Neacon den übergeordneten sofort mit. Kreise werden verhindert.

**Neu: Alarme – bestätigen und eskalieren** (Menüpunkt *Alarme*)
- Jedes Problem (Ausfall, Warnung, Schwellwert, Agent offline) wird ein **Alarm**, der sich bei Behebung selbst schließt.
- **Bestätigen mit Kommentar** (Techniker/Org-Admin, auch per API und in Neacon Desktop): zeigt allen „jemand kümmert sich“.
- **Eskalation pro Kanal:** z. B. Push an die Bereitschaft erst, wenn ein Alarm 15 Minuten unbestätigt offen ist –
  mit Entwarnung, sobald er behoben ist. Still gestellte Alarme (Wartung, Abhängigkeit, heruntergefahren) eskalieren nie.

**Neu: Vorlagen für Gerätetypen** (Menüpunkt *Vorlagen*)
- Dienste und Schwellwerte für einen Gerätetyp bündeln (z. B. „Windows-Server“), **automatisch für alle Windows- bzw.
  Linux-Agenten** oder gezielt zuweisen. Reihenfolge: Agent → Vorlage → Organisation.
- Beispielvorlagen per Klick: Windows-Server, Linux-Server, Arbeitsplatz.

**Neu: Netzwerkscan über den Agenten**
- Auf der Agentenseite ein Netz vor Ort scannen (Ping + Ports, höchstens 256 Adressen) und Treffer direkt als Hosts
  übernehmen, die dann von diesem Agenten geprüft werden. Erster Auftragstyp an Agenten – streng begrenzt: nur in den
  freigegebenen Netzen (serverseitig und im Agenten geprüft), ein Auftrag gleichzeitig, Ablauf nach 30 Minuten, Audit-Log.

**Neu: Herunterfahren ohne Fehlalarm**
- Fährt ein Gerät mit Agent herunter, startet neu, geht in den Ruhezustand (auch Windows-Schnellstart) oder wird der
  Dienst beendet, meldet sich der Agent vorher ab: Status „Heruntergefahren“, **keine Benachrichtigung** – auch nicht
  für den Host desselben Geräts (automatisch über die IP verknüpft). Unangekündigte Ausfälle melden weiterhin.

**Verbessert**
- „Wiederhergestellt“ wird nicht gemeldet, wenn der Ausfall davor still war (Wartung, Abhängigkeit, heruntergefahren)
- Ein Problem bei der Erstprüfung (z. B. Host schon beim Anlegen offline) erzeugt einen offenen Alarm
- Graphen zeigen bei wenigen Messwerten Punkte statt kaum sichtbarer Linien
- Neacon Desktop (verbunden): „nicht erreichbar“, „heruntergefahren“ und „bestätigt“ in der Server-Übersicht, Alarme
  direkt bestätigen; diese Zustände lösen keine Windows-Benachrichtigung aus

**Technik**
- Migrationen `0006`–`0010` (Herunterfahren, SNMP/Abhängigkeiten, Alarme, Vorlagen, Agent-Aufträge)
- Neue Module `snmp.py`, `snmp_check.py`, `alerts.py`, `device_templates.py`, `agent_jobs.py`, `monitor_config.py`;
  Endpunkte `POST /agent/v1/shutdown`, `POST /agent/v1/jobs/{id}`, `GET/POST /api/v1/organizations/{id}/alerts…`
- Agent bringt unter Windows `cryptography` mit (SNMPv3-AES), Linux: `python3-cryptography`
- 169 automatisierte Tests (vorher 137)

## 0.9.0 – Metriken, Graphen & Schwellwerte (10.10.2026)

Erster Schritt Richtung Zabbix-Tiefe: Neacon misst jetzt, *wie* es Geräten geht – nicht nur, *ob* sie erreichbar sind.

**Neu: Leistungsdaten der Agenten**
- Der Agent sendet jede Minute **CPU**, **Arbeitsspeicher**, **Belegung jedes Laufwerks**, **Netzwerkdurchsatz**
  (empfangen/gesendet) und die **Laufzeit seit dem Start**. Zeitstempel setzt der Server – keine Uhrabweichung.
- **Graphen** auf der Agentenseite für 24 Stunden, 7 Tage, 30 Tage und 1 Jahr, mit Fadenkreuz und Wertanzeige
  (Mittel, Minimum, Maximum) sowie eingezeichneten Schwellwerten
- **Datenhaltung wie bei Zabbix:** Rohwerte 7 Tage, Stundenwerte (Mittel/Min/Max) 90 Tage, Tageswerte 2 Jahre –
  die Verdichtung erledigt der Worker automatisch

**Neu: Überwachte Dienste**
- Windows-Dienste bzw. systemd-Units pro Agent auswählen (durchsuchbare Liste der Dienste des Geräts oder Name eintragen)
- Läuft ein ausgewählter Dienst nicht, kommt eine Meldung. Der Agent fragt den Zustand **nur ab** – er startet oder
  stoppt nichts.

**Neu: Schwellwerte (Menüpunkt *Schwellwerte*, Techniker + Org-Admin)**
- Warnung und Kritisch getrennt, mit **Dauer**: Ein Zustand zählt erst, wenn *alle* Messwerte über die ganze Dauer die
  Schwelle reißen (wie `min(…,10m) > 90`). Zurück auf „normal“ erst 3 Prozentpunkte unter der Schwelle (Hysterese).
- **Standard für jede Organisation:** CPU 90/98 % für 10 min, Arbeitsspeicher 90/97 % für 10 min,
  Laufwerke 85/95 % für 5 min, Dienst läuft nicht für 2 min
- **Ausnahmen:** pro Agent und/oder pro Laufwerk/Dienst – der genaueste Schwellwert gilt (z. B. Datengrab `D:` erst ab 97 %)
- Genau **ein Ereignis pro Zustandswechsel** über alle Kanäle (E-Mail, ntfy, Teams, Webhook); fehlende Messwerte
  lösen nichts aus
- Übersicht **offene Meldungen** mit Stufe, Wert und Dauer

**Verbessert**
- **Wartungsfenster** können jetzt auch einen einzelnen **Agenten** betreffen („Wartung 1 h“ auch auf der Agentenseite)
- Ereignisse-Seite zeigt Agenten-Ereignisse (Schwellwerte, offline/online) mit Filter
- Neacon Desktop (verbunden): Schwellwert-Meldungen erscheinen in der Server-Übersicht und als Windows-Benachrichtigung
- Webhook-JSON: `target.type` ist bei Agenten-Ereignissen `agent`

**Technik**
- Migration `0005` (`metric_samples`, `metric_rollups`, `metric_triggers`, `trigger_states`, Agent-Wartungsfenster),
  neue Module `metrics.py`, `web/metrics_views.py`, Agent `app/agent/metrics.py`, Endpunkt `POST /agent/v1/metrics`
- Ältere Agenten (0.8.2) laufen weiter, liefern aber keine Messwerte – bitte aktualisieren
- 137 automatisierte Tests (vorher 119)

## 0.8.2 – Neacon Agent: Fundament für Geräte & Standorte (09.10.2026)

**Neu: Neacon Agent (Windows-Dienst und Linux/systemd)**
- **Registrierung** mit einmaligem, 24 h gültigem Code (`NEAC-XXXX-XXXX-XXXX`), an eine Organisation gebunden
- **Eigene Geräteidentität** mit widerrufbaren Zugangsdaten (Server speichert nur den Hash; Windows: DPAPI + gesperrter
  Ordner, Linux: Rechte 600); Erneuerung der Zugangsdaten möglich
- **Heartbeat** alle 30 s, nur ausgehend per HTTPS – kein offener Port beim Kunden
- **Inventar:** Betriebssystem, CPU, RAM, Laufwerke mit Belegung, Netzwerkadapter mit MAC/IP, Startzeit
- **Standort-Probe:** Hosts (Ping/Ports) und Dienste (HTTP, TLS, DNS) direkt im Netz vor Ort prüfen; Auswahl
  „Geprüft von“ bei jedem Host/Dienst; „Jetzt prüfen“ erreicht auch den Agenten
- **Sicherheit:** keine Fernbefehle, freigegebene Netze pro Agent (Standard: private Netze) – serverseitig *und* im
  Agenten geprüft, Ergebnisse nur für eigene Ziele, Begrenzung gegen Ergebnis-Flut, Audit-Log
- **Ausfall eines Agenten:** genau eine Meldung „Agent offline“ statt falscher Ausfälle; Ziele als „Probe offline“
  markiert; Meldung „Agent wieder verbunden“
- **Verwaltung** (neuer Menüpunkt *Agenten*, Techniker + Org-Admin): Code erzeugen mit fertigen Installationsbefehlen,
  Liste mit Online-Status, Detailseite mit Inventar und Prüfzielen, Name/Netze/Probe einstellen, deaktivieren, entfernen
- **Windows-Installer** `Neacon-Agent-Setup-<version>.exe` (interaktiv oder `/S /SERVER=… /CODE=…`, Update ohne neuen Code)
- **Linux-Paket** liefert der Server selbst (`/agent/download/neacon-agent-linux.tar.gz`) inkl. `install.sh` und gehärteter systemd-Unit

**Verbessert**
- Neacon Desktop (verbunden): ausgefallene Agenten erscheinen in der Server-Übersicht und als Windows-Benachrichtigung;
  „Prüfen“ funktioniert auch mit Tokens des Umfangs „Hosts anlegen“
- Benachrichtigungen (E-Mail, ntfy, Teams, Webhook) kennen „Agent offline“ / „Agent wieder verbunden“
- **Betrieb hinter Reverse-Proxy** (z. B. Nginx Proxy Manager): `neacon set-domain <adresse> proxy`; echte Client-IP über
  `NEACON_TRUSTED_PROXIES`. Eine bisher von Hand angepasste Caddyfile wird beim Update automatisch übernommen.

**Technik**
- Migration `0004` (Agenten, Registrierungen, Probe-Zuordnung), neue Module `agents.py`, `agent_api.py`, `web/agents_views.py`,
  Agent unter `app/agent/`, Windows-Dienst in C (`packaging/agent/windows/service.c`)
- 119 automatisierte Tests (vorher 108)

## 0.8.1 – Desktop als Server-Begleiter & Scan-Übernahme (09.10.2026)

**Neacon Desktop (verbunden mit Neacon Server)**
- Aufgeräumte Seitenleiste: nur noch **Server-Übersicht**, **Server-Oberfläche**, **Netzwerkscan** und **System & Info** –
  die lokalen Ansichten sind ausgeblendet, „Dashboard“ führt direkt zur Server-Übersicht
- **Server-Oberfläche im eigenen Programmfenster** (volle Bedienung wie im Browser, Anmeldung bleibt erhalten)
- **Stammzertifikat mit einem Klick in Windows eintragen** (Windows fragt einmal nach) – nötig für das Server-Fenster
- **Netzwerkscan → Server:** Treffer auswählen und mit einem Klick in eine Organisation übernehmen, z. B. nach einem Umzug;
  vorhandene IPs werden übersprungen, auf dem Server wird nichts überschrieben

**Neacon Server**
- Neuer Token-Umfang **„Lesen, prüfen + Hosts aus Netzwerkscans anlegen“** – darf neue Hosts anlegen, aber nie ändern oder löschen
- Neuer Endpunkt `POST /api/v1/organizations/{id}/assets/import` (bis 1024 Hosts, Audit-Eintrag „Hosts aus Netzwerkscan übernommen“)
- Übersicht (`/api/v1/overview`) meldet pro Organisation, ob übernommen werden darf

**Technik**
- Migration `0003` (Token-Umfang), 108 automatisierte Tests

## 0.8.0 – Benachrichtigungen, Wartung, Statusseite & Desktop-Verbindung (09.10.2026)

**Neacon Server**
- **Benachrichtigungskanäle pro Organisation**
  - **ntfy** – Push aufs Handy (ntfy.sh oder eigener Server, optional mit Token)
  - **Microsoft Teams** – Karte im Kanal über Teams-Workflows
  - **Webhooks** – Neacon-JSON mit **HMAC-SHA256-Signatur**, Slack- oder Discord-Format (z. B. Home Assistant)
  - pro Kanal wählbar: Ausfall, Warnung, wieder in Ordnung; „Test“-Knopf; gebündelt, bis zu 5 Wiederholungen
  - Protokoll „Letzte Zustellungen“ inkl. E-Mail
  - Schutz gegen Missbrauch (SSRF): interne Ziele nur nach Freigabe durch den Plattform-Admin, Loopback/Cloud-Metadaten
    immer gesperrt, keine Weiterleitungen, Verbindung nur zur geprüften IP; Adressen und Geheimnisse verschlüsselt
- **Wartungsfenster** – für die ganze Organisation, einen Host (inkl. Dienste) oder einen Dienst; einmalig oder
  wöchentlich (zeitumstellungsfest); Ausfälle werden erfasst, aber nicht gemeldet; Knopf „Wartung 1 h“ auf
  Host- und Dienstseiten; Kennzeichnung „Wartung“ in allen Listen
- **Öffentliche Statusseite** pro Organisation – ausgewählte Hosts/Dienste mit Zustand, 30-Tage-Verfügbarkeit,
  geplanten Wartungen und Ereignissen; ohne IP-Adressen oder Fehlertexte; nicht erratbarer, erneuerbarer Link; auch als JSON
- **Persönliche API-Tokens** (Konto → API-Tokens) – Umfang „lesen“ oder „lesen + prüfen“, optional auf eine
  Organisation beschränkt, Ablaufdatum, Widerruf; nur als Hash gespeichert, nur für `/api/v1`
- **API:** `GET /api/v1/overview` (Gesamtübersicht), „Jetzt prüfen“ per API, Wartungsfenster abrufen
- Menü neu: *Wartung*, *Benachrichtigungen*, *Statusseite*; E-Mail-Empfänger sind zu *Benachrichtigungen* umgezogen

**Neacon Desktop**
- **Betriebsart „Mit Neacon Server verbinden“** (Menü *Neacon Server*): Status aller Organisationen deines
  Servers im Programm, im Tray (roter Punkt bei Störung) und als Windows-Benachrichtigung; „Prüfen“ und
  „Im Browser öffnen“ direkt aus der App
  - nur HTTPS mit Zertifikatsprüfung – eigenes Stammzertifikat (interne CA) hinterlegbar, Token per DPAPI verschlüsselt
  - lokale Überwachung pausiert in dieser Betriebsart, lokale Daten bleiben erhalten; jederzeit zurückschaltbar

**Verbessert (aus der ersten Server-Installation)**
- `install.sh` erkennt eine vorhandene `.env` mit anderer Adresse und fragt nach
- neuer Befehl `neacon set-domain ADRESSE [intern|oeffentlich]`; `neacon update` aktualisiert auch den Befehl selbst
  und wartet auf den Start
- Ping im unprivilegierten LXC (0.7.0-Fix 1 ist enthalten)
- Mitgliederliste zeigt die E-Mail nicht doppelt, wenn kein Name hinterlegt ist
- Rollentabelle in der Anleitung korrigiert

**Technik**
- Migration `0002` (Kanäle, Wartungsfenster, API-Tokens, Statusseite) – Update von 0.7.0 ohne Datenverlust
- Neue Module `notifier.py`, `maintenance.py`, `tokens.py`, `statuspage.py`, `web/ops_views.py`, Desktop `remote.py`, `web_server.py`
- 103 automatisierte Tests (vorher 81)

## 0.7.0 – Neacon Server (09.10.2026)

Neacon gibt es jetzt zusätzlich als **zentralen Server** für mehrere Benutzer und Organisationen.
Die Windows-App bleibt eigenständig und wird weiter gepflegt.

**Neu: Neacon Server (Linux, Docker)**
- **Organisationen** mit strikter Mandantentrennung – Kunden, Standorte und das eigene Homelab sauber getrennt; gleiche private IPs in mehreren Organisationen möglich
- **Benutzer & Rollen:** Org-Admin, Techniker, Mitglied, Nur lesen; Plattform-Admins sehen Kundendaten erst nach protokolliertem Beitritt
- **Sichere Anmeldung:** Argon2id, Zwei-Faktor (TOTP) Pflicht für Admins und Techniker, 10 Wiederherstellungscodes, Sperre nach Fehlversuchen, Sitzungsübersicht „Andere abmelden“
- **Einladungen per Einrichtungslink** (72 h, einmalig) – per E-Mail oder zum Kopieren
- **Web-Oberfläche** im gewohnten Neacon-Design: Dashboard, Hosts, Dienste, Ereignisse pro Organisation, Organisationswechsel in der Seitenleiste
- **Verwaltung:** Organisationen, Benutzer, SMTP und Schwellen, Worker-Status, **Audit-Log**
- **Worker** prüft Hosts und Dienste (HTTP/TLS/DNS) parallel und skalierbar, E-Mail-Benachrichtigungen gebündelt pro Organisation
- **Import** von Neacon-Desktop-Sicherungen (Hosts und Dienste)
- **REST-API** `/api/v1` (Organisationen, Übersicht, Hosts, Dienste, Ereignisse)
- **Installation** auf Debian (z. B. Proxmox-VM) mit einem Skript: Docker Compose mit Caddy (HTTPS, Let's Encrypt oder interne CA), API, Worker, PostgreSQL 16
- Befehl `neacon` für Status, Logs, Admin-Aufgaben, Sicherung/Wiederherstellung (inkl. täglicher Sicherung) und Update
- Anleitung: `docs/SERVER.md`

**Desktop 0.7.0**
- Zustandslogik (Entprellung) als gemeinsames Modul für Desktop und Server
- Oberfläche vorbereitet für beide Betriebsarten; keine funktionalen Änderungen für bestehende Installationen

**Technik**
- Neue Server-Module unter `app/server/`, Migrationen in SQL, 81 automatisierte Tests (Desktop 64, Server 17 inkl. Mandantentrennung, Rechte, Worker-Leases, Import)
- Server-Code ist nicht Teil des Windows-Installers

## 0.6.0 – Sicherung & signierte Updates (08.10.2026)

**Neu**
- **Sicherung & Wiederherstellung** unter *System & Info*
  - „Jetzt sichern“, Liste aller Sicherungen mit Download und Wiederherstellen
  - **täglich automatische Sicherung** (Standard: an, 7 Stück werden aufbewahrt)
  - Wiederherstellen auch per Upload (z. B. Umzug auf einen anderen Rechner)
  - Sicherheit: vor jeder Wiederherstellung automatische Sicherheitskopie; Prüfung von Aufbau, SHA-256 und Datenbank-Integrität, bevor etwas überschrieben wird; Schutz vor manipulierten oder übergroßen Dateien; ältere Sicherungen werden beim Einspielen automatisch migriert
- **Signaturgeprüfte Updates**
  - „Nach Updates suchen“ und optional tägliche automatische Prüfung (Standard: aus)
  - Feed mit **Ed25519-Signatur** von Nolden.Tech, nur HTTPS, kein Downgrade
  - Download wird auf Größe, **SHA-256** und Dateityp geprüft; vorher automatische Sicherung „vor-update“
  - „Herunterladen & installieren“ startet das geprüfte Setup, Neacon startet danach neu
  - Tray-Benachrichtigung, wenn ein Update gefunden wurde
- Release-Werkzeug `packaging/release/neacon_release.py` (Schlüssel erzeugen, Feed signieren/prüfen) und Anleitung `docs/RELEASE.md`

**Verbessert**
- Dienste-Tabelle kompakter: Ergebnis höchstens zwei Zeilen (vollständig per Tooltip und auf der Detailseite), schmalere Verlaufsleiste
- Build: neuere offizielle Python-Embeddable-Distribution per `PYEMBED_ZIP` einsetzbar (Signaturprüfung bleibt aktiv)
- Installer ~2 MB kleiner (ungenutzte Bild-Codecs entfernt)

**Hinweis Laufzeit**
- Die eingebettete Python-Laufzeit bleibt bei 3.13.2, weil in der Build-Umgebung keine neuere offizielle Windows-Distribution erreichbar war. Aktualisierung über `PYEMBED_ZIP` (siehe `docs/RELEASE.md`).

**Technik**
- Neue Module `backup.py`, `updater.py`, `web_system.py`; neue Abhängigkeit `cryptography`
- 64 automatisierte Tests (vorher 54)

## 0.5.0 – Dienstprüfungen & E-Mail (08.10.2026)

**Neu**
- **Dienste** (neuer Menüpunkt): gezielte Prüfungen zusätzlich zur Host-Erreichbarkeit
  - **HTTP(S):** erwartete Statuscodes (z. B. `200-399`), optionaler Suchtext im Inhalt, Antwortzeit; Zertifikatsprüfung abschaltbar für selbst signierte Homelab-Zertifikate
  - **TLS-Zertifikat:** Ablaufdatum mit Vorwarnung (Standard 21 Tage), auch für selbst signierte Zertifikate; optional „vertrauenswürdige Kette verlangen“
  - **DNS:** A, AAAA, CNAME, MX, TXT, NS, PTR – wahlweise über einen bestimmten DNS-Server (z. B. Pi-hole) mit erwarteter Antwort
- Neuer Zustand **„Warnung“** (z. B. Zertifikat läuft bald ab) – zählt als erreichbar, wird aber gemeldet
- Dienste können einem Host zugeordnet werden und erscheinen dann auf dessen Detailseite; Dienste ohne Host (z. B. externe Webseiten) sind möglich
- Dienst-Detailseite mit Antwortzeit-Verlauf, Ergebnisliste und Ereignissen; bearbeiten, pausieren, löschen, „Jetzt prüfen“
- Dashboard: Kachel „Dienste OK“ und Dienste-Übersicht; Zähler in der Navigation
- **E-Mail-Benachrichtigungen (SMTP)** bei bestätigtem Ausfall, Warnung und Wiederherstellung
  - STARTTLS, SSL/TLS oder unverschlüsselt (nur LAN), optional mit Anmeldung
  - Passwort unter Windows mit DPAPI verschlüsselt (an das Benutzerkonto gebunden), nie im Klartext
  - zuverlässiger Versand über eine Outbox: mehrere Ereignisse werden gebündelt, bei Fehlern bis zu 5 Wiederholungen (1 min → 1 h)
  - „Test-Mail senden“ und Versandstatus auf der Systemseite
- Tray und Windows-Benachrichtigungen berücksichtigen jetzt auch Dienste und Warnungen

**Behoben (0.4.1)**
- Ein zweiter Start holt das Fenster jetzt zuverlässig nach vorn (über das Fenster-Handle statt über den Titel, der dem Seitentitel folgt).

**Technik**
- Neue Module `checks.py`, `services.py`, `web_services.py`, `notify.py`
- Datenbank-Migration: Tabellen `monitors`, `monitor_results`, `outbox`; Ereignisse unterstützen Dienste (`monitor_id`)
- Scheduler prüft Hosts und Dienste gemeinsam – weiterhin höchstens 2 Prüfungen gleichzeitig
- Neue Abhängigkeit: dnspython
- 54 automatisierte Tests (vorher 40)

## 0.4.0 – Hintergrundbetrieb & Entprellung (08.10.2026)

**Neu**
- **Tray-Symbol / Hintergrundbetrieb:** Fenster schließen beendet Neacon nicht mehr – das Monitoring läuft im Infobereich weiter. Tray-Menü: „Neacon öffnen“ (auch Doppelklick), aktueller Status, „Neacon beenden“. Roter Punkt am Symbol, sobald ein Host bestätigt offline ist.
- **Windows-Benachrichtigungen** bei bestätigtem Ausfall und bei Wiederherstellung (abschaltbar).
- **Entprellung:** Ein Host gilt erst nach *3* Fehlschlägen in Folge als offline und nach *2* Erfolgen wieder als online (einstellbar 1–10). Während der Bestätigung wird jede Minute nachgeprüft; Status „Instabil 1/3“ bzw. „Erholt 1/2“. Pro bestätigtem Wechsel genau ein Ereignis – kein Alarm-Flattern mehr.
- **Einstellungen** unter „System & Info“: Schwellwerte, Verhalten beim Schließen (Tray oder Beenden), Benachrichtigungen.
- **„Neacon beenden“** auch in der Oberfläche (System & Info).
- **Zweiter Start** holt das vorhandene Fenster nach vorn (auch aus dem Tray), statt eine Meldung zu zeigen.
- `Neacon.exe --quit` beendet eine laufende Instanz sauber; Installer und Deinstallation nutzen das automatisch.
- Autostart (`--minimized`) startet nur im Tray.

**Verbessert**
- Antwortzeiten unter einer Millisekunde werden als „< 1 ms“ angezeigt (Windows meldet „Zeit<1ms“).
- Technische Prüffehler („unbekannt“) verändern den bestätigten Zustand nicht mehr.
- Ereignistexte: „Ausfall bestätigt nach 3 fehlgeschlagenen Prüfungen“, „Wieder erreichbar nach 2 erfolgreichen Prüfungen“, „Erstprüfung: online“.
- Layout der Systemseite.

**Technik**
- Datenbank-Migration: `hosts.fail_streak`, `hosts.ok_streak`, `hosts.last_raw_status`, Tabelle `settings`. Bestehende Daten bleiben erhalten.
- Neue Module `app/tray.py`, `app/runtime.py`; Desktop-Starter mit `Shell`-Klasse (Fenster/Tray/Beenden).
- Neue Abhängigkeiten (Windows): pystray, Pillow, six.
- 40 automatisierte Tests (vorher 28).

## 0.3.1 (08.10.2026)
- Fix: „Side-by-Side-Konfiguration ungültig“ (fehlerhaftes Manifest). Manifest-Prüfung im Build.
- Auf Windows verifiziert.

## 0.3.0 (08.10.2026)
- Desktop-Programm mit Installer, neue Oberfläche im Nolden.Tech-Stil, Hosts bearbeiten/pausieren/löschen, Hintergrund-Scans, Ereignisprotokoll, Exporte, Sicherheitsfunktionen.
