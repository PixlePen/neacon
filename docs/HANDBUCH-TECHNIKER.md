# Neacon – Handbuch für Techniker

Für Techniker und Org-Admins, die Kunden und Geräte betreuen.

## 1. Der Arbeitstag in Neacon

1. **Dashboard → Aktuelle Probleme:** die Liste zeigt pro Zeile Gerät, was genau nicht stimmt und seit wann –
   Kritisch zuerst. Mit den Filtern oben nur Kritisch/Warnung/Info ansehen, Bestätigte ausblenden. Aus der Zeile heraus
   *Bestätigen*, *Ticket* anlegen oder die *Fernwartung* starten.
2. **Alarme:** offene Alarme *bestätigen* (mit kurzem Kommentar „schaue ich mir an“) – dann eskaliert nichts weiter.
   Aus einem Alarm wird mit *Ticket* ein Ticket.
3. **Tickets:** *Mir zugewiesen* und *Eingang* abarbeiten. *Antwort an Kunde* geht per Mail an den Melder,
   *Interne Notiz* sieht nur das Team.
4. **Agenten → Software & Updates:** Geräte mit ausstehenden Sicherheitsupdates oder Neustart.

## 2. Gerät anbinden (Neacon Agent)

1. *Agenten → Agent hinzufügen* → Registrierungscode erzeugen.
2. **Windows:** `Neacon-Agent-Setup-0.9.8.exe` ausführen, Server-Adresse und Code eintragen,
   „Fernwartung mitinstallieren“ anhaken.
   Unbeaufsichtigt: `Neacon-Agent-Setup-0.9.8.exe /S /SERVER=https://… /CODE=NEAC-… /MESH=1`
3. **Linux:** Paket von der Agentenseite laden und
   `sudo ./neacon-agent/install.sh --server https://… --code NEAC-… --remote`
4. Nach etwa einer Minute erscheint das Gerät unter *Agenten* (und unter *Fernwartung*).

Hinweis Windows 11: *Smart App Control* blockiert die Fernwartung – auf dem Gerät ausschalten, Setup erneut ausführen.

## 3. Was überwacht wird

- **Leistung:** CPU, Arbeitsspeicher, Laufwerke – Schwellwerte unter *Schwellwerte* (für alle, pro Vorlage oder pro Gerät).
- **Dienste:** auf der Agentenseite *Überwachte Dienste → Auswahl ändern*. Neben jedem Dienst steht der Starttyp.
  Dienste mit Start „bei Bedarf“ oder „deaktiviert“ melden gestoppt **keine** Störung (z. B. *Netman*), und in den
  ersten 5 Minuten nach dem Hochfahren wird nichts gemeldet. Wichtige Dienste (Spooler, Datenbank, Backup-Agent)
  stehen am besten in einer **Vorlage**, die automatisch für alle Windows- bzw. Linux-Geräte gilt.
- **Problemerkennung (ab 0.9.7):** ohne Einrichtung meldet Neacon zusätzlich jeden **Autostart-Dienst**, der nicht läuft
  (Linux: fehlgeschlagene systemd-Units), **ausstehende Updates und Neustarts** (sofort als Info), **unerwartete
  Neustarts**, eine **abweichende Systemzeit**, fehlende Messwerte und unter Windows **Virenschutz aus**, **veraltete
  Virensignaturen** und eine **ausgeschaltete Firewall**. Beendet sich ein Dienst planmäßig selbst, in der Problemliste
  *Ausnehmen* klicken – dann wird er in dieser Organisation nicht mehr geprüft. Auf der Agentenseite stehen alle Probleme
  des Geräts in der Karte *Probleme dieses Geräts*.
- **Hosts & Dienste ohne Agent:** Ping, Ports, HTTP(S), DNS, SNMP (Switches, Drucker, USV).
- **Herunterfahren** meldet der Agent selbst: Das Gerät ist dann „heruntergefahren“, nicht „gestört“.
- **Wartungsfenster** (*Wartung*) vor geplanten Arbeiten anlegen – Meldungen werden dann gespeichert, aber nicht verschickt.

**SIEM (ab 1.1):** Unter *SIEM* siehst du live, was auf den Geräten sicherheitsrelevant passiert: oben die Gesamtlage (ruhig, Auffälligkeiten,
kritisch) und Kennzahlen, links die Lagekarte – jedes Gerät ist ein Punkt, jedes Ereignis fliegt als Lichtpunkt zur Mitte, gelb/rot pulsierende
Geräte haben ein offenes Problem, ein roter Zähler zeigt Fehlanmeldungen. Klick auf ein Gerät zeigt dessen letzte Ereignisse. Rechts der
Ereignisstrom mit Filtern, unten Verlauf, häufigste Angreifer-Adressen und -Konten und die offenen SIEM-Probleme. *Großbild* blendet alles
andere aus (für einen Wandmonitor). Unter *Ereignisse* kannst du alles durchsuchen. Treffer der Regeln landen zusätzlich in der Problemliste.

**Sicherheitslage (ab 0.9.9):** Der gleichnamige Menüpunkt zeigt aktuelle Lücken und oben unter *Betrifft dich* die Programme im
eigenen Bestand, die aktualisiert werden müssen – mit Gerät, Zielversion, *Ticket* und *Fernwartung*. *Möglicherweise betroffen*
bitte von Hand prüfen. Linux-Geräte (Fedora, Debian, Ubuntu) stehen darunter mit Paketen und Aktualisierungsbefehl. Nach dem Aktualisieren auf der Agentenseite *Neu einlesen* klicken.

## 4. Skripte

1. *Skripte → Skriptkatalog*: passende Skripte **übernehmen** (Filter Windows/Linux). „nur prüfen“ liest nur,
   „ändert das Gerät“ verändert etwas (Updates, Aufräumen, Neustart).
2. Skript öffnen → Geräte anhaken → *Ausführen*. Offline-Geräte holen den Auftrag nach, sobald sie sich melden.
3. Ergebnis: Ausgabe und Rückgabewert im Lauf. **Rot (Rückgabe 1) heißt bei Prüf-Skripten „Auffälligkeit gefunden“**,
   nicht „Skript kaputt“ – die Ausgabe sagt, was auffällt.

Nützlich zum Start: *Defender-Status prüfen*, *Steht ein Neustart aus?*, *Fehler im Ereignisprotokoll*,
*Festplatten-Zustand / SMART*, *Temporäre Dateien und Papierkorb leeren*, *Fehlgeschlagene Dienste (Linux)*,
*Docker-Container prüfen*, *Ablauf von Zertifikaten*. Neustarts immer mit *Neustart mit 10 Minuten Vorwarnung*
(abbrechbar mit *Geplanten Neustart abbrechen*).

Skripte sind aus, bis ein Org-Admin sie unter *Skripte* einschaltet. Unter Windows laufen sie als SYSTEM, unter Linux
als root – ohne Benutzeroberfläche.

## 5. Fernwartung

*Fernwartung starten* auf der Agentenseite oder im Ticket → neuer Tab mit **Bildschirm, Terminal und Dateien**.
Der Benutzer sieht eine Symbolleiste, solange du verbunden bist. Danach *Beenden* – der Link ist sofort gesperrt
(sonst nach 60 Minuten). Jede Sitzung steht im Protokoll und im Ticket.

**Linux mit Wayland (z. B. Fedora mit GNOME oder KDE Plasma):** Die normale Fernwartung zeigt dort kein Bild
(„KVM Child process has unexpectedly exited“). Dafür gibt es den Knopf **Bildschirm (RDP)**: Neacon schaltet die
GNOME-Bildschirmfreigabe nur für diese Sitzung ein (dauert 5–20 Sekunden), das Bild erscheint im Browser, und *Beenden*
schaltet die Freigabe wieder aus. Ist niemand angemeldet, siehst du bei GNOME den Anmeldebildschirm. Unter **KDE Plasma**
(ab 0.9.8) startet Neacon dafür KRdp – auf dem Gerät muss das Paket `krdp` installiert und ein Benutzer angemeldet sein.

## 6. Gute Gewohnheiten

- Alarme bestätigen statt ignorieren – so sieht das Team, wer dran ist.
- Ticket schließen mit kurzer Lösung im Kommentar – hilft beim nächsten Mal.
- Vor Arbeiten an Servern ein Wartungsfenster setzen.
- Unbekannte Absender im Ticket-Eingang einem Kunden zuordnen und „Absender merken“ angehakt lassen.
