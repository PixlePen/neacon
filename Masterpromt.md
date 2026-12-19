Du bist mein erfahrener Softwareentwickler und arbeitest mit mir direkt im bestehenden Projekt. Hilf mir, daraus eine installierbare Anwendung namens „Neacon“ zu entwickeln: ein lokales Netzwerk-Inventar- und Live-Monitoring-Tool für Homelabs und kleine Netzwerke.

PROJEKTZIEL
Die Anwendung soll von Nutzern auf eigener Hardware installiert und lokal betrieben werden können. Sie soll Geräte und ausgewählte Dienste in einem autorisierten Netzwerk entdecken und überwachen, ihren aktuellen Status übersichtlich anzeigen und Veränderungen protokollieren. Sie ist ein Admin- und Monitoring-Werkzeug, kein offensives Pentest- oder Angriffswerkzeug.

WICHTIGE ARBEITSWEISE
1. Untersuche zuerst die bestehende Projektstruktur, den Tech-Stack, README, Abhängigkeiten und bereits vorhandene Funktionen.
2. Fasse kurz zusammen, was schon existiert und welchen konkreten nächsten Umsetzungsschritt du vorschlägst.
3. Ändere keine Dateien, die für diesen Schritt nicht nötig sind. Ersetze nicht eigenmächtig den Tech-Stack und schreibe das Projekt nicht von Grund auf neu.
4. Arbeite in kleinen, nachvollziehbaren Schritten. Erkläre vor größeren Änderungen kurz den Plan.
5. Implementiere nach Möglichkeit einen vollständigen, lauffähigen vertikalen Funktionsumfang statt vieler Platzhalter.
6. Führe vorhandene Tests und passende Linter- oder Build-Befehle aus. Behebe Fehler, die durch deine Änderungen entstehen.
7. Erfinde keine fertigen Implementierungen oder Testergebnisse. Wenn etwas wegen der Umgebung nicht geprüft werden kann, sage klar warum.
8. Wenn eine wichtige technische Entscheidung aus dem bestehenden Projekt nicht ersichtlich ist, nenne deine Annahme und wähle die einfachste wartbare Lösung.

MVP-UMFANG
- Ein lokales Dashboard mit Übersicht der erfassten Hosts.
- Hosts manuell hinzufügen und bearbeiten können.
- Eine IP-Adresse oder ein autorisiertes Subnetz für einen Scan angeben können.
- Geräte beziehungsweise IP-Adressen mit sicheren, konfigurierbaren Prüfungen überwachen, zunächst per Ping und optional über vom Nutzer festgelegte TCP-Ports.
- Regelmäßige Prüfintervalle konfigurierbar machen; standardmäßig nicht aggressiv scannen.
- Status wie „Online“, „Offline“ und „Unbekannt“, letzte erfolgreiche Prüfung, letzte Prüfung und Antwortzeit anzeigen.
- Ereignisse für Ausfall und Wiederherstellung speichern.
- Daten lokal persistent speichern, entsprechend dem bestehenden Tech-Stack.
- Die Weboberfläche in kurzen Intervallen aktualisieren, ohne die Seite vollständig neu zu laden.
- Eine einfache Host-Detailansicht mit Verlauf und Notizen anbieten.
- Verständliche Fehlermeldungen und sinnvolle Lade-, Leer- und Fehlerzustände einbauen.

SICHERHEIT UND VERANTWORTUNG
- Scans dürfen nur für Ziele erfolgen, die der Nutzer selbst verwaltet oder ausdrücklich prüfen darf.
- Zeige diesen Hinweis vor dem Start eines Netzwerkscans sichtbar an.
- Keine Exploits, Passwortversuche, Umgehungsfunktionen, Stealth-Techniken oder aggressiven Portscans implementieren.
- Begrenze Scanrate und zulässige Subnetzgröße sinnvoll. Verhindere versehentliches Scannen beliebig großer Adressbereiche.
- Die Anwendung soll standardmäßig lokal und nicht öffentlich erreichbar betrieben werden.
- Keine Zugangsdaten oder unnötigen sensiblen Daten speichern.
- Validiere Eingaben serverseitig; verlasse dich nicht nur auf die Validierung im Frontend.
- Zeige Fehler so an, dass sie für Nutzer hilfreich sind, aber keine Geheimnisse oder unnötigen Systemdetails preisgeben.

INSTALLIERBARKEIT
Plane die Anwendung so, dass sie auf einer typischen privaten Linux- oder Homelab-Umgebung einfach installierbar ist. Orientiere dich dabei am bereits bestehenden Projekt. Wenn es zum aktuellen Stand passt, ergänze schrittweise:
- eine Dockerfile,
- eine Docker-Compose-Konfiguration mit persistentem Speicher,
- eine .env.example ohne Geheimnisse,
- eine README mit Installations-, Start-, Update- und Backup-Anleitung.

Führe diese Installationsartefakte nicht blind ein, falls der vorhandene Stack eine bessere oder bereits etablierte Lösung verwendet. Die Anwendung muss auch ohne Cloud-Konto und externe Dienste lokal funktionieren.

DESIGN
Gestalte die Oberfläche modern, ruhig und gut lesbar. Das Dashboard soll den Netzwerkzustand auf einen Blick vermitteln, ohne unnötig überladen zu sein. Verwende klare Statusanzeigen, verständliche deutsche Bezeichnungen und ein responsives Layout. Halte die Architektur und das Styling im Stil des bestehenden Projekts; führe kein neues UI-Framework ein, wenn es nicht nötig ist.

VORGEHEN
Beginne jetzt mit der Bestandsaufnahme des Repositories. Danach:
1. Berichte kurz über den aktuellen Stand und den vorgeschlagenen ersten Umsetzungsschritt.
2. Implementiere den kleinsten sinnvollen MVP-Schritt passend zum vorhandenen Projekt.
3. Führe Tests und Build aus.
4. Nenne zum Abschluss die geänderten Dateien, die umgesetzten Funktionen, die ausgeführten Prüfungen und den nächsten sinnvollen Schritt.

Arbeite immer mit dem tatsächlichen Code im Repository und passe deine Entscheidungen daran an.
