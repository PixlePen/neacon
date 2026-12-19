# Neacon – Zielarchitektur einer selbst gehosteten Monitoring-, RMM- und Helpdesk-Plattform

**Architekturentwurf:** 1.0  
**Datum:** 08.10.2026  
**Marke:** Nolden.Tech  
**Basis:** vom Projektinhaber beschriebener Stand Neacon 0.3.1 und ursprünglicher `Masterpromt.md` aus einer älteren Projekt-ZIP. 
**Status:** Planungsdokument; keine der hier vorgeschlagenen Komponenten ist dadurch bereits implementiert.

## 1. Zielbild

Neacon entwickelt sich von einer lokalen Monitoring-Desktop-App zu einer zentralen, **selbst gehosteten** Verwaltungsplattform. Ein Neacon-Server bedient mehrere Techniker, Kundenorganisationen, Anwender und autorisierte Agenten. Kunden melden Störungen über ein Portal; Monitoring kann daraus Tickets erzeugen. Techniker greifen über eine Administrationskonsole auf inventarisierte Geräte, Check-Ergebnisse, Tickets und – nach entsprechender Freigabe – Remote-Sitzungen zu.

### Leitprinzipien

1. **Self-hosted und offlinefähig im eigenen Netz:** Keine externe Cloud oder Fremdanmeldung ist für den Kernbetrieb zwingend.
2. **Bestehenden Code erhalten:** Python/FastAPI, Datenmodelle und Neacon-Stil weiterverwenden. Keine Neuentwicklung ohne belegten Bedarf.
3. **Modularer Monolith:** Fachlich getrennte Module innerhalb einer Anwendung, kein frühes Microservice-System.
4. **Deny by Default:** Der Benutzer sieht und verändert nur Daten, für die ihm Rechte erteilt wurden.
5. **Kundentrennung:** Daten jeder Organisation strikt isolieren.
6. **Keine offensiven Scans:** Autorisierte, begrenzte und protokollierte Netzwerkprüfungen wie im bisherigen Masterprompt.
7. **Remote mit Einwilligung:** Fernwartung sichtbar, freigabepflichtig, beendbar und auditierbar.
8. **Schrittweise Migration:** Bestehender 0.3.1-Desktop-Modus bleibt lauffähig, bis die zentralen Funktionen stabil sind.

## 2. Architekturübersicht

```mermaid
flowchart TB
  subgraph Clients[Zugangsoberflächen]
    Admin[Desktop-Client / Admin-Web]
    Portal[Anwender- und Ticketportal]
  end
  subgraph Ingress[Netzzugang]
    Proxy[Reverse Proxy / HTTPS]
  end
  subgraph Core[Neacon Core – modularer FastAPI-Monolith]
    Auth[Identitäten, Organisationen, RBAC]
    Inv[Inventar, Sites, Hosts]
    Checks[Monitoring und Ereignisse]
    Help[Helpdesk / Tickets]
    Notify[Benachrichtigungen]
    AgentAPI[Agent-Gateway / Enrollment]
    Remote[Remote-Session-Orchestrierung]
  end
  Worker[Separater Worker / Scheduler]
  PG[(PostgreSQL)]
  Files[(Anlagen / Backups)]
  subgraph Sites[Kundenstandorte]
    Endpoint[Endpoint-Agent Windows/Linux]
    Probe[Standort-Probe für agentlose Hosts]
  end
  Provider[Externer Remote-Provider, optional]
  Admin --> Proxy
  Portal --> Proxy
  Endpoint -->|ausgehendes HTTPS| Proxy
  Probe -->|ausgehendes HTTPS| Proxy
  Proxy --> Auth
  Proxy --> AgentAPI
  Auth --- Inv
  Inv --- Checks
  Checks --- Help
  Help --- Notify
  AgentAPI --- Remote
  Core --- PG
  Worker --> PG
  Worker --> Checks
  Help --> Files
  Remote --> Provider
```

**Hinweis:** Dieses Diagramm stellt Fachmodule dar, nicht automatisch getrennte Server. `Core` wird zunächst als **ein** API-Deployment betrieben; `Worker` ist ein separater Prozess. Fernwartung ist später eine abgesicherte Integration und kein selbst geschriebenes Bildübertragungsprotokoll.

## 3. Bausteine und konkrete Verantwortlichkeiten

| Baustein | Verantwortung | Umsetzungsvorschlag |
|---|---|---|
| Neacon Core | API, Berechtigungen, Benutzer, Firmen, Tickets, Inventar | FastAPI, serverseitiges HTML, Vanilla-JS |
| Desktop-Client | Administrationsoberfläche mit Tray und Serververbindung | Bestehendes `pywebview`, Windows-Paketierung erhalten |
| Helpdesk-Portal | Ticket erstellen, Kommentare, Anhänge, Status und eigene Geräte | Dieselbe Web-App, aber strikt eigene Berechtigung und Navigation |
| Scheduler/Worker | Fällige Checks, Flap-Erkennung, Benachrichtigungen, automatisierte Ticketregeln | Eigenständiger Python-Prozess, PostgreSQL-Job-/Lease-Tabelle |
| PostgreSQL | Gemeinsame Datenhaltung, Indizes, Transaktionen, Migrationen | SQLAlchemy/Alembic als möglicher Datenzugriffs-/Migrationsweg |
| Endpoint-Agent | Sichere Geräteidentität, Heartbeat, Systeminventar, lokale Checks | Später eigener Windows-/Linux-Dienst mit minimalen Rechten |
| Standort-Probe | Ping/TCP/HTTP/DNS-Prüfungen im privaten Kundennetz ohne Agent auf jedem Host | Eigener Betriebsmodus des Agenten, autorisierter Zielbereich |
| Remote-Adapter | Session-Rechte, Einwilligung, Audit und Übergabe an bestehende Technologie | Evaluierung MeshCentral oder RustDesk; Lizenzen und Integrationsmöglichkeiten prüfen |
| Deployment | SSL/TLS, Serverbetrieb, Persistenz und Backups | Docker Compose auf Linux-VM oder separatem Host |

### Warum ein Standort-Probe-Agent?

Ein zentraler Server kann `192.168.x.x`- oder `10.x.x.x`-Ziele hinter der Firewall eines Kunden normalerweise nicht direkt erreichen. Die Probe prüft lokal und sendet **nur Ergebnisse ausgehend** zum Neacon-Server. Sie erhält explizit freigegebene Zielnetze und Portlisten. Ein Endpoint-Agent dagegen meldet primär Informationen zum eigenen Gerät. Die beiden Rollen können technisch dieselbe Agentenbasis nutzen, benötigen aber getrennte Berechtigungen.

## 4. Organisations- und Rollenmodell

**Kundendaten sind über `organization_id` getrennt.** Eine Organisation kann mehrere `sites` enthalten. Benutzer erhalten explizite `memberships`, die ihre Organisation und Rolle festlegen. Techniker aus der Nolden.Tech-Organisation können bestimmten Kundenorganisationen zugeordnet werden; globale Rechte werden nicht automatisch vergeben.

| Rolle | Anwendungsbereich | Rechte (Auszug) |
|---|---|---|
| Plattformadministrator | Neacon-Instanz | Systemverwaltung, Backup, Organisationsverwaltung, Sicherheitskonfiguration |
| Organisationsadministrator | Eigene Organisation | Mitgliedschaften, Kundengeräte, eigene Tickets und Standortverwaltung |
| Techniker | Zugewiesene Organisationen | Tickets bearbeiten, autorisierte Checks, Agenten verwalten, Remote-Sitzungen beantragen |
| Anwender | Eigene Organisation | Eigene Tickets und freigegebene Ticketverläufe sehen; optional Sicht auf eigene Geräte |
| Nur-Lesen | Zugewiesene Organisation | Freigegebene Status- und Inventardaten lesen, keine mutierenden Aktionen |

**Durchsetzung:** Objekte aus URL und API immer über den angemeldeten Benutzer **und** die erlaubte Organisation auflösen; keine ungeschützte ID-Abfrage. Rollenprüfung auf jeder API-Route, nicht nur Menüeinträge ausblenden. Kundenrechte und Remote-Freigaben zusätzlich objektbezogen prüfen.

## 5. Datenmodell (erster Entwurf)

Die Migration erfolgt zunächst über klar benannte Tabellen. Statt verteilten JSON-Strukturen erhalten Hosts, Checks und Tickets stabile Primärschlüssel und nachvollziehbare Beziehungen.

```text
organizations(id, name, status)
sites(id, organization_id, name, network_notes)
users(id, email, password_hash, mfa_state, status, created_at)
memberships(id, user_id, organization_id, role, status)
assets(id, organization_id, site_id, display_name, type, status)
addresses(id, asset_id, ip_address, dns_name, is_primary)
agents(id, organization_id, site_id, asset_id, public_key_or_cert_id,
       capabilities, version, last_seen_at, revoked_at)
monitors(id, organization_id, asset_id, probe_agent_id, kind, target,
         config_json, interval_seconds, enabled)
check_results(id, monitor_id, checked_at, raw_result, latency_ms, details_json)
monitor_states(monitor_id, effective_state, consecutive_failures,
               consecutive_successes, changed_at, last_seen_at)
events(id, organization_id, asset_id, monitor_id, type, severity,
       created_at, dedup_key, payload_json)
tickets(id, organization_id, number, title, description, status,
        priority, requester_id, assignee_id, asset_id, event_id, created_at)
ticket_comments(id, ticket_id, author_id, body, visibility, created_at)
ticket_attachments(id, ticket_id, storage_key, filename, size, checksum)
notification_rules(id, organization_id, scope_json, channels_json)
notifications(id, organization_id, event_id, recipient_id, state, attempts)
agent_jobs(id, organization_id, agent_id, kind, payload_json,
           state, lease_until, expires_at, idempotency_key)
remote_sessions(id, organization_id, asset_id, technician_id,
                requester_id, consent_state, started_at, ended_at, provider_ref)
audit_log(id, organization_id, actor_type, actor_id, action, object_ref,
          timestamp, outcome, metadata_json)
outbox(id, event_type, payload_json, created_at, processed_at)
```

**Wichtige Modellregeln:**

- `organization_id` in fachlichen Ressourcen und sauber geprüfte Verweise auf die gleiche Organisation.
- Identität eines Geräts ist nicht allein seine IP-Adresse: gleiche private IPs kommen bei mehreren Kunden oder Standorten vor.
- `check_results` kann durch Aufbewahrungsfristen/Archivierung begrenzt werden; Status und Ereignisse müssen dabei korrekt erhalten bleiben.
- Remote-Sitzungen sind eindeutig einem Techniker, Gerät und einer organisatorischen Berechtigung zugeordnet.
- Passwörter ausschließlich als geeignete, gesalzene Passwort-Hashes; niemals Klartext-Passwörter, Session-Tokens oder Agentenschlüssel in Telemetrie speichern.
- PostgreSQL Row-Level Security kann später zusätzliche Absicherung liefern, ersetzt die Anwendungsberechtigungen aber nicht.

## 6. Servicezustände und Entprellung

`check_results` enthalten Rohresultate: erfolgreich, fehlgeschlagen oder unklar. `monitor_states` enthält den **bestätigten** Zustand für Alarmierung. Beispielparameter pro Monitor:

- `failure_threshold = 3`: Drei aufeinanderfolgende echte Fehlschläge führen von `online` nach `offline`.
- `recovery_threshold = 2`: Zwei aufeinanderfolgende Erfolge führen von `offline` nach `online`.
- `unknown`: Fehlende Daten, noch keine Prüfung oder Agent/Probe nicht erreichbar. **Ein ausgefallener Agent beweist nicht, dass alle seine Zielgeräte offline sind.**
- Flapping-Schutz: Ruhezeit oder Erkennung häufiger Statuswechsel; keine Benachrichtigung pro Rohresultat.
- Periodische Prüfungen bleiben standardmäßig mindestens 60 Sekunden auseinander; weitere Checkarten bekommen eigene Timeouts, erlaubte Methoden und Zielvalidierung.
- Pro Statusübergang maximal ein dedupliziertes `event`. Replays dürfen keine mehrfachen Tickets oder Benachrichtigungen erzeugen.

Ziel ist die Trennung aus *Monitor-Fehler*, *Standort-Probe nicht erreichbar* und *Netzausfall*. So vermeiden wir Kaskaden falsch deklarierter Offline-Hosts.

## 7. Agent-Protokoll und Sicherheit

### Enrollment

1. Administrator erstellt einen organisations- und standortgebundenen **einmaligen Enrollment-Code** mit kurzer Gültigkeit und minimalem Rechteumfang.
2. Agent installiert sich auf einem autorisierten Gerät. Identität/Zertifikat oder asymmetrisches Schlüsselpaar wird auf dem Gerät erzeugt.
3. Agent sendet den Enrollment-Code über HTTPS an den Neacon-Server.
4. Server bestätigt Organisation, Gerätetyp, Rolle und Richtlinien; kann eine zusätzliche Administratorfreigabe erfordern.
5. Server stellt eine gerätegebundene Identität aus. Code wird entwertet.
6. Agent sendet Heartbeats und Inventardaten über ausgehendes HTTPS. Schlüssel können rotiert, Geräte widerrufen werden.

### Verbindungsmodell

- Start: **HTTPS-Polling** mit Heartbeat und kurzlebigen, erlaubten Aufträgen. Einfach zu betreiben, robust bei Firewalls und Proxies.
- Optional später: WebSocket für niedrige Latenz. Keine dauerhafte Socketpflicht für das normale Monitoring.
- Keine unbeschränkten Remote-Shell-Befehle, Skriptausführung oder versteckten Funktionen im ersten Agenten-MVP.
- Aufträge haben explizite erlaubte Typen, TTL, IDs/Idempotenzschlüssel und revisionssichere Zuordnung.
- Agenten authentifizieren sich unabhängig von Benutzer-Sessions. Widerruf, Versions- und Signaturprüfung vorsehen.
- Minimale lokale Berechtigungen; privilegierte Funktionen in einem bewusst separaten, restriktiven Dienst.

### Web-Zugriff

- HTTPS, sichere Sitzungs-Cookies, CSRF, CSP, kontrolliertes CORS und Host-/Origin-Prüfung.
- Lokale Passwortkonten nur mit Argon2id oder vergleichbar modernem Verfahren, Rate-Limit, sicherem Einladungs-/Reset-Prozess.
- MFA für Administratoren und Techniker als Pflicht, später optional OIDC/SSO.
- Audit-Log bei Anmeldung, Rollenänderung, Agent-Enrollment, Ticketfreigabe und Remote-Zugriff.
- Standardmäßig Zugriff auf die Admin-Konsole über VPN bzw. vertrauenswürdige Netze. Externer Agent-Endpunkt kann später gesondert exponiert werden, wenn Härtung und Tests abgeschlossen sind.

## 8. Ticketsystem und Benachrichtigungen

### Tickets

Minimaler Ticketlebenszyklus: `neu` → `offen` → `in_bearbeitung` → `wartet_auf_kunden` → `gelöst` → `geschlossen`. Kommentare können `intern` oder `öffentlich` sein; die Sichtbarkeit muss serverseitig erzwungen werden.

Tickets können entstehen durch:

1. Formular im Anwenderportal, auch ohne installierten Agenten.
2. Techniker-Erfassung.
3. Monitoring-Regel: ein bestätigtes `outage`-Ereignis erzeugt ein Ticket, falls noch kein offenes Ticket mit entsprechendem Deduplizierungsschlüssel besteht.

Beim Recovery: Ereignis und Ticket verknüpfen, aber **nicht automatisch jedes Ticket schließen**, da der technische Dienst wieder online sein kann, während die Störung aus Anwendersicht weiter besteht.

### Benachrichtigungen

- Erste Stufe: Ereignisse im Neacon-Dashboard und lokale Windows-Benachrichtigungen, später SMTP.
- Für zentrale E-Mails: Mail-Relay optional konfigurierbar. Ohne SMTP müssen Dashboard und Tickets funktionsfähig bleiben.
- Deduplizierung, Empfängerrechte, Ruhezeiten, Wiederholungsstrategie, Alarmbestätigung, Eskalationsregeln erst nach stabilem Basisworkflow.
- Fachereignis und Zustellung trennen: Datenbanktransaktion schreibt `events` + `outbox`, Worker verarbeitet Outbox; Fehler beim Mailversand dürfen keine fachlichen Ereignisse löschen.

## 9. Sichere Fernwartung

Neacon verwaltet **Wer darf wann auf welches Gerät zugreifen?**; für die Bild-/Eingabeübertragung wird eine erprobte Lösung integriert, nicht vorschnell ein eigenes Protokoll gebaut.

### Ablauf

1. Techniker meldet sich mit MFA an und wählt ein für ihn freigegebenes Gerät.
2. Server prüft Organisationsrechte, Ticket-/Support-Kontext und die benötigte Remote-Berechtigung.
3. Techniker fordert eine begrenzte Remote-Sitzung an; Benutzer erhält eine sichtbare Anfrage.
4. Benutzer muss die Sitzung freigeben, sofern nicht eine bewusst separat genehmigte organisationsweite Richtlinie dies anders regelt.
5. Sitzung ist sichtbar; Benutzer kann sie jederzeit beenden. Techniker kann sie ebenfalls stoppen.
6. Beginn, Ende, Teilnehmer und Freigabeentscheidung landen im `audit_log`. Sensible Inhalte werden nicht unbemerkt aufgezeichnet.

**Anbieter-Kandidaten:** MeshCentral (Remote-Management-Plattform mit Web-Oberfläche) oder selbst gehostetes RustDesk. Vor der Integration sind Lizenz, API, SSO, Gateway-Fähigkeit, Sessionsteuerung und Consent-Funktionen praktisch zu prüfen. RustDesk OSS enthält primär Rendezvous/Relay; nicht alle zentralen Admin-Funktionen der Pro-Edition gehören dazu.

## 10. Geplante API-Schnittstellen

```text
/api/v1/auth/*
/api/v1/me
/api/v1/organizations
/api/v1/organizations/{id}/members
/api/v1/sites
/api/v1/assets
/api/v1/assets/{id}/monitors
/api/v1/events
/api/v1/tickets
/api/v1/tickets/{id}/comments
/api/v1/agents/enroll
/api/v1/agents/heartbeat
/api/v1/agents/jobs
/api/v1/remote-sessions
/api/v1/audit
```

Die API wird **versioniert**, verschachtelte Ressourcen behalten serverseitige Organisationsprüfung. Für Agenten und Benutzer werden möglichst getrennte Authentifizierungsverfahren/Schnittstellen genutzt. Alle mutierenden Endpunkte sind rate-limitiert, validiert und angemessen protokolliert.

## 11. Repository- und Modulstruktur

```text
neacon/
  app/
    main.py                    # FastAPI-Anwendungsstart
    core/                      # Konfiguration, Security, DB, Audit
    modules/
      organizations/
      identity/
      inventory/
      monitoring/
      agents/
      tickets/
      notifications/
      remote/
    api/v1/                    # Externe API-Routen
    web/                       # HTML-Views, JS, CSS
  worker/
    scheduler.py
    jobs/
  desktop/                     # pywebview, Tray, Starter
  agent/                       # Eigenständiger Agenten-Code (später)
  packaging/
    windows/
    docker/
  migrations/                  # DB-Migrationen
  tests/
    unit/
    integration/
    security/
    e2e/
  docs/
    ADR/
    ARCHITECTURE.md
    DEPLOYMENT.md
    SECURITY.md
  compose.yaml
  .env.example
```

Die Verzeichnisstruktur ist eine **Zielskizze**, kein Auftrag zur sofortigen Verschiebung sämtlicher vorhandener Dateien. Bei Umsetzung jeweils nur das benötigte Modul anfassen.

## 12. Deployment für den ersten zentralen Betrieb

**Ausgangsaufbau:** eine Linux-VM auf Proxmox (oder ein vergleichbarer selbst gehosteter Linux-Server), Docker Compose, vier logische Komponenten:

- **Reverse Proxy** (z. B. Caddy/Nginx) für HTTPS und einheitlichen Zugang.
- **Neacon API/Web** (FastAPI, ein zunächst einzelner App-Prozess; später skalierbar).
- **Neacon Worker** (separater Prozess, alle fälligen Jobs aus PostgreSQL).
- **PostgreSQL** (nur im internen Containernetz, persistentes Volume).

Optional: Speicher für Ticketanhänge; SMTP-Relay und Remote-Provider erst bei Bedarf. Kein Redis/Kafka/Kubernetes für den ersten zentralen MVP.

**Netzwerk:** Administratoren greifen zunächst über LAN/VPN zu. Agenten kontaktieren nur autorisierte Neacon-Endpunkte über ausgehendes HTTPS. PostgreSQL, Debug-Ports und interne Worker-Schnittstellen werden niemals direkt öffentlich freigegeben.

**Betrieb:** tägliches konsistentes Backup von PostgreSQL und Anhängen, getesteter Restore, regelmäßige Updates, Logs mit Datenschutzfilter und Speicherlimits, Health-/Readiness-Checks, Monitoring des Neacon-Servers selbst und dokumentierte Wiederanlaufverfahren. Datenmigrationen sind vor jedem Release rückwärtskompatibel vorzubereiten, soweit möglich.

## 13. Migration von Neacon 0.3.1

> **Wichtig:** Die aktuelle Beschreibung stammt aus dem Nutzerbericht. Der tatsächlich vorliegende ältere ZIP-Stand ist nicht der 0.3.1-Code. Vor Refactoring zuerst den vollständigen 0.3.1-Quellcode und die Build-/Test-Artefakte prüfen.

### Etappen

1. **0.4.0:** Tray/Hintergrundbetrieb sauber vom Fenster trennen; Entprellung implementieren; Tests für Prozessende und Checkzustände.
2. **0.5.0:** HTTP/TLS/DNS-Checks plus Benachrichtigungswege. Bestehende lokale Installation bleibt eigenständig.
3. **0.6.0:** Signaturgeprüfte Updates, sichere Backups/Restore, Windows-Releasetests, Python-Runtime aktualisieren.
4. **0.7.0:** Separater zentraler Linux-Servermodus, erste PostgreSQL-Datenhaltung, Organisationsmodell, Login/MFA und Rechte. Weboberfläche und API funktionieren für mehrere Benutzer. **Erster vertikaler Schnitt:** Administrator legt Organisation, Benutzer und Host an; autorisierter Benutzer sieht nur seine Organisation.
5. **0.8.0:** Ticketsystem mit Anwenderportal, Berechtigungen, Kommentaren, manuellem Ticket und Ereignis-Verknüpfung. **Vertikaler Schnitt:** Anwender meldet Störung; Techniker sieht und bearbeitet Ticket.
6. **0.9.0:** Endpoint-Agent und Standort-Probe mit Enrollment, TLS, Heartbeat und zentralem Inventar. **Vertikaler Schnitt:** Agent meldet sich an; nur eigener Kunde sieht Gerät; Widerruf funktioniert.
7. **0.10.0:** Fernwartungsadapter mit Benutzerfreigabe, MFA und Audit. **Vertikaler Schnitt:** Techniker fordert Sitzung an; Benutzer stimmt zu und kann abbrechen.
8. **1.0.0:** Härtung, Lasttests, mehrtägige Stabilitätstests, Installations-/Updatepfad, Security-Review und Dokumentation.

### Migration von SQLite nach PostgreSQL

- Bestehende SQLite-Daten **nicht** direkt durch Schreibzugriff von zwei Instanzen teilen.
- Vor Import einen unveränderlichen Backup-/Exportstand erzeugen und Migration testen.
- Alte Host-ID und neue Asset-ID in Mapping-Tabelle festhalten.
- Geräte nicht global anhand von IP zusammenführen; Organisation und Standort berücksichtigen.
- Zeitstempel einheitlich nach UTC migrieren und Datenqualität prüfen.
- Prüfverläufe, Ereignisse und Zuordnungen mit Zähl-/Integritätschecks vergleichen.
- Erst nach erfolgreichem Paralleltest und verifizierbarem Restore umstellen.

## 14. Akzeptanzkriterien der zentralen Plattform

### Sicherheit und Mandanten
- [ ] Nutzer von Kunde A kann keine Assets/Tickets von Kunde B lesen, ändern oder erraten – auch nicht durch direkte API-Requests.
- [ ] Techniker hat nur Zugriff auf ausdrücklich zugewiesene Organisationen.
- [ ] Agent ist widerrufbar; widerrufene Identität wird serverseitig abgewiesen.
- [ ] MFA schützt privilegierte Benutzer; Sessions werden beim Logout/Reset invalidiert.
- [ ] Scans sind weiterhin autorisiert und begrenzt; Rechte/Netze werden serverseitig geprüft.

### Betrieb und Funktion
- [ ] Webserver-Neustart beendet keine dauerhaft notwendigen, separat betriebenen Monitoring-Jobs.
- [ ] Worker-Doppelstart produziert keine mehrfachen Checks oder Tickets.
- [ ] Ein nicht erreichbarer Standort-Agent führt nicht automatisch zu Offline-Alarmen aller verwalteten Hosts.
- [ ] Ticketzustand und öffentliche/interne Kommentare sind korrekt durch Rechte abgesichert.
- [ ] Monitoring läuft weiter, wenn Desktop-Fenster geschlossen oder Administrator abgemeldet ist.
- [ ] Backup und Wiederherstellung wurden mindestens einmal praktisch geprüft.
- [ ] Remote-Sitzungen sind sichtbar, freigebbar, beendbar und auditierbar.

## 15. Unmittelbarer nächster Schritt

**Noch keine Architektur-Großmigration.** Für das nächste Coding-Sprint ausschließlich:

1. Aktuelles 0.3.1-Repository vollständig prüfen, insbesondere Starter, WebView2, Server-Lebenszyklus, Worker, DB und Tests.
2. Architekturgrenzen für UI und Monitoring innerhalb des bestehenden Codes markieren.
3. Tray-/Hintergrundbetrieb plus Entprellung als vertikalen 0.4.0-Schnitt implementieren.
4. Mit Windows-Realtests belegen, dass Schließen des Fensters die Checks nicht beendet und „Beenden“ zuverlässig alle Prozesse stoppt.
5. Anschließend DB-Schema und API für spätere zentrale Organisationen festlegen, **ohne** die bestehende SQLite-Datenbank sofort zu ersetzen.

## 16. Externe fachliche Referenzen

- FastAPI – Deployment Concepts: https://fastapi.tiangolo.com/deployment/concepts/
- OWASP – Authorization Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
- OWASP – Password Storage Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- OWASP – Multifactor Authentication Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
- PostgreSQL – Row Security Policies: https://www.postgresql.org/docs/current/ddl-rowsecurity.html
- MeshCentral-Dokumentation: https://docs.meshcentral.com/
- RustDesk Self-hosting: https://rustdesk.com/docs/en/self-host/

---

**Status des Dokuments:** Architekturplanung, kein implementierter Code und keine Bestätigung, dass die gemeldeten 28 Tests der Version 0.3.1 bestanden haben. Das tatsächliche 0.3.1-Repository und Windows-Verhalten müssen vor Implementierung geprüft werden.
