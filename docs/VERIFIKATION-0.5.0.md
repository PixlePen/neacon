# Neacon 0.5.0 – Verifikation auf Windows

**Datum:** 08.10.2026 · **Gerät:** PC-WS01 (Windows 11, x64) · **Bestätigt durch:** Dennis Nolden

| Prüfpunkt | Ergebnis |
|---|---|
| Update 0.4.0 → 0.5.0, Daten bleiben erhalten | ✅ |
| Menüpunkt „Dienste“, HTTP(S)-Prüfungen (Nextcloud, nolden.tech) mit Host-Zuordnung | ✅ |
| Live-Aktualisierung, Statusverlauf, Antwortzeiten | ✅ |
| Tray zeigt Hosts und Dienste korrekt | ✅ |
| TLS-Prüfung gegen eigenen Mailserver (10.0.0.251:993) – Ablaufdatum korrekt | ✅ |
| DNS-Prüfung (AAAA über 8.8.8.8) | ✅ |
| Fehleingaben werden verständlich abgewiesen bzw. als Störung gemeldet | ✅ |
| E-Mail-Versand über eigenen SMTP-Server (Test-Mail, Ausfallmeldung) | ✅ laut Rückmeldung |
| Automatisierte Tests (54) | ✅ (Build-Umgebung) |

**Status: 0.5.0 vollständig auf Windows verifiziert.**

## Beobachtungen für das nächste Release
- Lange Ergebnisse (z. B. mehrere AAAA-Adressen) machen Zeilen sehr hoch, die Dienste-Tabelle braucht bei ~1350 px Fensterbreite eine horizontale Scrollleiste → Ergebnis auf zwei Zeilen kürzen (vollständig im Tooltip/auf der Detailseite), Spalten kompakter.
