# Neacon 0.3.1 – Verifikation auf Windows

**Datum:** 08.10.2026 · **Gerät:** PC-WS01 (Windows 11, x64) · **Bestätigt durch:** Dennis Nolden

| Prüfpunkt | Ergebnis |
|---|---|
| Setup installiert und startet (nach Fix des Side-by-Side-Manifests) | ✅ |
| Eigenes Programmfenster über WebView2 („Neacon · Nolden.Tech“) | ✅ |
| Windows-Ping (online/offline, Antwortzeiten) | ✅ |
| Max. 2 parallele Prüfungen, rotierend | ✅ |
| Offline-Status und Heartbeat-Leiste korrekt | ✅ |
| Netzwerkscan 10.0.0.0/24, Übernahme ins Inventar inkl. offener Ports | ✅ |
| Automatisierte Tests (28) | ✅ (Build-Umgebung) |

## Beobachtungen für 0.4.0

- Antwortzeiten unter 1 ms („Zeit<1ms“) werden als „1.0 ms“ angezeigt → als „< 1 ms“ darstellen.
- Schließen des Fensters beendet das Monitoring (bekannt, Ziel von 0.4.0: Tray/Hintergrundbetrieb).
