# Neacon 0.4.0 – Verifikation auf Windows

**Datum:** 08.10.2026 · **Gerät:** PC-WS01 (Windows 11, x64) · **Bestätigt durch:** Dennis Nolden

| Prüfpunkt | Ergebnis |
|---|---|
| Update 0.3.1 → 0.4.0 per Setup, Daten bleiben erhalten | ✅ |
| Programmfenster (WebView2) | ✅ |
| Automatische Prüfung im eingestellten Intervall (5 min) | ✅ |
| Anzeige „< 1 ms“ | ✅ |
| Max. 2 parallele Prüfungen („PRÜFT…“) | ✅ |
| Tray, Entprellung, Einstellungen | ✅ laut Rückmeldung („scheinen zu funktionieren“) |
| Automatisierte Tests (40) | ✅ (Build-Umgebung) |

## Beobachtungen
- Der Fenstertitel folgt dem Seitentitel („Hosts · Neacon“). Das Nach-vorn-Holen des Fensters sucht aber nach dem festen Titel „Neacon · Nolden.Tech“ → in 0.4.1 über das Fenster-Handle lösen.
- Offline-Hosts brauchen pro Prüfung länger (TCP-Timeouts je Port + Ping), deshalb steht „PRÜFT…“ dort sichtbar länger.
