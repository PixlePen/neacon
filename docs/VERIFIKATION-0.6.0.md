# Neacon 0.6.0 – Verifikation

**Datum:** 08.10.2026 · **Bestätigt durch:** Dennis Nolden

| Prüfpunkt | Ergebnis |
|---|---|
| Update-Feed online: https://www.nolden.tech/neacon/update.json | ✅ |
| Signatur des Live-Feeds gültig (eingebauter Ed25519-Schlüssel), Version 0.6.0, SHA-256 = Setup | ✅ (extern geprüft) |
| Setup-Download https://www.nolden.tech/neacon/Neacon-Setup-0.6.0.exe | ✅ |
| Automatisierte Tests (64) | ✅ (Build-Umgebung) |
| Update 0.5.0 → 0.6.0, Sicherung, Signaturprüfung mit Windows-Python | ✅ (Wine) |

## Noch offen auf echter Hardware
- „Jetzt sichern“ / „Wiederherstellen“ in der installierten App
- „Nach Updates suchen“ in der App (erwartet: „auf dem neuesten Stand“)
- Vollständiger Update-Durchlauf (Download → Prüfung → Installation) mit der nächsten Version
