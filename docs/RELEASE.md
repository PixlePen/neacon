# Neacon – Release & Updates veröffentlichen

Neacon prüft Updates über einen **signierten Feed**. Nur Feeds, deren Ed25519-Signatur zum
öffentlichen Schlüssel in `app/config.py` (`UPDATE_PUBLIC_KEY`) passt, werden angeboten.
Zusätzlich müssen Größe und SHA-256 des heruntergeladenen Setups exakt passen.

## Einmalig: Schlüssel

- Privater Schlüssel: `neacon-update-signing.key` – **geheim halten**, nie ins Repository, nicht per Mail.
  Am besten zusätzlich offline sichern (USB-Stick / Passwortmanager).
- Öffentlicher Schlüssel: steht in `app/config.py`.
- Geht der private Schlüssel verloren, kann kein Update mehr signiert werden, das bestehende
  Installationen annehmen. Dann: neues Schlüsselpaar (`neacon_release.py keygen`), neuen
  öffentlichen Schlüssel eintragen und die neue Version einmal manuell verteilen.

## Pro Release

1. Version in `app/config.py` erhöhen, `CHANGELOG.md` ergänzen.
2. Bauen: `bash packaging/windows/build_windows.sh`
3. Kurze Hinweise schreiben (`notes.txt`, wird in Neacon angezeigt).
4. Feed signieren:
   ```bash
   python packaging/release/neacon_release.py sign neacon-update-signing.key \
       dist/Neacon-Setup-X.Y.Z.exe X.Y.Z https://www.nolden.tech/neacon/Neacon-Setup-X.Y.Z.exe notes.txt > update.json
   python packaging/release/neacon_release.py verify <öffentlicher-schlüssel> update.json
   ```
5. Auf den Webserver hochladen – **zuerst** das Setup, **dann** `update.json`:
   - `https://www.nolden.tech/neacon/Neacon-Setup-X.Y.Z.exe`
   - `https://www.nolden.tech/neacon/update.json`
6. In Neacon: *System & Info → Nach Updates suchen*.

## Ablauf in Neacon

Feed laden (max. 64 KiB, HTTPS) → Signatur prüfen → nur neuere Version anbieten →
Sicherung „vor-update“ → Setup laden → Größe + SHA-256 + „MZ“-Kennung prüfen →
Setup starten → Installer beendet Neacon (`--quit`) → nach der Installation startet Neacon neu.
Automatische Prüfung ist standardmäßig **aus** (nur auf Wunsch täglich).

## Neuere Python-Laufzeit einbauen

Offizielle „Windows embeddable package (64-bit)“ für Python 3.13.x von python.org laden und bauen mit:
```bash
PYEMBED_ZIP=/pfad/python-3.13.x-embed-amd64.zip bash packaging/windows/build_windows.sh
```
Die Authenticode-Signatur der Python Software Foundation wird dabei geprüft.
