# Agent-Pakete für die Selbstaktualisierung

Wird beim Bauen eines Releases gefüllt (`packaging/release/build_agent_release.sh`):

- `agent-update.json` – signierter Feed (Ed25519, Release-Schlüssel von Nolden.Tech)
- `Neacon-Agent-Setup-<version>.exe` – Windows
- `neacon-agent-<version>-linux.tar.gz` – Linux

Ohne gültig signierten Feed bietet der Server keine Agent-Updates an.
