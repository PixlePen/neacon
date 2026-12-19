"""Geheimnisse in Dienst-Konfigurationen (SNMP-Community, v3-Passwörter) verschlüsselt speichern.

In der Datenbank steht nur ``secret_enc`` (verschlüsselt mit dem Serverschlüssel). Entschlüsselt wird ausschließlich
für die Prüfung selbst – im Worker oder für den zuständigen Agenten (über TLS). Die Oberfläche zeigt die Werte nie an.
"""
from __future__ import annotations

import json

from ..snmp_check import SECRET_FIELDS
from .security import decrypt, encrypt


def seal(kind: str, cfg: dict) -> dict:
    if kind != "snmp":
        return cfg
    secrets = {k: cfg[k] for k in SECRET_FIELDS if cfg.get(k)}
    out = {k: v for k, v in cfg.items() if k not in SECRET_FIELDS}
    out["secret_enc"] = encrypt(json.dumps(secrets)) if secrets else ""
    out["secret_set"] = sorted(secrets)
    return out


def unseal(kind: str, cfg: dict | str) -> dict:
    cfg = json.loads(cfg) if isinstance(cfg, str) else dict(cfg or {})
    if kind != "snmp":
        return cfg
    enc = cfg.pop("secret_enc", "")
    cfg.pop("secret_set", None)
    if enc:
        try:
            cfg.update(json.loads(decrypt(enc)))
        except Exception:      # Schlüssel geändert o. Ä. → Prüfung meldet „Zugang falsch“
            pass
    return cfg
