"""Import aus Neacon Desktop: Hosts und Dienste einer Desktop-Sicherung in eine Organisation übernehmen.

- Die Sicherung wird wie bei der Desktop-Wiederherstellung geprüft (Aufbau, SHA-256, Integrität).
- Es wird nichts überschrieben: Hosts, deren IP in der Organisation schon existiert, werden übersprungen.
- Alte und neue IDs landen in ``import_map`` (nachvollziehbar, doppelte Importe erkennbar).
- Verläufe werden bewusst nicht übernommen – Zustände werden vom Server neu ermittelt.
"""
from __future__ import annotations

import json
import sqlite3
import tempfile
from pathlib import Path

from ..checks import CheckConfigError, normalize_config
from ..scanner import ScanInputError, validate_ip
from . import db, repo


class ImportError_(ValueError):
    pass


def _validate(zip_path: Path, workdir: Path) -> tuple[Path, dict]:
    from ..backup import BackupError, validate_backup

    try:
        return validate_backup(zip_path, workdir)
    except BackupError as exc:
        raise ImportError_(str(exc)) from exc


def import_desktop_backup(zip_path: Path, org_id: int) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        sqlite_path, manifest = _validate(zip_path, Path(tmp))
        src = sqlite3.connect(sqlite_path)
        src.row_factory = sqlite3.Row
        try:
            hosts = list(src.execute("SELECT * FROM hosts"))
            tables = {r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            monitors = list(src.execute("SELECT * FROM monitors")) if "monitors" in tables else []
        finally:
            src.close()
    source = f"desktop:{manifest.get('created_at', '')}"
    stats = {"hosts": 0, "hosts_skipped": 0, "services": 0, "services_skipped": 0, "version": manifest.get("app_version", "")}
    host_map: dict[int, int] = {}
    with db.tx() as con:
        existing = {r["ip"]: r["id"] for r in con.execute("SELECT id, ip FROM assets WHERE organization_id = %s", (org_id,))}
        for h in hosts:
            try:
                ip = validate_ip(h["ip"])
            except ScanInputError:
                stats["hosts_skipped"] += 1
                continue
            if ip in existing:
                host_map[h["id"]] = existing[ip]
                stats["hosts_skipped"] += 1
                continue
            interval = max(60, min(86400, int(h["check_interval_seconds"] or 300)))
            aid = repo.create_asset(org_id, ip=ip, label=(h["label"] or "")[:80], role=(h["role"] or "")[:80],
                                    notes=(h["notes"] or "")[:4000], ports=h["ports"] or "", interval=interval,
                                    actor_label="Desktop-Import", con=con)
            keys = h.keys()
            if "enabled" in keys and not h["enabled"]:
                con.execute("UPDATE assets SET enabled = false WHERE id = %s", (aid,))
            con.execute("INSERT INTO import_map (organization_id, source, source_type, source_id, target_id) VALUES (%s,%s,'host',%s,%s)",
                        (org_id, source, h["id"], aid))
            existing[ip] = aid
            host_map[h["id"]] = aid
            stats["hosts"] += 1
        known = {(r["kind"], r["target"]) for r in con.execute("SELECT kind, target FROM monitors WHERE organization_id = %s", (org_id,))}
        for m in monitors:
            try:
                raw = json.loads(m["config_json"])
                if m["kind"] == "dns":
                    raw = {**raw}
                target, cfg = normalize_config(m["kind"], {k: ("1" if v is True else "0" if v is False else str(v)) for k, v in raw.items()})
            except (CheckConfigError, ValueError, KeyError):
                stats["services_skipped"] += 1
                continue
            if (m["kind"], target) in known:
                stats["services_skipped"] += 1
                continue
            asset_id = host_map.get(m["host_id"]) if m["host_id"] else None
            mid = repo.create_monitor(org_id, name=(m["name"] or target)[:80], kind=m["kind"], target=target, config=cfg,
                                      interval=max(60, min(86400, int(m["interval_seconds"] or 300))), asset_id=asset_id, con=con)
            if not m["enabled"]:
                con.execute("UPDATE monitors SET enabled = false WHERE id = %s", (mid,))
            con.execute("INSERT INTO import_map (organization_id, source, source_type, source_id, target_id) VALUES (%s,%s,'monitor',%s,%s)",
                        (org_id, source, m["id"], mid))
            known.add((m["kind"], target))
            stats["services"] += 1
    return stats
