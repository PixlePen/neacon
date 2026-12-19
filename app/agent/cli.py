"""Befehle des Neacon Agent.

  neacon-agent enroll --server https://neacon.example.de --code NEAC-XXXX-XXXX-XXXX [--ca root.crt]
  neacon-agent run            Dienstbetrieb (Windows-Dienst bzw. systemd)
  neacon-agent status         Konfiguration anzeigen und Verbindung testen
  neacon-agent inventory      Inventar dieses Geräts anzeigen (ohne Senden)
  neacon-agent unenroll       beim Server abmelden und Zugangsdaten löschen
  neacon-agent remote-install Fernwartung (MeshCentral-Agent) für die eigene Organisation installieren – nur bei der
                              Installation aufgerufen (Windows-Setup /MESH=1 bzw. install.sh --remote), nie vom Server
"""
from __future__ import annotations

import argparse
import json
import logging
import logging.handlers
import os
import signal
import sys
import subprocess
import threading
import time
from pathlib import Path

from ..config import APP_VERSION
from . import core, inventory, store


def _setup_logging(service: bool) -> None:
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stdout)]
    if service and sys.platform == "win32":
        store.config_dir().mkdir(parents=True, exist_ok=True)
        handlers = [logging.handlers.RotatingFileHandler(store.config_dir() / "agent.log", maxBytes=2_000_000,
                                                         backupCount=3, encoding="utf-8")]
    logging.basicConfig(level=os.environ.get("NEACON_AGENT_LOG", "INFO"), handlers=handlers,
                        format="%(asctime)s %(levelname)-7s %(message)s")


def _windows_stop_watcher(stop: threading.Event) -> None:
    """Der Windows-Dienst signalisiert das Beenden über ein benanntes Ereignis."""
    name = os.environ.get("NEACON_AGENT_STOP_EVENT")
    if not name or sys.platform != "win32":
        return
    import ctypes

    def wait():
        k32 = ctypes.windll.kernel32
        h = k32.OpenEventW(0x00100000, False, name)  # SYNCHRONIZE
        if not h:
            return
        k32.WaitForSingleObject(h, 0xFFFFFFFF)
        stop.set()
    threading.Thread(target=wait, name="neacon-stop", daemon=True).start()


def _open_event(name: str):
    import ctypes
    return ctypes.windll.kernel32.OpenEventW(0x00100000 | 0x0002, False, name)  # SYNCHRONIZE | EVENT_MODIFY_STATE


def stop_reason() -> str:
    """Warum endet der Agent? 'shutdown' (Gerät fährt herunter/startet neu) oder 'stop' (Dienst beendet, z. B. Update)."""
    if sys.platform == "win32":
        name = os.environ.get("NEACON_AGENT_SHUTDOWN_EVENT")
        if name:
            import ctypes
            h = _open_event(name)
            if h and ctypes.windll.kernel32.WaitForSingleObject(h, 0) == 0:
                return "shutdown"
        return "stop"
    try:
        import subprocess
        state = subprocess.run(["systemctl", "is-system-running"], capture_output=True, text=True, timeout=3).stdout.strip()
        if state == "stopping":
            return "shutdown"
    except (OSError, subprocess.SubprocessError):
        pass
    return "stop"


def _windows_suspend_watcher(agent) -> None:
    """Ruhezustand/Energiesparen (auch „Herunterfahren“ mit Schnellstart): Server sofort informieren."""
    name = os.environ.get("NEACON_AGENT_SUSPEND_EVENT")
    if not name or sys.platform != "win32":
        return
    import ctypes

    def wait():
        h = _open_event(name)
        if not h:
            return
        k32 = ctypes.windll.kernel32
        while True:
            if k32.WaitForSingleObject(h, 0xFFFFFFFF) != 0:
                return
            agent.notify_shutdown("suspend")
            time.sleep(5)            # nach dem Aufwachen läuft der Prozess hier weiter
            agent.resumed()
    threading.Thread(target=wait, name="neacon-suspend", daemon=True).start()


def cmd_enroll(a) -> int:
    ca = Path(a.ca).read_text(encoding="ascii", errors="ignore") if a.ca else ""
    if store.load().get("credential") and not a.force:
        print("Dieser Agent ist bereits registriert. Mit --force neu registrieren (alte Zugangsdaten werden ersetzt).")
        return 1
    try:
        cfg = core.enroll(a.server, a.code, ca)
    except core.AgentError as exc:
        print(f"Registrierung fehlgeschlagen: {exc}")
        return 2
    print(f"Registriert als „{cfg['name']}“ (Agent-ID {cfg['agent_id']}) bei {cfg['server']}.")
    print(f"Konfiguration: {store.config_path()}")
    return 0


def cmd_run(a) -> int:
    _setup_logging(a.service)
    cfg = store.load()
    if not cfg.get("credential"):
        logging.error("Agent ist nicht registriert – zuerst: neacon-agent enroll --server … --code …")
        return 3
    stop = threading.Event()
    _windows_stop_watcher(stop)
    for sig in (getattr(signal, "SIGTERM", None), getattr(signal, "SIGINT", None)):
        if sig is not None:
            try:
                signal.signal(sig, lambda *_: stop.set())
            except ValueError:
                pass
    agent = core.Agent(cfg, stop, reason_fn=stop_reason)
    _windows_suspend_watcher(agent)
    agent.run()
    return 0


def cmd_status(a) -> int:
    cfg = store.load()
    print(core.describe())
    if not cfg.get("credential"):
        print("Nicht registriert.")
        return 1
    print(f"Server:    {cfg['server']}\nAgent-ID:  {cfg['agent_id']}\nName:      {cfg.get('name', '')}\nKonfig:    {store.config_path()}")
    try:
        t = core.Client(cfg["server"], cfg["credential"], cfg.get("ca_pem", "")).call("GET", "/agent/v1/targets")
        print(f"Verbindung: ok · {len(t.get('assets', []))} Hosts, {len(t.get('monitors', []))} Dienste zugewiesen")
        print(f"Freigegebene Netze: {t.get('allowed_networks', '')}")
        return 0
    except core.AgentError as exc:
        print(f"Verbindung: FEHLER – {exc}")
        return 2


def cmd_inventory(_a) -> int:
    print(json.dumps(inventory.collect(APP_VERSION), indent=2, ensure_ascii=False, default=str))
    return 0


def cmd_unenroll(_a) -> int:
    cfg = store.load()
    if cfg.get("credential"):
        try:
            core.Client(cfg["server"], cfg["credential"], cfg.get("ca_pem", "")).call("POST", "/agent/v1/unenroll", {})
            print("Beim Server abgemeldet.")
        except core.AgentError as exc:
            print(f"Abmelden beim Server nicht möglich ({exc}) – bitte den Agenten dort manuell entfernen.")
    store.remove()
    print("Lokale Zugangsdaten gelöscht.")
    return 0


def cmd_remote_install(args) -> int:
    """Fernwartung mitinstallieren. Windows: Programm laden und ``-fullinstall``; Linux: Dateien nach --dir laden,
    die Installation übernimmt install.sh als root."""
    cfg = store.load()
    if not cfg:
        print("Agent ist nicht registriert – zuerst „enroll“.")
        return 2
    client = core.Client(cfg["server"], cfg["credential"], cfg.get("ca_pem", ""))
    try:
        if sys.platform == "win32":
            target = Path(args.dir or Path(sys.executable).parent) / "NeaconFernwartung.exe"
            n = client.download("/agent/v1/remote/agent?os=windows", target)
            print(f"Fernwartung geladen ({n // 1024} KB), installiere …")
            r = subprocess.run([str(target), "-fullinstall"], capture_output=True, text=True, timeout=300,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            print((r.stdout or "").strip()[-500:])
            if r.returncode not in (0, None):
                print(f"Installation meldet Code {r.returncode}: {(r.stderr or '').strip()[-300:]}")
                return 1
            print("Fernwartung installiert.")
            return 0
        out = Path(args.dir or ".")
        out.mkdir(parents=True, exist_ok=True)
        n = client.download("/agent/v1/remote/agent?os=linux", out / "meshagent")
        (out / "meshagent").chmod(0o755)
        client.download("/agent/v1/remote/settings", out / "meshagent.msh", max_bytes=256 * 1024)
        print(f"Fernwartung geladen ({n // 1024} KB) nach {out}")
        return 0
    except (core.AgentError, OSError, subprocess.SubprocessError) as exc:
        print(f"Fernwartung konnte nicht installiert werden: {exc}")
        return 1


def cmd_apply_update(args) -> int:
    """Linux, nur als root über neacon-agent-update.service."""
    from . import selfupdate
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("apply-update muss als root laufen (neacon-agent-update.service).")
        return 2
    return selfupdate.apply_linux(Path(args.dir))


def cmd_run_scripts(args) -> int:
    """Linux, nur als root über neacon-agent-runner.service: abgelegte Skriptaufträge prüfen und ausführen."""
    from . import scripts
    _setup_logging(False)
    n = scripts.run_pending(Path(args.dir), store.config_dir() / "agent.json")
    print(f"{n} Auftrag/Aufträge bearbeitet.")
    return 0


def cmd_script_key(args) -> int:
    """Installer (root): öffentlichen Skript-Schlüssel beim Server holen und root-eigen ablegen (nur beim ersten Mal)."""
    from . import scripts
    cfg = store.load()
    if not cfg:
        print("Agent ist nicht registriert.")
        return 2
    try:
        key = core.Client(cfg["server"], cfg["credential"], cfg.get("ca_pem", "")).call("GET", "/agent/v1/script-key").get("key", "")
    except core.AgentError as exc:
        print(f"Skript-Schlüssel nicht abrufbar ({exc}) – Skripte sind auf diesem Gerät erst nach erneutem install.sh --upgrade möglich.")
        return 0
    if args.write:
        print("Skript-Schlüssel hinterlegt." if scripts.write_root_key(key, Path(args.write)) else "Skript-Schlüssel war bereits hinterlegt.")
    else:
        print(key)
    return 0


def cmd_software(_args) -> int:
    from . import software
    items = software.collect_software()
    print(json.dumps({"anzahl": len(items), "beispiele": items[:10], "updates": software.collect_updates()}, indent=2, ensure_ascii=False))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="neacon-agent", description=f"Neacon Agent {APP_VERSION} – Nolden.Tech")
    sub = p.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("enroll", help="beim Neacon Server registrieren")
    e.add_argument("--server", required=True)
    e.add_argument("--code", required=True)
    e.add_argument("--ca", help="Stammzertifikat (PEM) bei interner CA")
    e.add_argument("--force", action="store_true")
    r = sub.add_parser("run", help="Dienstbetrieb")
    r.add_argument("--service", action="store_true", help=argparse.SUPPRESS)
    sub.add_parser("status", help="Status und Verbindung prüfen")
    sub.add_parser("inventory", help="Inventar anzeigen")
    sub.add_parser("unenroll", help="abmelden und Zugangsdaten löschen")
    ri = sub.add_parser("remote-install", help="Fernwartung (MeshCentral) mitinstallieren")
    ri.add_argument("--dir", help="Zielordner für den Download")
    au = sub.add_parser("apply-update", help=argparse.SUPPRESS)
    au.add_argument("--dir", default="/etc/neacon-agent/update")
    sub.add_parser("software", help="Software-Inventar und Update-Status anzeigen (ohne Senden)")
    rs = sub.add_parser("run-scripts", help=argparse.SUPPRESS)
    rs.add_argument("--dir", default="/etc/neacon-agent/runner")
    sk = sub.add_parser("script-key", help=argparse.SUPPRESS)
    sk.add_argument("--write", help="Datei (root), in der der Schlüssel abgelegt wird")
    a = p.parse_args(argv)
    return {"enroll": cmd_enroll, "run": cmd_run, "status": cmd_status, "inventory": cmd_inventory,
            "unenroll": cmd_unenroll, "remote-install": cmd_remote_install, "apply-update": cmd_apply_update,
            "software": cmd_software, "run-scripts": cmd_run_scripts, "script-key": cmd_script_key}[a.cmd](a)
