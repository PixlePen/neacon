"""0.9.4: Skriptaufträge des Neacon Servers ausführen – nur mit gültiger Signatur.

- Der öffentliche Schlüssel des Servers wird beim ersten Kontakt festgehalten (Windows: im geschützten
  Konfigurationsordner; Linux: zusätzlich root-eigen unter /etc/neacon-agent-root/script.pub, vom Installer abgelegt).
- Ein Auftrag gilt nur für genau diesen Agenten, nur bis zum Ablaufzeitpunkt und nur einmal.
- Windows: läuft als SYSTEM im Agenten. Linux: der Agent (ohne Root-Rechte) legt den Auftrag ab, der Root-Dienst
  ``neacon-agent-runner`` prüft die Signatur selbst noch einmal und führt erst dann als root aus.
- Lokal sperrbar: Datei ``no-scripts`` im Konfigurationsordner (Windows) bzw. /etc/neacon-agent-root/no-scripts (Linux).
"""
from __future__ import annotations

import base64
import json
import logging
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

log = logging.getLogger("neacon.agent.scripts")
MAX_OUTPUT = 64 * 1024
ROOT_DIR = Path("/etc/neacon-agent-root")
WORK_DIR = Path("/var/lib/neacon-agent-root")
JOB_RE = re.compile(r"^\d{1,12}\.json$")


class ScriptRefused(Exception):
    pass


# --------------------------------------------------------------------------- Prüfung (Agent und Root-Dienst)

def verify(job: dict, public_key: str, agent_id: int, now: float | None = None) -> dict:
    """Signatur, Empfänger, Ablauf → Auftragsdaten. Wirft ScriptRefused."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if not public_key:
        raise ScriptRefused("Kein Skript-Schlüssel des Servers hinterlegt.")
    try:
        raw = str(job["script"]).encode("utf-8")
        Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key)).verify(base64.b64decode(job["sig"], validate=True), raw)
        data = json.loads(raw)
    except InvalidSignature as exc:
        raise ScriptRefused("Signatur ungültig – Auftrag stammt nicht vom eigenen Neacon Server.") from exc
    except (KeyError, TypeError, ValueError) as exc:
        raise ScriptRefused("Auftrag unvollständig.") from exc
    if data.get("v") != 1 or data.get("kind") != "script":
        raise ScriptRefused("Unbekanntes Auftragsformat.")
    if int(data.get("agent_id") or 0) != int(agent_id):
        raise ScriptRefused("Auftrag ist für ein anderes Gerät bestimmt.")
    if job.get("id") is not None and int(data.get("job_id") or 0) != int(job["id"]):
        raise ScriptRefused("Auftragsnummer passt nicht.")
    if float(data.get("expires") or 0) < (now or time.time()):
        raise ScriptRefused("Auftrag ist abgelaufen.")
    if data.get("shell") not in ("powershell", "cmd", "bash", "sh"):
        raise ScriptRefused("Unbekannte Skriptsprache.")
    timeout = int(data.get("timeout") or 0)
    if not 5 <= timeout <= 3600:
        raise ScriptRefused("Ungültige Laufzeit.")
    return data


def _trim(text: str) -> str:
    b = text.encode("utf-8", "replace")
    if len(b) <= MAX_OUTPUT:
        return text
    return "… (gekürzt)\n" + b[-MAX_OUTPUT:].decode("utf-8", "ignore")


# --------------------------------------------------------------------------- Ausführen

def execute(data: dict, workdir: Path) -> tuple[int | None, str]:
    """Skript ausführen → (Rückgabewert, Ausgabe). Zeitüberschreitung → (None, Ausgabe + Hinweis)."""
    shell, body, timeout = data["shell"], data["body"], int(data["timeout"])
    workdir.mkdir(parents=True, exist_ok=True)
    win = sys.platform == "win32"
    if shell == "powershell":
        if not win:
            raise ScriptRefused("PowerShell-Skripte nur unter Windows.")
        path = workdir / f"neacon-{data['job_id']}.ps1"
        path.write_text("[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n$ProgressPreference = 'SilentlyContinue'\n"
                        + body, encoding="utf-8-sig")
        cmd = ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(path)]
    elif shell == "cmd":
        if not win:
            raise ScriptRefused("cmd-Skripte nur unter Windows.")
        path = workdir / f"neacon-{data['job_id']}.cmd"
        path.write_text("@chcp 65001 >nul\r\n" + body.replace("\n", "\r\n"), encoding="utf-8")
        cmd = ["cmd.exe", "/d", "/c", str(path)]
    else:
        if win:
            raise ScriptRefused("Bash/sh-Skripte nur unter Linux.")
        path = workdir / f"neacon-{data['job_id']}.sh"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o700)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(body)
        cmd = ["/bin/bash" if shell == "bash" else "/bin/sh", str(path)]
    env = None
    if not win:
        env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root", "LANG": "C.UTF-8",
               "LC_ALL": "C.UTF-8", "NEACON_JOB": str(data["job_id"])}
    kw = {"creationflags": 0x00000200 | 0x08000000} if win else {"start_new_session": True}   # NEW_PROCESS_GROUP | NO_WINDOW
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                             cwd=str(workdir), env=env, **kw)
        try:
            out, _ = p.communicate(timeout=timeout)
            return p.returncode, _trim(out.decode("utf-8", "replace"))
        except subprocess.TimeoutExpired:
            _kill_tree(p, win)
            out, _ = p.communicate(timeout=10)
            return None, _trim(out.decode("utf-8", "replace") + f"\n\n[Neacon] Abgebrochen nach {timeout} Sekunden (Zeitlimit).")
    finally:
        try:
            path.unlink()
        except OSError:
            pass


def _kill_tree(p: subprocess.Popen, win: bool) -> None:
    try:
        if win:
            subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"], capture_output=True, timeout=30,
                           creationflags=0x08000000)
        else:
            os.killpg(p.pid, signal.SIGKILL)
    except (OSError, subprocess.SubprocessError):
        p.kill()


# --------------------------------------------------------------------------- Agent-Seite

def capability(cfg_dir: Path) -> str:
    """Für den Heartbeat: 'ok' oder Grund, warum hier keine Skripte laufen."""
    if sys.platform == "win32":
        return "lokal gesperrt" if (cfg_dir / "no-scripts").exists() else "ok"
    if (ROOT_DIR / "no-scripts").exists():
        return "lokal gesperrt"
    if not (ROOT_DIR / "script.pub").exists() or not os.access(cfg_dir / "runner" / "in", os.W_OK):
        return "Root-Dienst fehlt (install.sh --upgrade)"
    return "ok"


def run_job(agent, job: dict) -> None:
    """Im Agenten: prüfen, ausführen (Windows) bzw. an den Root-Dienst übergeben (Linux), Ergebnis melden."""
    from . import store
    path = f"/agent/v1/jobs/{job['id']}"
    cfg = agent.cfg
    try:
        if agent.script_key_changed:
            raise ScriptRefused("Der Skript-Schlüssel des Servers hat sich geändert – aus Sicherheitsgründen gesperrt. "
                                "Agent neu registrieren, falls der Server neu aufgesetzt wurde.")
        cap = capability(store.config_dir())
        if cap != "ok":
            raise ScriptRefused(f"Auf diesem Gerät nicht möglich: {cap}.")
        data = verify(job, cfg.get("script_key", ""), cfg["agent_id"])
    except ScriptRefused as exc:
        log.warning("Skriptauftrag %s abgelehnt: %s", job.get("id"), exc)
        agent._job_call(path, {"state": "failed", "refused": True, "error": str(exc)})
        return
    log.info("Skript „%s“ (Auftrag %s) wird ausgeführt", data.get("name"), job["id"])
    agent._job_call(path, {"state": "running"})
    try:
        if sys.platform == "win32":
            code, output = execute(data, store.config_dir() / "scripts")
        else:
            code, output = _via_root(job, data, store.config_dir() / "runner", agent.stop)
        agent._job_call(path, {"state": "done", "exit_code": code, "output": output,
                               **({"error": f"Zeitlimit von {data['timeout']} s überschritten."} if code is None else {})})
    except ScriptRefused as exc:
        agent._job_call(path, {"state": "failed", "refused": True, "error": str(exc)})
    except Exception as exc:  # noqa: BLE001
        log.exception("Skriptauftrag %s fehlgeschlagen", job["id"])
        agent._job_call(path, {"state": "failed", "error": f"Technischer Fehler: {type(exc).__name__}: {exc}"[:300]})


def _via_root(job: dict, data: dict, runner: Path, stop) -> tuple[int | None, str]:
    inbox, outbox = runner / "in", runner / "out"
    name = f"{int(job['id'])}.json"
    tmp = inbox / f".{name}.tmp"
    tmp.write_text(json.dumps({"id": job["id"], "script": job["script"], "sig": job["sig"]}), encoding="utf-8")
    os.replace(tmp, inbox / name)
    deadline = time.time() + int(data["timeout"]) + 120
    while time.time() < deadline and not stop.is_set():
        res = outbox / name
        if res.exists():
            try:
                doc = json.loads(res.read_text(encoding="utf-8"))
            finally:
                try:
                    res.unlink()
                except OSError:
                    pass
            if doc.get("refused"):
                raise ScriptRefused(str(doc.get("error") or "vom Root-Dienst abgelehnt"))
            return doc.get("exit_code"), str(doc.get("output") or "")
        time.sleep(1.0)
    raise ScriptRefused("Der Root-Dienst hat nicht geantwortet (läuft neacon-agent-runner.path?).")


# --------------------------------------------------------------------------- Linux: Root-Dienst

def run_pending(runner: Path, cfg_file: Path) -> int:
    """Vom Root-Dienst aufgerufen: alle abgelegten Aufträge prüfen und ausführen."""
    if os.geteuid() != 0:
        raise SystemExit("run-scripts muss als root laufen (neacon-agent-runner.service).")
    try:
        pub = (ROOT_DIR / "script.pub").read_text().strip()
        agent_id = int(json.loads(cfg_file.read_text())["agent_id"])
    except (OSError, ValueError, KeyError) as exc:
        log.error("Skript-Schlüssel oder Agent-Konfiguration fehlt: %s", exc)
        return 0
    inbox, outbox = runner / "in", runner / "out"
    owner = os.stat(outbox)
    WORK_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    n = 0
    for entry in sorted(os.listdir(inbox)):
        if not JOB_RE.match(entry):
            continue
        src = inbox / entry
        try:
            fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as fh:
                raw = fh.read(512 * 1024 + 1)
            os.unlink(src)
        except OSError:
            continue
        result: dict
        try:
            if len(raw) > 512 * 1024:
                raise ScriptRefused("Auftrag zu groß.")
            job = json.loads(raw)
            if f"{int(job['id'])}.json" != entry:
                raise ScriptRefused("Auftragsnummer passt nicht.")
            if (ROOT_DIR / "no-scripts").exists():
                raise ScriptRefused("Skripte sind auf diesem Gerät lokal gesperrt.")
            data = verify(job, pub, agent_id)
            log.info("Root-Dienst führt Skript „%s“ (Auftrag %s) aus", data.get("name"), job["id"])
            code, output = execute(data, WORK_DIR)
            result = {"exit_code": code, "output": output}
        except ScriptRefused as exc:
            result = {"refused": True, "error": str(exc)}
        except (ValueError, KeyError, TypeError):
            result = {"refused": True, "error": "Auftrag unlesbar."}
        dst = outbox / entry
        try:
            if dst.is_symlink():
                dst.unlink()
            fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(result, fh)
            os.chown(dst, owner.st_uid, owner.st_gid)
        except OSError as exc:
            log.error("Ergebnis für %s nicht schreibbar: %s", entry, exc)
        n += 1
    return n


def write_root_key(server_key: str, target: Path = ROOT_DIR / "script.pub") -> bool:
    """Installer (root): Schlüssel fest hinterlegen – nur, wenn noch keiner da ist."""
    if target.exists():
        return False
    base64.b64decode(server_key, validate=True)
    target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=target.parent)
    with os.fdopen(fd, "w") as fh:
        fh.write(server_key.strip() + "\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, target)
    return True
