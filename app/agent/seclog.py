"""1.1: Sicherheitsereignisse für das SIEM des Neacon Servers – nur lesen, nur ausgewählte Ereignisse.

- Windows (Dienst läuft als SYSTEM): Ereignisprotokoll „Security“ (Anmeldungen, Konten, Gruppen, Sperren, Protokoll
  gelöscht), „System“ (neuer Dienst, Protokoll gelöscht) und Microsoft Defender (Funde, Echtzeitschutz aus).
  Erfolgreiche Anmeldungen nur an der Konsole, per Remote Desktop, Entsperren und mit zwischengespeicherten Daten –
  keine Dienst- und Netzwerkanmeldungen, die zu Tausenden entstehen.
- Linux: Journal von sshd, sudo, su und der Kontoverwaltung (Dienstbenutzer in der Gruppe systemd-journal).
- Syslog von Netzwerkgeräten (UDP) – nur bei Standort-Proben, nur aus den freigegebenen Netzen.

Gesammelt wird erst, wenn eine Organisation das SIEM einschaltet (Antwort auf den Heartbeat). Ausgewertet wird am Server.
Es wird nur ab dem Einschalten gelesen, nichts aus der Vergangenheit.
"""
from __future__ import annotations

import json
import logging
import re
import socket
import subprocess
import sys
import threading
import time

from . import store

log = logging.getLogger("neacon.agent")
NO_WINDOW = 0x08000000
PER_LOG = 300            # Ereignisse je Protokoll und Runde
MAX_BACKLOG = 5000       # mehr Rückstand wird übersprungen (gezählt) statt nachgeholt
MAX_QUEUE = 2000
MAX_LINE = 2048

WIN_LOGS = {
    "Security": "(System[(EventID=4625 or EventID=4720 or EventID=4726 or EventID=4728 or EventID=4732 or EventID=4756 or "
                "EventID=4740 or EventID=1102) and EventRecordID>{rec}]) or (System[EventID=4624 and EventRecordID>{rec}] and "
                "EventData[Data[@Name='LogonType']='2' or Data[@Name='LogonType']='7' or Data[@Name='LogonType']='10' or "
                "Data[@Name='LogonType']='11'])",
    "System": "System[(EventID=7045 or EventID=104) and EventRecordID>{rec}]",
    "Microsoft-Windows-Windows Defender/Operational": "System[(EventID=1116 or EventID=1117 or EventID=5001) and EventRecordID>{rec}]",
}

WIN_PS = r"""
$ErrorActionPreference='SilentlyContinue'
$out=[ordered]@{}
foreach($q in $Q){
  $log=$q[0]; $rec=[long]$q[1]; $x=$q[2]
  $r=[ordered]@{last=$null; events=@(); error=''}
  try { $r.last=(Get-WinEvent -LogName $log -MaxEvents 1 -ErrorAction Stop).RecordId } catch { $r.error=$_.Exception.Message; $out[$log]=$r; continue }
  if($rec -ge 0 -and $r.last -gt $rec){
    $ev=@(Get-WinEvent -LogName $log -FilterXPath $x -Oldest -MaxEvents %(per)d -ErrorAction SilentlyContinue)
    $r.events=@($ev | ForEach-Object {
      $xml=[xml]$_.ToXml(); $d=[ordered]@{}
      foreach($n in $xml.Event.EventData.Data){ if($n.Name){ $d[$n.Name]=[string]$n.'#text' } }
      if($xml.Event.UserData){ foreach($c in $xml.Event.UserData.FirstChild.ChildNodes){ $d[$c.LocalName]=[string]$c.InnerText } }
      [ordered]@{id=$_.Id; rec=$_.RecordId; at=$_.TimeCreated.ToUniversalTime().ToString('o'); data=$d}
    })
  }
  $out[$log]=$r
}
$out | ConvertTo-Json -Depth 6 -Compress
"""

JOURNAL_MATCH = ["_COMM=sshd", "+", "_COMM=sshd-session", "+", "_COMM=sudo", "+", "_COMM=su", "+", "_COMM=useradd", "+",
                 "_COMM=userdel", "+", "_COMM=usermod", "+", "_COMM=gpasswd", "+", "_COMM=groupadd", "+", "_COMM=passwd"]


def _clip(v, n: int = 300) -> str:
    return " ".join(str(v or "").replace("\x00", "").split())[:n]


# --------------------------------------------------------------------------- Windows

def _ps_quote(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def windows_script(bookmarks: dict[str, int]) -> str:
    rows = ",".join(f"@({_ps_quote(name)},{int(bookmarks.get(name, -1))},{_ps_quote("*[" + xp.format(rec=int(max(0, bookmarks.get(name, 0)))) + "]")})"
                    for name, xp in WIN_LOGS.items())
    return f"$Q=@({rows})\n" + WIN_PS % {"per": PER_LOG}


def parse_windows(raw: str, bookmarks: dict[str, int]) -> tuple[list[dict], dict[str, int], dict]:
    """PowerShell-Ausgabe → (Ereignisse, neue Lesezeichen, Status)."""
    try:
        doc = json.loads(raw.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return [], bookmarks, {"ok": False, "error": "Ereignisprotokoll nicht lesbar"}
    events, marks, errors, skipped = [], dict(bookmarks), [], 0
    for name in WIN_LOGS:
        r = doc.get(name) if isinstance(doc, dict) else None
        if not isinstance(r, dict):
            continue
        last = r.get("last")
        if r.get("error") and last is None:
            if name == "Security":
                errors.append(f"{name}: {_clip(r['error'], 160)}")
            continue                                   # Defender fehlt z. B. auf Servern ohne Defender
        last = int(last or 0)
        prev = marks.get(name, -1)
        if prev < 0 or last < prev:                    # erstes Mal oder Protokoll neu angelegt: ab jetzt
            marks[name] = last
            continue
        items = r.get("events") or []
        items = [items] if isinstance(items, dict) else items
        top = prev
        for e in items:
            if not isinstance(e, dict) or not isinstance(e.get("rec"), int):
                continue
            top = max(top, e["rec"])
            data = e.get("data") if isinstance(e.get("data"), dict) else {}
            events.append({"src": "win", "log": name, "id": int(e.get("id") or 0), "at": _clip(e.get("at"), 40),
                           "data": {_clip(k, 60): _clip(v) for k, v in list(data.items())[:40]}})
        if len(items) < PER_LOG:
            top = last                                 # alles gelesen, auch nicht passende Einträge überspringen
        elif last - top > MAX_BACKLOG:
            skipped += last - top
            top = last
        marks[name] = top
    return events, marks, {"ok": not errors, "error": "; ".join(errors), "skipped": skipped}


def collect_windows(bookmarks: dict[str, int]) -> tuple[list[dict], dict[str, int], dict]:
    try:
        r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                            windows_script(bookmarks)], capture_output=True, text=True, timeout=120, creationflags=NO_WINDOW,
                           encoding="utf-8", errors="replace")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [], bookmarks, {"ok": False, "error": f"PowerShell: {exc}"}
    return parse_windows(r.stdout, bookmarks)


# --------------------------------------------------------------------------- Linux

def parse_journal(out: str) -> tuple[list[dict], str]:
    """``journalctl -o json`` → (Ereignisse, letzter Cursor)."""
    events, cursor = [], ""
    for line in out.splitlines():
        try:
            j = json.loads(line)
        except ValueError:
            continue
        if not isinstance(j, dict):
            continue
        cursor = str(j.get("__CURSOR") or cursor)
        msg = j.get("MESSAGE")
        if isinstance(msg, list):                      # Nachricht mit Sonderzeichen kommt als Byte-Liste
            try:
                msg = bytes(msg).decode("utf-8", "replace")
            except (ValueError, TypeError):
                msg = ""
        try:
            at = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(int(j.get("__REALTIME_TIMESTAMP") or 0) / 1e6)) + "Z"
        except (ValueError, TypeError):
            at = ""
        events.append({"src": "journal", "comm": _clip(j.get("_COMM") or j.get("SYSLOG_IDENTIFIER"), 40), "at": at,
                       "msg": _clip(msg, 500)})
    return events, cursor


def collect_journal(cursor: str) -> tuple[list[dict], str, dict]:
    base = ["journalctl", "--no-pager", "-q"]
    try:
        if not cursor:                                 # erstes Mal: nur die Stelle merken
            r = subprocess.run(base + ["-n", "0", "--show-cursor"], capture_output=True, text=True, timeout=30)
            m = re.search(r"cursor:\s*(\S+)", r.stdout)
            if not m:
                r = subprocess.run(base + ["-n", "1", "-o", "json"], capture_output=True, text=True, timeout=30)
                m = re.search(r'"__CURSOR"\s*:\s*"([^"]+)"', r.stdout)
            return [], (m.group(1) if m else ""), _journal_status(r.stderr)
        r = subprocess.run(base + ["-o", "json", "--after-cursor", cursor, "-n", str(PER_LOG)] + JOURNAL_MATCH,
                           capture_output=True, text=True, timeout=60)
    except FileNotFoundError:
        return [], cursor, {"ok": False, "error": "journalctl fehlt (System ohne systemd-journald)"}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [], cursor, {"ok": False, "error": f"journalctl: {exc}"}
    events, last = parse_journal(r.stdout)
    return events, last or cursor, _journal_status(r.stderr)


def _journal_status(stderr: str) -> dict:
    if "insufficient permissions" in stderr or "not seeing messages from other users" in stderr.lower():
        return {"ok": False, "error": "keine Leserechte für das Journal – Agent mit „install.sh --upgrade“ aktualisieren"}
    return {"ok": True, "error": ""}


# --------------------------------------------------------------------------- Syslog

class SyslogReceiver(threading.Thread):
    def __init__(self, port: int, allow, queue: list, lock: threading.Lock) -> None:
        super().__init__(name="neacon-syslog", daemon=True)
        self.port, self.allow, self.queue, self.lock = port, allow, queue, lock
        self.stop = threading.Event()
        self.error = ""
        self.dropped = 0
        self.sock: socket.socket | None = None

    def bind(self) -> bool:
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sock.bind(("0.0.0.0", self.port))
            self.sock.settimeout(1.0)
            return True
        except OSError as exc:
            self.error = f"UDP {self.port}: {exc}"
            log.warning("Syslog-Empfang nicht möglich: %s", self.error)
            return False

    def run(self) -> None:
        window, count = int(time.time()), 0
        while not self.stop.is_set():
            try:
                data, (ip, _port) = self.sock.recvfrom(8192)
            except TimeoutError:
                continue
            except OSError:
                break
            now = int(time.time())
            if now != window:
                window, count = now, 0
            count += 1
            if count > 300 or (self.allow and not self.allow(ip)):
                self.dropped += count > 300
                continue
            line = data[:MAX_LINE].decode("utf-8", "replace").strip("\x00\r\n ")
            if not line:
                continue
            with self.lock:
                if len(self.queue) < MAX_QUEUE:
                    self.queue.append({"src": "syslog", "ip": ip, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "line": line})
                else:
                    self.dropped += 1
        if self.sock:
            self.sock.close()


# --------------------------------------------------------------------------- Ablauf

class Collector:
    """Hält Lesezeichen (Datei ``seclog.json`` im Konfigurationsordner) und sammelt je Runde."""

    def __init__(self) -> None:
        self.state = self._load()
        self.lock = threading.Lock()
        self.syslog_queue: list[dict] = []
        self.syslog: SyslogReceiver | None = None
        self.syslog_port = 0

    def _path(self):
        return store.config_dir() / "seclog.json"

    def _load(self) -> dict:
        try:
            data = json.loads(self._path().read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save(self) -> None:
        try:
            p = self._path()
            tmp = p.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.state), encoding="utf-8")
            tmp.replace(p)
        except OSError as exc:
            log.warning("SIEM-Lesezeichen nicht gespeichert: %s", exc)

    def reset(self) -> None:
        """SIEM ausgeschaltet: beim Wiedereinschalten nichts Altes nachliefern."""
        if self.state:
            self.state = {}
            self._save()

    def collect(self) -> tuple[list[dict], dict]:
        if sys.platform == "win32":
            events, marks, status = collect_windows(self.state.get("win") or {})
            self.state["win"] = marks
            status["source"] = "windows"
        else:
            events, cursor, status = collect_journal(str(self.state.get("cursor") or ""))
            self.state["cursor"] = cursor
            status["source"] = "journal"
        return events, status

    def commit(self) -> None:
        self._save()

    def syslog_config(self, port: int, allow) -> None:
        port = port if 0 < port < 65536 else 0
        if self.syslog and (not port or port != self.syslog_port):
            self.syslog.stop.set()
            self.syslog = None
        if port and self.syslog is None and port != -self.syslog_port:
            rx = SyslogReceiver(port, allow, self.syslog_queue, self.lock)
            if rx.bind():
                rx.start()
                self.syslog, self.syslog_port = rx, port
            else:
                self.syslog_port = -port                # nicht jede Minute erneut versuchen
                self.syslog_error = rx.error

    def take_syslog(self) -> tuple[list[dict], dict]:
        with self.lock:
            batch, self.syslog_queue[:] = self.syslog_queue[:500], self.syslog_queue[500:]
        st = {"port": abs(self.syslog_port), "running": self.syslog is not None,
              "error": "" if self.syslog else getattr(self, "syslog_error", ""), "dropped": self.syslog.dropped if self.syslog else 0}
        return batch, st
