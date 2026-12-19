"""0.9.7: Gesundheitsbericht des Agenten – nur Fakten, bewertet wird am Server.

- Windows: Dienste mit Start „Automatisch“ (auch verzögert), die nicht laufen – ohne Dienste mit Auslöser-Start
  (die starten nur bei Bedarf und beenden sich selbst). Linux: fehlgeschlagene systemd-Units.
- Windows: Microsoft Defender, im Sicherheitscenter registrierte Virenschutz-/Firewall-Produkte, Firewall-Profile.
- Startzeit und – unter Windows – ob das System vor dem letzten Start unerwartet ausging (Ereignis 41 bzw. 6008).

Alles wird nur gelesen. Es wird nichts gestartet, gestoppt oder verändert.
"""
from __future__ import annotations

import json
import logging
import re
import subprocess
import sys
import time

try:
    import psutil  # type: ignore
except Exception:  # pragma: no cover
    psutil = None

NAME_RE = re.compile(r"^[^\x00-\x1f\x7f]{1,120}$")      # Dienstnamen wie MSSQL$SQLEXPRESS zulassen

log = logging.getLogger("neacon.agent")
MAX_STOPPED = 200
SECURITY_EVERY = 1800
NO_WINDOW = 0x08000000

SECURITY_PS = r"""
$ErrorActionPreference='SilentlyContinue'
$r=[ordered]@{}
$mp=Get-MpComputerStatus
if($mp){$r.defender=[ordered]@{am=[bool]$mp.AMServiceEnabled;rtp=[bool]$mp.RealTimeProtectionEnabled;av=[bool]$mp.AntivirusEnabled;age=[int]$mp.AntivirusSignatureAge;mode=[string]$mp.AMRunningMode}}
$r.av=@(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Where-Object {$_} | ForEach-Object {[ordered]@{name=[string]$_.displayName;state=[int]$_.productState}})
$r.fwp=@(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct | Where-Object {$_} | ForEach-Object {[ordered]@{name=[string]$_.displayName;state=[int]$_.productState}})
$r.firewall=@(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object {[ordered]@{name=[string]$_.Name;on=([string]$_.Enabled -eq 'True')}})
$r | ConvertTo-Json -Depth 4 -Compress
"""

BOOT_PS = r"""
$ErrorActionPreference='SilentlyContinue'
$b=[DateTimeOffset]::FromUnixTimeSeconds(%d).LocalDateTime
$e=Get-WinEvent -FilterHashtable @{LogName='System';Id=41,6008;StartTime=$b.AddMinutes(-2);EndTime=$b.AddMinutes(20)} -MaxEvents 1
if($e){'UNCLEAN ' + $e.Id}else{'CLEAN'}
"""


def _powershell(script: str, timeout: int = 90) -> str | None:
    try:
        r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
                           capture_output=True, text=True, timeout=timeout, creationflags=NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired) as exc:
        log.warning("PowerShell-Abfrage fehlgeschlagen: %s", exc)
        return None
    return r.stdout.strip()


# --------------------------------------------------------------------------- Dienste

def _trigger_start(name: str) -> bool:
    """Windows-Dienst mit Auslöser-Start (TriggerInfo)? Der läuft planmäßig nur bei Bedarf."""
    try:
        import winreg  # type: ignore
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"SYSTEM\CurrentControlSet\Services\{name}\TriggerInfo"):
            return True
    except OSError:
        return False
    except Exception:
        return False


def _delayed(name: str) -> bool:
    try:
        import winreg  # type: ignore
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"SYSTEM\CurrentControlSet\Services\{name}") as k:
            return bool(winreg.QueryValueEx(k, "DelayedAutostart")[0])
    except Exception:
        return False


def stopped_services() -> list[dict]:
    out: list[dict] = []
    if sys.platform == "win32":
        if not psutil:
            return out
        try:
            for s in psutil.win_service_iter():
                try:
                    status = str(s.status())
                    if status == "running":
                        continue
                    if str(s.start_type()).lower() != "automatic":
                        continue
                    name = s.name()
                    if not NAME_RE.match(name) or _trigger_start(name):
                        continue
                    out.append({"name": name, "display": s.display_name()[:120], "state": status,
                                "start": "delayed" if _delayed(name) else "auto"})
                except Exception:          # Dienst verschwunden oder kein Zugriff
                    continue
                if len(out) >= MAX_STOPPED:
                    break
        except Exception:
            log.exception("Dienste konnten nicht gelesen werden")
        return out
    try:
        r = subprocess.run(["systemctl", "list-units", "--type=service", "--state=failed", "--no-legend", "--plain", "--no-pager"],
                           capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return out
    for line in r.stdout.splitlines():
        parts = line.split(None, 4)
        if not parts or not parts[0].endswith(".service"):
            continue
        name = parts[0][: -len(".service")]
        if NAME_RE.match(name):
            out.append({"name": name, "display": (parts[4] if len(parts) > 4 else "")[:120], "state": "failed", "start": "failed"})
        if len(out) >= MAX_STOPPED:
            break
    return out


# --------------------------------------------------------------------------- Sicherheit (Windows)

def security() -> dict | None:
    if sys.platform != "win32":
        return None
    raw = _powershell(SECURITY_PS)
    if not raw:
        return None
    try:
        data = json.loads(raw.splitlines()[-1])
    except (ValueError, IndexError):
        log.warning("Sicherheitsstatus nicht lesbar")
        return None
    return data if isinstance(data, dict) else None


# --------------------------------------------------------------------------- Startzeit

def boot_time() -> float | None:
    if psutil:
        try:
            return float(psutil.boot_time())
        except Exception:
            return None
    try:
        with open("/proc/uptime", encoding="utf-8") as f:
            return time.time() - float(f.read().split()[0])
    except (OSError, ValueError):
        return None


def unclean_boot(boot: float | None) -> tuple[bool | None, str]:
    """Windows: Ging das System vor diesem Start unerwartet aus? (Kernel-Power 41 / EventLog 6008)."""
    if sys.platform != "win32" or not boot:
        return None, ""
    out = _powershell(BOOT_PS % int(boot), timeout=60)
    if out is None:
        return None, ""
    if out.startswith("UNCLEAN"):
        eid = out.split()[-1]
        return True, ("Windows meldet: Das System wurde vor dem Start nicht ordnungsgemäß heruntergefahren (Ereignis 41)"
                      if eid == "41" else "Windows meldet: Das letzte Herunterfahren war unerwartet (Ereignis 6008)")
    return False, ""


class Reporter:
    """Sammelt den Bericht; Sicherheit nur alle 30 Minuten, die Startprüfung einmal je Systemstart."""

    def __init__(self) -> None:
        self._sec: tuple[float, dict | None] = (0.0, None)
        self._boot: tuple[float | None, bool | None, str] = (None, None, "")

    def collect(self) -> dict:
        now = time.time()
        if now - self._sec[0] >= SECURITY_EVERY:
            self._sec = (now, security())
        boot = boot_time()
        if boot and (self._boot[0] is None or abs(self._boot[0] - boot) > 120 or self._boot[1] is None):
            flag, text = unclean_boot(boot)
            self._boot = (boot, flag, text)
        return {"stopped": stopped_services(), "security": self._sec[1], "boot": boot,
                "unclean_boot": self._boot[1], "unclean_text": self._boot[2]}
