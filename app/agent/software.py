"""0.9.4: Software-Inventar und Update-Status – nur lesend, der Agent installiert nichts.

Windows: installierte Programme aus der Registry (Uninstall-Schlüssel, 64 und 32 Bit), ausstehende Updates über die
Windows-Update-Schnittstelle (nur Suche), „Neustart ausstehend“ aus der Registry.
Linux: Pakete über dpkg bzw. rpm, ausstehende Updates über apt (Simulation) bzw. dnf (nur Zwischenspeicher),
„Neustart nötig“ über /run/reboot-required bzw. needs-restarting.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone

log = logging.getLogger("neacon.agent.software")
MAX_ITEMS = 5000
MAX_TITLES = 60


def _run(cmd: list[str], timeout: int = 120, stdin: str | None = None) -> tuple[int, str]:
    env = {**os.environ, "LC_ALL": "C", "LANG": "C"}
    kw = {}
    if sys.platform == "win32":
        kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env, input=stdin, **kw)
    return p.returncode, p.stdout


# --------------------------------------------------------------------------- Software

def _win_software() -> list[dict]:
    import winreg
    out: dict[tuple, dict] = {}
    roots = [(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_WOW64_64KEY),
             (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_WOW64_32KEY)]
    for hive, path, view in roots:
        try:
            base = winreg.OpenKey(hive, path, 0, winreg.KEY_READ | view)
        except OSError:
            continue
        with base:
            for i in range(winreg.QueryInfoKey(base)[0]):
                try:
                    with winreg.OpenKey(base, winreg.EnumKey(base, i)) as k:
                        def q(name, default=""):
                            try:
                                return winreg.QueryValueEx(k, name)[0]
                            except OSError:
                                return default
                        name = str(q("DisplayName") or "").strip()
                        if not name or q("SystemComponent", 0) == 1 or q("ParentKeyName") or q("ReleaseType") in ("Update", "Hotfix", "Security Update"):
                            continue
                        inst = str(q("InstallDate") or "")
                        item = {"name": name[:200], "version": str(q("DisplayVersion") or "")[:80],
                                "publisher": str(q("Publisher") or "")[:120],
                                "installed": f"{inst[:4]}-{inst[4:6]}-{inst[6:8]}" if re.fullmatch(r"\d{8}", inst) else ""}
                        out[(item["name"].lower(), item["version"])] = item
                except OSError:
                    continue
    return list(out.values())


def _linux_software() -> list[dict]:
    if shutil.which("rpm") and not shutil.which("dpkg-query"):
        rc, txt = _run(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\t%{INSTALLTIME}\n"])
        items = []
        for line in txt.splitlines():
            parts = line.split("\t")
            if len(parts) >= 4 and parts[0] and not parts[0].startswith("gpg-pubkey"):
                ts = int(parts[3]) if parts[3].isdigit() else 0
                items.append({"name": parts[0][:200], "version": parts[1][:80],
                              "publisher": "" if parts[2] == "(none)" else parts[2][:120],
                              "installed": datetime.fromtimestamp(ts, timezone.utc).date().isoformat() if ts else ""})
        return items
    if shutil.which("dpkg-query"):
        rc, txt = _run(["dpkg-query", "-W", "-f", "${binary:Package}\t${Version}\t${Maintainer}\t${db:Status-Abbrev}\n"])
        items = []
        for line in txt.splitlines():
            parts = line.split("\t")
            if len(parts) >= 4 and parts[3].startswith("ii"):
                items.append({"name": parts[0][:200], "version": parts[1][:80],
                              "publisher": re.sub(r"\s*<.*>", "", parts[2])[:120], "installed": ""})
        return items
    return []


def collect_software() -> list[dict]:
    try:
        items = _win_software() if sys.platform == "win32" else _linux_software()
    except Exception:
        log.exception("Software-Inventar konnte nicht gelesen werden")
        return []
    items.sort(key=lambda i: (i["name"].lower(), i["version"]))
    return items[:MAX_ITEMS]


def software_hash(items: list[dict]) -> str:
    return hashlib.sha256(json.dumps(items, sort_keys=True).encode()).hexdigest()[:32]


# --------------------------------------------------------------------------- Updates

WIN_UPDATE_PS = r"""
$ErrorActionPreference = 'Stop'
$r = @{ pending = 0; security = 0; titles = @(); last_installed = $null; error = '' }
try {
  $s = New-Object -ComObject Microsoft.Update.Session
  $q = $s.CreateUpdateSearcher()
  $res = $q.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  foreach ($u in $res.Updates) {
    $r.pending++
    $sec = ($u.MsrcSeverity -in @('Critical','Important')) -or (@($u.Categories | Where-Object { $_.Name -match 'Security' }).Count -gt 0)
    if ($sec) { $r.security++ }
    if ($r.titles.Count -lt 60) { $r.titles += ($(if ($sec) { '[Sicherheit] ' } else { '' }) + $u.Title) }
  }
  $n = $q.GetTotalHistoryCount()
  if ($n -gt 0) {
    $h = $q.QueryHistory(0, [Math]::Min($n, 100)) | Where-Object { $_.ResultCode -eq 2 -and $_.Operation -eq 1 } | Sort-Object Date -Descending | Select-Object -First 1
    if ($h) { $r.last_installed = $h.Date.ToUniversalTime().ToString('o') }
  }
} catch { $r.error = $_.Exception.Message }
$r | ConvertTo-Json -Compress
"""


def _win_reboot_pending() -> bool:
    import winreg
    for path in (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
                 r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"):
        try:
            winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY).Close()
            return True
        except OSError:
            continue
    return False


def _win_updates() -> dict:
    out = {"source": "Windows Update", "reboot_required": _win_reboot_pending()}
    try:
        rc, txt = _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "-"],
                       timeout=900, stdin=WIN_UPDATE_PS)
        data = json.loads(txt.strip().splitlines()[-1]) if txt.strip() else {}
    except (subprocess.TimeoutExpired, ValueError, IndexError, OSError) as exc:
        return {**out, "error": f"Windows Update nicht abfragbar: {exc}"[:300]}
    titles = data.get("titles") or []
    if isinstance(titles, str):
        titles = [titles]
    return {**out, "pending": int(data.get("pending") or 0), "security": int(data.get("security") or 0),
            "titles": [str(t)[:200] for t in titles][:MAX_TITLES], "last_installed": data.get("last_installed"),
            "error": str(data.get("error") or "")[:300]}


def _linux_updates() -> dict:
    out = {"pending": 0, "security": 0, "titles": [], "reboot_required": False, "last_installed": None, "error": ""}
    try:
        if shutil.which("apt-get"):
            out["source"] = "apt"
            rc, txt = _run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"], timeout=300)
            for line in txt.splitlines():
                m = re.match(r"Inst (\S+) (?:\[[^\]]*\] )?\((\S+) ([^)]*)\)", line)
                if m:
                    out["pending"] += 1
                    sec = "security" in m.group(3).lower()
                    out["security"] += sec
                    if len(out["titles"]) < MAX_TITLES:
                        out["titles"].append(f"{'[Sicherheit] ' if sec else ''}{m.group(1)} {m.group(2)}")
            out["reboot_required"] = os.path.exists("/run/reboot-required") or os.path.exists("/var/run/reboot-required")
            try:
                ts = os.path.getmtime("/var/lib/dpkg/status")
                out["last_installed"] = datetime.fromtimestamp(ts, timezone.utc).isoformat()
            except OSError:
                pass
        elif shutil.which("dnf"):
            out["source"] = "dnf"
            rc, txt = _run(["dnf", "-q", "--cacheonly", "check-update"], timeout=300)
            for line in txt.splitlines():
                parts = line.split()
                if len(parts) == 3 and "." in parts[0] and not line.startswith(("Obsoleting", "Last metadata", " ")):
                    out["pending"] += 1
                    if len(out["titles"]) < MAX_TITLES:
                        out["titles"].append(f"{parts[0].rsplit('.', 1)[0]} {parts[1]}")
            try:
                rc2, sec = _run(["dnf", "-q", "--cacheonly", "updateinfo", "list", "--security"], timeout=300)
                out["security"] = len({line.split()[-1] for line in sec.splitlines() if line.strip() and len(line.split()) >= 3})
            except (subprocess.TimeoutExpired, OSError):
                pass
            for cmd in (["needs-restarting", "-r"], ["dnf", "-q", "needs-restarting", "-r"]):
                if shutil.which(cmd[0]):
                    try:
                        rc3, _ = _run(cmd, timeout=60)
                        out["reboot_required"] = rc3 == 1
                        break
                    except (subprocess.TimeoutExpired, OSError):
                        continue
            try:
                rc4, txt4 = _run(["rpm", "-qa", "--last"], timeout=60)
                first = txt4.splitlines()[0] if txt4 else ""
                m = re.search(r"\s{2,}(.+)$", first)
                if m:
                    out["last_installed_text"] = m.group(1).strip()[:60]
            except (subprocess.TimeoutExpired, OSError):
                pass
        else:
            out["source"] = "unbekannt"
            out["error"] = "Keine unterstützte Paketverwaltung (apt oder dnf) gefunden."
    except (subprocess.TimeoutExpired, OSError) as exc:
        out["error"] = f"Update-Status nicht abfragbar: {exc}"[:300]
    return out


def collect_updates() -> dict:
    try:
        data = _win_updates() if sys.platform == "win32" else _linux_updates()
    except Exception as exc:  # noqa: BLE001
        log.exception("Update-Status konnte nicht gelesen werden")
        data = {"error": str(exc)[:300]}
    data["checked_at"] = datetime.now(timezone.utc).isoformat()
    return data
