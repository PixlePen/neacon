"""Messwerte des Agenten (0.9.0): CPU, RAM, Laufwerke, Netzwerk, Laufzeit und überwachte Dienste;
ab 0.9.7 auch Auslagerung/Swap, Systemlast je Kern (Linux) und die Uhrzeit des Geräts (für die Abweichung).

Alles wird nur gelesen. Dienste werden ausschließlich abgefragt (Zustand), nie gestartet oder gestoppt.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
import time

try:
    import psutil  # type: ignore
except Exception:  # pragma: no cover
    psutil = None

from .inventory import SKIP_FS

SERVICE_RE = re.compile(r"^[A-Za-z0-9_.@:\- ]{1,120}$")
MAX_SERVICE_LIST = 400


def disk_key(mount: str) -> str:
    """Windows ``C:\\`` → ``C:``; Linux bleibt der Pfad."""
    if sys.platform == "win32" and len(mount) >= 2 and mount[1] == ":":
        return mount[:2].upper()
    return mount


class Sampler:
    """Hält die Zählerstände zwischen zwei Messungen (CPU-Zeit, Netzwerkbytes)."""

    def __init__(self) -> None:
        self._cpu_prev: tuple[float, float] | None = None
        self._net_prev: tuple[float, int, int] | None = None
        if psutil:
            psutil.cpu_percent(interval=None)   # erster Aufruf startet die Messung

    # ---------------------------------------------- CPU
    def cpu(self) -> float | None:
        if psutil:
            return float(psutil.cpu_percent(interval=None))
        try:
            with open("/proc/stat", encoding="utf-8") as f:
                parts = [float(x) for x in f.readline().split()[1:]]
        except (OSError, ValueError):
            return None
        idle, total = parts[3] + (parts[4] if len(parts) > 4 else 0), sum(parts)
        prev, self._cpu_prev = self._cpu_prev, (idle, total)
        if not prev or total <= prev[1]:
            return None
        return 100.0 * (1 - (idle - prev[0]) / (total - prev[1]))

    # ---------------------------------------------- RAM
    @staticmethod
    def mem() -> float | None:
        if psutil:
            return float(psutil.virtual_memory().percent)
        info = {}
        try:
            with open("/proc/meminfo", encoding="utf-8") as f:
                for line in f:
                    k, v = line.split(":", 1)
                    info[k] = int(v.split()[0])
            return 100.0 * (1 - info["MemAvailable"] / info["MemTotal"])
        except (OSError, KeyError, ValueError, ZeroDivisionError):
            return None

    # ---------------------------------------------- Laufwerke
    @staticmethod
    def disks() -> dict[str, dict]:
        out: dict[str, dict] = {}
        mounts = []
        if psutil:
            mounts = [p.mountpoint for p in psutil.disk_partitions(all=False)
                      if p.fstype.lower() not in SKIP_FS and "cdrom" not in p.opts and p.fstype]
        else:
            try:
                with open("/proc/mounts", encoding="utf-8") as f:
                    for line in f:
                        dev, mount, fs = line.split()[:3]
                        if fs not in SKIP_FS and dev.startswith("/dev/"):
                            mounts.append(mount)
            except OSError:
                pass
        for m in mounts[:20]:
            try:
                u = psutil.disk_usage(m) if psutil else shutil.disk_usage(m)
            except (OSError, PermissionError):
                continue
            if u.total <= 0:
                continue
            out[disk_key(m)] = {"total": int(u.total), "free": int(u.free), "pct": 100.0 * (u.total - u.free) / u.total}
        return out

    # ---------------------------------------------- Netzwerk (Bytes/s über alle Adapter außer Loopback)
    def net(self) -> tuple[float | None, float | None]:
        rx = tx = 0
        if psutil:
            for name, c in psutil.net_io_counters(pernic=True).items():
                if name.lower().startswith(("lo", "loopback")):
                    continue
                rx += c.bytes_recv
                tx += c.bytes_sent
        else:
            try:
                with open("/proc/net/dev", encoding="utf-8") as f:
                    for line in f.readlines()[2:]:
                        name, data = line.split(":", 1)
                        if name.strip() == "lo":
                            continue
                        cols = data.split()
                        rx += int(cols[0])
                        tx += int(cols[8])
            except (OSError, ValueError, IndexError):
                return None, None
        now = time.monotonic()
        prev, self._net_prev = self._net_prev, (now, rx, tx)
        if not prev or now <= prev[0] or rx < prev[1] or tx < prev[2]:
            return None, None
        dt = now - prev[0]
        return (rx - prev[1]) / dt, (tx - prev[2]) / dt

    # ---------------------------------------------- 0.9.7: Auslagerung/Swap (%) und Systemlast je CPU-Kern (Linux)
    @staticmethod
    def swap() -> float | None:
        if psutil:
            try:
                sw = psutil.swap_memory()
                return float(sw.percent) if sw.total > 0 else None
            except Exception:
                return None
        info = {}
        try:
            with open("/proc/meminfo", encoding="utf-8") as f:
                for line in f:
                    k, v = line.split(":", 1)
                    info[k] = int(v.split()[0])
            total = info.get("SwapTotal", 0)
            return 100.0 * (total - info.get("SwapFree", 0)) / total if total > 0 else None
        except (OSError, ValueError):
            return None

    @staticmethod
    def load_per_cpu() -> float | None:
        if sys.platform == "win32":
            return None                      # Windows kennt keine Systemlast; psutil schätzt sie nur nach
        try:
            import os
            return os.getloadavg()[0] / max(1, os.cpu_count() or 1)
        except (OSError, AttributeError):
            return None

    @staticmethod
    def uptime() -> int | None:
        if psutil:
            return int(time.time() - psutil.boot_time())
        try:
            with open("/proc/uptime", encoding="utf-8") as f:
                return int(float(f.read().split()[0]))
        except (OSError, ValueError):
            return None

    def collect(self, watched: list[str]) -> dict:
        values: dict[str, float] = {}
        for key, v in (("cpu", self.cpu()), ("mem", self.mem()), ("swap", self.swap()), ("load1", self.load_per_cpu())):
            if v is not None:
                values[key] = round(v, 2)
        disks = self.disks()
        for k, d in disks.items():
            values[f"disk:{k}"] = round(d["pct"], 2)
        rx, tx = self.net()
        if rx is not None:
            values["net_rx"], values["net_tx"] = round(rx, 1), round(tx, 1)
        return {"values": values, "services": {n: service_state(n) for n in watched[:50]},
                "uptime": self.uptime(), "disks": {k: {"total": d["total"], "free": d["free"]} for k, d in disks.items()},
                "clock": time.time()}


# --------------------------------------------------------------------------- Dienste (nur lesen)

def service_state(name: str) -> str:
    """'running', 'stopped', 'missing' oder ein anderer Zustand ('start_pending', 'failed', …)."""
    if not SERVICE_RE.match(name):
        return "invalid"
    if sys.platform == "win32":
        if not psutil:
            return "unknown"
        try:
            svc = psutil.win_service_get(name)
            state = str(svc.status())
            if state == "stopped":
                return _idle_state(_win_start_type(svc))
            return state
        except psutil.NoSuchProcess:
            return "missing"
        except Exception:
            return "unknown"
    unit = name if "." in name else f"{name}.service"
    try:
        r = subprocess.run(["systemctl", "show", "--property=LoadState,ActiveState,UnitFileState", "--", unit],
                           capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    props = dict(line.split("=", 1) for line in r.stdout.splitlines() if "=" in line)
    if props.get("LoadState") == "not-found":
        return "missing"
    state = props.get("ActiveState", "unknown")
    if state == "inactive":
        return _idle_state(_linux_start_type(props.get("UnitFileState", "")))
    return "running" if state == "active" else (state or "unknown")


def _win_start_type(svc) -> str:
    try:
        st = str(svc.start_type()).lower()          # 'automatic' | 'manual' | 'disabled'
    except Exception:
        return ""
    return {"automatic": "auto", "manual": "manual", "disabled": "disabled"}.get(st, "")


def _linux_start_type(unit_file_state: str) -> str:
    st = (unit_file_state or "").strip().lower()
    if st in ("enabled", "enabled-runtime", "alias"):
        return "auto"
    if st in ("disabled", "masked", "masked-runtime"):
        return "disabled"
    if st in ("static", "indirect", "generated", "transient"):
        return "manual"                              # wird nur bei Bedarf (Socket, Timer, Abhängigkeit) gestartet
    return ""


def _idle_state(start_type: str) -> str:
    """Gestoppter Dienst: nur bei automatischem Start ist das eine Störung.
    Dienste mit Start „Manuell“/„Bei Bedarf“ (z. B. Netman) oder „Deaktiviert“ laufen planmäßig nicht dauernd."""
    if start_type == "manual":
        return "on_demand"
    if start_type == "disabled":
        return "disabled"
    return "stopped"


def list_services() -> list[dict]:
    """Dienste des Geräts für die Auswahl in der Oberfläche: [{'name', 'display'}]."""
    out: list[dict] = []
    if sys.platform == "win32":
        if not psutil:
            return out
        try:
            for s in psutil.win_service_iter():
                out.append({"name": s.name(), "display": s.display_name()[:80], "start": _win_start_type(s)})
                if len(out) >= MAX_SERVICE_LIST:
                    break
        except Exception:
            pass
        return out
    try:
        r = subprocess.run(["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--plain", "--no-pager"],
                           capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return out
    files: dict[str, str] = {}
    try:
        f = subprocess.run(["systemctl", "list-unit-files", "--type=service", "--no-legend", "--plain", "--no-pager"],
                           capture_output=True, text=True, timeout=10)
        for line in f.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0].endswith(".service"):
                files[parts[0][: -len(".service")]] = parts[1]
    except (OSError, subprocess.TimeoutExpired):
        pass
    for line in r.stdout.splitlines():
        parts = line.split(None, 4)
        if not parts or not parts[0].endswith(".service"):
            continue
        name = parts[0][: -len(".service")]
        if SERVICE_RE.match(name):
            out.append({"name": name, "display": (parts[4] if len(parts) > 4 else "")[:80],
                        "start": _linux_start_type(files.get(name, ""))})
        if len(out) >= MAX_SERVICE_LIST:
            break
    return out
