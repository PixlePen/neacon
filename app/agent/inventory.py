"""Inventar: Betriebssystem, CPU, RAM, Laufwerke, Netzwerk. Nutzt psutil, wenn vorhanden."""
from __future__ import annotations

import os
import platform
import socket
import sys
from datetime import datetime, timezone

try:
    import psutil  # type: ignore
except Exception:  # pragma: no cover – Linux-Fallback ohne psutil
    psutil = None

SKIP_FS = {"tmpfs", "devtmpfs", "squashfs", "overlay", "proc", "sysfs", "cgroup", "cgroup2", "autofs", "efivarfs", "ramfs"}


def _os_info() -> dict:
    info = {"arch": platform.machine(), "kernel": platform.release()}
    if sys.platform == "win32":
        info["name"] = "Windows"
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
                def q(n):
                    try:
                        return winreg.QueryValueEx(k, n)[0]
                    except OSError:
                        return ""
                name = q("ProductName")
                build = q("CurrentBuildNumber")
                if build and str(build).isdigit() and int(build) >= 22000:
                    name = str(name).replace("Windows 10", "Windows 11")
                info.update(name=name or "Windows", version=q("DisplayVersion") or q("ReleaseId"),
                            build=f"{build}.{q('UBR')}" if build else "")
        except Exception:
            info["version"] = platform.version()
    else:
        rel = {}
        try:
            for line in open("/etc/os-release", encoding="utf-8"):
                if "=" in line:
                    k, v = line.rstrip().split("=", 1)
                    rel[k] = v.strip('"')
        except OSError:
            pass
        info["name"] = rel.get("NAME", platform.system())
        info["version"] = rel.get("VERSION", rel.get("VERSION_ID", ""))
    return info


def _cpu_model() -> str:
    if sys.platform == "win32":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as k:
                return str(winreg.QueryValueEx(k, "ProcessorNameString")[0]).strip()
        except Exception:
            return platform.processor()
    try:
        for line in open("/proc/cpuinfo", encoding="utf-8"):
            if line.lower().startswith(("model name", "hardware")):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor()


def _memory_total() -> int | None:
    if psutil:
        return int(psutil.virtual_memory().total)
    try:
        for line in open("/proc/meminfo", encoding="utf-8"):
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) * 1024
    except OSError:
        pass
    return None


def _disks() -> list[dict]:
    out = []
    if psutil:
        for p in psutil.disk_partitions(all=False):
            if p.fstype.lower() in SKIP_FS or "cdrom" in p.opts:
                continue
            try:
                u = psutil.disk_usage(p.mountpoint)
            except (PermissionError, OSError):
                continue
            out.append({"mount": p.mountpoint, "fs": p.fstype, "total": u.total, "used": u.used})
        return out[:20]
    import shutil
    try:
        for line in open("/proc/mounts", encoding="utf-8"):
            dev, mount, fs = line.split()[:3]
            if fs in SKIP_FS or not dev.startswith("/dev/"):
                continue
            u = shutil.disk_usage(mount)
            out.append({"mount": mount, "fs": fs, "total": u.total, "used": u.used})
    except OSError:
        pass
    return out[:20]


def _network() -> list[dict]:
    out = []
    if psutil:
        stats = psutil.net_if_stats()
        for name, addrs in psutil.net_if_addrs().items():
            if name.lower().startswith(("lo", "loopback")) or (name in stats and not stats[name].isup):
                continue
            entry = {"name": name, "mac": "", "ipv4": [], "ipv6": []}
            for a in addrs:
                if a.family == socket.AF_INET:
                    entry["ipv4"].append(a.address)
                elif a.family == socket.AF_INET6 and not a.address.startswith("fe80"):
                    entry["ipv6"].append(a.address.split("%")[0])
                elif getattr(psutil, "AF_LINK", None) == a.family:
                    entry["mac"] = a.address.replace("-", ":").lower()
            if entry["ipv4"] or entry["ipv6"]:
                out.append(entry)
        return out[:20]
    try:
        ips = sorted({i[4][0] for i in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)})
        out.append({"name": "primär", "mac": "", "ipv4": ips, "ipv6": []})
    except OSError:
        pass
    return out


def collect(agent_version: str) -> dict:
    boot = None
    if psutil:
        boot = datetime.fromtimestamp(psutil.boot_time(), timezone.utc).isoformat()
    threads = os.cpu_count()
    cores = psutil.cpu_count(logical=False) if psutil else None
    return {
        "hostname": socket.gethostname(), "fqdn": socket.getfqdn(),
        "os": _os_info(),
        "cpu": {"model": _cpu_model(), "cores": cores or threads, "threads": threads},
        "memory": {"total": _memory_total()},
        "disks": _disks(), "network": _network(), "boot_time": boot,
        "agent_version": agent_version, "python": platform.python_version(),
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }


def os_summary(inv: dict) -> str:
    o = inv.get("os") or {}
    return " ".join(str(x) for x in (o.get("name"), o.get("version")) if x)[:120]
