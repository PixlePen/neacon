from __future__ import annotations

import ipaddress
import re
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Iterable

from .models import DEFAULT_PORTS, HostResult, PortCheck

MAX_HOSTS_PER_SCAN = 256
MAX_PORTS_PER_CHECK = 32
SCAN_WORKERS = 32

IS_WINDOWS = sys.platform == "win32"
# Verhindert unter Windows aufblitzende Konsolenfenster beim Aufruf von ping.exe.
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_LATENCY_RE = re.compile(r"([=<])\s*([\d.,]+)\s*ms", re.IGNORECASE)
SUB_MS = 0.5  # Windows meldet nur „<1ms“ – als Unter-Millisekunde speichern


class ScanInputError(ValueError):
    pass


class ScanCancelled(Exception):
    pass


def parse_network(cidr: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    try:
        network = ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError as exc:
        raise ScanInputError(f"Ungültiges Netzwerk: {cidr}") from exc

    if network.num_addresses > MAX_HOSTS_PER_SCAN:
        raise ScanInputError(
            f"Netz zu groß für einen sicheren Scan: {network.num_addresses} Adressen. "
            f"Maximal {MAX_HOSTS_PER_SCAN} (z. B. /24)."
        )
    return network


def validate_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise ScanInputError(f"Ungültige IP-Adresse: {value}") from exc


def validate_ports(ports: Iterable[PortCheck]) -> tuple[PortCheck, ...]:
    checked = tuple(ports)
    if len(checked) > MAX_PORTS_PER_CHECK:
        raise ScanInputError(f"Zu viele Ports für einen sicheren Check. Maximal {MAX_PORTS_PER_CHECK}.")
    return checked


def check_tcp_port(ip: str, port: int, timeout: float = 0.35) -> bool:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            return sock.connect_ex((ip, port)) == 0
    except OSError:
        return False


def ping_command(ip: str, timeout_seconds: int = 1) -> list[str]:
    if IS_WINDOWS:
        return ["ping", "-n", "1", "-w", str(timeout_seconds * 1000), ip]
    return ["ping", "-c", "1", "-W", str(timeout_seconds), ip]


def parse_ping_output(output: str, returncode: int) -> tuple[bool, float | None]:
    """Wertet die Ausgabe von ping aus – sprachunabhängig.

    Windows liefert bei „Zielhost nicht erreichbar“ teilweise Exitcode 0, daher
    zählt dort nur eine Antwortzeile mit ``TTL=``.
    """
    text = output or ""
    if IS_WINDOWS:
        ok = "ttl=" in text.lower()
    else:
        ok = returncode == 0
    latency = None
    if ok:
        match = _LATENCY_RE.search(text)
        if match:
            try:
                value = float(match.group(2).replace(",", "."))
                latency = SUB_MS if match.group(1) == "<" and value <= 1 else round(value, 2)
            except ValueError:
                latency = None
    return ok, latency


def ping_host(ip: str, timeout_seconds: int = 1) -> tuple[bool, float | None]:
    start = time.perf_counter()
    try:
        proc = subprocess.run(
            ping_command(ip, timeout_seconds),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            timeout=timeout_seconds + 2,
            creationflags=_NO_WINDOW,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False, None
    output = proc.stdout.decode(errors="replace") if proc.stdout else ""
    ok, latency = parse_ping_output(output, proc.returncode)
    if ok and latency is None:
        latency = round((time.perf_counter() - start) * 1000, 2)
    return ok, latency


def resolve_hostname(ip: str) -> str | None:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, TimeoutError, OSError):
        return None


def check_host(ip: str, ports: Iterable[PortCheck] = DEFAULT_PORTS) -> HostResult:
    start = time.perf_counter()
    checked = validate_ports(ports)
    open_ports = [port for port in checked if check_tcp_port(ip, port.port)]
    ping_ok, ping_latency = ping_host(ip)
    latency = ping_latency if ping_latency is not None else round((time.perf_counter() - start) * 1000, 2)
    status = "online" if ping_ok or open_ports else "offline"
    return HostResult(
        ip=ip,
        # Reverse-DNS nur bei erreichbaren Hosts: spart lange Timeouts.
        hostname=resolve_hostname(ip) if status == "online" else None,
        open_ports=tuple(open_ports),
        checked_ports=tuple(p.port for p in checked),
        latency_ms=latency if status == "online" else None,
        status=status,
    )


def scan_host(ip: str, ports: Iterable[PortCheck] = DEFAULT_PORTS) -> HostResult:
    return check_host(ip, ports)


def _ip_sort_key(ip: str):
    addr = ipaddress.ip_address(ip)
    return (addr.version, int(addr))


def scan_network(
    cidr: str,
    ports: Iterable[PortCheck] = DEFAULT_PORTS,
    workers: int = SCAN_WORKERS,
    *,
    progress: Callable[[int, int, int], None] | None = None,
    cancel: threading.Event | None = None,
    probe: Callable[[str, tuple[PortCheck, ...]], HostResult] = check_host,
) -> list[HostResult]:
    """Prüft alle Adressen eines (kleinen) Netzes und liefert erreichbare Hosts.

    ``progress(done, total, found)`` wird nach jeder Adresse aufgerufen.
    Über ``cancel`` lässt sich der Scan abbrechen (``ScanCancelled``).
    """
    network = parse_network(cidr)
    checked_ports = validate_ports(ports)
    hosts = [str(ip) for ip in network.hosts()] or [str(network.network_address)]
    total = len(hosts)
    results: list[HostResult] = []
    done = 0
    if progress:
        progress(0, total, 0)
    with ThreadPoolExecutor(max_workers=max(1, min(workers, 64)), thread_name_prefix="neacon-scan") as pool:
        future_map = {pool.submit(probe, ip, checked_ports): ip for ip in hosts}
        try:
            for future in as_completed(future_map):
                if cancel is not None and cancel.is_set():
                    raise ScanCancelled()
                done += 1
                try:
                    result = future.result()
                except Exception:  # einzelne Adresse technisch fehlgeschlagen
                    result = None
                if result is not None and (result.status == "online" or result.open_ports):
                    results.append(result)
                if progress:
                    progress(done, total, len(results))
        except ScanCancelled:
            for future in future_map:
                future.cancel()
            raise
    return sorted(results, key=lambda r: _ip_sort_key(r.ip))
