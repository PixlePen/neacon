"""Kleiner Hintergrund-Scheduler für autorisierte, gespeicherte Hosts.

Absichtlich nur für einen Uvicorn-Prozess ausgelegt (keine verteilten Locks).
"""
from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable, Mapping

import json

from .checks import CheckResult, run_check
from .models import HostResult, PortCheck, parse_port_list, ports_to_checks
from .scanner import check_host
from .storage import CONFIRM_INTERVAL_SECONDS, DB_PATH, get_host, init_db, is_confirming, list_hosts, record_check

logger = logging.getLogger(__name__)


def is_due(host: Mapping[str, object], now: float) -> bool:
    """Aktiv und noch nie geprüft oder Prüfintervall seit der letzten Prüfung abgelaufen.

    Muss ein Zustandswechsel noch bestätigt werden (Entprellung), wird im
    Minutentakt nachgeprüft – nie häufiger als alle 60 Sekunden.
    """
    try:
        if not int(host["enabled"]):
            return False
    except (KeyError, IndexError):
        pass
    last_check_at = host["last_check_at"]
    interval = max(60, int(host["check_interval_seconds"]))
    if is_confirming(host):
        interval = min(interval, CONFIRM_INTERVAL_SECONDS)
    return last_check_at is None or float(last_check_at) + interval <= now


def monitor_is_due(mon: Mapping[str, object], now: float) -> bool:
    """Wie ``is_due``, für Dienst-Monitore (Spalte ``interval_seconds``)."""
    if not int(mon["enabled"]):
        return False
    interval = max(60, int(mon["interval_seconds"]))
    if is_confirming(mon):
        interval = min(interval, CONFIRM_INTERVAL_SECONDS)
    last = mon["last_check_at"]
    return last is None or float(last) + interval <= now


class HostMonitor:
    """Periodische Prüfungen mit höchstens zwei parallelen TCP/Ping-Checks.

    Der Worker hat keine unbegrenzte Warteschlange: pro Tick werden nur so
    viele fällige Hosts eingereiht, wie Prüfplätze frei sind. Manuelle
    Einzelprüfungen verwenden dieselbe In-Progress-Sperre.
    """

    def __init__(
        self,
        db_path: Path = DB_PATH,
        *,
        poll_seconds: float = 5.0,
        max_workers: int = 2,
        probe: Callable[[str, tuple[PortCheck, ...]], HostResult] = check_host,
        service_probe: Callable[[str, dict], CheckResult] = run_check,
    ) -> None:
        if poll_seconds <= 0:
            raise ValueError("poll_seconds muss positiv sein")
        if not 1 <= max_workers <= 2:
            raise ValueError("max_workers muss zwischen 1 und 2 liegen")
        self.db_path = db_path
        self.poll_seconds = poll_seconds
        self.max_workers = max_workers
        self.probe = probe
        self.service_probe = service_probe
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._in_progress: set = set()  # Host-IDs (int) und Dienste als ("m", id)
        self._thread: threading.Thread | None = None
        self._executor: ThreadPoolExecutor | None = None

    def start(self) -> None:
        if self._thread is not None:
            raise RuntimeError("Host-Monitor läuft bereits")
        init_db(self.db_path)
        self._stop.clear()
        self._executor = ThreadPoolExecutor(max_workers=self.max_workers, thread_name_prefix="neacon-check")
        self._thread = threading.Thread(target=self._loop, name="neacon-scheduler", daemon=True)
        self._thread.start()
        logger.info("Neacon-Hostmonitor gestartet (max. %d parallele Prüfungen)", self.max_workers)

    def stop(self) -> None:
        if self._thread is None:
            return
        self._stop.set()
        self._thread.join()  # Scheduler-Tick endet durch das Event sofort.
        # Laufende Checks dürfen sich beenden und ihre Ergebnisse speichern.
        assert self._executor is not None
        self._executor.shutdown(wait=True, cancel_futures=True)
        self._executor = None
        self._thread = None
        logger.info("Neacon-Hostmonitor beendet")

    def _loop(self) -> None:
        from .remote import mode

        while not self._stop.is_set():
            try:
                if mode() != "server":  # verbunden mit Neacon Server → lokale Überwachung pausiert
                    self.schedule_due(time.time())
            except Exception:
                logger.exception("Automatische Host-Prüfungen konnten nicht geplant werden")
            self._stop.wait(self.poll_seconds)

    def _reserve(self, host_id) -> bool:
        with self._lock:
            if host_id in self._in_progress:
                return False
            self._in_progress.add(host_id)
            return True

    def _release(self, host_id) -> None:
        with self._lock:
            self._in_progress.discard(host_id)

    def schedule_due(self, now: float) -> int:
        """Fällige Hosts und Dienste einreihen. Gibt die Anzahl neu gestarteter Jobs zurück."""
        if self._stop.is_set() or self._executor is None:
            return 0
        from .services import list_monitors

        jobs: list[tuple] = []
        for h in list_hosts(self.db_path):
            if is_due(h, now):
                jobs.append((h["last_check_at"] is not None, h["last_check_at"] or 0, 0, int(h["id"])))
        for m in list_monitors(db_path=self.db_path):
            if monitor_is_due(m, now):
                jobs.append((m["last_check_at"] is not None, m["last_check_at"] or 0, 1, ("m", int(m["id"]))))
        jobs.sort(key=lambda j: (j[0], j[1], j[2]))
        scheduled = 0
        for *_, key in jobs:
            with self._lock:
                if len(self._in_progress) >= self.max_workers:
                    break
                if key in self._in_progress:
                    continue
                self._in_progress.add(key)
                try:
                    self._executor.submit(self._run_reserved, key)
                except RuntimeError:
                    self._in_progress.discard(key)
                    break
                scheduled += 1
        return scheduled

    def check_now(self, host_id: int) -> bool:
        """Einzelprüfung ausführen. False bedeutet: Host wird schon geprüft."""
        if not self._reserve(host_id):
            return False
        try:
            self._check_one(host_id)
        finally:
            self._release(host_id)
        return True

    def check_monitor_now(self, monitor_id: int) -> bool:
        """Dienst sofort prüfen. False bedeutet: wird schon geprüft."""
        key = ("m", monitor_id)
        if not self._reserve(key):
            return False
        try:
            self._check_monitor(monitor_id)
        finally:
            self._release(key)
        return True

    def _run_reserved(self, key) -> None:
        try:
            if isinstance(key, tuple):
                self._check_monitor(key[1])
            else:
                self._check_one(key)
        except Exception:
            logger.exception("Automatische Prüfung %s fehlgeschlagen", key)
        finally:
            self._release(key)

    def _check_monitor(self, monitor_id: int) -> None:
        from .services import get_monitor, record_monitor_result

        mon = get_monitor(monitor_id, self.db_path)
        if mon is None:
            return
        try:
            result = self.service_probe(mon["kind"], json.loads(mon["config_json"]))
        except Exception:
            logger.exception("Dienstprüfung %d technisch fehlgeschlagen", monitor_id)
            result = CheckResult("unknown", "Prüfung konnte technisch nicht ausgeführt werden.")
        record_monitor_result(monitor_id, result, self.db_path)

    def _check_one(self, host_id: int) -> None:
        host = get_host(host_id, self.db_path)
        if host is None:
            return
        try:
            ports = ports_to_checks(parse_port_list(host["ports"]))
            result = self.probe(host["ip"], ports)
        except Exception:
            logger.exception("Prüfung für Host-ID %d technisch fehlgeschlagen", host_id)
            result = HostResult(
                ip=host["ip"], hostname=None, open_ports=(), checked_ports=(), status="unknown"
            )
            record_check(host_id, result, self.db_path, error="Prüfung konnte technisch nicht ausgeführt werden.")
        else:
            record_check(host_id, result, self.db_path)

    # ------------------------------------------------------------------ Status

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def active_ids(self) -> set[int]:
        with self._lock:
            return {k for k in self._in_progress if isinstance(k, int)}

    def active_monitor_ids(self) -> set[int]:
        with self._lock:
            return {k[1] for k in self._in_progress if isinstance(k, tuple)}
