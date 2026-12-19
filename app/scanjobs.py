"""Netzwerkscans als Hintergrund-Job mit Fortschrittsanzeige.

Es läuft immer höchstens ein Scan gleichzeitig – bewusst nicht aggressiv.
"""
from __future__ import annotations

import itertools
import logging
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .models import HostResult, PortCheck, parse_port_list, ports_to_checks
from .scanner import ScanCancelled, ScanInputError, check_host, parse_network, scan_network, validate_ports
from .storage import DB_PATH, add_discovered_host, record_check, save_scan

logger = logging.getLogger(__name__)


@dataclass
class ScanJob:
    id: int
    cidr: str
    ports: str
    total: int = 0
    done: int = 0
    found: int = 0
    new_hosts: int = 0
    state: str = "running"  # running | done | error | cancelled
    error: str = ""
    scan_id: int | None = None
    started_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    cancel: threading.Event = field(default_factory=threading.Event, repr=False)

    def as_dict(self) -> dict:
        elapsed = (self.finished_at or time.time()) - self.started_at
        return {
            "id": self.id,
            "cidr": self.cidr,
            "total": self.total,
            "done": self.done,
            "found": self.found,
            "new_hosts": self.new_hosts,
            "state": self.state,
            "error": self.error,
            "scan_id": self.scan_id,
            "elapsed_s": round(elapsed, 1),
            "percent": round(100 * self.done / self.total) if self.total else 0,
        }


class ScanManager:
    def __init__(
        self,
        db_path: Path = DB_PATH,
        probe: Callable[[str, tuple[PortCheck, ...]], HostResult] = check_host,
    ) -> None:
        self.db_path = db_path
        self.probe = probe
        self._lock = threading.Lock()
        self._jobs: dict[int, ScanJob] = {}
        self._ids = itertools.count(1)
        self._current: ScanJob | None = None

    def start(self, cidr: str, ports_text: str) -> ScanJob:
        network = parse_network(cidr)  # wirft ScanInputError
        try:
            checks = validate_ports(ports_to_checks(parse_port_list(ports_text)))
        except ValueError as exc:
            raise ScanInputError(str(exc)) from exc
        with self._lock:
            if self._current is not None and self._current.state == "running":
                raise ScanInputError("Es läuft bereits ein Scan. Bitte warte, bis er abgeschlossen ist.")
            job = ScanJob(id=next(self._ids), cidr=str(network), ports=ports_text.strip())
            job.total = max(1, sum(1 for _ in network.hosts()))
            self._jobs[job.id] = job
            self._current = job
        thread = threading.Thread(target=self._run, args=(job, checks), name=f"neacon-scanjob-{job.id}", daemon=True)
        thread.start()
        return job

    def get(self, job_id: int) -> ScanJob | None:
        with self._lock:
            return self._jobs.get(job_id)

    def current(self) -> ScanJob | None:
        with self._lock:
            return self._current

    def cancel(self, job_id: int) -> bool:
        job = self.get(job_id)
        if job is None or job.state != "running":
            return False
        job.cancel.set()
        return True

    def shutdown(self) -> None:
        job = self.current()
        if job and job.state == "running":
            job.cancel.set()

    def _run(self, job: ScanJob, checks: tuple[PortCheck, ...]) -> None:
        def progress(done: int, total: int, found: int) -> None:
            job.done, job.total, job.found = done, total, found

        try:
            results = scan_network(job.cidr, checks, progress=progress, cancel=job.cancel, probe=self.probe)
            duration = time.time() - job.started_at
            job.scan_id = save_scan(job.cidr, results, self.db_path, ports=job.ports, duration_s=round(duration, 1))
            from .remote import mode
            # Verbunden mit Neacon Server: Treffer nicht ins (pausierte) lokale Inventar, sondern zur Übertragung anbieten
            for result in (results if mode() != "server" else ()):
                host_id, created = add_discovered_host(result.ip, result.hostname or "", job.ports, self.db_path)
                if created:
                    job.new_hosts += 1
                record_check(host_id, result, self.db_path)
            job.state = "done"
        except ScanCancelled:
            job.state = "cancelled"
        except Exception:
            logger.exception("Scan %s fehlgeschlagen", job.cidr)
            job.state = "error"
            job.error = "Der Scan konnte technisch nicht abgeschlossen werden. Details stehen im Log."
        finally:
            job.finished_at = time.time()
