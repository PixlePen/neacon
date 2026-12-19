"""Monitoring-Worker des Servers – eigener Prozess: ``python -m app.server.worker``.

Läuft unabhängig von der Web-Oberfläche weiter (Neustart der Web-App unterbricht
keine Prüfungen). Mehrere Worker sind möglich; Leases verhindern Doppelprüfungen.
"""
from __future__ import annotations

import argparse
import logging
import os
import signal
import socket
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

from ..config import APP_VERSION
from . import agent_jobs, agents, alerts, db, mailbox, mailer, mesh, metrics, monitoring, notifier, repo, siem, threats, tickets
from .config import get_settings

log = logging.getLogger("neacon.worker")


class Worker:
    def __init__(self, concurrency: int | None = None, poll: float | None = None, name: str | None = None,
                 asset_probe=None, monitor_probe=None) -> None:
        st = get_settings()
        self.concurrency = concurrency or st.worker_concurrency
        self.poll = poll if poll is not None else st.worker_poll_seconds
        self.name = name or f"{socket.gethostname()}-{os.getpid()}-{uuid.uuid4().hex[:6]}"
        self.asset_probe = asset_probe
        self.monitor_probe = monitor_probe
        self.stop_event = threading.Event()
        self._busy = 0
        self._lock = threading.Lock()
        self.checks_run = 0
        self._pool = ThreadPoolExecutor(max_workers=self.concurrency, thread_name_prefix="neacon-check")
        self._last_mail = 0.0
        self._last_cleanup = 0.0
        self._last_heartbeat = 0.0
        self._last_rollup = 0.0
        self._last_imap = 0.0
        self._last_tickets = 0.0
        self._last_selfcheck = time.time() - 240          # erster Lauf ca. 1 Minute nach dem Start
        self._last_mesh = 0.0
        self._last_software = 0.0
        self._last_health = 0.0
        self._last_threats = time.time() - 30             # erster Abruf ca. 30 Sekunden nach dem Start

    # ------------------------------------------------------------------ Ablauf
    def _free(self) -> int:
        with self._lock:
            return self.concurrency - self._busy

    def _done(self, _future=None) -> None:
        with self._lock:
            self._busy -= 1
            self.checks_run += 1

    def _submit(self, fn, *args) -> None:
        with self._lock:
            self._busy += 1
        self._pool.submit(fn, *args).add_done_callback(self._done)

    def _run_asset(self, asset: dict) -> None:
        try:
            if self.asset_probe:
                result, err = monitoring.probe_asset(asset, self.asset_probe)
            else:
                result, err = monitoring.probe_asset(asset)
            monitoring.record_asset(asset["id"], self.name, result, err)
        except Exception:
            log.exception("Host %s: Ergebnis konnte nicht gespeichert werden", asset["id"])

    def _run_monitor(self, mon: dict) -> None:
        try:
            result = monitoring.probe_monitor(mon, self.monitor_probe) if self.monitor_probe else monitoring.probe_monitor(mon)
            monitoring.record_monitor(mon["id"], self.name, result)
        except Exception:
            log.exception("Dienst %s: Ergebnis konnte nicht gespeichert werden", mon["id"])

    def tick(self) -> int:
        started = 0
        free = self._free()
        if free > 0:
            for a in monitoring.claim("asset", self.name, free):
                self._submit(self._run_asset, a)
                started += 1
        free = self._free()
        if free > 0:
            for m in monitoring.claim("monitor", self.name, free):
                self._submit(self._run_monitor, m)
                started += 1
        now = time.time()
        if now - self._last_mail >= 10:
            self._last_mail = now
            try:
                mailer.process_outbox()
            except Exception:
                log.exception("Outbox-Verarbeitung (E-Mail) fehlgeschlagen")
            try:
                notifier.process_outbox()
            except Exception:
                log.exception("Outbox-Verarbeitung (Kanäle) fehlgeschlagen")
            try:
                mailbox.process_outbox()
            except Exception:
                log.exception("Versand der Ticket-Mails fehlgeschlagen")
        if now - self._last_heartbeat >= 10:
            self._last_heartbeat = now
            self.heartbeat()
            try:
                agents.mark_offline()
            except Exception:
                log.exception("Prüfung der Agenten fehlgeschlagen")
            try:
                alerts.escalate()
            except Exception:
                log.exception("Eskalation fehlgeschlagen")
        if now - self._last_health >= 60:
            self._last_health = now
            try:
                from . import health
                health.tick()
            except Exception:
                log.exception("Problemerkennung fehlgeschlagen")
            try:
                agent_jobs.expire_old()
                from . import scripts
                scripts.sync_expired()
            except Exception:
                log.exception("Ablauf der Agent-Aufträge fehlgeschlagen")
        if now - self._last_imap >= 60:
            self._last_imap = now
            try:
                r = mailbox.fetch_inbox()
                if r["new"] or r["reply"]:
                    log.info("Support-Postfach: %s", r)
                if r.get("waiting"):
                    mailbox.set_status(False, "Eine Mail von einem unbekannten Absender wartet: bitte unter Support-Postfach "
                                              "einen Ticket-Eingang wählen.")
                elif mailbox.ready():
                    mailbox.set_status(True, f"Abruf ok – {r['new']} neu, {r['reply']} Antworten, {r['skipped']} ignoriert"
                                             + (" (Startpunkt gesetzt)" if r.get("baseline") else ""))
            except mailbox.MailError as exc:
                log.warning("Support-Postfach: %s", exc)
                mailbox.set_status(False, str(exc))
            except Exception as exc:
                log.exception("Abruf des Support-Postfachs fehlgeschlagen")
                mailbox.set_status(False, f"Interner Fehler beim Abruf: {type(exc).__name__}: {str(exc)[:200]}")
        if now - self._last_mesh >= 60 and mesh.enabled():
            self._last_mesh = now
            try:
                mesh.sync()
                mesh.expire_sessions()
            except mesh.MeshError as exc:
                log.warning("Fernwartung: %s", exc)
            except Exception:
                log.exception("Abgleich mit MeshCentral fehlgeschlagen")
        if now - self._last_software >= 3600:
            self._last_software = now
            try:
                with db.tx() as con:
                    con.execute("DELETE FROM snmp_traps WHERE received_at < now() - interval '30 days'")
            except Exception:
                log.exception("Aufräumen der SNMP-Traps fehlgeschlagen")
        if now - self._last_tickets >= 300:
            self._last_tickets = now
            try:
                tickets.housekeeping()
            except Exception:
                log.exception("Ticket-Wartung fehlgeschlagen")
        if now - self._last_selfcheck >= 300:
            self._last_selfcheck = now
            try:
                from . import selfcheck
                selfcheck.tick()
            except Exception:
                log.exception("Selbstüberwachung fehlgeschlagen")
        if now - self._last_rollup >= 600:
            self._last_rollup = now
            try:
                r = metrics.rollup()
                if r["hours"] or r["days"] or r["deleted"]:
                    log.info("Metriken verdichtet: %s", r)
            except Exception:
                log.exception("Verdichtung der Metriken fehlgeschlagen")
        if now - self._last_cleanup >= 3600:
            self._last_cleanup = now
            try:
                log.info("Aufräumen: %s", repo.cleanup(get_settings().retention_days))
            except Exception:
                log.exception("Aufräumen fehlgeschlagen")
        return started

    def heartbeat(self) -> None:
        with db.tx() as con:
            con.execute(
                """INSERT INTO worker_heartbeats (name, version, started_at, last_seen, checks_run)
                   VALUES (%s, %s, now(), now(), %s)
                   ON CONFLICT (name) DO UPDATE SET last_seen = now(), checks_run = excluded.checks_run, version = excluded.version""",
                (self.name, APP_VERSION, self.checks_run),
            )
            con.execute("DELETE FROM worker_heartbeats WHERE last_seen < now() - interval '1 day'")

    def run(self) -> None:
        log.info("Neacon-Worker %s gestartet (%d parallele Prüfungen)", self.name, self.concurrency)
        self.heartbeat()
        while not self.stop_event.is_set():
            try:
                self.tick()
                if time.time() - self._last_threats >= 60:
                    self._last_threats = time.time()
                    threats.kick()                        # 0.9.9: Sicherheitslage, eigener Thread
                    try:
                        siem.run_once()                   # 1.1: SIEM-Regeln (Zeitfenster) und Aufbewahrung
                    except Exception:
                        log.exception("SIEM-Durchlauf fehlgeschlagen")
            except Exception:
                log.exception("Worker-Durchlauf fehlgeschlagen – neuer Versuch")
                self.stop_event.wait(5)
            self.stop_event.wait(self.poll)
        self.shutdown()

    def shutdown(self) -> None:
        log.info("Worker wird beendet – laufende Prüfungen werden abgeschlossen")
        self._pool.shutdown(wait=True, cancel_futures=True)
        try:
            monitoring.release_all(self.name)
            with db.tx() as con:
                con.execute("DELETE FROM worker_heartbeats WHERE name = %s", (self.name,))
        except Exception:
            log.exception("Leases konnten nicht freigegeben werden")


def main() -> int:
    parser = argparse.ArgumentParser(description="Neacon Server – Monitoring-Worker")
    parser.add_argument("--once", action="store_true", help="nur einen Durchlauf ausführen (Diagnose)")
    args = parser.parse_args()
    logging.basicConfig(level=os.environ.get("NEACON_LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    db.migrate()
    worker = Worker()
    if args.once:
        worker.tick()
        worker.shutdown()
        return 0
    signal.signal(signal.SIGTERM, lambda *_: worker.stop_event.set())
    signal.signal(signal.SIGINT, lambda *_: worker.stop_event.set())
    from .traps import Listener
    traps = Listener()            # 0.9.4: SNMP-Traps (UDP, NEACON_TRAP_PORT, 0 = aus)
    traps.start()
    worker.run()
    traps.stop.set()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
