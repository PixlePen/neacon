"""Verbindung zum Neacon Server und Arbeitsschleife des Agenten."""
from __future__ import annotations

import ipaddress
import json
import logging
import platform as _platform
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from ..config import APP_VERSION
from . import health, inventory, metrics, seclog, selfupdate, software, store

log = logging.getLogger("neacon.agent")
TIMEOUT = 20
MAX_QUEUE = 2000
WORKERS = 4
HEALTH_SECONDS = 300
SIEM_SECONDS = 60


class AgentError(Exception):
    pass


class Unauthorized(AgentError):
    pass


def normalize_server(url: str) -> str:
    url = url.strip().rstrip("/")
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.query:
        raise AgentError("Server-Adresse bitte mit https:// angeben, z. B. https://neacon.example.de")
    return f"https://{parts.netloc}{parts.path.rstrip('/')}"


def platform_name() -> str:
    return "windows" if sys.platform == "win32" else "linux" if sys.platform.startswith("linux") else sys.platform


class Client:
    def __init__(self, server: str, credential: str = "", ca_pem: str = "") -> None:
        self.server = server
        self.credential = credential
        self.ctx = ssl.create_default_context()
        if ca_pem:
            self.ctx.load_verify_locations(cadata=ca_pem)

    def call(self, method: str, path: str, body: dict | None = None, timeout: float = TIMEOUT) -> dict:
        headers = {"Accept": "application/json", "User-Agent": f"Neacon-Agent/{APP_VERSION} ({platform_name()})"}
        data = None
        if body is not None:
            data = json.dumps(body, default=str).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.credential:
            headers["Authorization"] = f"Bearer {self.credential}"
        req = urllib.request.Request(self.server + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=self.ctx) as resp:
                raw = resp.read(4 * 1024 * 1024)
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = json.loads(exc.read(4096).decode()).get("detail", "")
            except Exception:
                pass
            if exc.code == 401:
                raise Unauthorized(detail or "Agent unbekannt, deaktiviert oder entfernt.") from exc
            raise AgentError(f"Server antwortet mit HTTP {exc.code}{': ' + detail if detail else ''}") from exc
        except urllib.error.URLError as exc:
            if "CERTIFICATE_VERIFY_FAILED" in str(exc.reason):
                raise AgentError("Zertifikat des Servers nicht vertrauenswürdig (eigene CA? --ca angeben).") from exc
            raise AgentError(f"Server nicht erreichbar: {exc.reason}") from exc
        except (TimeoutError, OSError) as exc:
            raise AgentError(f"Server nicht erreichbar: {exc}") from exc
        return json.loads(raw.decode("utf-8")) if raw else {}


    def download(self, path: str, dest, max_bytes: int = 60 * 1024 * 1024, timeout: float = 120) -> int:
        """Datei vom Server laden (nur für die Installation der Fernwartung)."""
        headers = {"User-Agent": f"Neacon-Agent/{APP_VERSION} ({platform_name()})", "Authorization": f"Bearer {self.credential}"}
        req = urllib.request.Request(self.server + path, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=self.ctx) as resp, open(dest, "wb") as fh:
                n = 0
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    n += len(chunk)
                    if n > max_bytes:
                        raise AgentError("Download zu groß.")
                    fh.write(chunk)
                return n
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = json.loads(exc.read(4096).decode()).get("detail", "")
            except Exception:
                pass
            raise AgentError(f"Server antwortet mit HTTP {exc.code}{': ' + detail if detail else ''}") from exc
        except urllib.error.URLError as exc:
            raise AgentError(f"Server nicht erreichbar: {exc.reason}") from exc


# --------------------------------------------------------------------------- Registrierung

def enroll(server: str, code: str, ca_pem: str = "") -> dict:
    server = normalize_server(server)
    inv = inventory.collect(APP_VERSION)
    client = Client(server, ca_pem=ca_pem)
    res = client.call("POST", "/agent/v1/enroll", {
        "code": code, "hostname": socket.gethostname(), "platform": platform_name(),
        "os": inventory.os_summary(inv), "version": APP_VERSION})
    cfg = {"server": server, "agent_id": res["agent_id"], "credential": res["credential"], "name": res.get("name", ""),
           "ca_pem": ca_pem, "enrolled_at": time.strftime("%Y-%m-%dT%H:%M:%S")}
    store.save(cfg)
    return cfg


# --------------------------------------------------------------------------- Prüfungen

def _allowed(ip: str, networks_text: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for part in (networks_text or "").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            net = ipaddress.ip_network(part, strict=False)
        except ValueError:
            continue
        if net.version == addr.version and addr in net:
            return True
    return False


def probe_asset(t: dict) -> dict:
    from ..models import parse_port_list, ports_to_checks
    from ..scanner import check_host
    try:
        r = check_host(t["ip"], ports_to_checks(parse_port_list(t.get("ports") or "")))
        return {"id": t["id"], "status": r.status, "latency_ms": r.latency_ms, "hostname": r.hostname or "",
                "open_ports": [{"port": p.port, "name": p.name} for p in r.open_ports]}
    except Exception:
        log.exception("Host-Prüfung %s fehlgeschlagen", t.get("id"))
        return {"id": t["id"], "status": "unknown", "error": "Prüfung konnte technisch nicht ausgeführt werden."}


def probe_monitor(t: dict) -> dict:
    from ..checks import run_check
    cfg = t.get("config") or {}
    if isinstance(cfg, str):
        cfg = json.loads(cfg)
    r = run_check(t["kind"], cfg)
    details = r.details or {}
    try:
        if len(json.dumps(details, default=str)) > 48 * 1024:     # z. B. sehr große Switches: nur Kernwerte
            details = {k: v for k, v in details.items() if k in ("profile", "sys", "values", "ups", "supplies")}
    except (TypeError, ValueError):
        details = {}
    return {"id": t["id"], "status": r.status, "summary": r.summary, "latency_ms": r.latency_ms, "details": details}


# --------------------------------------------------------------------------- Arbeitsschleife

class Agent:
    def __init__(self, cfg: dict, stop: threading.Event | None = None, reason_fn=None) -> None:
        self.cfg = cfg
        self.client = Client(cfg["server"], cfg["credential"], cfg.get("ca_pem", ""))
        self.stop = stop or threading.Event()
        self.heartbeat_seconds = 30
        self.targets: dict = {"assets": [], "monitors": [], "allowed_networks": ""}
        self.targets_version = ""
        self.next_due: dict[tuple, float] = {}
        self.running: set[tuple] = set()
        self.results: dict[str, list] = {"assets": [], "monitors": []}
        self.lock = threading.Lock()
        self.pool = ThreadPoolExecutor(max_workers=WORKERS, thread_name_prefix="neacon-probe")
        self.send_inventory = True
        self.last_heartbeat = 0.0
        self.last_flush = 0.0
        self.backoff = 0.0
        self.probe_enabled = True
        self.reason_fn = reason_fn or (lambda: "stop")
        self.jobs_seen: set[int] = set()
        self._shutdown_sent = 0.0
        self.sampler = metrics.Sampler()
        self.watched: list[str] = []
        self.metrics_seconds = 60
        self.last_metrics = time.time() - 50     # erster Messwert nach ~10 s (CPU braucht einen Messzeitraum)
        # 0.9.4: Software-Inventar und Update-Status im Hintergrund, Selbstaktualisierung
        self.server_software_hash = None
        self.next_software = time.time() + 90
        self.next_updates = time.time() + 180
        self.inv_busy = threading.Event()
        self.inv_supported = True
        self.update_busy = threading.Event()
        # 0.9.4: Skripte (signiert) und SNMP-Traps
        self.script_key_changed = False
        self.trap_rx = None
        self.trap_queue: list[dict] = []
        self.last_traps = 0.0
        # 0.9.7: Gesundheitsbericht (Autostart-Dienste, Virenschutz, Firewall, Startzeit) alle 5 Minuten
        self.health = health.Reporter()
        self.next_health = time.time() + 150
        self.health_supported = True
        self.health_busy = threading.Event()
        # 1.1: SIEM – Sicherheitsereignisse, nur wenn die Organisation es eingeschaltet hat
        self.seclog = seclog.Collector()
        self.siem_enabled = False
        self.siem_supported = True
        self.next_siem = time.time() + 20
        self.siem_busy = threading.Event()

    # ---------------------------------------------- Server
    def heartbeat(self) -> None:
        from . import scripts
        body = {"version": APP_VERSION, "hostname": socket.gethostname(), "platform": platform_name(),
                "scripts": "Schlüssel geändert" if self.script_key_changed else scripts.capability(store.config_dir())}
        if self.send_inventory:
            inv = inventory.collect(APP_VERSION)
            try:
                inv["services"] = metrics.list_services()
            except Exception:
                log.exception("Dienstliste konnte nicht gelesen werden")
            body["inventory"] = inv
            body["os"] = inventory.os_summary(inv)
        res = self.client.call("POST", "/agent/v1/heartbeat", body)
        self.send_inventory = bool(res.get("inventory_due"))
        self.heartbeat_seconds = max(15, min(int(res.get("heartbeat_seconds", 30)), 300))
        self.probe_enabled = bool(res.get("probe_enabled", True))
        # Server ab 0.9.0: Messwerte und überwachte Dienste; ältere Server kennen das nicht
        self.metrics_seconds = max(30, min(int(res.get("metrics_seconds") or 0), 600)) if res.get("metrics_seconds") else 0
        if isinstance(res.get("services"), list):
            self.watched = [str(s) for s in res["services"][:50] if isinstance(s, str)]
        key = res.get("script_key")
        if isinstance(key, str) and key:
            if not self.cfg.get("script_key"):
                self.cfg["script_key"] = key
                store.save(self.cfg)
                log.info("Skript-Schlüssel des Servers hinterlegt")
            elif self.cfg["script_key"] != key and not self.script_key_changed:
                self.script_key_changed = True
                log.error("Skript-Schlüssel des Servers hat sich geändert – Skripte werden abgelehnt")
        self.traps_config(res.get("traps"))
        self.siem_config(res.get("siem"))
        for job in res.get("jobs") or []:
            if isinstance(job, dict) and isinstance(job.get("id"), int) and job["id"] not in self.jobs_seen:
                self.jobs_seen.add(job["id"])
                threading.Thread(target=self.run_job, args=(job,), name=f"neacon-job-{job['id']}", daemon=True).start()
        if res.get("targets_version") != self.targets_version:
            self.load_targets()
        if "software_hash" in res:
            self.server_software_hash = res.get("software_hash") or ""
            if res.get("software_refresh"):
                self.next_software = self.next_updates = 0
        upd = res.get("update")
        if isinstance(upd, dict) and isinstance(upd.get("version"), str) and not self.update_busy.is_set():
            self.update_busy.set()
            threading.Thread(target=self.self_update, args=(upd["version"],), name="neacon-selfupdate", daemon=True).start()
        now = time.time()
        for kind in ("assets", "monitors"):
            for tid in (res.get("check_now") or {}).get(kind, []):
                self.next_due[(kind, tid)] = now

    # ---------------------------------------------- 1.1: SIEM
    def siem_config(self, conf) -> None:
        conf = conf if isinstance(conf, dict) else {}
        on = bool(conf.get("enabled"))
        if self.siem_enabled and not on:
            self.seclog.reset()
        self.siem_enabled = on
        port = int(conf.get("syslog_port") or 0) if on and self.probe_enabled else 0
        self.seclog.syslog_config(port, lambda ip: _allowed(ip, self.targets.get("allowed_networks", "")))

    def siem_tick(self) -> None:
        if not (self.siem_enabled and self.siem_supported) or self.siem_busy.is_set() or time.time() < self.next_siem:
            return
        self.siem_busy.set()
        self.next_siem = time.time() + SIEM_SECONDS
        threading.Thread(target=self._siem_job, name="neacon-siem", daemon=True).start()

    def _siem_job(self) -> None:
        try:
            events, status = self.seclog.collect()
            lines, sys_status = self.seclog.take_syslog()
            res = self.client.call("POST", "/agent/v1/events", {"events": events + lines, "status": status, "syslog": sys_status}, timeout=60)
            self.seclog.commit()                  # Lesezeichen erst nach erfolgreicher Übertragung sichern
            if isinstance(res, dict) and res.get("more"):
                self.next_siem = time.time() + 5
        except AgentError as exc:
            if "HTTP 404" in str(exc):
                self.siem_supported = False        # Server ohne SIEM
            else:
                log.warning("SIEM-Ereignisse nicht übertragen: %s", exc)
                self.seclog.state = self.seclog._load()
        except Exception:
            log.exception("SIEM-Ereignisse konnten nicht gesammelt werden")
        finally:
            self.siem_busy.clear()

    # ---------------------------------------------- 0.9.4: Software, Updates, Selbstaktualisierung
    def inventory_tick(self) -> None:
        """Startet bei Bedarf die (langsamen) Abfragen in einem eigenen Thread."""
        if not self.inv_supported or self.server_software_hash is None or self.inv_busy.is_set():
            return
        now = time.time()
        if now < min(self.next_software, self.next_updates):
            return
        self.inv_busy.set()
        threading.Thread(target=self._inventory_job, args=(now >= self.next_software, now >= self.next_updates),
                         name="neacon-software", daemon=True).start()

    def _inventory_job(self, do_software: bool, do_updates: bool) -> None:
        try:
            if do_software:
                self.next_software = time.time() + 6 * 3600
                items = software.collect_software()
                h = software.software_hash(items)
                if items and h != self.server_software_hash:
                    self.client.call("POST", "/agent/v1/software", {"hash": h, "items": items}, timeout=120)
                    self.server_software_hash = h
                    log.info("Software-Inventar gesendet (%d Einträge)", len(items))
            if do_updates:
                self.next_updates = time.time() + 6 * 3600
                st = software.collect_updates()
                self.client.call("POST", "/agent/v1/updates", {"status": st})
        except AgentError as exc:
            if "HTTP 404" in str(exc):
                self.inv_supported = False           # Server vor 0.9.4
            else:
                log.warning("Software/Updates: %s", exc)
                self.next_software = min(self.next_software, time.time() + 1800)
                self.next_updates = min(self.next_updates, time.time() + 1800)
        except Exception:
            log.exception("Software-Inventar/Update-Status fehlgeschlagen")
        finally:
            self.inv_busy.clear()

    def health_tick(self) -> None:
        if not self.health_supported or self.health_busy.is_set() or time.time() < self.next_health:
            return
        self.health_busy.set()
        self.next_health = time.time() + HEALTH_SECONDS
        threading.Thread(target=self._health_job, name="neacon-health", daemon=True).start()

    def _health_job(self) -> None:
        try:
            self.client.call("POST", "/agent/v1/health", self.health.collect(), timeout=30)
        except AgentError as exc:
            if "HTTP 404" in str(exc):
                self.health_supported = False        # Server vor 0.9.7
            else:
                log.warning("Gesundheitsbericht: %s", exc)
        except Exception:
            log.exception("Gesundheitsbericht fehlgeschlagen")
        finally:
            self.health_busy.clear()

    def self_update(self, version: str) -> None:
        plat = platform_name()
        try:
            log.info("Server bietet Agent-Version %s an – prüfe Signatur und Paket …", version)
            msg = selfupdate.run(self.client, version, plat, selfupdate.workdir())
            log.info(msg)
            self._update_status("installiert" if plat == "windows" else "übergeben", msg, version)
        except (selfupdate.UpdateError, AgentError, OSError) as exc:
            log.error("Agent-Update auf %s abgebrochen: %s", version, exc)
            self._update_status("fehler", str(exc), version)
        finally:
            self.update_busy.clear()

    def _update_status(self, state: str, message: str, version: str) -> None:
        try:
            self.client.call("POST", "/agent/v1/self-update/status", {"state": state, "message": message[:300], "version": version})
        except AgentError:
            pass

    def load_targets(self) -> None:
        t = self.client.call("GET", "/agent/v1/targets")
        with self.lock:
            self.targets = t
            self.targets_version = t.get("version", "")
            keep = {("assets", a["id"]) for a in t.get("assets", [])} | {("monitors", m["id"]) for m in t.get("monitors", [])}
            self.next_due = {k: v for k, v in self.next_due.items() if k in keep}
        log.info("Prüfziele aktualisiert: %d Hosts, %d Dienste", len(t.get("assets", [])), len(t.get("monitors", [])))

    def run_job(self, job: dict) -> None:
        """Netzwerkscan im Auftrag des Servers – nur Ping/TCP, nur in den freigegebenen Netzen, höchstens /24."""
        from ..models import parse_port_list, ports_to_checks
        from ..scanner import ScanCancelled, ScanInputError, parse_network, scan_network
        jid = job["id"]
        path = f"/agent/v1/jobs/{jid}"
        if job.get("kind") == "script":
            from . import scripts
            scripts.run_job(self, job)
            return
        if job.get("kind") != "scan":
            return
        try:
            net = parse_network(str(job.get("cidr", "")))
            ports = ports_to_checks(parse_port_list(",".join(str(p) for p in job.get("ports") or [])))
            nets = self.targets.get("allowed_networks", "") or ""
            if not _allowed(str(net.network_address), nets) or not _allowed(str(net.broadcast_address), nets):
                raise ScanInputError("Netz liegt außerhalb der für diesen Agenten freigegebenen Netze.")
        except (ScanInputError, ValueError) as exc:
            self._job_call(path, {"state": "failed", "error": str(exc)})
            return
        log.info("Netzwerkscan %s gestartet (Auftrag %s, %d Ports)", net, jid, len(ports))
        cancel = threading.Event()
        last = [0.0]

        def progress(done, total, found):
            if time.time() - last[0] >= 3 or done == total:
                last[0] = time.time()
                res = self._job_call(path, {"state": "running", "progress": {"done": done, "total": total, "found": found}})
                if res is not None and res.get("ok") is False:
                    cancel.set()
            if self.stop.is_set():
                cancel.set()
        try:
            hits = scan_network(str(net), ports, workers=16, progress=progress, cancel=cancel)
        except ScanCancelled:
            log.info("Netzwerkscan %s abgebrochen", jid)
            return
        except Exception as exc:  # pragma: no cover
            log.exception("Netzwerkscan fehlgeschlagen")
            self._job_call(path, {"state": "failed", "error": f"Technischer Fehler: {type(exc).__name__}"})
            return
        hosts = [{"ip": h.ip, "hostname": h.hostname or "", "status": h.status, "latency_ms": h.latency_ms,
                  "open_ports": [{"port": p.port, "name": p.name} for p in h.open_ports]} for h in hits]
        self._job_call(path, {"state": "done", "hosts": hosts,
                              "progress": {"done": net.num_addresses, "total": net.num_addresses, "found": len(hosts)}})
        log.info("Netzwerkscan %s fertig: %d Treffer", jid, len(hosts))

    # ---------------------------------------------- 0.9.4: SNMP-Traps vor Ort empfangen
    def traps_config(self, conf) -> None:
        want = isinstance(conf, dict) and bool(conf.get("enabled"))
        port = int(conf.get("port") or 162) if isinstance(conf, dict) else 162
        running = self.trap_rx is not None and self.trap_rx.is_alive()
        if want and not running and not getattr(self, "_trap_failed", False):
            from ..snmp_trap import Receiver
            rx = Receiver(port, self._queue_trap, allow=lambda ip: _allowed(ip, self.targets.get("allowed_networks", "")), log=log)
            if rx.bind():
                rx.start()
                self.trap_rx = rx
                log.info("SNMP-Trap-Empfang auf UDP %s aktiv", port)
            else:
                self._trap_failed = True       # Port belegt oder keine Rechte: nicht jede Minute neu versuchen
        elif not want and running:
            self.trap_rx.stop.set()
            self.trap_rx = None
            log.info("SNMP-Trap-Empfang beendet")

    def _queue_trap(self, ip: str, _parsed: dict, raw: bytes) -> None:
        import base64
        with self.lock:
            if len(self.trap_queue) < 500:
                self.trap_queue.append({"ip": ip, "data": base64.b64encode(raw).decode()})

    def send_traps(self) -> None:
        with self.lock:
            batch, self.trap_queue = self.trap_queue[:100], self.trap_queue[100:]
        if batch:
            try:
                self.client.call("POST", "/agent/v1/traps", {"traps": batch})
            except AgentError:
                with self.lock:
                    self.trap_queue = (batch + self.trap_queue)[:500]
                raise

    def _job_call(self, path: str, body: dict):
        for attempt in range(3):
            try:
                return self.client.call("POST", path, body)
            except AgentError as exc:
                log.warning("Auftragsmeldung fehlgeschlagen (%s) – Versuch %d", exc, attempt + 1)
                time.sleep(3)
        return None

    def notify_shutdown(self, reason: str) -> bool:
        """Dem Server melden: Gerät fährt herunter / Ruhezustand / Dienst endet → keine Alarme. Kurzer Timeout."""
        if time.time() - self._shutdown_sent < 10:
            return True
        try:
            self.client.call("POST", "/agent/v1/shutdown", {"reason": reason}, timeout=3.5 if reason == "suspend" else 5)
            self._shutdown_sent = time.time()
            log.info("Server informiert: %s", {"shutdown": "Gerät fährt herunter", "suspend": "Ruhezustand",
                                               "stop": "Agent wird beendet"}.get(reason, reason))
            return True
        except Exception as exc:   # beim Herunterfahren ist das Netz evtl. schon weg – dann eben „offline“
            log.warning("Abmeldung beim Server nicht möglich: %s", exc)
            return False

    def resumed(self) -> None:
        """Nach dem Ruhezustand sofort melden statt bis zum nächsten Intervall zu warten."""
        self._shutdown_sent = 0.0
        self.last_heartbeat = 0.0

    def send_metrics(self) -> None:
        payload = self.sampler.collect(self.watched)
        res = self.client.call("POST", "/agent/v1/metrics", payload)
        if isinstance(res.get("services"), list):
            self.watched = [str(s) for s in res["services"][:50] if isinstance(s, str)]

    def flush(self) -> None:
        with self.lock:
            batch = {k: v[:400] for k, v in self.results.items()}
        if not batch["assets"] and not batch["monitors"]:
            return
        self.client.call("POST", "/agent/v1/results", batch)
        with self.lock:
            for k in batch:
                self.results[k] = self.results[k][len(batch[k]):]

    # ---------------------------------------------- Prüfungen
    def schedule(self) -> None:
        if not self.probe_enabled:
            return
        now = time.time()
        with self.lock:
            items = [("assets", a) for a in self.targets.get("assets", [])] + [("monitors", m) for m in self.targets.get("monitors", [])]
            nets = self.targets.get("allowed_networks", "")
        for kind, t in items:
            key = (kind, t["id"])
            if key in self.running:
                continue
            due = self.next_due.get(key)
            if due is None:
                due = now + (hash(key) % 20)  # beim Start etwas verteilen
                self.next_due[key] = due
            if due > now or len(self.running) >= WORKERS * 2:
                continue
            if kind == "assets" and not _allowed(t["ip"], nets):
                log.warning("Ziel %s liegt außerhalb der freigegebenen Netze – übersprungen", t["ip"])
                self.next_due[key] = now + 3600
                continue
            self.running.add(key)
            self.next_due[key] = now + max(30, int(t.get("interval", 300)))
            self.pool.submit(self._run, kind, t)

    def _run(self, kind: str, t: dict) -> None:
        try:
            res = probe_asset(t) if kind == "assets" else probe_monitor(t)
            with self.lock:
                q = self.results[kind]
                q.append(res)
                if len(q) > MAX_QUEUE:
                    del q[: len(q) - MAX_QUEUE]
        except Exception:
            log.exception("Prüfung %s/%s fehlgeschlagen", kind, t.get("id"))
        finally:
            self.running.discard((kind, t["id"]))

    # ---------------------------------------------- Schleife
    def run(self) -> None:
        log.info("Neacon Agent %s gestartet – Server %s, Agent-ID %s", APP_VERSION, self.cfg["server"], self.cfg["agent_id"])
        while not self.stop.is_set():
            now = time.time()
            try:
                if now - self.last_heartbeat >= (self.backoff or self.heartbeat_seconds):
                    self.last_heartbeat = now
                    self.heartbeat()
                    self.backoff = 0.0
                if self.backoff:          # Server nicht erreichbar oder Agent gesperrt: nur Heartbeat erneut versuchen
                    self.stop.wait(1.0)
                    continue
                self.schedule()
                self.inventory_tick()
                self.health_tick()
                self.siem_tick()
                if now - self.last_flush >= 5:
                    self.last_flush = now
                    self.flush()
                if self.trap_queue and now - self.last_traps >= 2:
                    self.last_traps = now
                    self.send_traps()
                if self.metrics_seconds and now - self.last_metrics >= self.metrics_seconds:
                    self.last_metrics = now
                    try:
                        self.send_metrics()
                    except AgentError as exc:
                        if "HTTP 404" in str(exc):      # Server zu alt
                            self.metrics_seconds = 0
                        else:
                            raise
            except Unauthorized as exc:
                log.error("Server lehnt den Agenten ab: %s – neuer Versuch in 5 Minuten", exc)
                self.backoff = 300.0
                self.targets = {"assets": [], "monitors": [], "allowed_networks": ""}
            except AgentError as exc:
                self.backoff = min(300.0, (self.backoff or 15.0) * 2)
                log.warning("%s – neuer Versuch in %.0f s", exc, self.backoff)
            except Exception:
                log.exception("Unerwarteter Fehler in der Arbeitsschleife")
                self.backoff = 60.0
            self.stop.wait(1.0)
        self.pool.shutdown(wait=False, cancel_futures=True)
        if self.trap_rx is not None:
            self.trap_rx.stop.set()
        if self.seclog.syslog is not None:
            self.seclog.syslog.stop.set()
        try:
            reason = self.reason_fn()
        except Exception:
            reason = "stop"
        self.notify_shutdown(reason)
        try:
            self.flush()
        except Exception:
            pass
        log.info("Neacon Agent beendet")


def describe() -> str:
    return f"Neacon Agent {APP_VERSION} · {platform_name()} · Python {_platform.python_version()}"
