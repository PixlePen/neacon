"""Dienst-Prüfungen (Monitore): HTTP(S), TLS-Zertifikat und DNS.

Alle Prüfungen sind lesend, einmalig pro Intervall und mit festen Timeouts –
keine Lasttests, keine Anmeldeversuche, keine Umgehungstechniken.
"""
from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .config import APP_VERSION

KINDS = {"http": "HTTP(S)", "tls": "TLS-Zertifikat", "dns": "DNS"}
DEFAULT_INTERVAL = {"http": 300, "tls": 3600, "dns": 300}
DNS_TYPES = ("A", "AAAA", "CNAME", "MX", "TXT", "NS", "PTR")
USER_AGENT = f"Neacon/{APP_VERSION} (Monitoring; +https://www.nolden.tech)"
MAX_BODY = 256 * 1024
_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$")


class CheckConfigError(ValueError):
    pass


@dataclass
class CheckResult:
    status: str  # online | warning | offline | unknown
    summary: str
    latency_ms: float | None = None
    details: dict = field(default_factory=dict)


# --------------------------------------------------------------------------- Validierung


def _hostname_or_ip(value: str, what: str = "Host") -> str:
    value = (value or "").strip()
    if not value:
        raise CheckConfigError(f"{what} fehlt.")
    try:
        return str(ipaddress.ip_address(value.strip("[]")))
    except ValueError:
        pass
    if not _HOSTNAME_RE.match(value):
        raise CheckConfigError(f"Ungültiger {what}: {value}")
    return value.rstrip(".").lower()


def parse_status_spec(spec: str) -> list[tuple[int, int]]:
    """'200-399' oder '200,204,301' → Liste von Bereichen."""
    ranges: list[tuple[int, int]] = []
    for part in (spec or "200-399").replace(" ", "").split(","):
        if not part:
            continue
        m = re.fullmatch(r"(\d{3})(?:-(\d{3}))?", part)
        if not m:
            raise CheckConfigError(f"Ungültiger Statuscode-Bereich: {part}")
        low, high = int(m.group(1)), int(m.group(2) or m.group(1))
        if not (100 <= low <= high <= 599):
            raise CheckConfigError(f"Ungültiger Statuscode-Bereich: {part}")
        ranges.append((low, high))
    if not ranges:
        raise CheckConfigError("Mindestens ein erwarteter Statuscode ist nötig.")
    return ranges


def normalize_config(kind: str, raw: dict) -> tuple[str, dict]:
    """Prüft Eingaben serverseitig. Rückgabe: (Ziel für Anzeige, bereinigte Konfiguration)."""
    if kind == "http":
        url = (raw.get("url") or "").strip()
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise CheckConfigError("Bitte eine vollständige Adresse mit http:// oder https:// angeben.")
        _hostname_or_ip(parts.hostname, "Host in der URL")
        if parts.username or parts.password:
            raise CheckConfigError("Zugangsdaten in der URL werden aus Sicherheitsgründen nicht gespeichert.")
        spec = (raw.get("expected_status") or "200-399").strip()
        parse_status_spec(spec)
        keyword = (raw.get("keyword") or "").strip()[:200]
        cfg = {"url": url, "expected_status": spec, "keyword": keyword, "verify_tls": _truthy(raw.get("verify_tls", "1"))}
        return url, cfg
    if kind == "tls":
        host = _hostname_or_ip(raw.get("host", ""))
        port = _int(raw.get("port") or 443, 1, 65535, "Port")
        server_name = (raw.get("server_name") or "").strip() or (host if not _is_ip(host) else "")
        if server_name:
            server_name = _hostname_or_ip(server_name, "Servername (SNI)")
        warn_days = _int(raw.get("warn_days") or 21, 1, 365, "Warnschwelle")
        cfg = {"host": host, "port": port, "server_name": server_name, "warn_days": warn_days,
               "require_trusted": _truthy(raw.get("require_trusted", "0"))}
        return f"{host}:{port}", cfg
    if kind == "dns":
        name = (raw.get("name") or "").strip()
        rtype = (raw.get("record_type") or "A").strip().upper()
        if rtype not in DNS_TYPES:
            raise CheckConfigError("Ungültiger Record-Typ.")
        if rtype == "PTR":
            try:
                name = str(ipaddress.ip_address(name))
            except ValueError as exc:
                raise CheckConfigError("Für PTR bitte eine IP-Adresse angeben.") from exc
        else:
            name = _hostname_or_ip(name, "Name")
        server = (raw.get("server") or "").strip()
        if server:
            try:
                server = str(ipaddress.ip_address(server))
            except ValueError as exc:
                raise CheckConfigError("Der DNS-Server muss als IP-Adresse angegeben werden.") from exc
        expected = (raw.get("expected") or "").strip()[:200]
        cfg = {"name": name, "record_type": rtype, "server": server, "expected": expected}
        return f"{name} ({rtype}{' @' + server if server else ''})", cfg
    raise CheckConfigError("Unbekannte Prüfart.")


def _truthy(value) -> bool:
    return str(value).lower() in ("1", "on", "true", "yes")


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _int(value, low: int, high: int, what: str) -> int:
    try:
        number = int(str(value).strip())
    except ValueError as exc:
        raise CheckConfigError(f"{what}: bitte eine ganze Zahl angeben.") from exc
    if not low <= number <= high:
        raise CheckConfigError(f"{what} muss zwischen {low} und {high} liegen.")
    return number


# --------------------------------------------------------------------------- Ausführung


def run_check(kind: str, cfg: dict, timeout: float = 10.0) -> CheckResult:
    try:
        if kind == "http":
            return check_http(cfg, timeout)
        if kind == "tls":
            return check_tls(cfg, timeout)
        if kind == "dns":
            return check_dns(cfg, min(timeout, 5.0))
        if kind == "snmp":
            from .snmp_check import run_snmp
            return run_snmp(cfg, timeout)
    except Exception:  # Technische Fehler nie mit Details nach außen geben
        return CheckResult("unknown", "Prüfung konnte technisch nicht ausgeführt werden.")
    return CheckResult("unknown", "Unbekannte Prüfart.")


class _NoRedirectLimit(urllib.request.HTTPRedirectHandler):
    max_redirections = 5


def check_http(cfg: dict, timeout: float) -> CheckResult:
    ranges = parse_status_spec(cfg.get("expected_status", "200-399"))
    ctx = ssl.create_default_context()
    if not cfg.get("verify_tls", True):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirectLimit())
    req = urllib.request.Request(cfg["url"], headers={"User-Agent": USER_AGENT, "Accept": "*/*"}, method="GET")
    start = time.perf_counter()
    body = b""
    try:
        with opener.open(req, timeout=timeout) as res:
            code = res.status
            if cfg.get("keyword"):
                body = res.read(MAX_BODY)
            final_url = res.geturl()
    except urllib.error.HTTPError as exc:
        code = exc.code
        final_url = cfg["url"]
    except (urllib.error.URLError, TimeoutError, socket.timeout, ConnectionError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, ssl.SSLCertVerificationError) or isinstance(exc, ssl.SSLCertVerificationError):
            err = reason if isinstance(reason, ssl.SSLCertVerificationError) else exc
            return CheckResult("offline", f"Zertifikat ungültig: {err.verify_message or 'nicht vertrauenswürdig'}",
                               details={"hint": "Bei selbst signierten Zertifikaten „Zertifikat prüfen“ deaktivieren."})
        text = "Zeitüberschreitung" if isinstance(reason, (TimeoutError, socket.timeout)) or "timed out" in str(reason) else "nicht erreichbar"
        return CheckResult("offline", f"Verbindung fehlgeschlagen: {text}")
    elapsed = round((time.perf_counter() - start) * 1000, 1)
    ok = any(low <= code <= high for low, high in ranges)
    details = {"status_code": code, "final_url": final_url}
    if not ok:
        return CheckResult("offline", f"HTTP {code} – erwartet {cfg.get('expected_status')}", elapsed, details)
    if cfg.get("keyword"):
        text = body.decode("utf-8", errors="replace")
        if cfg["keyword"] not in text:
            return CheckResult("offline", f"HTTP {code}, aber Suchtext nicht gefunden", elapsed, details)
    return CheckResult("online", f"HTTP {code}", elapsed, details)


# ---- TLS


def _der_not_after(der: bytes) -> datetime | None:
    """Liest notAfter aus einem DER-Zertifikat (minimaler ASN.1-Leser, ohne Zusatzpakete)."""

    def read(buf: bytes, pos: int):
        tag = buf[pos]
        length = buf[pos + 1]
        pos += 2
        if length & 0x80:
            n = length & 0x7F
            length = int.from_bytes(buf[pos:pos + n], "big")
            pos += n
        return tag, pos, pos + length

    try:
        _, cert_start, _ = read(der, 0)               # Certificate
        _, tbs_start, tbs_end = read(der, cert_start)  # TBSCertificate
        pos = tbs_start
        tag, s, e = read(der, pos)
        if tag == 0xA0:                                # [0] version (optional)
            pos = e
        for _ in range(3):                             # serial, signature, issuer
            _, s, e = read(der, pos)
            pos = e
        _, vs, ve = read(der, pos)                     # validity
        _, s1, e1 = read(der, vs)                      # notBefore
        tag2, s2, e2 = read(der, e1)                   # notAfter
        raw = der[s2:e2].decode("ascii")
        fmt = "%y%m%d%H%M%SZ" if tag2 == 0x17 else "%Y%m%d%H%M%SZ"
        return datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
    except Exception:
        return None


def check_tls(cfg: dict, timeout: float) -> CheckResult:
    host, port = cfg["host"], int(cfg.get("port", 443))
    sni = cfg.get("server_name") or None
    trusted = True
    trust_error = ""
    start = time.perf_counter()
    der = None
    try:
        ctx = ssl.create_default_context()
        if not sni:
            ctx.check_hostname = False
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni) as tls:
                der = tls.getpeercert(binary_form=True)
                proto = tls.version()
    except ssl.SSLCertVerificationError as exc:
        trusted = False
        trust_error = exc.verify_message or "nicht vertrauenswürdig"
    except (OSError, ssl.SSLError):
        return CheckResult("offline", "TLS-Verbindung fehlgeschlagen")
    if der is None:  # Zertifikat trotzdem lesen (z. B. selbst signiert im Homelab)
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=sni) as tls:
                    der = tls.getpeercert(binary_form=True)
                    proto = tls.version()
        except (OSError, ssl.SSLError):
            return CheckResult("offline", "TLS-Verbindung fehlgeschlagen")
    elapsed = round((time.perf_counter() - start) * 1000, 1)
    not_after = _der_not_after(der or b"")
    if not_after is None:
        return CheckResult("unknown", "Ablaufdatum des Zertifikats nicht lesbar", elapsed)
    days = (not_after - datetime.now(timezone.utc)).total_seconds() / 86400
    details = {"not_after": not_after.isoformat(), "days_left": round(days, 1), "trusted": trusted,
               "trust_error": trust_error, "protocol": proto}
    expiry = not_after.astimezone().strftime("%d.%m.%Y")
    if days < 0:
        return CheckResult("offline", f"Zertifikat abgelaufen seit {expiry}", elapsed, details)
    if not trusted and cfg.get("require_trusted"):
        return CheckResult("warning", f"Nicht vertrauenswürdig ({trust_error}) · gültig bis {expiry}", elapsed, details)
    suffix = "" if trusted else " · selbst signiert/privat"
    if days <= int(cfg.get("warn_days", 21)):
        return CheckResult("warning", f"Läuft in {int(days)} Tagen ab ({expiry}){suffix}", elapsed, details)
    return CheckResult("online", f"Gültig bis {expiry} · noch {int(days)} Tage{suffix}", elapsed, details)


# ---- DNS


def check_dns(cfg: dict, timeout: float) -> CheckResult:
    import dns.exception
    import dns.resolver
    import dns.reversename

    resolver = dns.resolver.Resolver(configure=not cfg.get("server"))
    if cfg.get("server"):
        resolver.nameservers = [cfg["server"]]
    resolver.lifetime = timeout
    resolver.timeout = timeout
    name, rtype = cfg["name"], cfg.get("record_type", "A")
    if rtype == "PTR":
        name = dns.reversename.from_address(name).to_text()
    start = time.perf_counter()
    try:
        answer = resolver.resolve(name, rtype)
    except dns.resolver.NXDOMAIN:
        return CheckResult("offline", "Name existiert nicht (NXDOMAIN)")
    except dns.resolver.NoAnswer:
        return CheckResult("offline", f"Kein {rtype}-Eintrag vorhanden")
    except (dns.exception.Timeout, dns.resolver.NoNameservers):
        return CheckResult("offline", "DNS-Server antwortet nicht")
    elapsed = round((time.perf_counter() - start) * 1000, 1)
    values = [r.to_text().strip('"') for r in answer]
    shown = ", ".join(values[:4]) + (" …" if len(values) > 4 else "")
    expected = cfg.get("expected", "")
    if expected and not any(expected.lower() in v.lower() for v in values):
        return CheckResult("offline", f"Erwartet „{expected}“, erhalten: {shown}", elapsed, {"answers": values})
    return CheckResult("online", f"{rtype} → {shown}", elapsed, {"answers": values})
