"""0.9.9: Sicherheitslage – öffentliche Quellen abrufen und mit dem Software-Inventar vergleichen.

Quellen (alle öffentlich, ohne Zugangsdaten):
  kev   CISA „Known Exploited Vulnerabilities“ – nachweislich ausgenutzte Lücken; betroffene Versionen aus dem CVE-Eintrag
  bsi   Warn- und Informationsdienst von CERT-Bund (BSI) – deutsche Sicherheitshinweise (RSS)
  euvd  Europäische Schwachstellendatenbank (ENISA) – kritische (CVSS ab 9) und ausgenutzte Lücken samt Versionen

Datenschutz: Es werden immer dieselben vollständigen Listen geladen – auch die CVE-Einträge für *alle* ausgenutzten
Lücken, nicht nur für Programme im eigenen Bestand. Verglichen wird ausschließlich hier in der Datenbank; aus den
Abrufen lässt sich nicht ablesen, welche Software im Einsatz ist.

Dieser Versionsvergleich gilt für Windows-Geräte. Linux-Pakete prüft ``distro.py`` gegen die Sicherheitsupdates der Distribution –
dort werden Lücken oft geschlossen, ohne dass sich die Programmversion ändert.
"""
from __future__ import annotations

import json
import logging
import re
import threading
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

from psycopg.types.json import Jsonb

from ..config import APP_VERSION
from . import db, distro, repo
from . import vuln_match as vm

log = logging.getLogger("neacon.threats")

KEV_URLS = ("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json")
BSI_URL = "https://wid.cert-bund.de/content/public/securityAdvisory/rss"
EUVD_URL = "https://euvdservices.enisa.europa.eu/api/search"
CVE_URLS = ("https://cveawg.mitre.org/api/cve/{cve}",
            "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{block}xxx/{cve}.json")
HOSTS = {"www.cisa.gov", "raw.githubusercontent.com", "wid.cert-bund.de", "euvdservices.enisa.europa.eu", "cveawg.mitre.org"} | distro.HOSTS

SOURCES = {"kev": "CISA KEV", "bsi": "BSI / CERT-Bund", "euvd": "EUVD (ENISA)"}
EVERY = 3600                 # Quellen stündlich
RETRY = 900                  # nach einem Fehler
MANUAL_GAP = 300             # „Jetzt abrufen“ höchstens alle 5 Minuten
CVE_BUDGET = 40.0            # Sekunden je Runde für CVE-Einträge
CVE_MAX_TRIES = 5
MATCH_EVERY = 1800           # spätestens so oft neu abgleichen
POSSIBLE_DAYS = 180          # „möglicherweise betroffen“ nur bei Lücken der letzten … Tage
BSI_DAYS = 30                # BSI-Hinweise ohne Versionsangabe nur so lange als Hinweis zeigen
FIRST_LOAD = 7200            # s: so lange wartet die erste Meldung höchstens auf die Versionsangaben
KEEP_DAYS = 120              # nicht ausgenutzte Meldungen aufbewahren
MAX_BYTES = 40 * 1024 * 1024
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,9}$")
SEV_DE = {"kritisch": "critical", "hoch": "high", "mittel": "medium", "niedrig": "low"}
_MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
_LOCK = 7_340_018


class FetchError(Exception):
    """Abruf fehlgeschlagen – verständlicher Text für die Oberfläche."""

    def __init__(self, text: str, status: int = 0) -> None:
        super().__init__(text)
        self.status = status


# --------------------------------------------------------------------------- Abruf

def _allowed(url: str) -> bool:
    p = urlsplit(url)
    return p.scheme == "https" and p.hostname in HOSTS


class _SameHosts(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not _allowed(newurl):
            raise FetchError("Weiterleitung auf eine fremde Adresse abgelehnt.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url: str, etag: str = "", timeout: int = 60, limit: int = MAX_BYTES) -> tuple[bytes | None, str]:
    """GET nur an die festen Quellen → (Inhalt, ETag); Inhalt None = unverändert."""
    if not _allowed(url):
        raise FetchError("Adresse ist keine zugelassene Quelle.")
    headers = {"User-Agent": f"Neacon-Server/{APP_VERSION} (+https://www.nolden.tech)", "Accept": "*/*"}
    if etag:
        headers["If-None-Match"] = etag
    host = urlsplit(url).hostname
    try:
        with urllib.request.build_opener(_SameHosts).open(urllib.request.Request(url, headers=headers), timeout=timeout) as r:
            data = r.read(limit + 1)
            if len(data) > limit:
                raise FetchError(f"{host}: Antwort ist zu groß.")
            return data, (r.headers.get("ETag") or "")[:200]
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            return None, etag
        raise FetchError(f"{host} antwortet mit HTTP {exc.code}", exc.code) from exc
    except FetchError:
        raise
    except Exception as exc:  # noqa: BLE001 – Netz, DNS, TLS, Zeitüberschreitung
        reason = getattr(exc, "reason", None) or exc
        raise FetchError(f"{host} nicht erreichbar ({str(reason)[:120]})") from exc


def _json(data: bytes) -> object:
    try:
        return json.loads(data)
    except ValueError as exc:
        raise FetchError("Antwort ist kein gültiges JSON.") from exc


def _t(v, n: int) -> str:
    return " ".join(str(v or "").replace("\x00", "").split())[:n]


def _refs(items) -> list[str]:
    out = []
    for u in items:
        u = str(u).strip()
        if re.match(r"https?://[^\s\"'<>]+$", u) and len(u) <= 500 and u not in out:
            out.append(u)
    return out[:8]


def severity(score: float | None) -> str:
    if score is None or score <= 0:
        return "unknown"
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


# --------------------------------------------------------------------------- Einlesen: KEV

def parse_kev(data: bytes) -> list[dict]:
    doc = _json(data)
    items = doc.get("vulnerabilities") if isinstance(doc, dict) else None
    if not isinstance(items, list) or not items:
        raise FetchError("KEV-Katalog: unerwarteter Aufbau.")
    out = []
    for v in items:
        cve = str(v.get("cveID") or "") if isinstance(v, dict) else ""
        if not CVE_RE.match(cve):
            continue
        try:
            added = datetime.strptime(str(v.get("dateAdded")), "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        out.append({"cve": cve, "title": _t(v.get("vulnerabilityName"), 300) or cve, "vendor": _t(v.get("vendorProject"), 120),
                    "product": _t(v.get("product"), 200), "summary": _t(v.get("shortDescription"), 3000),
                    "action": _t(v.get("requiredAction"), 1500), "published_at": added,
                    "ransomware": str(v.get("knownRansomwareCampaignUse")).lower() == "known",
                    "refs": _refs(re.findall(r"https?://[^\s;]+", str(v.get("notes") or "")))})
    if not out:
        raise FetchError("KEV-Katalog: keine lesbaren Einträge.")
    return out


def store_kev(rows: list[dict]) -> int:
    with db.tx() as con:
        have = {r["ext_id"]: r for r in con.execute(
            "SELECT ext_id, title, product, summary, action, ransomware FROM threats WHERE source = 'kev'").fetchall()}
        n = 0
        for r in rows:
            old = have.pop(r["cve"], None)
            if old and all(old[k] == r[k] for k in ("title", "product", "summary", "action", "ransomware")):
                continue
            con.execute(
                """INSERT INTO threats (source, ext_id, cve, title, vendor, product, summary, action, exploited, ransomware, published_at, refs,
                                        score, epss, severity)
                   SELECT 'kev', %(cve)s, %(cve)s, %(title)s, %(vendor)s, %(product)s, %(summary)s, %(action)s, true, %(ransomware)s,
                          %(published_at)s, %(refs)s, e.score, e.epss, COALESCE(e.severity, 'unknown')
                   FROM (SELECT 1) x LEFT JOIN LATERAL (SELECT score, epss, severity FROM threats
                                                        WHERE source = 'euvd' AND cve = %(cve)s LIMIT 1) e ON true
                   ON CONFLICT (source, ext_id) DO UPDATE SET title = excluded.title, vendor = excluded.vendor, product = excluded.product,
                          summary = excluded.summary, action = excluded.action, ransomware = excluded.ransomware, refs = excluded.refs,
                          updated_at = now()""",
                {**r, "refs": Jsonb(r["refs"])})
            n += 1
        if have and len(rows) >= 500:             # von CISA zurückgezogene Einträge
            n += con.execute("DELETE FROM threats WHERE source = 'kev' AND ext_id = ANY(%s)", (list(have),)).rowcount
        con.execute("DELETE FROM threats e USING threats k WHERE e.source = 'euvd' AND k.source = 'kev' AND e.cve = k.cve AND e.cve <> ''")
    return n


# --------------------------------------------------------------------------- Einlesen: BSI

_BSI_TITLE = re.compile(r"^\s*((?:\[[^\]]+\]\s*)*)(.+)$", re.S)


def parse_bsi(data: bytes) -> list[dict]:
    if b"<!DOCTYPE" in data[:2000].upper() or b"<!ENTITY" in data.upper():
        raise FetchError("BSI-Feed: unerwarteter Aufbau.")
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise FetchError("BSI-Feed ist kein gültiges XML.") from exc
    out = []
    for it in root.iter("item"):
        link = (it.findtext("link") or "").strip()
        m = re.search(r"name=(WID-SEC-[\w-]+)", link)
        t = _BSI_TITLE.match(it.findtext("title") or "")
        if not m or not t:
            continue
        tags = [x.strip().lower() for x in re.findall(r"\[([^\]]+)\]", t.group(1))]
        try:
            when = parsedate_to_datetime((it.findtext("pubDate") or "").strip())
            when = when if when.tzinfo else when.replace(tzinfo=timezone.utc)
        except (ValueError, TypeError):
            continue
        sev = next((SEV_DE[x] for x in [*tags, _t(it.findtext("category"), 20).lower()] if x in SEV_DE), "unknown")
        title = _t(t.group(2), 300)
        out.append({"ext_id": m.group(1), "title": title, "product": title.split(": ", 1)[0][:200] if ": " in title else "",
                    "summary": _t(re.sub(r"<[^>]+>", " ", it.findtext("description") or ""), 3000), "severity": sev,
                    "is_new": "neu" in tags, "unpatched": any(x.startswith("ungepatcht") for x in tags), "published_at": when,
                    "refs": _refs([link])})
    if not out:
        raise FetchError("BSI-Feed: keine lesbaren Einträge.")
    return out


def store_bsi(rows: list[dict]) -> int:
    n = 0
    with db.tx() as con:
        for r in rows:
            n += con.execute(
                """INSERT INTO threats (source, ext_id, title, product, summary, severity, unpatched, is_new, published_at, updated_at, refs)
                   VALUES ('bsi', %(ext_id)s, %(title)s, %(product)s, %(summary)s, %(severity)s, %(unpatched)s, %(is_new)s, %(published_at)s,
                           %(published_at)s, %(refs)s)
                   ON CONFLICT (source, ext_id) DO UPDATE SET title = excluded.title, product = excluded.product, summary = excluded.summary,
                          severity = excluded.severity, unpatched = excluded.unpatched, updated_at = excluded.updated_at
                   WHERE threats.updated_at < excluded.updated_at""", {**r, "refs": Jsonb(r["refs"])}).rowcount
    return n


# --------------------------------------------------------------------------- Einlesen: EUVD

def _euvd_date(text) -> datetime | None:
    m = re.match(r"([A-Z][a-z]{2}) (\d{1,2}), (\d{4}), (\d{1,2}):(\d{2}):(\d{2})\s*(AM|PM)", str(text or ""))
    if not m or m.group(1) not in _MONTHS:
        return None
    h = int(m.group(4)) % 12 + (12 if m.group(7) == "PM" else 0)
    try:
        return datetime(int(m.group(3)), _MONTHS[m.group(1)], int(m.group(2)), h, int(m.group(5)), int(m.group(6)), tzinfo=timezone.utc)
    except ValueError:
        return None


def _num(v) -> float | None:
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0 else None


def parse_euvd(items: list, exploited: bool = False) -> list[dict]:
    out = []
    for it in items:
        if not isinstance(it, dict) or not re.match(r"^EUVD-\d{4}-\d+$", str(it.get("id") or "")):
            continue
        cve = next((a for a in str(it.get("aliases") or "").split() if CVE_RE.match(a)), "")
        since = _euvd_date(it.get("exploitedSince"))
        when = since or _euvd_date(it.get("datePublished"))
        if not when:
            continue
        aff = vm.from_euvd(it)
        names = list(dict.fromkeys(e["product"] for e in aff))
        vendor = next((e["vendor"] for e in aff if e["vendor"].lower() not in vm.UNKNOWN_VENDOR), "")
        if not vendor:
            vendor = next((_t((v.get("vendor") or {}).get("name"), 120) for v in it.get("enisaIdVendor") or [] if isinstance(v, dict)), "")
            vendor = "" if vendor.lower() in vm.UNKNOWN_VENDOR else vendor
        product = ", ".join(names[:3]) + (f" (+{len(names) - 3})" if len(names) > 3 else "")
        score, desc = _num(it.get("baseScore")), _t(it.get("description"), 3000)
        head = " ".join(dict.fromkeys(f"{vendor} {names[0] if names else ''}".split())) or cve or it["id"]
        out.append({"ext_id": it["id"], "cve": cve, "title": f"{head}: {desc[:140]}{'…' if len(desc) > 140 else ''}"[:300],
                    "vendor": vendor, "product": product[:200], "summary": desc, "score": score, "epss": _num(it.get("epss")),
                    "severity": severity(score), "exploited": bool(exploited or since), "published_at": when,
                    "updated_at": _euvd_date(it.get("dateUpdated")) or when, "refs": _refs(str(it.get("references") or "").split()),
                    "affected": aff})
    return out


def store_euvd(rows: list[dict]) -> int:
    n = 0
    with db.tx() as con:
        kev = {r["cve"] for r in con.execute("SELECT cve FROM threats WHERE source = 'kev'").fetchall()}
        for r in rows:
            if r["cve"] and r["cve"] in kev:
                con.execute("""UPDATE threats SET score = COALESCE(%(score)s, score), epss = COALESCE(%(epss)s, epss),
                                      severity = CASE WHEN %(score)s::real IS NULL THEN severity ELSE %(severity)s END
                               WHERE source = 'kev' AND cve = %(cve)s""", {k: r[k] for k in ("score", "epss", "severity", "cve")})
                continue
            n += con.execute(
                """INSERT INTO threats (source, ext_id, cve, title, vendor, product, summary, score, epss, severity, exploited, published_at,
                                        updated_at, refs, affected, affected_at)
                   VALUES ('euvd', %(ext_id)s, %(cve)s, %(title)s, %(vendor)s, %(product)s, %(summary)s, %(score)s, %(epss)s, %(severity)s,
                           %(exploited)s, %(published_at)s, %(updated_at)s, %(refs)s, %(affected)s, now())
                   ON CONFLICT (source, ext_id) DO UPDATE SET title = excluded.title, vendor = excluded.vendor, product = excluded.product,
                          summary = excluded.summary, score = excluded.score, epss = excluded.epss, severity = excluded.severity,
                          exploited = threats.exploited OR excluded.exploited,
                          published_at = CASE WHEN excluded.exploited THEN excluded.published_at ELSE threats.published_at END,
                          updated_at = excluded.updated_at, refs = excluded.refs, affected = excluded.affected, affected_at = now()
                   WHERE threats.updated_at < excluded.updated_at OR (excluded.exploited AND NOT threats.exploited)""",
                {**r, "refs": Jsonb(r["refs"]), "affected": Jsonb(r["affected"])}).rowcount
    return n


# --------------------------------------------------------------------------- Zustand der Quellen

def enabled() -> bool:
    return repo.get_settings().get("threat_feeds", "1") == "1"


def state() -> dict:
    from .selfcheck import _setting
    return _setting("threat_state")


def _save_state(source: str, values: dict) -> None:
    from .selfcheck import _put, _setting
    st = _setting("threat_state")
    st[source] = {"since": time.time(), **(st.get(source) or {}), **values}
    _put("threat_state", st)


def request_refresh() -> bool:
    """„Jetzt abrufen“ – der Worker holt die Quellen in der nächsten Minute. False, wenn gerade erst abgerufen."""
    last = max([float((state().get(s) or {}).get("tried") or 0) for s in SOURCES] + [0.0])
    if time.time() - last < MANUAL_GAP:
        return False
    _save_state("manual", {"at": time.time()})
    return True


def _update_kev(st: dict) -> tuple[int, dict]:
    err: FetchError | None = None
    for url in KEV_URLS:
        same = st.get("url") == url and bool(db.one("SELECT 1 AS x FROM threats WHERE source = 'kev' LIMIT 1"))
        try:
            data, etag = fetch(url, st.get("etag", "") if same else "")
            if data is None:
                return 0, {}
            return store_kev(parse_kev(data)), {"etag": etag, "url": url}
        except FetchError as exc:
            err = err or exc
            log.info("KEV über %s: %s", urlsplit(url).hostname, exc)
    raise err or FetchError("KEV nicht erreichbar")


def _update_bsi(st: dict) -> tuple[int, dict]:
    data, etag = fetch(BSI_URL, st.get("etag", ""))
    return (store_bsi(parse_bsi(data)), {"etag": etag}) if data is not None else (0, {})


def _euvd_pages(query: str, exploited: bool) -> int:
    n = got = 0
    for page_no in range(20):
        data, _ = fetch(f"{EUVD_URL}?{query}&size=100&page={page_no}", timeout=90)
        doc = _json(data or b"{}")
        items = doc.get("items") if isinstance(doc, dict) else None
        if not isinstance(items, list):
            raise FetchError("EUVD: unerwarteter Aufbau.")
        n += store_euvd(parse_euvd(items, exploited))
        got += len(items)
        if not items or got >= int(doc.get("total") or 0):
            break
        time.sleep(0.5)
    return n


def _update_euvd(st: dict) -> tuple[int, dict]:
    now = datetime.now(timezone.utc)
    last = datetime.fromtimestamp(float(st["ok"]), timezone.utc) if st.get("ok") else None
    since = min(now - timedelta(days=3), last - timedelta(days=2)) if last else now - timedelta(days=14)
    since = max(since, now - timedelta(days=60))
    n = _euvd_pages(f"fromScore=9&toScore=10&fromDate={since:%Y-%m-%d}", False)
    n += _euvd_pages(f"exploited=true&fromDate={now - timedelta(days=60):%Y-%m-%d}", True)
    return n, {}


_UPDATERS = {"kev": _update_kev, "bsi": _update_bsi, "euvd": _update_euvd}


def update_sources(force: bool = False) -> int:
    """Fällige Quellen abrufen. Eine gestörte Quelle hält die anderen nicht auf. → Anzahl geänderter Einträge."""
    total = 0
    st = state()
    manual = float((st.get("manual") or {}).get("at") or 0)
    for key, fn in _UPDATERS.items():
        s = st.get(key) or {}
        tried = float(s.get("tried") or 0)
        due = time.time() - tried >= (RETRY if s.get("error") else EVERY) or manual > tried
        if not (due or force):
            continue
        start = time.time()
        try:
            n, extra = fn(s)
            total += n
            _save_state(key, {"tried": start, "ok": time.time(), "error": "", **extra})
            log.info("Sicherheitslage %s: %d Änderungen", SOURCES[key], n)
        except FetchError as exc:
            _save_state(key, {"tried": start, "error": str(exc)[:300]})
            log.warning("Sicherheitslage %s: %s", SOURCES[key], exc)
        except Exception as exc:  # noqa: BLE001
            _save_state(key, {"tried": start, "error": f"Interner Fehler: {type(exc).__name__}"})
            log.exception("Sicherheitslage %s: Verarbeitung fehlgeschlagen", SOURCES[key])
    return total


def cve_urls(cve: str) -> list[str]:
    _, year, num = cve.split("-")
    return [u.format(cve=cve, year=year, block=num[:-3]) for u in CVE_URLS]


def load_cve_records(budget: float = CVE_BUDGET) -> int:
    """Betroffene Versionen zu allen ausgenutzten Lücken nachladen, neueste zuerst, in kleinen Portionen."""
    rows = db.all_("""SELECT id, cve FROM threats WHERE source = 'kev'
                        AND ((affected_at IS NULL AND affected_tries < %s)
                             OR (published_at > now() - interval '60 days' AND affected_at < now() - interval '3 days'))
                      ORDER BY (affected_at IS NULL) DESC, affected_tries, published_at DESC LIMIT 300""", (CVE_MAX_TRIES,))
    until, n = time.time() + budget, 0
    for r in rows:
        if time.time() > until:
            break
        rec, gone = None, 0
        for url in cve_urls(r["cve"]):
            try:
                data, _ = fetch(url, timeout=20, limit=8 * 1024 * 1024)
                rec = _json(data or b"{}")
                break
            except FetchError as exc:
                gone += exc.status == 404
                if exc.status in (403, 429):
                    log.info("CVE-Einträge: %s – zweite Quelle bzw. später weiter", exc)
        if isinstance(rec, dict):
            aff, score = vm.from_cve_record(rec)
            with db.tx() as con:
                con.execute("""UPDATE threats SET affected = %s, affected_at = now(), score = COALESCE(score, %s),
                                      severity = CASE WHEN score IS NULL AND %s::real IS NOT NULL THEN %s ELSE severity END WHERE id = %s""",
                            (Jsonb(aff), score, score, severity(score), r["id"]))
            n += 1
        else:
            with db.tx() as con:
                con.execute("UPDATE threats SET affected_tries = affected_tries + 1 WHERE id = %s", (r["id"],))
            if not gone:
                break                              # beide Quellen gestört: in der nächsten Runde weiter
        time.sleep(0.1)
    return n


def pending_records() -> int:
    return int(db.one("SELECT count(*) AS n FROM threats WHERE source = 'kev' AND affected_at IS NULL AND affected_tries < %s",
                      (CVE_MAX_TRIES,))["n"])


def cleanup() -> int:
    with db.tx() as con:
        return con.execute("""DELETE FROM threats WHERE source <> 'kev' AND greatest(published_at, updated_at)
                              < now() - make_interval(days => %s) AND NOT (exploited AND published_at > now() - interval '2 years')""",
                           (KEEP_DAYS,)).rowcount


# --------------------------------------------------------------------------- Abgleich mit dem Inventar

def software_key(name: str) -> str:
    """„7-Zip 24.08 (x64)“ → „7-zip“: bleibt über Versionswechsel gleich."""
    return "-".join(vm.words(name))[:100] or name.lower()[:100]


def _catalog() -> tuple[dict[str, list], dict[str, list]]:
    """Alle Meldungen, nach Suchwort geordnet: (mit Produktdaten, BSI-Hinweise)."""
    now = datetime.now(timezone.utc)
    by_word: dict[str, list] = {}
    bsi: dict[str, list] = {}
    for t in db.all_("SELECT id, vendor, product, affected, published_at FROM threats WHERE source <> 'bsi'"):
        entries = t["affected"] or ([{"vendor": t["vendor"], "product": t["product"], "versions": []}] if t["product"] else [])
        groups: dict[str, list] = {}
        for e in entries:
            if w := vm.index_word(e.get("vendor", ""), e.get("product", "")):
                groups.setdefault(w, []).append(e)
        info = (t["id"], t["published_at"], now - t["published_at"] <= timedelta(days=POSSIBLE_DAYS))
        for w in groups:
            by_word.setdefault(w, []).append((info, entries))
    for t in db.all_("""SELECT id, product, published_at FROM threats WHERE source = 'bsi' AND is_new AND product <> ''
                          AND severity IN ('critical', 'high') AND published_at > now() - make_interval(days => %s)""", (BSI_DAYS,)):
        for part in re.split(r"\s*(?:,|/|\bund\b|\band\b)\s*", t["product"]):
            if w := vm.index_word("", part):
                bsi.setdefault(w, []).append((t["id"], t["published_at"], part))
    return by_word, bsi


def _find(name: str, version: str, publisher: str, installed: str, by_word: dict, bsi: dict) -> dict[int, tuple[str, str]]:
    prog = vm.Program(name, version, publisher)
    out: dict[int, tuple[str, str]] = {}

    def updated_since(when: datetime) -> bool:
        """Programm nach der Meldung neu installiert/aktualisiert → reiner Verdacht entfällt."""
        return bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}", installed)) and installed > when.date().isoformat()

    for w in prog.all:
        for (tid, when, recent), entries in by_word.get(w, ()):
            if tid in out:
                continue
            kind, fixed = vm.check(prog, entries)
            if kind == "affected" or (kind == "possible" and recent and not updated_since(when)):
                out[tid] = (kind, fixed[:80])
    for w in prog.all | prog.pub:                        # BSI nennt den Hersteller mit („VideoLAN VLC media player“)
        for tid, when, part in bsi.get(w, ()):
            if tid not in out and vm.named_like(prog, part) and not updated_since(when):
                out[tid] = ("possible", "")
    return out


def match_all() -> dict:
    """Inventar aller Windows-Geräte neu abgleichen und Alarme angleichen."""
    by_word, bsi = _catalog()
    cache: dict[tuple, dict] = {}
    want: dict[tuple, tuple] = {}
    for s in db.all_("""SELECT s.agent_id, a.organization_id, s.name, s.version, s.publisher, s.installed
                        FROM agent_software s JOIN agents a ON a.id = s.agent_id
                        WHERE a.status = 'active' AND a.platform = 'windows'"""):
        k = (s["name"], s["version"], s["publisher"], s["installed"])
        if k not in cache:
            cache[k] = _find(*k, by_word, bsi)
        for tid, (kind, fixed) in cache[k].items():
            key = (s["agent_id"], tid, software_key(s["name"]))
            if key not in want or (kind == "affected" and want[key][3] != "affected"):
                want[key] = (s["organization_id"], s["name"], s["version"], kind, fixed)
    added = 0
    with db.tx() as con:
        have = {(r["agent_id"], r["threat_id"], r["software_key"]): (r["organization_id"], r["software"], r["version"], r["certainty"], r["fixed"])
                for r in con.execute("SELECT * FROM threat_matches").fetchall()}
        gone = [k for k in have if k not in want]
        with con.cursor() as cur:
            if gone:
                cur.executemany("DELETE FROM threat_matches WHERE agent_id = %s AND threat_id = %s AND software_key = %s", gone)
            new = [(*k, *v) for k, v in want.items() if have.get(k) != v]
            if new:
                # Gerät oder Meldung kann inzwischen gelöscht sein
                cur.executemany(
                    """INSERT INTO threat_matches (agent_id, threat_id, software_key, organization_id, software, version, certainty, fixed)
                       SELECT a.id, t.id, %s, a.organization_id, %s, %s, %s, %s FROM agents a, threats t WHERE a.id = %s AND t.id = %s
                       ON CONFLICT (agent_id, threat_id, software_key) DO UPDATE SET organization_id = excluded.organization_id,
                          software = excluded.software, version = excluded.version, certainty = excluded.certainty, fixed = excluded.fixed""",
                    [(sk, sw, ver, kind, fx, aid, tid) for aid, tid, sk, _o, sw, ver, kind, fx in new])
                added = sum(1 for k in want if k not in have)
    # Beim allerersten Laden (gut 1.800 CVE-Einträge) erst alles einlesen, dann einmal gebündelt melden
    first_load = pending_records() > 0 and time.time() - float((state().get("kev") or {}).get("since") or 0) < FIRST_LOAD
    linux = distro.match_all()
    changes = 0 if first_load else apply_alerts()
    return {"matches": len(want) + linux["matches"], "new": added + linux["new"], "gone": len(gone) + linux["gone"], "alerts": changes}


def _alert_rows(con, org_id: int | None) -> dict[int, list[dict]]:
    out: dict[int, list[dict]] = {}
    for r in con.execute(
            """SELECT m.*, t.cve, t.ext_id, t.exploited, t.ransomware FROM threat_matches m JOIN threats t ON t.id = m.threat_id
               WHERE m.certainty = 'affected' AND (t.exploited OR t.severity = 'critical') AND (%s::bigint IS NULL OR m.organization_id = %s)
                 AND NOT EXISTS (SELECT 1 FROM threat_dismissals d WHERE d.organization_id = m.organization_id
                                   AND d.threat_id = m.threat_id AND d.software_key = m.software_key)
               ORDER BY t.exploited DESC, t.published_at DESC""", (org_id, org_id)).fetchall():
        out.setdefault(r["agent_id"], []).append(r)
    return out


def apply_alerts(org_id: int | None = None) -> int:
    """Sichere Treffer als Problem führen: ausgenutzte Lücke = Warnung, nur kritische Lücke = Info. Ein Problem je Programm."""
    from . import health
    n = 0
    with db.tx() as con:
        rows = _alert_rows(con, org_id)
        linux = distro.alert_rows(con, org_id)
        agents = con.execute(
            """SELECT * FROM agents a WHERE (%s::bigint IS NULL OR organization_id = %s) AND (id = ANY(%s) OR EXISTS (
                 SELECT 1 FROM alerts x WHERE x.agent_id = a.id AND x.closed_at IS NULL AND x.alert_key LIKE 'agent:' || a.id || ':vuln:%%'))""",
            (org_id, org_id, [*rows, *linux])).fetchall()
        cfgs: dict[int, dict] = {}
        for a in agents:
            cfg = cfgs.setdefault(a["organization_id"], health.settings(a["organization_id"], con))
            desired: dict[str, tuple[str, str, str]] = {}
            if cfg["vulns"] and a["status"] == "active":
                progs: dict[str, list[dict]] = {}
                for r in rows.get(a["id"], []):
                    progs.setdefault(r["software_key"], []).append(r)
                for key, rs in progs.items():
                    hot = [r for r in rs if r["exploited"]]
                    use = hot or rs
                    ids = ", ".join((r["cve"] or r["ext_id"]) for r in use[:3]) + (f" und {len(use) - 3} weitere" if len(use) > 3 else "")
                    what = ("aktiv ausgenutzte Lücke" if hot else "kritische Lücke") + ("n" if len(use) > 1 else "")
                    name = rs[0]["software"] + ("" if rs[0]["version"] in rs[0]["software"] else f" {rs[0]['version']}")
                    fix = best_fix(rs)
                    desired[f"vuln:{key}"] = (
                        "warning" if hot else "info", f"{a['name']} · {rs[0]['software']}",
                        f"{a['name']}: {name} – {len(use)} {what} ({ids}). "
                        + (f"Auf {fix} oder neuer aktualisieren." if fix else "Auf die neueste Version aktualisieren."))
                if pk := linux.get(a["id"]):
                    cves = list(dict.fromkeys(c for f in pk for c in f["hot"]))
                    names = ", ".join(f["source"] for f in pk[:4]) + (f" und {len(pk) - 4} weitere" if len(pk) > 4 else "")
                    key = distro.identify((a["inventory"] or {}).get("os"))
                    desired[distro.ALERT_KEY] = (
                        "warning", f"{a['name']} · Linux-Pakete",
                        f"{a['name']}: aktiv ausgenutzte Lücke{'n' if len(cves) > 1 else ''} in {names} ({', '.join(cves[:3])}"
                        f"{f' und {len(cves) - 3} weitere' if len(cves) > 3 else ''}). Update ist verfügbar"
                        + (f": {distro.COMMAND[key[0]]}" if key else "."))
            n += health.sync(con, a, desired, prefix="vuln:", default_close=f"{a['name']}: Programm ist aktualisiert bzw. nicht mehr betroffen.")
    return n


def best_fix(rows: list[dict]) -> str:
    """Höchste „behoben ab“-Version – deckt alle genannten Lücken ab. Leer, wenn zu einer Lücke keine bekannt ist."""
    best = ""
    for r in rows:
        if not r["fixed"]:
            return ""
        if not best or (vm.compare(r["fixed"], best) or 0) > 0:
            best = r["fixed"]
    return best


# --------------------------------------------------------------------------- Ablauf im Worker

_thread: list[threading.Thread | None] = [None]


def _match_due(st: dict) -> bool:
    at = float((st.get("match") or {}).get("at") or 0)
    if time.time() - at >= MATCH_EVERY:
        return True
    row = db.one("SELECT max(software_at) AS at FROM agents WHERE status = 'active'")
    return bool(row and row["at"] and row["at"].timestamp() > at)


def run_once(force: bool = False) -> dict | None:
    """Eine Runde: Quellen, CVE-Einträge, Abgleich. Nur ein Worker gleichzeitig."""
    with db.pool().connection() as con:
        con.autocommit = True
        try:
            if not con.execute("SELECT pg_try_advisory_lock(%s) AS ok", (_LOCK,)).fetchone()["ok"]:
                return None
            try:
                changed = 0
                if enabled():
                    changed += update_sources(force)
                    changed += distro.update(force)
                    changed += load_cve_records()
                    changed += cleanup()
                if changed or force or _match_due(state()):
                    start = time.time()
                    r = match_all()
                    _save_state("match", {"at": start, **r})
                    return r
                return {}
            finally:
                con.execute("SELECT pg_advisory_unlock(%s)", (_LOCK,))
        finally:
            con.autocommit = False


def kick() -> bool:
    """Vom Worker jede Minute: läuft im Hintergrund, damit langsame Quellen keine Prüfungen aufhalten."""
    if _thread[0] is not None and _thread[0].is_alive():
        return False

    def work():
        try:
            r = run_once()
            if r and (r.get("new") or r.get("gone")):
                log.info("Sicherheitslage abgeglichen: %s", r)
        except Exception:
            log.exception("Sicherheitslage: Durchlauf fehlgeschlagen")

    _thread[0] = threading.Thread(target=work, name="neacon-threats", daemon=True)
    _thread[0].start()
    return True


# --------------------------------------------------------------------------- Abfragen für die Oberfläche

VIEWS = {"exploited": "Aktiv ausgenutzt", "critical": "Kritisch (CVSS ab 9)", "bsi": "BSI-Hinweise", "all": "Alle"}
_WHERE = {"exploited": "t.exploited", "critical": "t.severity = 'critical' AND t.source <> 'bsi'", "bsi": "t.source = 'bsi'", "all": "true"}
_OPEN = """NOT EXISTS (SELECT 1 FROM threat_dismissals d WHERE d.organization_id = m.organization_id AND d.threat_id = m.threat_id
                         AND d.software_key = m.software_key)"""


def listing(org_id: int, view: str, q: str = "", page: int = 1, size: int = 50) -> tuple[list[dict], int]:
    where, params = _WHERE.get(view, _WHERE["exploited"]), []
    for word in q.split()[:6]:
        like = "%" + word.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_").lower() + "%"
        where += " AND lower(t.title || ' ' || t.vendor || ' ' || t.product || ' ' || t.cve || ' ' || t.ext_id || ' ' || t.summary) LIKE %s"
        params.append(like)
    total = db.one(f"SELECT count(*) AS n FROM threats t WHERE {where}", tuple(params))["n"]
    rows = db.all_(
        f"""SELECT t.id, t.source, t.ext_id, t.cve, t.title, t.vendor, t.product, t.severity, t.score, t.exploited, t.ransomware, t.unpatched,
                   t.published_at, t.updated_at,
                   (SELECT count(DISTINCT m.agent_id) FROM threat_matches m WHERE m.threat_id = t.id AND m.organization_id = %s
                      AND m.certainty = 'affected' AND {_OPEN})
                     + (SELECT count(*) FROM (SELECT DISTINCT agent_id FROM linux_findings f
                                              WHERE t.cve <> '' AND f.organization_id = %s AND f.cves @> ARRAY[t.cve]) l) AS hit,
                   (SELECT count(DISTINCT m.agent_id) FROM threat_matches m WHERE m.threat_id = t.id AND m.organization_id = %s
                      AND m.certainty = 'possible' AND {_OPEN}) AS maybe
            FROM threats t WHERE {where} ORDER BY {'t.updated_at' if view == 'bsi' else 't.published_at'} DESC, t.id DESC LIMIT %s OFFSET %s""",
        (org_id, org_id, org_id, *params, size, (page - 1) * size))
    return rows, int(total)


def numbers(org_id: int) -> dict:
    return db.one(f"""SELECT
        (SELECT count(DISTINCT m.agent_id) FROM threat_matches m WHERE m.organization_id = %s AND m.certainty = 'affected' AND {_OPEN})
          + (SELECT count(DISTINCT agent_id) FROM linux_findings WHERE organization_id = %s) AS devices,
        (SELECT count(*) FROM threats WHERE exploited AND published_at > now() - interval '7 days') AS exploited,
        (SELECT count(*) FROM threats WHERE source = 'bsi' AND is_new AND severity IN ('critical', 'high')
            AND published_at > now() - interval '7 days') AS bsi,
        (SELECT count(*) FROM threats WHERE source <> 'bsi' AND severity = 'critical' AND published_at > now() - interval '7 days') AS critical,
        (SELECT count(*) FROM agents WHERE organization_id = %s AND status = 'active' AND platform = 'windows' AND software_count > 0) AS compared,
        (SELECT count(*) FROM agents WHERE organization_id = %s AND status = 'active'
            AND platform = 'windows' AND COALESCE((update_status->>'security')::int, 0) > 0) AS updates""", (org_id,) * 4)


def programs(org_id: int, certainty: str, dismissed: bool = False, threat_id: int | None = None) -> list[dict]:
    """Treffer nach Programm zusammengefasst: {key, software, threats, devices, exploited, fix}."""
    cond = _OPEN if not dismissed else _OPEN.replace("NOT EXISTS", "EXISTS", 1)
    rows = db.all_(
        f"""SELECT m.*, t.cve, t.ext_id, t.title, t.exploited, t.ransomware, t.source, t.published_at, a.name AS agent_name, a.hostname, a.online,
                   al.id AS alert_id, al.ticket_id, tk.number AS ticket_number
            FROM threat_matches m JOIN threats t ON t.id = m.threat_id JOIN agents a ON a.id = m.agent_id
            LEFT JOIN alerts al ON al.organization_id = m.organization_id AND al.closed_at IS NULL
                 AND al.alert_key = 'agent:' || m.agent_id || ':vuln:' || m.software_key
            LEFT JOIN tickets tk ON tk.id = al.ticket_id
            WHERE m.organization_id = %s AND m.certainty = %s AND (%s::bigint IS NULL OR t.id = %s) AND {cond}
            ORDER BY t.exploited DESC, t.published_at DESC, lower(a.name)""", (org_id, certainty, threat_id, threat_id))
    out: dict[str, dict] = {}
    for r in rows:
        p = out.setdefault(r["software_key"], {"key": r["software_key"], "software": r["software"], "threats": {}, "devices": {}, "rows": [],
                                               "exploited": 0})
        p["rows"].append(r)
        if r["threat_id"] not in p["threats"]:
            p["threats"][r["threat_id"]] = r
            p["exploited"] += bool(r["exploited"])
        p["devices"].setdefault(r["agent_id"], r)
    for p in out.values():
        p["fix"] = best_fix(p["rows"])
    return sorted(out.values(), key=lambda p: (-p["exploited"], -len(p["devices"]), p["software"].lower()))


def get(threat_id: int) -> dict | None:
    return db.one("SELECT * FROM threats WHERE id = %s", (threat_id,))


def dismiss(org_id: int, key: str, certainty: str, who: str, reason: str = "") -> int:
    with db.tx() as con:
        n = con.execute("""INSERT INTO threat_dismissals (organization_id, threat_id, software_key, reason, created_by)
                           SELECT DISTINCT organization_id, threat_id, software_key, %s, %s FROM threat_matches
                           WHERE organization_id = %s AND software_key = %s AND certainty = %s ON CONFLICT DO NOTHING""",
                        (reason.strip()[:300], who[:200], org_id, key, certainty)).rowcount
    apply_alerts(org_id)
    return n


def restore(org_id: int, key: str) -> int:
    with db.tx() as con:
        n = con.execute("DELETE FROM threat_dismissals WHERE organization_id = %s AND software_key = %s", (org_id, key)).rowcount
    apply_alerts(org_id)
    return n
