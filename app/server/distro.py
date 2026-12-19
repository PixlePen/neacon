"""0.9.10: Sicherheitslage für Linux – installierte Pakete gegen die Sicherheitsupdates der Distribution prüfen.

Distributionen schließen Lücken oft, ohne die Programmversion zu ändern. Deshalb zählt hier nicht die Version des
Herstellers, sondern die Paketversion, in der die *Distribution* die Lücke behoben hat:

  Fedora   updateinfo aus dem Update-Repository (dieselben Daten, die dnf benutzt)
  Debian   Security Tracker, dazu die Paketlisten für die Zuordnung Paket → Quellpaket (auch Proxmox VE)
  Ubuntu   Ubuntu Security Notices (ohne ESM-Pakete, die es nur mit Ubuntu Pro gibt)

Verglichen wird mit den Regeln von rpm bzw. dpkg. Geladen werden nur Distributionsversionen, die im Einsatz sind.
"""
from __future__ import annotations

import bz2
import gzip
import io
import json
import logging
import lzma
import re
import time
import xml.etree.ElementTree as ET

from . import db

log = logging.getLogger("neacon.distro")

HOSTS = {"dl.fedoraproject.org", "deb.debian.org", "security.debian.org", "security-tracker.debian.org", "ubuntu.com"}
FEDORA = "https://dl.fedoraproject.org/pub/fedora/linux/updates/{rel}/Everything/x86_64/"
DEB_MAIN = "https://deb.debian.org/debian/dists/{rel}/main/binary-amd64/Packages.xz"
DEB_SEC = "https://security.debian.org/debian-security/dists/{rel}-security/main/binary-amd64/Packages.xz"
DEB_TRACKER = "https://security-tracker.debian.org/tracker/data/json"
UBUNTU = "https://ubuntu.com/security/notices.json?limit=20&offset={off}&release={rel}"

LABEL = {"fedora": "Fedora", "debian": "Debian", "ubuntu": "Ubuntu"}
COMMAND = {"fedora": "sudo dnf upgrade --refresh", "debian": "sudo apt update && sudo apt upgrade", "ubuntu": "sudo apt update && sudo apt upgrade"}
EVERY = 6 * 3600
RETRY = 1800
SOURCES_EVERY = 24 * 3600
UBUNTU_BUDGET = 40.0
BIG = 400 * 1024 * 1024
SEV = {"critical": "critical", "urgent": "critical", "important": "high", "high": "high", "moderate": "medium", "medium": "medium", "low": "low"}
RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}
CVE = re.compile(r"CVE-\d{4}-\d{4,9}")


# --------------------------------------------------------------------------- Systemerkennung

def identify(os_info: dict | None) -> tuple[str, str] | None:
    """Inventar („Debian GNU/Linux“, „13 (trixie)“) → ("debian", "trixie"); None = nicht unterstützt."""
    info = os_info or {}
    name, version = str(info.get("name") or "").lower(), str(info.get("version") or "").lower()
    if name.startswith("fedora") and (m := re.match(r"(\d{2,3})\b", version)):
        return "fedora", m.group(1)
    if name.startswith("debian") and (m := re.search(r"\(([a-z]+)\)", version)):
        return "debian", m.group(1)
    if name == "ubuntu" and (m := re.search(r"\(([a-z]+) [a-z]+\)", version)):
        return "ubuntu", m.group(1)
    return None


# --------------------------------------------------------------------------- Versionsvergleich

def _deb_order(c: str) -> int:
    return -1 if c == "~" else ord(c) if c.isalpha() else ord(c) + 256


def _deb_part(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            x = _deb_order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            y = _deb_order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if x != y:
                return -1 if x < y else 1
            i, j = i + 1, j + 1
        m, n = i, j
        while m < len(a) and a[m].isdigit():
            m += 1
        while n < len(b) and b[n].isdigit():
            n += 1
        x, y = int(a[i:m] or 0), int(b[j:n] or 0)
        if x != y:
            return -1 if x < y else 1
        i, j = m, n
    return 0


def deb_compare(a: str, b: str) -> int:
    """Wie ``dpkg --compare-versions``."""
    def split(v: str) -> tuple[int, str, str]:
        epoch, sep, rest = v.partition(":")
        if not sep or not epoch.isdigit():
            epoch, rest = "0", v
        up, sep, rev = rest.rpartition("-")
        return (int(epoch), up, rev) if sep else (int(epoch), rest, "")
    ea, ua, ra = split(a)
    eb, ub, rb = split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _deb_part(ua, ub) or _deb_part(ra, rb)


_SEG = re.compile(r"\d+|[a-zA-Z]+|~|\^")


def _rpm_part(a: str, b: str) -> int:
    if a == b:
        return 0
    x, y = _SEG.findall(a), _SEG.findall(b)
    i = 0
    while True:
        p = x[i] if i < len(x) else None
        q = y[i] if i < len(y) else None
        if p is None and q is None:
            return 0
        if p == "~" or q == "~":
            if p != q:
                return -1 if p == "~" else 1
        elif p == "^" or q == "^":
            if p != q:
                if p == "^":
                    return 1 if q is None else -1
                return -1 if p is None else 1
        elif p is None or q is None:
            return -1 if p is None else 1
        elif p.isdigit() != q.isdigit():
            return 1 if p.isdigit() else -1
        elif p.isdigit():
            if int(p) != int(q):
                return -1 if int(p) < int(q) else 1
        elif p != q:
            return -1 if p < q else 1
        i += 1


def rpm_compare(a: str, b: str) -> int:
    """Wie rpmvercmp für „Version-Release“ (der Agent meldet keine Epoche)."""
    (va, _, ra), (vb, _, rb) = a.rpartition("-"), b.rpartition("-")
    return _rpm_part(va, vb) or _rpm_part(ra, rb)


def compare(distro: str, a: str, b: str) -> int:
    return rpm_compare(a, b) if distro == "fedora" else deb_compare(a, b)


# --------------------------------------------------------------------------- Einlesen

def _err(text: str):
    from .threats import FetchError
    return FetchError(text)


def _open(data: bytes, name: str):
    """Komprimierte Daten als Strom lesen – nichts wird vollständig entpackt im Speicher gehalten."""
    raw = io.BytesIO(data)
    if name.endswith(".gz"):
        return gzip.GzipFile(fileobj=raw)
    if name.endswith(".xz"):
        return lzma.LZMAFile(raw)
    if name.endswith(".bz2"):
        return bz2.BZ2File(raw)
    if name.endswith(".zst"):
        import zstandard
        return zstandard.ZstdDecompressor(max_window_size=2 ** 28).stream_reader(raw, read_across_frames=True)
    return raw


def updateinfo_path(repomd: bytes) -> str:
    if b"<!ENTITY" in repomd or b"<!DOCTYPE" in repomd:
        raise _err("Fedora: unerwarteter Aufbau.")
    try:
        root = ET.fromstring(repomd)
    except ET.ParseError as exc:
        raise _err("Fedora: repomd.xml ist nicht lesbar.") from exc
    for d in root.findall("{*}data"):
        loc = d.find("{*}location")
        if d.get("type") == "updateinfo" and loc is not None:
            href = loc.get("href") or ""
            if re.fullmatch(r"repodata/[\w.\-]+", href):
                return href
    raise _err("Fedora: keine Sicherheitsdaten im Repository gefunden.")


def parse_updateinfo(stream) -> list[tuple]:
    """→ [(advisory, source, package, fixed, cves, severity)] nur Sicherheitsupdates."""
    rows: dict[tuple, tuple] = {}
    try:
        context = ET.iterparse(stream, events=("start", "end"))
        root = None
        for event, el in context:
            if root is None:
                root = el
            if event != "end" or el.tag != "update":
                continue
            if el.get("type") == "security":
                adv = (el.findtext("id") or "")[:80]
                text = " ".join([el.findtext("title") or "", el.findtext("description") or ""]
                                + [f"{r.get('title') or ''} {r.get('id') or ''}" for r in el.iter("reference")])
                cves = tuple(sorted(set(CVE.findall(text))))[:200]
                sev = SEV.get((el.findtext("severity") or "").strip().lower(), "unknown")
                for p in el.iter("package"):
                    name, ver, rel = p.get("name") or "", p.get("version") or "", p.get("release") or ""
                    if name and ver and not name.endswith(("-debuginfo", "-debugsource")):
                        m = re.match(r"(.+)-[^-]+-[^-]+\.src\.rpm$", p.get("src") or "")
                        rows[(adv, name)] = (adv, (m.group(1) if m else name)[:200], name[:200], f"{ver}-{rel}"[:120], list(cves), sev)
            root.clear()
    except (ET.ParseError, OSError, EOFError, lzma.LZMAError) as exc:
        raise _err("Fedora: Sicherheitsdaten sind beschädigt.") from exc
    except Exception as exc:  # noqa: BLE001 – u. a. zstandard.ZstdError
        raise _err(f"Fedora: Sicherheitsdaten nicht lesbar ({type(exc).__name__}).") from exc
    return list(rows.values())


def parse_packages(stream) -> list[tuple]:
    """Debian „Packages“ → [(package, version, source, source_version)]."""
    out: dict[tuple, tuple] = {}
    cur: dict[str, str] = {}

    def done():
        if cur.get("Package") and cur.get("Version"):
            v = cur["Version"]
            m = re.match(r"(\S+)(?:\s+\((\S+)\))?", cur.get("Source") or cur["Package"])
            out[(cur["Package"], v)] = (cur["Package"], v, m.group(1), m.group(2) or v)
        cur.clear()
    try:
        for raw in stream:
            line = raw.decode("utf-8", "replace").rstrip("\n")
            if not line:
                done()
            elif line.startswith(("Package: ", "Version: ", "Source: ")):
                k, v = line.split(": ", 1)
                cur[k] = v.strip()
    except (OSError, EOFError, lzma.LZMAError) as exc:
        raise _err("Debian: Paketliste ist beschädigt.") from exc
    done()
    return list(out.values())


def parse_tracker(data: bytes, releases: set[str]) -> dict[str, list[tuple]]:
    """Debian Security Tracker → {release: [(source, fixed, cves, severity)]}. Paket für Paket gelesen, das spart viel Speicher."""
    text = data.decode("utf-8", "replace")
    dec = json.JSONDecoder()
    ws = re.compile(r"[\s,]*")
    out: dict[str, dict[tuple, list]] = {r: {} for r in releases}
    i = ws.match(text, 0).end()
    if text[i:i + 1] != "{":
        raise _err("Debian: unerwarteter Aufbau.")
    i += 1
    try:
        while True:
            i = ws.match(text, i).end()
            if text[i] == "}":
                break
            source, i = dec.raw_decode(text, i)
            i = text.index(":", i) + 1
            i = ws.match(text, i).end()
            entry, i = dec.raw_decode(text, i)
            for cve, info in entry.items():
                if not CVE.fullmatch(cve):
                    continue
                for rel, r in (info.get("releases") or {}).items():
                    if rel in out and r.get("status") == "resolved" and r.get("fixed_version") not in (None, "", "0"):
                        g = out[rel].setdefault((source, r["fixed_version"]), [[], "unknown"])
                        g[0].append(cve)
                        s = SEV.get(str(r.get("urgency") or "").strip("*"), "unknown")
                        if RANK[s] > RANK[g[1]]:
                            g[1] = s
    except (ValueError, IndexError, AttributeError, TypeError) as exc:
        raise _err("Debian: Sicherheitsdaten sind beschädigt oder unvollständig.") from exc
    return {rel: [(s, f, sorted(g[0], reverse=True)[:200], g[1]) for (s, f), g in rows.items()] for rel, rows in out.items()}


def parse_notices(doc, rel: str) -> tuple[list[tuple], list[str], int]:
    """Ubuntu → (Zeilen wie bei Fedora, Notice-Kennungen, Gesamtzahl)."""
    if not isinstance(doc, dict) or not isinstance(doc.get("notices"), list):
        raise _err("Ubuntu: unerwarteter Aufbau.")
    rows, ids = [], []
    for n in doc["notices"]:
        adv = str(n.get("id") or "")[:80]
        if not adv:
            continue
        ids.append(adv)
        cves = sorted({c for c in n.get("cves_ids") or [] if isinstance(c, str) and CVE.fullmatch(c)})[:200]
        pk = [p for p in (n.get("release_packages") or {}).get(rel) or [] if isinstance(p, dict)]
        srcs = [str(p.get("name")) for p in pk if p.get("is_source")]
        for p in pk:
            ver, name = str(p.get("version") or ""), str(p.get("name") or "")
            if p.get("is_source") or not ver or not name or "~esm" in ver or "+esm" in ver or str(p.get("pocket") or "").startswith("esm"):
                continue                                    # ESM gibt es nur mit Ubuntu Pro
            m = re.search(r"/\+source/([^/\s]+)", str(p.get("source_link") or ""))
            rows.append((adv, (m.group(1) if m else srcs[0] if srcs else name)[:200], name[:200], ver[:120], cves, "unknown"))
    return rows, ids, int(doc.get("total_results") or 0)


# --------------------------------------------------------------------------- Abruf

def _copy(con, distro: str, rel: str, rows: list[tuple]) -> None:
    with con.cursor() as cur, cur.copy("COPY distro_fixes (distro, release, advisory, source, package, fixed, cves, severity) FROM STDIN") as cp:
        for r in rows:
            cp.write_row((distro, rel, *r))


def _replace(distro: str, rel: str, rows: list[tuple]) -> None:
    with db.tx() as con:
        con.execute("DELETE FROM distro_fixes WHERE distro = %s AND release = %s", (distro, rel))
        _copy(con, distro, rel, rows)


def _update_fedora(rel: str, st: dict) -> tuple[int, dict]:
    from . import threats
    base = FEDORA.format(rel=rel)
    repomd, _ = threats.fetch(base + "repodata/repomd.xml")
    path = updateinfo_path(repomd or b"")
    if path == st.get("path"):
        return 0, {}
    data, _ = threats.fetch(base + path, timeout=180, limit=BIG)
    rows = parse_updateinfo(_open(data or b"", path))
    _replace("fedora", rel, rows)
    return max(1, len(rows)), {"path": path, "count": len(rows)}


def _debian_sources(rel: str) -> None:
    from . import threats
    rows: dict[tuple, tuple] = {}
    for url in (DEB_MAIN, DEB_SEC):
        data, _ = threats.fetch(url.format(rel=rel), timeout=180, limit=BIG)
        for r in parse_packages(_open(data or b"", ".xz")):
            rows[r[:2]] = r
    if not rows:
        raise _err("Debian: Paketliste ist leer.")
    with db.tx() as con:
        con.execute("DELETE FROM distro_sources WHERE release = %s", (rel,))
        with con.cursor() as cur, cur.copy("COPY distro_sources (release, package, version, source, source_version) FROM STDIN") as cp:
            for r in rows.values():
                cp.write_row((rel, *r))


def _update_debian(rel: str, st: dict) -> tuple[int, dict]:
    from . import threats
    extra: dict = {}
    if time.time() - float(st.get("sources_at") or 0) > SOURCES_EVERY:
        _debian_sources(rel)
        extra["sources_at"] = time.time()
    data, etag = threats.fetch(DEB_TRACKER, st.get("etag", ""), timeout=300, limit=BIG)
    if data is None:
        return len(extra), extra
    rows = [("", s, "", f, c, sev) for s, f, c, sev in parse_tracker(data, {rel})[rel]]
    if not rows:
        raise _err(f"Debian: keine Sicherheitsdaten für „{rel}“.")
    _replace("debian", rel, rows)
    return len(rows), {**extra, "etag": etag, "count": len(rows)}


def _update_ubuntu(rel: str, st: dict) -> tuple[int, dict]:
    """Neueste zuerst. Beim ersten Mal sind es rund 100 Seiten – die verteilen sich auf mehrere Runden (``offset``)."""
    from . import threats
    until, n = time.time() + UBUNTU_BUDGET, 0
    complete = bool(st.get("complete"))
    off = 0 if complete else int(st.get("offset") or 0)
    while True:
        data, _ = threats.fetch(UBUNTU.format(off=off, rel=rel), timeout=60)
        rows, ids, total = parse_notices(threats._json(data or b"{}"), rel)
        with db.tx() as con:
            known = {r["advisory"] for r in con.execute(
                "SELECT DISTINCT advisory FROM distro_fixes WHERE distro = 'ubuntu' AND release = %s AND advisory = ANY(%s)", (rel, ids)).fetchall()}
            fresh = [r for r in rows if r[0] not in known]
            _copy(con, "ubuntu", rel, fresh)
        n += len(fresh)
        off += len(ids)
        if not ids or off >= total or (complete and not fresh):
            return n, {"complete": True, "offset": 0}
        if time.time() > until:
            # Überlappung: kommt zwischendurch eine neue Meldung dazu, rutscht alles eine Stelle weiter
            return n, {} if complete else {"complete": False, "offset": max(0, off - 5)}
        time.sleep(0.2)


_UPDATERS = {"fedora": _update_fedora, "debian": _update_debian, "ubuntu": _update_ubuntu}


def in_use() -> list[tuple[str, str]]:
    rows = db.all_("SELECT DISTINCT inventory->'os' AS os FROM agents WHERE status = 'active' AND platform = 'linux'")
    return sorted({k for r in rows if (k := identify(r["os"]))})


def state_key(distro: str, rel: str) -> str:
    return f"linux:{distro}:{rel}"


def title(distro: str, rel: str) -> str:
    return f"{LABEL[distro]} {rel}"


def update(force: bool = False) -> int:
    """Fällige Distributionsdaten laden. → Anzahl geänderter Einträge."""
    from . import threats
    total = 0
    st = threats.state()
    manual = float((st.get("manual") or {}).get("at") or 0)
    for distro, rel in in_use():
        key = state_key(distro, rel)
        s = st.get(key) or {}
        tried = float(s.get("tried") or 0)
        wait = RETRY if s.get("error") else 0 if s.get("complete") is False else EVERY
        if not (force or manual > tried or time.time() - tried >= wait):
            continue
        start = time.time()
        try:
            n, extra = _UPDATERS[distro](rel, s)
            total += n
            threats._save_state(key, {"tried": start, "ok": time.time(), "error": "", **extra})
            log.info("Sicherheitslage %s: %d Änderungen", title(distro, rel), n)
        except threats.FetchError as exc:
            threats._save_state(key, {"tried": start, "error": str(exc)[:300]})
            log.warning("Sicherheitslage %s: %s", title(distro, rel), exc)
        except Exception as exc:  # noqa: BLE001
            threats._save_state(key, {"tried": start, "error": f"Interner Fehler: {type(exc).__name__}"})
            log.exception("Sicherheitslage %s: Verarbeitung fehlgeschlagen", title(distro, rel))
    return total


# --------------------------------------------------------------------------- Abgleich

def _installed(distro: str, rows: list[dict]) -> dict[str, str]:
    """Paketname → höchste installierte Version (von Kerneln sind mehrere gleichzeitig installiert)."""
    out: dict[str, str] = {}
    for r in rows:
        pub = r["publisher"].lower()
        if distro == "fedora" and pub and "fedora" not in pub:
            continue                                        # Fremdquellen (RPM Fusion, COPR, Hersteller) zählen eigene Versionen
        if "proxmox" in pub:
            continue
        name = r["name"] if distro == "fedora" else r["name"].split(":", 1)[0]
        if r["version"] and (name not in out or compare(distro, r["version"], out[name]) > 0):
            out[name] = r["version"]
    return out


def _nmu(v: str) -> str:
    return re.sub(r"\+b\d+$", "", v)                        # nur neu gebaut, gleicher Quellstand


def _debian_source_versions(rel: str, have: dict[str, str]) -> dict[str, tuple[str, str]]:
    """Installiertes Paket → (Quellpaket, Quellversion); Pakete mit eigener Zählung nur, wenn die Version bekannt ist."""
    known: dict[str, list[dict]] = {}
    for r in db.all_("SELECT * FROM distro_sources WHERE release = %s AND package = ANY(%s)", (rel, list(have))):
        known.setdefault(r["package"], []).append(r)
    out = {}
    for name, rows in known.items():
        v = have[name]
        exact = next((r for r in rows if r["version"] == v), None)
        if exact:
            out[name] = (exact["source"], exact["source_version"])
        elif all(_nmu(r["version"]) == r["source_version"] for r in rows):
            out[name] = (rows[0]["source"], _nmu(v))
    return out


def findings(distro: str, rel: str, software: list[dict]) -> list[dict]:
    """Pakete eines Geräts, für die es ein Sicherheitsupdate gibt – je Quellpaket zusammengefasst."""
    have = _installed(distro, software)
    cand: list[tuple[str, str, str, dict]] = []              # (Paket, installiert, Vergleichsversion, Meldung)
    if distro == "debian":
        src = _debian_source_versions(rel, have)
        by_src: dict[str, list[str]] = {}
        for name, (s, _v) in src.items():
            by_src.setdefault(s, []).append(name)
        for f in db.all_("SELECT * FROM distro_fixes WHERE distro = 'debian' AND release = %s AND source = ANY(%s)", (rel, list(by_src))):
            cand += [(n, src[n][1], src[n][1], f) for n in by_src[f["source"]]]
    else:
        for f in db.all_("SELECT * FROM distro_fixes WHERE distro = %s AND release = %s AND package = ANY(%s)", (distro, rel, list(have))):
            cand.append((f["package"], have[f["package"]], have[f["package"]], f))
    out: dict[str, dict] = {}
    for name, installed, ver, f in cand:
        if compare(distro, ver, f["fixed"]) >= 0:
            continue
        g = out.setdefault(f["source"], {"source": f["source"], "package": name, "installed": installed, "fixed": f["fixed"], "cves": set(),
                                         "severity": "unknown"})
        g["cves"].update(f["cves"])
        if compare(distro, f["fixed"], g["fixed"]) > 0:
            g["fixed"] = f["fixed"]
        if name == f["source"] or (g["package"] != g["source"] and name < g["package"]):
            g["package"], g["installed"] = name, installed
        if RANK.get(f["severity"], 0) > RANK[g["severity"]]:
            g["severity"] = f["severity"]
    for g in out.values():
        g["cves"] = sorted(g["cves"], key=lambda c: [int(x) for x in c.split("-")[1:]], reverse=True)
    return list(out.values())


def loaded() -> set[tuple[str, str]]:
    from . import threats
    st = threats.state()
    return {k for k in in_use() if (s := st.get(state_key(*k)) or {}).get("ok") and s.get("complete") is not False}


def match_all() -> dict:
    """Alle Linux-Geräte neu abgleichen."""
    ready = loaded()
    total = new = gone = 0
    for a in db.all_("SELECT id, organization_id, status, inventory->'os' AS os FROM agents WHERE platform = 'linux'"):
        key = identify(a["os"])
        if a["status"] == "active" and key and key not in ready:
            continue                                        # noch am Laden: letzten Stand behalten
        want = {}
        if a["status"] == "active" and key:
            sw = db.all_("SELECT name, version, publisher FROM agent_software WHERE agent_id = %s", (a["id"],))
            want = {f["source"]: f for f in findings(*key, sw)}
        with db.tx() as con:
            old = {r["source"] for r in con.execute("SELECT source FROM linux_findings WHERE agent_id = %s", (a["id"],)).fetchall()}
            drop = list(old - want.keys())
            if drop:
                con.execute("DELETE FROM linux_findings WHERE agent_id = %s AND source = ANY(%s)", (a["id"], drop))
            if want:
                with con.cursor() as cur:
                    cur.executemany(
                        """INSERT INTO linux_findings (organization_id, agent_id, source, package, installed, fixed, cves, severity)
                           SELECT organization_id, id, %s, %s, %s, %s, %s, %s FROM agents WHERE id = %s
                           ON CONFLICT (agent_id, source) DO UPDATE SET organization_id = excluded.organization_id, package = excluded.package,
                              installed = excluded.installed, fixed = excluded.fixed, cves = excluded.cves, severity = excluded.severity""",
                        [(f["source"], f["package"], f["installed"], f["fixed"], f["cves"], f["severity"], a["id"]) for f in want.values()])
        total, new, gone = total + len(want), new + len(want.keys() - old), gone + len(drop)
    return {"matches": total, "new": new, "gone": gone}


# --------------------------------------------------------------------------- Abfragen

_HOT = "ARRAY(SELECT t.cve FROM threats t WHERE t.exploited AND t.cve = ANY(f.cves) ORDER BY t.published_at DESC)"
ALERT_KEY = "vuln:linux-pakete"


def devices(org_id: int, cve: str = "") -> list[dict]:
    """Alle Linux-Geräte mit Stand und Paketen; ausgenutzte zuerst. ``cve``: nur Geräte mit dieser Lücke."""
    from . import threats
    ready, st = loaded(), threats.state()
    rows: dict[int, list[dict]] = {}
    for f in db.all_(f"SELECT f.*, {_HOT} AS hot FROM linux_findings f WHERE f.organization_id = %s AND (%s = '' OR %s = ANY(f.cves))",
                     (org_id, cve, cve)):
        rows.setdefault(f["agent_id"], []).append(f)
    out = []
    for a in db.all_(
            """SELECT a.id, a.name, a.inventory->'os' AS os, a.software_count, al.id AS alert_id, al.ticket_id, tk.number AS ticket_number
               FROM agents a LEFT JOIN alerts al ON al.closed_at IS NULL AND al.organization_id = a.organization_id
                    AND al.alert_key = 'agent:' || a.id || ':' || %s LEFT JOIN tickets tk ON tk.id = al.ticket_id
               WHERE a.organization_id = %s AND a.status = 'active' AND a.platform = 'linux' ORDER BY lower(a.name)""", (ALERT_KEY, org_id)):
        key = identify(a["os"])
        pk = sorted(rows.get(a["id"], []), key=lambda f: (-len(f["hot"]), -RANK.get(f["severity"], 0), f["source"]))
        if cve and not pk:
            continue
        s = st.get(state_key(*key)) or {} if key else {}
        state = ("unsupported" if not key else "noinventory" if not a["software_count"] else "ok" if key in ready or pk else
                 "error" if s.get("error") else "loading")
        out.append({**a, "key": key, "state": state, "packages": pk, "hot": sum(1 for f in pk if f["hot"]), "error": s.get("error") or "",
                    "system": " ".join(str((a["os"] or {}).get(k) or "") for k in ("name", "version")).strip() or "Linux"})
    return sorted(out, key=lambda d: (-d["hot"], -len(d["packages"])))


def alert_rows(con, org_id: int | None) -> dict[int, list[dict]]:
    """Pakete mit aktiv ausgenutzter Lücke je Gerät."""
    out: dict[int, list[dict]] = {}
    for f in con.execute(f"SELECT f.*, {_HOT} AS hot FROM linux_findings f WHERE (%s::bigint IS NULL OR f.organization_id = %s) ORDER BY f.source",
                         (org_id, org_id)).fetchall():
        if f["hot"]:
            out.setdefault(f["agent_id"], []).append(f)
    return out

