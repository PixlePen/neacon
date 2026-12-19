"""0.9.9: Abgleich „installiertes Programm ↔ betroffenes Produkt“ – reine Funktionen ohne Datenbank und Netz.

Zwei Fragen, bewusst getrennt:
1. Ist es dasselbe Produkt? Alle Wörter des Produktnamens müssen im Programmnamen stehen und es darf nichts
   Bedeutsames übrig bleiben („Microsoft Edge Update“ ist nicht „Microsoft Edge“). Der Hersteller muss passen.
2. Liegt die installierte Version im betroffenen Bereich? True / False / None (nicht entscheidbar).

Lieber „möglicherweise“ als eine falsche Gewissheit: Alles, was sich nicht eindeutig lesen lässt, ergibt None.
"""
from __future__ import annotations

import re
from functools import lru_cache

_WORD = re.compile(r"[a-z0-9]+(?:\+\+)?")
_BENIGN = {"x64", "x86", "win64", "win32", "amd64", "arm64", "64", "32", "bit", "version", "versions", "release", "for", "on",
           "the", "by", "windows", "deutsch", "german", "english", "englisch", "de", "en", "us", "deu", "enu", "gb", "mui",
           "vm", "desktop", "app", "dc", "r", "tm", "und", "and", "software"}
_CORP = {"inc", "llc", "ltd", "limited", "gmbh", "corp", "corporation", "co", "company", "ag", "kg", "se", "bv", "sa", "srl",
         "software", "foundation", "project", "team", "systems", "the", "technologies", "technology", "group", "com", "org",
         "international", "communications", "development", "global", "video", "n", "a", "unknown", "multiple", "vendors"}
_OTHER_OS = {"android", "ios", "ipados", "macos", "mac", "linux", "iphone", "chromeos", "tvos", "watchos", "unix"}
UNKNOWN_VENDOR = {"", "n/a", "unknown", "unspecified", "multiple vendors"}


@lru_cache(maxsize=20000)
def _words(text: str) -> tuple[str, ...]:
    text = re.sub(r"\([^)]*\)", " ", (text or "").lower())
    text = re.sub(r"\bv?\d+(?:\.\d+)+\S*", " ", text)            # Versionsnummern gehören nicht zum Namen
    return tuple(_WORD.findall(text))


def words(text: str) -> tuple[str, ...]:
    return _words(text or "")


def vendor_words(vendor: str) -> set[str]:
    return {w for w in _WORD.findall((vendor or "").lower()) if w not in _CORP}


class Program:
    """Installiertes Programm, einmal zerlegt (wird mit vielen Produkten verglichen)."""

    def __init__(self, name: str, version: str = "", publisher: str = "") -> None:
        found = re.search(r"\d+(?:\.\d+)*\S*", version or "")             # „ad 8.0.9“ → „8.0.9“
        self.name, self.version, self.publisher = name, found.group(0) if found else "", publisher
        self.all = set(words(name)) - _BENIGN
        self.pub = vendor_words(publisher)
        major = re.match(r"(\d+)", self.version)
        self.major = major.group(1) if major else ""


def product_words(product: str) -> set[str]:
    return set(words(product)) - _BENIGN


def same_product(prog: Program, vendor: str, product: str) -> str:
    """„“ = anderes Produkt, „weak“ = Name passt genau, Hersteller unbekannt, „strong“ = Name und Hersteller passen."""
    if "edgehtml" in (product or "").lower():               # altes Edge – hat mit dem heutigen nur den Namen gemeinsam
        return ""
    raw = set(words(product))
    if raw & _OTHER_OS and "windows" not in raw:
        return ""
    p = raw - _BENIGN
    if not p or not prog.all:
        return ""
    v = set() if (vendor or "").strip().lower() in UNKNOWN_VENDOR else vendor_words(vendor)
    core = (p - v) or p
    if not core <= prog.all:
        return ""
    rest = prog.all - core - v - prog.pub - ({prog.major} if prog.major else set())
    if rest:
        return ""
    if v:
        return "strong" if v & (prog.pub | prog.all) else ""
    if p & prog.pub:                                        # Hersteller steht im Produktnamen („VMware Workstation“)
        return "strong"
    return "weak" if any(len(w) >= 4 for w in core) else ""


# --------------------------------------------------------------------------- Versionen

_VER = re.compile(r"\s*(?:version\s+)?v?(\d+(?:\.\d+)*)([a-z][a-z0-9]*|[-_+][a-z0-9.]+)?", re.I)
_ANY = {"", "0", "*", "-", "all", "any", "unspecified", "all versions", "none"}
_VTXT = r"v?\d[\w.\-+]*"


def parse(text: str) -> tuple[tuple[int, ...], bool] | None:
    """„24.005.20320“ → ((24, 5, 20320), eindeutig). Zusätze wie „1.0.2k“ machen den Vergleich uneindeutig."""
    m = _VER.match(text or "")
    if not m:
        return None
    nums = tuple(int(x[:9]) for x in m.group(1).split("."))
    return nums, not m.group(2)


def compare(a: str, b: str) -> int | None:
    """-1/0/1, None wenn nicht sicher vergleichbar."""
    pa, pb = parse(a), parse(b)
    if pa is None or pb is None:
        return None
    (x, xe), (y, ye) = pa, pb
    # Jahreszahlen: „2019.010.20098“ und „24.005.20320“ zählen gleich (Adobe)
    if len(x) > 1 and len(y) > 1:
        if 2000 <= y[0] < 2100 and x[0] < 100:
            y = (y[0] - 2000, *y[1:])
        elif 2000 <= x[0] < 2100 and y[0] < 100:
            x = (x[0] - 2000, *x[1:])
    n = min(len(x), len(y))
    if not (xe and ye) and x[:n] == y[:n]:
        return None
    n = max(len(x), len(y))
    x, y = x + (0,) * (n - len(x)), y + (0,) * (n - len(y))
    return (x > y) - (x < y)


def _years(v: str, bound: str) -> tuple[int, int] | None:
    """Hauptversionen beider Angaben, Jahreszahlen angeglichen."""
    a, b = parse(v), parse(bound)
    if not a or not b:
        return None
    x, y = a[0][0], b[0][0]
    return (x - 2000 if 2000 <= x < 2100 else x), (y - 2000 if 2000 <= y < 2100 else y)


class Span:
    """Ein Versionsbereich. ``lo`` leer = alles davor, ``hi`` leer = nur genau ``lo``, ``hi`` „*“ = nach oben offen."""
    __slots__ = ("lo", "hi", "incl", "prefix")

    def __init__(self, lo: str = "", hi: str = "", incl: bool = False, prefix: bool = False) -> None:
        self.lo, self.hi, self.incl, self.prefix = lo, hi, incl, prefix

    def hit(self, v: str) -> bool | None:
        if self.prefix:
            a, b = parse(v), parse(self.lo)
            return a[0][:len(b[0])] == b[0] if a and b else None
        if not self.hi:
            c = compare(v, self.lo)
            return None if c is None else c == 0
        if self.hi != "*":
            c = compare(v, self.hi)
            if c is None:
                return None
            if c > 0 or (c == 0 and not self.incl):
                return False
        if self.lo:
            c = compare(v, re.split(r"[-_+]", self.lo)[0])         # „2.44.0-rc0“ als Untergrenze = 2.44.0
            if c is None or c >= 0:
                return None if c is None else True
            return False
        return True


def span(item: dict) -> Span | None:
    """Versionsangabe → Bereich; None, wenn sie sich nicht lesen lässt oder nichts aussagt („*“, „n/a“, Links)."""
    lo = _tidy(item.get("v", ""))
    hi = _tidy(item.get("lt") or item.get("le") or "")
    if hi:
        if hi != "*" and parse(hi) is None:
            return None
        lo = re.sub(r"\.[x*]$", "", lo)
        open_start = lo in _ANY or lo == hi or parse(lo) is None      # „version“ = „lessThan“ (Chrome): alles davor
        if hi == "*" and open_start:
            return None
        return Span("" if open_start else lo, hi, not item.get("lt"))
    t = lo
    if t in _ANY or t in {"n/a", "unknown"}:
        return None
    if re.fullmatch(r"v?\d+(\.\d+)*", t):
        return Span(t)
    if m := re.fullmatch(r"v?(\d+(?:\.\d+)*)\.[x*]", t):
        return Span(m.group(1), prefix=True)
    if m := re.fullmatch(rf"(?:>=?)?\s*({_VTXT})?\s*(?:,|and|&)?\s*(<=|<)\s*({_VTXT})", t):
        low = m.group(1) or ""
        return Span("" if low in _ANY else low, m.group(3), m.group(2) == "<=")
    if m := re.fullmatch(rf"({_VTXT})\s*(?:and|or)?\s*(?:earlier|prior|below|older|previous|lower)(?:\s+versions?)?", t):
        return Span("", m.group(1), True)
    if m := re.fullmatch(rf"(?:all\s+)?(?:versions?\s+)?(?:prior to|before|earlier than|lower than|below)\s+({_VTXT})", t):
        return Span("", m.group(1))
    if m := re.fullmatch(rf"({_VTXT})\s*(?:-|–|to|through)\s*({_VTXT})", t):
        return Span(m.group(1), m.group(2), True)
    return None


def _tidy(text: str) -> str:
    t = re.sub(r"\([^)]*\)", " ", str(text or "").lower().replace("≤", "<=").replace("≥", ">="))
    return " ".join(t.split()).strip(" .;")


def affected(v: str, versions: list[dict]) -> tuple[bool | None, str]:
    """Installierte Version gegen alle Angaben zu einem Produkt → (betroffen?, behoben ab).

    Mehrere Obergrenzen ohne Untergrenze sind parallele Zweige („< 128.3.1“ und „< 115.16.1“ bei Firefox ESR):
    Gibt es eine für die eigene Hauptversion, entscheidet nur diese.
    """
    if parse(v) is None:
        return None, ""
    good = [sp for x in versions if x.get("s") == "unaffected" and (sp := span(x))]
    bad = [sp for x in versions if (x.get("s") or "affected") == "affected" and (sp := span(x))]
    if any(sp.hit(v) for sp in good):
        return False, ""
    if not bad:
        # Nur die korrigierte Version ist bekannt: ab dort sicher nicht betroffen
        if any(sp.lo and not sp.hi and (compare(v, sp.lo) or 0) > 0 for sp in good):
            return False, ""
        return None, ""
    branches = [sp for sp in bad if sp.hi and sp.hi != "*" and not sp.lo]
    mine = [sp for sp in branches if (y := _years(v, sp.hi)) and y[0] == y[1]]
    if mine:
        bad = [sp for sp in bad if sp not in branches or sp in mine]
    hits = [(sp.hit(v), sp) for sp in bad]
    yes = [sp for h, sp in hits if h]
    if yes:
        fixes = [sp.hi for sp in yes if sp.hi and sp.hi != "*" and not sp.incl]
        best = ""
        for f in fixes:
            if not best or (compare(f, best) or 0) > 0:
                best = f
        return True, best
    if any(h is None for h, _ in hits):
        return None, ""
    if all(not sp.hi and not sp.prefix for sp in bad) and any((compare(v, sp.lo) or 0) < 0 for sp in bad):
        return None, ""                                     # nur einzelne geprüfte Versionen genannt, die eigene ist älter
    return False, ""


def index_word(vendor: str, product: str) -> str:
    """Längstes Pflichtwort – nur Programme, die es enthalten, müssen genauer verglichen werden."""
    p = product_words(product)
    core = (p - vendor_words(vendor)) or p
    return max(sorted(core), key=len, default="")


def named_like(prog: Program, product: str) -> bool:
    """Produktname aus einer BSI-Meldung („Mozilla Firefox ESR“) entspricht genau diesem Programm."""
    p, n = product_words(product), prog.all - ({prog.major} if prog.major else set())
    return bool(p) and ((p - prog.pub) or p) == ((n - prog.pub) or n)


def check(prog: Program, entries: list[dict]) -> tuple[str, str]:
    """Programm gegen alle betroffenen Produkte einer Meldung → ("affected"|"possible"|"", behoben ab)."""
    groups: dict[str, list[dict]] = {"strong": [], "weak": []}
    for e in entries:
        plats = " ".join(e.get("platforms") or []).lower()
        if plats and not re.search(r"windows|win32|x64|x86|64-bit|32-bit|\ball\b|unknown|n/a", plats):
            continue
        same = same_product(prog, e.get("vendor", ""), e.get("product", ""))
        if same:
            groups[same].append(e)
    for kind, es in groups.items():
        if not es:
            continue
        hit, fixed = affected(prog.version, [v for e in es for v in e.get("versions") or []])
        if hit is False:
            return "", ""
        return ("affected" if hit and kind == "strong" else "possible"), fixed
    return "", ""


# --------------------------------------------------------------------------- Einlesen

def _clean(s, n: int) -> str:
    return str(s or "").replace("\x00", "").strip()[:n]


def from_cve_record(rec: dict) -> tuple[list[dict], float | None]:
    """CVE-Eintrag (JSON 5.x) → (betroffene Produkte, höchste CVSS-Wertung)."""
    cont = rec.get("containers") if isinstance(rec.get("containers"), dict) else {}
    boxes = [cont.get("cna")] + (cont.get("adp") if isinstance(cont.get("adp"), list) else [])
    out: list[dict] = []
    score: float | None = None
    for box in boxes:
        if not isinstance(box, dict):
            continue
        for a in (box.get("affected") or [])[:200]:
            if not isinstance(a, dict) or not a.get("product") or str(a["product"]).lower() == "n/a":
                continue
            vers = []
            for x in (a.get("versions") or [])[:300]:
                if isinstance(x, dict):
                    item = {"v": _clean(x.get("version"), 80), "s": _clean(x.get("status"), 12) or "affected"}
                    if x.get("lessThan"):
                        item["lt"] = _clean(x["lessThan"], 80)
                    elif x.get("lessThanOrEqual"):
                        item["le"] = _clean(x["lessThanOrEqual"], 80)
                    vers.append(item)
            e = {"vendor": _clean(a.get("vendor"), 120), "product": _clean(a["product"], 160), "versions": vers,
                 "platforms": [_clean(p, 60) for p in (a.get("platforms") or [])[:10] if isinstance(p, str)]}
            if e not in out:
                out.append(e)
        for m in box.get("metrics") or []:
            for k, val in (m.items() if isinstance(m, dict) else ()):
                if k.startswith("cvssV") and isinstance(val, dict) and isinstance(val.get("baseScore"), (int, float)):
                    score = max(score or 0.0, float(val["baseScore"]))
    return out[:300], score


def from_euvd(item: dict) -> list[dict]:
    """EUVD-Produktliste („0 <1.26.2“) → gleiche Form wie beim CVE-Eintrag, je Produkt zusammengefasst."""
    vendors = [(_clean((v.get("vendor") or {}).get("name"), 120)) for v in item.get("enisaIdVendor") or [] if isinstance(v, dict)]
    out: dict[tuple[str, str], dict] = {}
    for p in (item.get("enisaIdProduct") or [])[:600]:
        prod = p.get("product") if isinstance(p, dict) else None
        if not isinstance(prod, dict) or not prod.get("name"):
            continue
        vendor = _clean((prod.get("vendor") or {}).get("name"), 120) or (vendors[0] if len(vendors) == 1 else "")
        e = out.setdefault((vendor, _clean(prod["name"], 160)),
                           {"vendor": vendor, "product": _clean(prod["name"], 160), "versions": [], "platforms": []})
        if p.get("product_version") and len(e["versions"]) < 300:
            e["versions"].append({"v": _clean(p["product_version"], 120), "s": "affected"})
    return list(out.values())[:300]
