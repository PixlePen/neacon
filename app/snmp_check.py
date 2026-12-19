"""SNMP-Prüfungen mit Geräteprofilen (Allgemein, Switch, Drucker, USV) – nur lesend.

Ergebnis wie jede andere Dienstprüfung: ``online`` (alles gut), ``warning`` (z. B. Toner fast leer,
überwachter Port down, USV-Akku schwach) oder ``offline`` (keine Antwort, Zugang falsch, USV auf Batterie).
``details`` enthält die gelesenen Werte für die Anzeige, ``details['values']`` Zahlen für Graphen.
"""
from __future__ import annotations

import time

from .checks import CheckConfigError, CheckResult, _hostname_or_ip, _int
from .snmp import AUTH, Session, SnmpError, SnmpTimeout, mac, session_from_config, text

PROFILES = {"generic": "Allgemein (System, Laufzeit)", "switch": "Switch / Router (Ports)",
            "printer": "Drucker (Toner, Status)", "ups": "USV (Akku, Netzbetrieb)"}
SECRET_FIELDS = ("community", "auth_pass", "priv_pass")
SYS = {"descr": "1.3.6.1.2.1.1.1.0", "uptime": "1.3.6.1.2.1.1.3.0", "contact": "1.3.6.1.2.1.1.4.0",
       "name": "1.3.6.1.2.1.1.5.0", "location": "1.3.6.1.2.1.1.6.0"}


# --------------------------------------------------------------------------- Konfiguration

def normalize_snmp(raw: dict, old: dict | None = None) -> tuple[str, dict]:
    """Eingaben prüfen. Leere Passwortfelder übernehmen den bisherigen Wert (``old``)."""
    old = old or {}
    host = _hostname_or_ip(raw.get("host", ""))
    port = _int(raw.get("port") or 161, 1, 65535, "Port")
    version = str(raw.get("version") or "2c").strip()
    if version not in ("2c", "3"):
        raise CheckConfigError("SNMP-Version: bitte v2c oder v3 wählen.")
    profile = str(raw.get("profile") or "generic")
    if profile not in PROFILES:
        raise CheckConfigError("Unbekanntes Geräteprofil.")
    cfg: dict = {"host": host, "port": port, "version": version, "profile": profile}

    def keep(name: str) -> str:
        v = str(raw.get(name) or "")
        return v if v else str(old.get(name) or "")

    if version == "2c":
        community = keep("community")
        if not community or len(community) > 64:
            raise CheckConfigError("Bitte die Community angeben (höchstens 64 Zeichen).")
        cfg["community"] = community
    else:
        user = str(raw.get("user") or "").strip()
        if not user or len(user) > 64:
            raise CheckConfigError("Bitte den SNMPv3-Benutzernamen angeben.")
        auth_proto = str(raw.get("auth_proto") or "SHA")
        if auth_proto not in AUTH:
            raise CheckConfigError("Unbekanntes Authentifizierungsverfahren.")
        auth_pass, priv_pass = keep("auth_pass"), keep("priv_pass")
        level = str(raw.get("level") or ("authPriv" if priv_pass else "authNoPriv" if auth_pass else "noAuthNoPriv"))
        if level not in ("noAuthNoPriv", "authNoPriv", "authPriv"):
            raise CheckConfigError("Unbekannte Sicherheitsstufe.")
        if level != "noAuthNoPriv" and len(auth_pass) < 8:
            raise CheckConfigError("Das Authentifizierungs-Passwort muss mindestens 8 Zeichen haben.")
        if level == "authPriv" and len(priv_pass) < 8:
            raise CheckConfigError("Das Privacy-Passwort (Verschlüsselung) muss mindestens 8 Zeichen haben.")
        cfg.update(user=user, level=level, auth_proto=auth_proto, priv_proto="AES",
                   auth_pass=auth_pass if level != "noAuthNoPriv" else "",
                   priv_pass=priv_pass if level == "authPriv" else "")
    if profile == "printer":
        cfg["toner_warn"] = _int(raw.get("toner_warn") or 15, 1, 90, "Warnung bei Füllstand")
    if profile == "ups":
        cfg["charge_warn"] = _int(raw.get("charge_warn") or 50, 1, 99, "Warnung bei Akkuladung")
        cfg["load_warn"] = _int(raw.get("load_warn") or 90, 10, 100, "Warnung bei Last")
    if profile == "switch":
        ports = [p.strip() for p in str(raw.get("watch_ports") or "").replace(";", ",").split(",") if p.strip()]
        if len(ports) > 64 or any(len(p) > 64 for p in ports):
            raise CheckConfigError("Höchstens 64 überwachte Ports.")
        cfg["watch_ports"] = ports
    return f"{host} · SNMP v{version} · {PROFILES[profile].split(' (')[0]}", cfg


def public_config(cfg: dict) -> dict:
    """Konfiguration ohne Geheimnisse (für Anzeige/Formular)."""
    return {k: ("" if k in SECRET_FIELDS else v) for k, v in cfg.items()} | {
        f"has_{k}": bool(cfg.get(k)) for k in SECRET_FIELDS}


# --------------------------------------------------------------------------- Ausführung

def _uptime(ticks) -> str:
    try:
        sec = int(ticks) // 100
    except (TypeError, ValueError):
        return ""
    d, rest = divmod(sec, 86400)
    return f"{d} T {rest // 3600} h" if d else f"{rest // 3600} h {rest % 3600 // 60} min"


def run_snmp(cfg: dict, timeout: float = 10.0) -> CheckResult:
    t0 = time.monotonic()
    try:
        s = session_from_config(cfg, timeout=min(3.0, timeout / 3))
        sysv = s.get(list(SYS.values()))
        latency = (time.monotonic() - t0) * 1000
        if not sysv:
            return CheckResult("offline", "Gerät antwortet, liefert aber keine Systemdaten (Zugriff eingeschränkt?).", latency)
        sysinfo = {k: text(sysv.get(oid)) for k, oid in SYS.items() if k != "uptime"}
        sysinfo["uptime"] = _uptime(sysv.get(SYS["uptime"]))
        profile = cfg.get("profile", "generic")
        fn = {"switch": _switch, "printer": _printer, "ups": _ups}.get(profile)
        status, summary, extra, values = fn(s, cfg) if fn else ("online", "", {}, {})
    except SnmpTimeout as exc:
        return CheckResult("offline", str(exc), None, {"profile": cfg.get("profile")})
    except SnmpError as exc:
        return CheckResult("offline", f"SNMP: {exc}", None, {"profile": cfg.get("profile")})
    name = sysinfo.get("name") or cfg.get("host")
    head = f"{name}" + (f" · läuft seit {sysinfo['uptime']}" if sysinfo.get("uptime") and not summary else "")
    return CheckResult(status, f"{summary or head}"[:300], round(latency, 1),
                       {"profile": profile, "sys": sysinfo, **extra, "values": values})


# ---------------------------------------------- Switch

IF_COLS = {"descr": "1.3.6.1.2.1.2.2.1.2", "type": "1.3.6.1.2.1.2.2.1.3", "admin": "1.3.6.1.2.1.2.2.1.7",
           "oper": "1.3.6.1.2.1.2.2.1.8", "mac": "1.3.6.1.2.1.2.2.1.6"}
IFX_COLS = {"name": "1.3.6.1.2.1.31.1.1.1.1", "speed": "1.3.6.1.2.1.31.1.1.1.15", "alias": "1.3.6.1.2.1.31.1.1.1.18",
            "hcin": "1.3.6.1.2.1.31.1.1.1.6", "hcout": "1.3.6.1.2.1.31.1.1.1.10"}
IF_OCTETS = {"in": "1.3.6.1.2.1.2.2.1.10", "out": "1.3.6.1.2.1.2.2.1.16"}      # 32-Bit-Zähler, falls keine 64-Bit-Zähler
PHYSICAL_TYPES = {6, 7, 26, 62, 69, 117}   # Ethernet-Varianten
OPER = {1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant", 6: "notPresent", 7: "lowerLayerDown"}


def _switch(s: Session, cfg: dict):
    rows = s.table(IF_COLS, 300)
    try:
        for idx, r in s.table(IFX_COLS, 300).items():
            rows.setdefault(idx, {}).update(r)
    except SnmpError:
        pass
    if not any("hcin" in r for r in rows.values()):
        try:
            for idx, r in s.table(IF_OCTETS, 300).items():
                rows.setdefault(idx, {}).update(r)
        except SnmpError:
            pass
    ports = []
    for idx, r in sorted(rows.items(), key=lambda kv: int(kv[0]) if kv[0].isdigit() else 0):
        typ = r.get("type")
        if typ == 24:                      # Loopback
            continue
        ports.append({"idx": idx, "name": text(r.get("name")) or text(r.get("descr")) or f"Port {idx}",
                      "descr": text(r.get("descr")), "alias": text(r.get("alias")),
                      "admin": OPER.get(r.get("admin"), "?"), "oper": OPER.get(r.get("oper"), "?"),
                      "speed": int(r.get("speed") or 0), "mac": mac(r.get("mac")), "physical": typ in PHYSICAL_TYPES,
                      **_counters(r)})
    phys = [p for p in ports if p["physical"]] or ports
    up = sum(1 for p in phys if p["oper"] == "up")
    watched = [w.lower() for w in cfg.get("watch_ports") or []]
    down = [p for p in ports if watched and any(w in (p["idx"], p["name"].lower(), p["descr"].lower(), p["alias"].lower())
                                                 for w in watched) and p["oper"] != "up"]
    missing = [w for w in watched if not any(w in (p["idx"], p["name"].lower(), p["descr"].lower(), p["alias"].lower())
                                             for p in ports)]
    status = "warning" if down or missing else "online"
    summary = f"{up}/{len(phys)} Ports aktiv"
    if down:
        summary += " · down: " + ", ".join(p["alias"] or p["name"] for p in down[:5])
    if missing:
        summary += " · nicht gefunden: " + ", ".join(missing[:3])
    return status, summary, {"ports": ports[:200], "ctr_at": time.time()}, {"ports_up": up}


def _counters(r: dict) -> dict:
    """Byte-Zähler eines Ports: 64 Bit (ifHC…) bevorzugt, sonst 32 Bit."""
    if isinstance(r.get("hcin"), int) and isinstance(r.get("hcout"), int):
        return {"rxc": r["hcin"], "txc": r["hcout"], "c64": True}
    if isinstance(r.get("in"), int) and isinstance(r.get("out"), int):
        return {"rxc": r["in"], "txc": r["out"], "c64": False}
    return {}


def add_rates(details: dict, prev: dict | None) -> None:
    """Bandbreite aus zwei aufeinanderfolgenden Abfragen (Bit/s) – ergänzt Ports und Verlaufswerte.
    Läuft auf dem Server, egal ob der Server oder ein Agent die Prüfung gemacht hat."""
    ports = details.get("ports") or []
    if not ports or not details.get("ctr_at"):
        return
    old = {p.get("idx"): p for p in (prev or {}).get("ports") or []}
    dt = float(details["ctr_at"]) - float((prev or {}).get("ctr_at") or 0)
    values = details.setdefault("values", {})
    rx_total = tx_total = 0.0
    have = False
    for p in ports:
        o = old.get(p.get("idx"))
        if not o or "rxc" not in p or "rxc" not in o or not 5 <= dt <= 3600:
            continue
        rates = []
        for key in ("rxc", "txc"):
            diff = p[key] - o[key]
            if diff < 0:
                diff += 2 ** 64 if p.get("c64") else 2 ** 32      # Zählerüberlauf
                if diff < 0 or diff > 2 ** 40:
                    diff = None                                    # Neustart des Geräts → diesmal keine Rate
            rates.append(None if diff is None else diff * 8 / dt)
        if None in rates:
            continue
        p["rx_bps"], p["tx_bps"] = round(rates[0]), round(rates[1])
        have = True
        if p.get("physical", True):
            rx_total += rates[0]
            tx_total += rates[1]
            if p.get("oper") == "up" or rates[0] or rates[1]:
                values[f"rx:{p['idx']}"] = p["rx_bps"]
                values[f"tx:{p['idx']}"] = p["tx_bps"]
    if have:
        values["rx_total"], values["tx_total"] = round(rx_total), round(tx_total)


# ---------------------------------------------- Drucker

SUPPLY_COLS = {"desc": "1.3.6.1.2.1.43.11.1.1.6", "max": "1.3.6.1.2.1.43.11.1.1.8", "level": "1.3.6.1.2.1.43.11.1.1.9"}
PRINTER_STATUS = {1: "Sonstiges", 2: "Unbekannt", 3: "Bereit", 4: "Druckt", 5: "Aufwärmen"}
PRINTER_ERRORS = ["Wenig Papier", "Kein Papier", "Wenig Toner", "Kein Toner", "Klappe offen", "Papierstau", "Offline",
                  "Wartung nötig", "Fach fehlt", "Ausgabefach fehlt", "Verbrauchsmaterial fehlt", "Ausgabe fast voll",
                  "Ausgabe voll", "Fach leer", "Wartung überfällig"]
SERIOUS = {"Kein Papier", "Kein Toner", "Klappe offen", "Papierstau", "Offline", "Verbrauchsmaterial fehlt", "Ausgabe voll"}


def _printer(s: Session, cfg: dict):
    supplies = []
    for _idx, r in sorted(s.table(SUPPLY_COLS, 64).items()):
        desc = text(r.get("desc")) or "Verbrauchsmaterial"
        mx, lv = r.get("max"), r.get("level")
        pct = round(100 * lv / mx) if isinstance(mx, int) and isinstance(lv, int) and mx > 0 and lv >= 0 else None
        state = "" if pct is not None else {-3: "vorhanden", -2: "unbekannt", -1: "sonstiges"}.get(lv, "unbekannt")
        supplies.append({"desc": desc, "pct": pct, "state": state})
    st = s.walk("1.3.6.1.2.1.25.3.5.1.1", 4)
    err = s.walk("1.3.6.1.2.1.25.3.5.1.2", 4)
    pstatus = PRINTER_STATUS.get(st[0][1], "Unbekannt") if st else "Unbekannt"
    errors = []
    if err and isinstance(err[0][1], bytes):
        bits = err[0][1]
        for i, label in enumerate(PRINTER_ERRORS):
            if i // 8 < len(bits) and bits[i // 8] & (0x80 >> (i % 8)):
                errors.append(label)
    warn = cfg.get("toner_warn", 15)
    low = [x for x in supplies if x["pct"] is not None and x["pct"] <= warn]
    status = "warning" if low or (set(errors) & SERIOUS) or "Wenig Toner" in errors else "online"
    parts = [pstatus] + [f"{x['desc']} {x['pct']} %" for x in supplies if x["pct"] is not None][:4]
    if errors:
        parts.append(", ".join(errors[:3]))
    values = {f"supply:{x['desc'][:40]}": x["pct"] for x in supplies if x["pct"] is not None}
    return status, " · ".join(parts), {"supplies": supplies, "printer_status": pstatus, "errors": errors}, values


# ---------------------------------------------- USV

UPS_MIB = {"battery": "1.3.6.1.2.1.33.1.2.1.0", "on_battery_s": "1.3.6.1.2.1.33.1.2.2.0",
           "runtime_min": "1.3.6.1.2.1.33.1.2.3.0", "charge": "1.3.6.1.2.1.33.1.2.4.0",
           "source": "1.3.6.1.2.1.33.1.4.1.0", "input_v": "1.3.6.1.2.1.33.1.3.3.1.3.1",
           "load": "1.3.6.1.2.1.33.1.4.4.1.5.1"}
APC = {"out_status": "1.3.6.1.4.1.318.1.1.1.4.1.1.0", "battery": "1.3.6.1.4.1.318.1.1.1.2.1.1.0",
       "charge": "1.3.6.1.4.1.318.1.1.1.2.2.1.0", "runtime_ticks": "1.3.6.1.4.1.318.1.1.1.2.2.3.0",
       "load": "1.3.6.1.4.1.318.1.1.1.4.2.3.0", "input_v": "1.3.6.1.4.1.318.1.1.1.3.2.1.0",
       "model": "1.3.6.1.4.1.318.1.1.1.1.1.1.0"}
SOURCE = {1: "Sonstiges", 2: "keine Ausgabe", 3: "Netzbetrieb", 4: "Bypass", 5: "Batterie", 6: "Spannungsanhebung",
          7: "Spannungsabsenkung"}
BATTERY = {1: "unbekannt", 2: "normal", 3: "schwach", 4: "leer"}


def _ups(s: Session, cfg: dict):
    r = s.get(list(UPS_MIB.values()))
    v = {k: r.get(oid) for k, oid in UPS_MIB.items()}
    mib = "UPS-MIB"
    if v["charge"] is None and v["source"] is None:
        a = s.get(list(APC.values()))
        if not a:
            raise SnmpError("Gerät liefert keine USV-Daten (weder UPS-MIB noch APC).")
        mib = "APC"
        out = a.get(APC["out_status"])
        v = {"source": {2: 3, 3: 5, 4: 6, 5: 4, 6: 4, 12: 7}.get(out, 1) if out is not None else None,
             "battery": {2: 2, 3: 3, 4: 4}.get(a.get(APC["battery"]), 1), "charge": a.get(APC["charge"]),
             "runtime_min": (a[APC["runtime_ticks"]] // 6000) if isinstance(a.get(APC["runtime_ticks"]), int) else None,
             "load": a.get(APC["load"]), "input_v": a.get(APC["input_v"]), "on_battery_s": None}
    on_battery = v["source"] == 5
    battery_bad = v["battery"] in (3, 4)
    parts = [SOURCE.get(v["source"], "Zustand unbekannt")]
    if v["charge"] is not None:
        parts.append(f"Akku {v['charge']} %")
    if v["runtime_min"] is not None:
        parts.append(f"noch {v['runtime_min']} min")
    if v["load"] is not None:
        parts.append(f"Last {v['load']} %")
    if battery_bad:
        parts.append(f"Akku {BATTERY[v['battery']]}")
    if on_battery or battery_bad or v["source"] == 2:
        status = "offline"
    elif (v["charge"] is not None and v["charge"] < cfg.get("charge_warn", 50)) or \
            (v["load"] is not None and v["load"] >= cfg.get("load_warn", 90)) or v["source"] == 4:
        status = "warning"
    else:
        status = "online"
    values = {k: v[k] for k in ("charge", "load", "runtime_min", "input_v") if isinstance(v.get(k), int)}
    return status, " · ".join(parts), {"ups": {**{k: v[k] for k in v}, "mib": mib,
                                              "source_label": SOURCE.get(v["source"], "?"),
                                              "battery_label": BATTERY.get(v["battery"], "?")}}, values
