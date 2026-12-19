"""Öffentliche Statusseite pro Organisation: ``/status/<geheimer Link>``.

Zeigt nur ausdrücklich freigegebene Hosts/Dienste – mit Anzeigename, Zustand und Verfügbarkeit der
letzten 30 Tage. Keine IP-Adressen, Ports, Hostnamen, Fehlertexte oder internen Notizen. Der Link ist
zufällig (nicht erratbar) und kann jederzeit neu erzeugt werden; die Seite wird 30 s zwischengespeichert.
"""
from __future__ import annotations

import secrets
import threading
import time
from datetime import date, datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse

from ..config import APP_VERSION, BRAND, BRAND_URL
from ..templates import esc
from . import db, maintenance

router = APIRouter()
DAYS = 30
CACHE_SECONDS = 30
_cache: dict[str, tuple[float, dict]] = {}
_lock = threading.Lock()
STATE_DE = {"online": "Betriebsbereit", "warning": "Eingeschränkt", "offline": "Störung", "unknown": "Unbekannt",
            "maintenance": "Wartung"}


def new_token() -> str:
    return secrets.token_urlsafe(18)


def _daily(table: str, key: str, ids: list[int], org_id: int) -> dict[int, dict[date, tuple[int, int]]]:
    if not ids:
        return {}
    rows = db.all_(
        f"""SELECT {key} AS id, (created_at AT TIME ZONE %s)::date AS day,
                   count(*) AS n, count(*) FILTER (WHERE status IN ('online', 'warning')) AS ok
            FROM {table} WHERE organization_id = %s AND {key} = ANY(%s) AND created_at > now() - make_interval(days => %s)
            GROUP BY 1, 2""", (str(maintenance.local_tz()), org_id, ids, DAYS))
    out: dict[int, dict[date, tuple[int, int]]] = {}
    for r in rows:
        out.setdefault(r["id"], {})[r["day"]] = (r["n"], r["ok"])
    return out


def build(org: dict) -> dict:
    org_id = org["id"]
    assets = db.all_("SELECT id, label, ip, status, enabled FROM assets WHERE organization_id = %s AND show_on_status ORDER BY lower(label), id", (org_id,))
    monitors = db.all_("SELECT id, name, status, enabled, asset_id FROM monitors WHERE organization_id = %s AND show_on_status ORDER BY lower(name), id", (org_id,))
    maint = maintenance.active_targets(org_id)
    a_days = _daily("asset_checks", "asset_id", [a["id"] for a in assets], org_id)
    m_days = _daily("monitor_results", "monitor_id", [m["id"] for m in monitors], org_id)
    today = datetime.now(maintenance.local_tz()).date()
    days = [today - timedelta(days=i) for i in range(DAYS - 1, -1, -1)]

    def item(kind, row, history, in_maint):
        if not row["enabled"]:
            state = "unknown"
        elif in_maint:
            state = "maintenance"
        else:
            state = row["status"] if row["status"] in STATE_DE else "unknown"
        bars, n_all, ok_all = [], 0, 0
        for d in days:
            n, ok = history.get(d, (0, 0))
            n_all += n
            ok_all += ok
            bars.append({"day": d.isoformat(), "uptime": round(100.0 * ok / n, 2) if n else None})
        name = row.get("label") or row.get("name") or ("Host" if kind == "asset" else "Dienst")
        return {"name": name, "kind": kind, "state": state, "uptime": round(100.0 * ok_all / n_all, 2) if n_all else None,
                "days": bars}

    items = [item("asset", a, a_days.get(a["id"], {}), maintenance.covers(maint, a["id"], None)) for a in assets]
    items += [item("monitor", m, m_days.get(m["id"], {}), maintenance.covers(maint, None, m["id"], m["asset_id"])) for m in monitors]
    states = {i["state"] for i in items}
    overall = ("offline" if "offline" in states else "warning" if "warning" in states else
               "maintenance" if "maintenance" in states else "online" if items else "unknown")
    ids_a = [a["id"] for a in assets] or [0]
    ids_m = [m["id"] for m in monitors] or [0]
    incidents = db.all_(
        """SELECT e.created_at, e.event_type, COALESCE(NULLIF(a.label, ''), m.name, 'Dienst') AS name
           FROM events e LEFT JOIN assets a ON a.id = e.asset_id LEFT JOIN monitors m ON m.id = e.monitor_id
           WHERE e.organization_id = %s AND e.event_type IN ('outage', 'recovered', 'warning')
             AND (e.asset_id = ANY(%s) OR e.monitor_id = ANY(%s)) AND e.created_at > now() - interval '7 days'
           ORDER BY e.id DESC LIMIT 20""", (org_id, ids_a, ids_m))
    upcoming = []
    for w in db.all_("SELECT * FROM maintenance_windows WHERE organization_id = %s", (org_id,)):
        occ = maintenance.occurrence(w)
        if occ and occ[0] < datetime.now(timezone.utc) + timedelta(days=14) and (
                not w["asset_id"] and not w["monitor_id"] or w["asset_id"] in ids_a or w["monitor_id"] in ids_m):
            upcoming.append({"title": w["title"], "start": occ[0], "end": occ[1], "active": maintenance.is_active(w)})
    upcoming.sort(key=lambda x: x["start"])
    return {"title": org["status_title"] or org["name"], "overall": overall, "items": items,
            "incidents": [{"at": i["created_at"].isoformat(), "type": i["event_type"], "name": i["name"]} for i in incidents],
            "maintenance": [{"title": u["title"], "start": u["start"].isoformat(), "end": u["end"].isoformat(), "active": u["active"]}
                            for u in upcoming[:5]],
            "updated_at": datetime.now(timezone.utc).isoformat()}


def _load(token: str) -> dict:
    if not token or len(token) > 64:
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    now = time.monotonic()
    with _lock:
        hit = _cache.get(token)
        if hit and now - hit[0] < CACHE_SECONDS:
            return hit[1]
    org = db.one("SELECT * FROM organizations WHERE status_token = %s AND status_enabled AND status = 'active'", (token,))
    if not org:
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    data = build(org)
    with _lock:
        if len(_cache) > 500:
            _cache.clear()
        _cache[token] = (now, data)
    return data


def invalidate() -> None:
    with _lock:
        _cache.clear()


def _fmt(iso: str) -> str:
    return datetime.fromisoformat(iso).astimezone(maintenance.local_tz()).strftime("%d.%m. %H:%M")


def render(d: dict) -> str:
    rows = ""
    for it in d["items"]:
        bars = "".join(
            f'<i class="b {"none" if b["uptime"] is None else "ok" if b["uptime"] >= 99.5 else "warn" if b["uptime"] >= 95 else "bad"}" '
            f'title="{datetime.fromisoformat(b["day"]).strftime("%d.%m.")}: {"keine Daten" if b["uptime"] is None else str(b["uptime"]).replace(".", ",") + " %"}"></i>'
            for b in it["days"])
        up = "–" if it["uptime"] is None else f'{it["uptime"]:.2f} %'.replace(".", ",")
        rows += f"""<div class="item"><div class="row"><b>{esc(it['name'])}</b><span class="st {it['state']}">{STATE_DE[it['state']]}</span></div>
<div class="bars">{bars}</div><div class="foot"><span>vor 30 Tagen</span><span>{up} verfügbar</span><span>heute</span></div></div>"""
    if not rows:
        rows = '<div class="item"><span class="muted">Noch keine Systeme freigegeben.</span></div>'
    maint = "".join(f'<li><b>{esc(m["title"])}</b> · {_fmt(m["start"])} – {_fmt(m["end"])}{" <em>(läuft)</em>" if m["active"] else ""}</li>'
                    for m in d["maintenance"])
    inc_de = {"outage": "Störung", "recovered": "Behoben", "warning": "Eingeschränkt"}
    inc = "".join(f'<li><span class="st {"offline" if i["type"] == "outage" else "online" if i["type"] == "recovered" else "warning"}">{inc_de[i["type"]]}</span> {esc(i["name"])} <span class="muted">· {_fmt(i["at"])}</span></li>'
                  for i in d["incidents"])
    headline = {"online": "Alle Systeme betriebsbereit", "warning": "Einzelne Systeme eingeschränkt",
                "offline": "Störung bei einzelnen Systemen", "maintenance": "Geplante Wartung läuft",
                "unknown": "Status wird ermittelt"}[d["overall"]]
    return f"""<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="60"><meta name="robots" content="noindex">
<title>Status · {esc(d['title'])}</title><link rel="icon" href="/static/logo.png">
<style>
:root{{--bg:#06110c;--card:#0b1a13;--line:#173826;--text:#e6fff1;--muted:#8fb3a0;--ok:#3cff8f;--warn:#ffc547;--bad:#ff5d6c;--maint:#6cb8ff;--none:#22392d}}
@media (prefers-color-scheme: light){{:root{{--bg:#f4faf6;--card:#fff;--line:#d5e8dc;--text:#0b1f14;--muted:#557363;--ok:#11a457;--warn:#c98a00;--bad:#d83545;--maint:#2b7bd0;--none:#dde9e1}}}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 Inter,system-ui,-apple-system,Segoe UI,sans-serif}}
.wrap{{max-width:860px;margin:0 auto;padding:32px 16px 48px}}header{{display:flex;align-items:center;gap:12px;margin-bottom:22px}}
header img{{width:40px;height:40px;border-radius:50%}}h1{{font-size:1.5rem;margin:0}}.muted{{color:var(--muted)}}
.hero{{border-radius:14px;padding:18px 20px;margin-bottom:22px;font-weight:700;font-size:1.1rem;border:1px solid var(--line);background:var(--card)}}
.hero.online{{border-color:var(--ok)}}.hero.warning{{border-color:var(--warn)}}.hero.offline{{border-color:var(--bad)}}.hero.maintenance{{border-color:var(--maint)}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:6px 20px;margin-bottom:22px}}
.item{{padding:16px 0;border-bottom:1px solid var(--line)}}.item:last-child{{border-bottom:0}}.row{{display:flex;justify-content:space-between;gap:12px;align-items:center}}
.st{{font-size:.8rem;font-weight:700;padding:2px 10px;border-radius:99px;border:1px solid currentColor;white-space:nowrap}}
.st.online{{color:var(--ok)}}.st.warning{{color:var(--warn)}}.st.offline{{color:var(--bad)}}.st.maintenance{{color:var(--maint)}}.st.unknown{{color:var(--muted)}}
.bars{{display:flex;gap:3px;margin-top:10px;height:28px}}.b{{flex:1;border-radius:3px;background:var(--none)}}.b.ok{{background:var(--ok)}}.b.warn{{background:var(--warn)}}.b.bad{{background:var(--bad)}}
.foot{{display:flex;justify-content:space-between;font-size:.75rem;color:var(--muted);margin-top:6px}}
h2{{font-size:1rem;margin:22px 0 10px}}ul{{list-style:none;padding:0;margin:0}}li{{padding:8px 0;border-bottom:1px solid var(--line)}}li:last-child{{border-bottom:0}}
footer{{text-align:center;font-size:.8rem;color:var(--muted);margin-top:30px}}footer a{{color:var(--ok);text-decoration:none}}
@media (max-width:520px){{.bars{{gap:1px}}}}
</style></head><body><div class="wrap">
<header><img src="/static/logo.png" alt=""><div><h1>{esc(d['title'])}</h1><div class="muted">Systemstatus · aktualisiert {_fmt(d['updated_at'])}</div></div></header>
<div class="hero {d['overall']}">{headline}</div>
<div class="card">{rows}</div>
{f'<h2>Geplante Wartung</h2><div class="card"><ul>{maint}</ul></div>' if maint else ''}
<h2>Ereignisse der letzten 7 Tage</h2><div class="card"><ul>{inc or '<li class="muted">Keine Ereignisse.</li>'}</ul></div>
<footer>Bereitgestellt mit Neacon Server v{APP_VERSION} · ein Werkzeug von <a href="{BRAND_URL}" rel="noopener">{BRAND}</a></footer>
</div></body></html>"""


@router.get("/status/{token}.json")
def status_json(token: str):
    resp = JSONResponse(_load(token))
    resp.headers["Cache-Control"] = "public, max-age=30"
    resp.headers["Access-Control-Allow-Origin"] = "*"
    return resp


@router.get("/status/{token}", response_class=HTMLResponse)
def status_page(token: str):
    resp = HTMLResponse(render(_load(token)))
    resp.headers["Cache-Control"] = "public, max-age=30"
    resp.headers["X-Robots-Tag"] = "noindex"
    return resp
