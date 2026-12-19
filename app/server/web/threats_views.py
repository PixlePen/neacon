"""0.9.9: Sicherheitslage – aktuelle Lücken aus CISA KEV, BSI und EUVD, dazu die Treffer im eigenen Software-Inventar."""
from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import urlencode

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse

from ...templates import esc, icon
from .. import audit, authz, db, distro, mesh, repo, threats
from .common import Ctx, csrf_field, flash, fmt_ago, page, page_head, redirect
from .org_views import org_ctx

router = APIRouter()
SEV = {"critical": ("offline", "Kritisch"), "high": ("warning", "Hoch"), "medium": ("info", "Mittel"), "low": ("paused", "Niedrig"),
       "unknown": ("paused", "Ohne Wertung")}


def _day(d: datetime | None) -> str:
    if not d:
        return "–"
    # KEV nennt nur ein Datum (UTC-Mitternacht) – nicht in eine Uhrzeit umrechnen
    return (d.astimezone(timezone.utc) if (d.astimezone(timezone.utc).hour, d.minute) == (0, 0) else d.astimezone()).strftime("%d.%m.%Y")


def sev_pill(t: dict) -> str:
    cls, label = SEV.get(t["severity"], SEV["unknown"])
    return f'<span class="pill {cls}">{label}{f" {t["score"]:.1f}".replace(".", ",") if t.get("score") else ""}</span>'


def _tags(t: dict, exploited: bool = True) -> str:
    out = ""
    if t["exploited"] and exploited:
        out += ' <span class="tag hot">wird ausgenutzt</span>'
    if t["ransomware"]:
        out += ' <span class="tag hot">Ransomware</span>'
    if t["unpatched"]:
        out += ' <span class="tag hot">noch kein Update</span>'
    return out


def _nodes(org) -> dict[int, dict]:
    if not mesh.enabled() or not org.can(authz.REMOTE):
        return {}
    if not db.one("SELECT remote_enabled FROM organizations WHERE id = %s", (org.org_id,))["remote_enabled"]:
        return {}
    return {n["agent_id"]: n for n in mesh.nodes(org.org_id) if n["agent_id"]}


def _program_rows(ctx: Ctx, org, progs: list[dict], certainty: str, nodes: dict, can_hide: bool = True) -> str:
    from .remote_views import connect_form
    b = f"/o/{org.org_id}"
    out = ""
    for p in progs:
        ids = list(p["threats"].values())
        links = ", ".join(f'<a class="nowrap" href="{b}/threats/{t["threat_id"]}" title="{esc(t["title"])}">{esc(t["cve"] or t["ext_id"])}</a>' for t in ids[:3])
        links += f" und {len(ids) - 3} weitere" if len(ids) > 3 else ""
        if certainty == "affected":
            count = (f'<span class="pill offline">{p["exploited"]} ausgenutzt</span>' if p["exploited"]
                     else f'<span class="pill warning">{len(ids)} kritisch</span>')
            todo = f'Aktualisieren auf <b>{esc(p["fix"])}</b> oder neuer' if p["fix"] else "Auf die neueste Version aktualisieren"
        else:
            count, todo = f'<span class="pill unknown">{len(ids)} Hinweis{"e" if len(ids) != 1 else ""}</span>', "Version von Hand prüfen"
        devs = ""
        for d in p["devices"].values():
            act = ""
            if certainty == "affected" and d["alert_id"] and org.can(authz.TICKETS):
                act += (f'<a class="btn sm" href="{b}/tickets/{d["ticket_id"]}">{icon("ticket")} {esc(d["ticket_number"])}</a>' if d["ticket_id"] else
                        f'<form class="inline-form" method="post" action="{b}/alerts/{d["alert_id"]}/ticket">{csrf_field(ctx)}'
                        f'<button class="btn sm" type="submit">{icon("ticket")} Ticket</button></form>')
            if d["agent_id"] in nodes:
                act += connect_form(ctx, org.org_id, nodes[d["agent_id"]], label="Fernwartung", small=True)
            devs += (f'<li><span><a href="{b}/agents/{d["agent_id"]}">{esc(d["agent_name"])}</a> <span class="mono muted">{esc(d["version"] or "Version unbekannt")}</span></span>'
                     f'<span class="row-actions">{act}</span></li>')
        if len(p["devices"]) > 3:
            devs = f'<details><summary>{len(p["devices"])} Geräte anzeigen</summary><ul class="threat-devs">{devs}</ul></details>'
        else:
            devs = f'<ul class="threat-devs">{devs}</ul>'
        hide = (f'<form class="inline-form" method="post" action="{b}/threats/dismiss" data-confirm="{len(ids)} Meldung{"en" if len(ids) != 1 else ""} zu „{esc(p["software"])}“ für diese '
                f'Organisation ausblenden? Neue Lücken in diesem Programm erscheinen weiterhin." data-confirm-ok="Ausblenden">{csrf_field(ctx)}'
                f'<input type="hidden" name="key" value="{esc(p["key"])}"><input type="hidden" name="certainty" value="{certainty}">'
                f'<button class="btn sm ghost" type="submit">Ausblenden</button></form>') if can_hide else ""
        out += (f'<tr><td><span class="host-name">{esc(p["software"])}</span><span class="sub">{todo}</span></td>'
                f'<td>{count}<span class="sub">{links}</span></td><td>{devs}</td><td class="num">{hide}</td></tr>')
    return out


def _cve_links(org_id: int, cves: list[str], ids: dict[str, int], n: int = 3) -> str:
    out = []
    for c in cves[:n]:
        out.append(f'<a class="nowrap" href="/o/{org_id}/threats/{ids[c]}">{esc(c)}</a>' if c in ids else
                   f'<a class="nowrap" href="https://nvd.nist.gov/vuln/detail/{esc(c)}" target="_blank" rel="noopener noreferrer">{esc(c)}</a>')
    return ", ".join(out) + (f" und {len(cves) - n} weitere" if len(cves) > n else "")


def linux_block(ctx: Ctx, org, devs: list[dict], nodes: dict) -> str:
    """Linux-Geräte: ein Eintrag je Gerät, weil ein einziger Befehl alle Pakete aktualisiert."""
    from .remote_views import connect_form
    b = f"/o/{org.org_id}"
    all_cves = list({c for d in devs for f in d["packages"] for c in [*f["hot"], *f["cves"][:3]]})
    ids = {r["cve"]: r["id"] for r in db.all_("SELECT id, cve FROM threats WHERE cve = ANY(%s)", (all_cves,))} if all_cves else {}
    out = ""
    for d in devs:
        n, act, body = len(d["packages"]), "", ""
        if d["state"] == "unsupported":
            pill, body = '<span class="pill paused">nicht unterstützt</span>', "Geprüft werden Fedora, Debian und Ubuntu."
        elif d["state"] == "noinventory":
            pill, body = '<span class="pill paused">keine Paketliste</span>', "Der Agent meldet sie wenige Minuten nach dem Start."
        elif d["state"] == "loading":
            pill, body = '<span class="pill unknown">Daten werden geladen</span>', "Die Sicherheitsdaten der Distribution kommen mit dem nächsten Abruf."
        elif d["state"] == "error":
            pill, body = '<span class="pill warning">nicht geprüft</span>', esc(d["error"])
        elif not n:
            pill, body = '<span class="pill online">aktuell</span>', "Alle Sicherheitsupdates der Distribution sind installiert."
        else:
            pill = (f'<span class="pill offline">{d["hot"]} ausgenutzt</span> ' if d["hot"] else "") + \
                   f'<span class="pill warning">{n} Paket{"e" if n != 1 else ""}</span>'
            rows = "".join(
                f'<tr><td><b>{esc(f["source"])}</b>{" <span class=" + chr(34) + "tag hot" + chr(34) + ">wird ausgenutzt</span>" if f["hot"] else ""}</td>'
                f'<td class="mono">{esc(f["installed"])} → {esc(f["fixed"])}</td>'
                f'<td>{_cve_links(org.org_id, list(dict.fromkeys([*f["hot"], *f["cves"]])), ids) or "–"}</td></tr>' for f in d["packages"])
            body = (f'Aktualisieren: <code>{esc(distro.COMMAND[d["key"][0]])}</code>'
                    f'<details{" open" if d["hot"] or n <= 3 else ""}><summary>{n} Paket{"e" if n != 1 else ""} mit Sicherheitsupdate</summary><div class="table-wrap">'
                    f'<table class="linux-pk"><thead><tr><th>Paket</th><th>Installiert → behoben</th><th>Lücken</th></tr></thead><tbody>{rows}</tbody></table></div></details>')
            if d["alert_id"] and org.can(authz.TICKETS):
                act += (f'<a class="btn sm" href="{b}/tickets/{d["ticket_id"]}">{icon("ticket")} {esc(d["ticket_number"])}</a>' if d["ticket_id"] else
                        f'<form class="inline-form" method="post" action="{b}/alerts/{d["alert_id"]}/ticket">{csrf_field(ctx)}'
                        f'<button class="btn sm" type="submit">{icon("ticket")} Ticket</button></form>')
            if d["id"] in nodes:
                act += connect_form(ctx, org.org_id, nodes[d["id"]], label="Fernwartung", small=True)
        out += (f'<article class="linux-dev"><div class="linux-head"><div><a class="host-name" href="{b}/agents/{d["id"]}">{esc(d["name"])}</a>'
                f'<span class="sub">{esc(d["system"])}</span></div><div class="row-actions">{pill}{act}</div></div><div class="muted linux-body">{body}</div></article>')
    return out


def _sources_line(ctx: Ctx, org_id: int) -> str:
    st = threats.state()
    parts = []
    linux = {distro.state_key(*k): distro.title(*k) for k in distro.in_use()}
    for key, label in {**threats.SOURCES, **linux}.items():
        s = st.get(key) or {}
        ok = datetime.fromtimestamp(float(s["ok"]), timezone.utc) if s.get("ok") else None
        if s.get("error"):
            parts.append(f'<span class="src bad" title="{esc(s["error"])}">{esc(label)}: Fehler{", zuletzt " + fmt_ago(ok) if ok else ""}</span>')
        else:
            parts.append(f'<span class="src{"" if ok else " wait"}">{esc(label)}: {fmt_ago(ok) if ok else "wartet auf ersten Abruf"}</span>')
    left = threats.pending_records()
    if left:
        parts.append(f'<span class="src wait">noch {left} Versionsangaben werden geladen</span>')
    return f'<div class="sources">{"".join(parts)}</div>'


def _bars(hit: int, maybe: int) -> str:
    if hit:
        return f'<span class="pill offline">{hit} Gerät{"e" if hit != 1 else ""}</span>'
    if maybe:
        return f'<span class="pill unknown">evtl. {maybe}</span>'
    return '<span class="muted">–</span>'


@router.get("/o/{org_id}/threats", response_class=HTMLResponse)
async def threats_page(org_id: int, request: Request, view: str = "exploited", q: str = "", p: int = 1):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    b = f"/o/{org_id}"
    view = view if view in threats.VIEWS else "exploited"
    q, size = q.strip()[:80], 50
    p = max(1, min(p, 2000))
    n = threats.numbers(org_id)
    nodes = _nodes(org)
    sure, maybe = threats.programs(org_id, "affected"), threats.programs(org_id, "possible")
    hidden = threats.programs(org_id, "affected", dismissed=True) + threats.programs(org_id, "possible", dismissed=True)
    head = "<thead><tr><th>Programm</th><th>Lücken</th><th>Geräte</th><th></th></tr></thead>"

    if sure:
        mine = f'<div class="table-wrap"><table class="threat-progs">{head}<tbody>{_program_rows(ctx, org, sure, "affected", nodes)}</tbody></table></div>'
    elif n["compared"]:
        mine = (f'<p class="ok-line">{icon("check")} Keine bekannte Lücke in den Programmen deiner {n["compared"]} Windows-Geräte gefunden.</p>'
                if n["compared"] > 1 else f'<p class="ok-line">{icon("check")} Keine bekannte Lücke in den Programmen deines Windows-Geräts gefunden.</p>')
    else:
        mine = '<p class="muted">Noch kein Software-Inventar von einem Windows-Gerät – der Agent meldet es wenige Minuten nach dem Start.</p>'
    if maybe:
        mine += (f'<details class="threat-more"><summary>Möglicherweise betroffen: {len(maybe)} Programm{"e" if len(maybe) != 1 else ""}</summary>'
                 f'<p class="muted" style="font-size:.85rem">Das Programm ist im Einsatz, die Meldung nennt aber keine eindeutig vergleichbare Version. '
                 f'Dafür gibt es keinen Alarm.</p><div class="table-wrap"><table class="threat-progs">{head}<tbody>'
                 f'{_program_rows(ctx, org, maybe, "possible", nodes)}</tbody></table></div></details>')
    if hidden:
        seen: dict[str, str] = {}
        for h in hidden:
            seen.setdefault(h["key"], h["software"])
        items = "".join(f'<li><span>{esc(name)}</span><form class="inline-form" method="post" action="{b}/threats/restore">{csrf_field(ctx)}'
                        f'<input type="hidden" name="key" value="{esc(key)}"><button class="btn sm ghost" type="submit">Wieder anzeigen</button></form></li>'
                        for key, name in seen.items())
        mine += f'<details class="threat-more"><summary>Ausgeblendet: {len(seen)}</summary><ul class="threat-devs">{items}</ul></details>'
    tux = distro.devices(org_id)
    if tux:
        mine = f'<h3>Windows-Programme</h3>{mine}<h3 style="margin-top:22px">Linux-Pakete</h3>{linux_block(ctx, org, tux, nodes)}' if n["compared"] or sure or maybe else \
               linux_block(ctx, org, tux, nodes)
    notes = []
    if n["updates"]:
        notes.append(f'<b>Windows selbst</b> prüft der Update-Status: {n["updates"]} Gerät{"e haben" if n["updates"] != 1 else " hat"} '
                     f'offene Sicherheitsupdates. <a href="{b}/software">Anzeigen</a>')
    if notes:
        mine += f'<p class="muted" style="font-size:.85rem;margin:14px 0 0">{" ".join(notes)}</p>'

    rows, total = threats.listing(org_id, view, q, p, size)
    trs = ""
    for t in rows:
        ident = " · ".join(x for x in dict.fromkeys((t["cve"], t["ext_id"] if t["source"] != "kev" else "")) if x)
        when = t["updated_at"] if view == "bsi" else t["published_at"]
        trs += (f'<tr class="clickable" data-href="{b}/threats/{t["id"]}"><td class="nowrap mono">{_day(when)}</td><td>{sev_pill(t)}</td>'
                f'<td><a class="host-name" href="{b}/threats/{t["id"]}">{esc(t["title"])}</a>{_tags(t, view != "exploited")}<span class="sub">{esc(ident)}</span></td>'
                f'<td class="muted nowrap">{esc(threats.SOURCES[t["source"]])}</td><td class="nowrap">{_bars(t["hit"], t["maybe"])}</td></tr>')
    if not trs:
        any_yet = db.one("SELECT 1 AS x FROM threats LIMIT 1")
        text = ("Nichts gefunden." if q else "Keine Einträge in dieser Ansicht." if any_yet else
                "Noch keine Daten – der Server ruft die Quellen kurz nach dem Start ab.")
        trs = f"<tr><td colspan=5><div class='empty'><div class='big'>$ neacon threats</div>{text}</div></td></tr>"

    def link(**kw) -> str:
        args = {"view": view, "q": q, "p": 1, **kw}
        return f"{b}/threats?" + urlencode({k: v for k, v in args.items() if v not in ("", 1)}) + "#meldungen"

    chips = "".join(f'<a class="chip{" active" if k == view else ""}" href="{esc(link(view=k))}">{esc(label)}</a>' for k, label in threats.VIEWS.items())
    pages = (total + size - 1) // size
    pager = ""
    if pages > 1:
        pager = ('<div class="toolbar" style="justify-content:center;margin-top:14px">'
                 + (f'<a class="btn sm" href="{esc(link(p=p - 1))}">Neuere</a>' if p > 1 else "")
                 + f'<span class="muted mono">Seite {p} von {pages}</span>'
                 + (f'<a class="btn sm" href="{esc(link(p=p + 1))}">Ältere</a>' if p < pages else "") + "</div>")

    on = threats.enabled()
    off = "" if on else (f'<div class="notice" style="margin-bottom:16px">{icon("pause")}<div>Der Abruf aus dem Internet ist ausgeschaltet '
                         f'(Plattform → Einstellungen). Angezeigt wird der letzte Stand.</div></div>')
    refresh = (f'<form class="inline-form" method="post" action="{b}/threats/refresh">{csrf_field(ctx)}<button class="btn ghost" type="submit">'
               f'{icon("refresh")} Jetzt abrufen</button></form>') if on else ""
    body = f"""{page_head(f"{esc(org.org_name)} · Sicherheit", "Sicherheitslage",
                          "Aktuelle Sicherheitslücken aus CISA, BSI und der EU-Datenbank – verglichen mit den Programmen und Paketen auf deinen Geräten.", refresh)}
{flash(request)}{off}
<div class="kpis">
<article class="card kpi {'bad' if n['devices'] else 'ok'}"><div class="value">{n['devices']}</div><div class="label">Betroffene Geräte</div></article>
<article class="card kpi"><div class="value">{n['exploited']}</div><div class="label">Neu ausgenutzt, 7 Tage</div></article>
<article class="card kpi"><div class="value">{n['critical']}</div><div class="label">Neu kritisch, 7 Tage</div></article>
<article class="card kpi"><div class="value">{n['bsi']}</div><div class="label">BSI hoch/kritisch, 7 Tage</div></article>
</div>
<section class="card"><div class="card-head"><div><span class="eyebrow">Im eigenen Bestand</span><h2>Betrifft dich</h2></div></div>{mine}</section>
<section class="card" id="meldungen"><div class="card-head"><div><span class="eyebrow">Weltweit</span><h2>Aktuelle Meldungen</h2></div></div>
<div class="toolbar" style="margin-bottom:14px"><div class="chips">{chips}</div>
<form class="search" method="get" action="{b}/threats#meldungen">{icon('search')}<input type="hidden" name="view" value="{view}">
<input name="q" type="search" value="{esc(q)}" placeholder="Produkt, Hersteller oder CVE suchen …" aria-label="Meldungen durchsuchen"></form>
<span class="muted" style="font-size:.82rem">{total} Einträge</span></div>
<div class="table-wrap"><table class="threat-list"><thead><tr><th>Datum</th><th>Stufe</th><th>Lücke</th><th>Quelle</th><th>Bei dir</th></tr></thead>
<tbody>{trs}</tbody></table></div>{pager}
{_sources_line(ctx, org_id)}</section>"""
    return page(ctx, "Sicherheitslage", body, org=org, active="threats")


def _versions(t: dict) -> str:
    rows = ""
    groups: dict[str, list[str]] = {}
    for e in t["affected"] or []:
        name = " ".join(dict.fromkeys(f"{e.get('vendor', '')} {e.get('product', '')}".replace("_", " ").split()))
        for v in e.get("versions") or [{}]:
            if v.get("s") == "unaffected":
                continue
            lo = v.get("v", "")
            text = (f"vor {v['lt']}" if v.get("lt") and v["lt"] != "*" else f"bis {v['le']}" if v.get("le") and v["le"] != "*" else lo)
            if (v.get("lt") or v.get("le")) and lo not in ("", "0", "*", "unspecified", "n/a", v.get("lt"), v.get("le")):
                text = f"{lo} {text}"
            vs = groups.setdefault(name, [])
            if text and text not in vs and text not in ("*", "n/a", "unspecified"):
                vs.append(text)
    for name, vs in list(groups.items())[:40]:
        more = f" und {len(vs) - 8} weitere" if len(vs) > 8 else ""
        rows += f'<tr><td>{esc(name)}</td><td class="mono">{esc(" · ".join(vs[:8])) or "nicht angegeben"}{more}</td></tr>'
    if not rows:
        return ""
    rest = f'<p class="muted" style="font-size:.82rem">Weitere {len(groups) - 40} Produkte siehe Quelle.</p>' if len(groups) > 40 else ""
    return (f'<section class="card"><div class="card-head"><div><span class="eyebrow">Laut Hersteller</span><h2>Betroffene Versionen</h2></div></div>'
            f'<div class="table-wrap"><table><thead><tr><th>Produkt</th><th>Version</th></tr></thead><tbody>{rows}</tbody></table></div>{rest}</section>')


@router.get("/o/{org_id}/threats/{threat_id}", response_class=HTMLResponse)
async def threat_page(org_id: int, threat_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    t = threats.get(threat_id) if threat_id < 2 ** 62 else None
    if not t:
        raise HTTPException(status_code=404, detail="Diese Meldung gibt es nicht (mehr).")
    b = f"/o/{org_id}"
    nodes = _nodes(org)
    head = "<thead><tr><th>Programm</th><th>Lücken</th><th>Geräte</th><th></th></tr></thead>"
    mine = ""
    for kind, label in (("affected", "Betroffen"), ("possible", "Möglicherweise betroffen")):
        progs = threats.programs(org_id, kind, threat_id=threat_id)
        if progs:
            mine += f'<h3>{label}</h3><div class="table-wrap"><table class="threat-progs">{head}<tbody>{_program_rows(ctx, org, progs, kind, nodes, can_hide=False)}</tbody></table></div>'
    if t["cve"] and (tux := distro.devices(org_id, t["cve"])):
        mine += f'<h3>Linux-Pakete</h3>{linux_block(ctx, org, tux, nodes)}'
    mine = mine or f'<p class="ok-line">{icon("check")} Kein betroffenes Programm oder Paket auf deinen Geräten gefunden.</p>'
    links = []
    if t["cve"]:
        links += [(f"https://nvd.nist.gov/vuln/detail/{t['cve']}", "NVD"), (f"https://www.cve.org/CVERecord?id={t['cve']}", "CVE-Eintrag")]
    if t["source"] == "euvd":
        links.append((f"https://euvd.enisa.europa.eu/vulnerability/{t['ext_id']}", "EUVD"))
    for u in t["refs"] or []:
        if u.startswith(("https://", "http://")) and not any(u == x for x, _ in links):
            links.append((u, "BSI-Hinweis" if t["source"] == "bsi" else u.split("/")[2]))
    li = "".join(f'<li><a href="{esc(u)}" target="_blank" rel="noopener noreferrer">{esc(label)} {icon("external")}</a></li>' for u, label in links)
    meta = [("Quelle", esc(threats.SOURCES[t["source"]])), ("Kennung", esc(" · ".join(x for x in dict.fromkeys((t["cve"], t["ext_id"])) if x))),
            ("Aufgenommen" if t["source"] == "kev" else "Veröffentlicht", _day(t["published_at"])),
            ("Hersteller / Produkt", esc(" ".join(dict.fromkeys(f"{t['vendor']} {t['product']}".split())) or "–"))]
    if t["epss"]:
        meta.append(("Angriff in 30 Tagen", f"{(t['epss'] if t['epss'] <= 1 else t['epss'] / 100) * 100:.1f} %".replace(".", ",")))
    action = (f'<div class="notice" style="margin-top:16px">{icon("tool")}<div><b>Empfehlung der Quelle</b><br>{esc(t["action"])}</div></div>' if t["action"] else "")
    english = "" if t["source"] == "bsi" else '<p class="muted" style="font-size:.8rem;margin-top:10px">Beschreibung im Original der Quelle (Englisch).</p>'
    body = f"""{page_head(f'{esc(org.org_name)} · Sicherheitslage', esc(t['title']), "", f'<a class="btn ghost" href="{b}/threats">{icon("back")} Sicherheitslage</a>')}
{flash(request)}
<section class="card"><p style="margin-top:0">{sev_pill(t)}{_tags(t)}</p><p>{esc(t['summary']) or "Keine Beschreibung vorhanden."}</p>{action}{english}
<dl class="meta">{"".join(f"<div><dt>{k}</dt><dd>{v}</dd></div>" for k, v in meta)}</dl>
{f'<ul class="threat-links">{li}</ul>' if li else ''}</section>
<section class="card"><div class="card-head"><div><span class="eyebrow">Im eigenen Bestand</span><h2>Betrifft dich das?</h2></div></div>{mine}</section>
{_versions(t)}"""
    return page(ctx, t["cve"] or t["ext_id"], body, org=org, active="threats")


# --------------------------------------------------------------------------- Aktionen

@router.post("/o/{org_id}/threats/refresh")
async def refresh(org_id: int, request: Request):
    await org_ctx(request, org_id, authz.AGENTS)
    if not threats.enabled():
        return redirect(f"/o/{org_id}/threats", err="Der Abruf aus dem Internet ist ausgeschaltet.")
    return redirect(f"/o/{org_id}/threats", msg="threats_requested" if threats.request_refresh() else "threats_recent")


@router.post("/o/{org_id}/threats/dismiss")
async def dismiss(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    form = await request.form()
    key, certainty = str(form.get("key") or "")[:100], str(form.get("certainty") or "")
    if not key or certainty not in ("affected", "possible"):
        return redirect(f"/o/{org_id}/threats", err="Ungültige Auswahl.")
    n = threats.dismiss(org_id, key, certainty, ctx.user["email"])
    audit.write("threat.dismissed", actor=ctx.user, org_id=org_id, ip=ctx.ip, details={"programm": key, "meldungen": n})
    return redirect(f"/o/{org_id}/threats", msg="threats_dismissed")


@router.post("/o/{org_id}/threats/restore")
async def restore(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    key = str((await request.form()).get("key") or "")[:100]
    n = threats.restore(org_id, key)
    audit.write("threat.restored", actor=ctx.user, org_id=org_id, ip=ctx.ip, details={"programm": key, "meldungen": n})
    return redirect(f"/o/{org_id}/threats", msg="saved")


def platform_card(ctx: Ctx) -> str:
    """Plattform → Einstellungen: Abruf an/aus."""
    on = repo.get_settings()["threat_feeds"] == "1"
    hosts = ", ".join(sorted(threats.HOSTS))
    return f"""<section class="card" style="margin-top:20px"><div class="card-head"><div><span class="eyebrow">Sicherheitslage</span><h2>Meldungen aus dem Internet</h2></div></div>
<form method="post" action="/admin/settings/threats">{csrf_field(ctx)}
<div class="check-row"><label><input type="checkbox" name="threat_feeds" value="1"{' checked' if on else ''}>
Sicherheitslücken stündlich von CISA, BSI und EUVD abrufen</label></div>
<p class="muted" style="font-size:.82rem;margin-top:10px">Der Worker lädt nur öffentliche Listen herunter und vergleicht sie hier auf dem Server. Geräte- und
Softwaredaten werden nicht übertragen; für Linux lädt er die Sicherheitsdaten der eingesetzten Distributionsversionen. Ausgehend nötig (HTTPS): <code>{esc(hosts)}</code></p>
<p style="margin-top:12px"><button class="btn sm primary" type="submit">{icon('check')} Speichern</button></p></form></section>"""
