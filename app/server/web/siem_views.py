"""1.1: SIEM – Live-Zentrale, Ereignissuche und Einstellungen je Organisation."""
from __future__ import annotations

import json

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse

from ...templates import esc, icon
from .. import audit, authz, db, siem
from .common import Ctx, csrf_field, flash, page, page_head, redirect
from .org_views import org_ctx

router = APIRouter()
from ...siem_view import GROUPS, LIVE_HTML, live_chips  # noqa: E402  gemeinsam mit der Desktop App

SEV_LABEL = {"info": "Info", "notice": "Hinweis", "warning": "Warnung", "critical": "Kritisch"}
SEV_PILL = {"info": "paused", "notice": "info", "warning": "warning", "critical": "offline"}


def _off_card(ctx: Ctx, org, b: str) -> str:
    can = org.can(authz.AGENTS)
    btn = (f'<form method="post" action="{b}/siem/settings">{csrf_field(ctx)}<input type="hidden" name="quick" value="1">'
           f'<button class="btn primary" type="submit">{icon("shield")} SIEM einschalten</button></form>') if can else \
        '<p class="muted">Einschalten kann ein Org-Admin oder Techniker.</p>'
    return f"""<section class="card siem-intro">
<div class="card-head"><div><span class="eyebrow">Ausgeschaltet</span><h2>Sicherheitsereignisse sammeln</h2></div></div>
<p>Mit dem SIEM schicken die Neacon Agents ausgewählte Sicherheitsereignisse an diesen Server: Anmeldungen und Fehlanmeldungen,
neue Konten und Admin-Rechte, gelöschte Protokolle, Funde von Microsoft Defender, SSH- und sudo-Meldungen unter Linux –
auf Wunsch auch Syslog von Firewalls und Switches. Regeln erkennen Angriffsmuster und melden sie in der Problemliste.</p>
<ul class="siem-list">
<li>Es wird nur ab dem Einschalten gesammelt, nichts aus der Vergangenheit.</li>
<li>Nur ausgewählte Ereignisse – keine Dateiinhalte, keine Passwörter.</li>
<li>Gespeichert wird hier auf dem Server, Standard 30 Tage.</li>
<li>Benötigt Agent 1.1 oder neuer; ältere Agenten liefern einfach nichts.</li>
</ul>
<div style="margin-top:18px">{btn}</div></section>"""


@router.get("/o/{org_id}/siem", response_class=HTMLResponse)
async def live_page(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.SIEM)
    b = f"/o/{org_id}"
    s = siem.settings(org_id)
    actions = ""
    if org.can(authz.AGENTS):
        actions += f'<a class="btn ghost" href="{b}/siem/settings">{icon("tool")} Einstellungen</a>'
    if not s["enabled"]:
        body = page_head(f"{esc(org.org_name)} · Sicherheit", "SIEM", "Sicherheitsereignisse deiner Geräte – live und auf einen Blick.", actions)
        return page(ctx, "SIEM", body + flash(request) + _off_card(ctx, org, b), org=org, active="siem")
    actions = (f'<a class="btn ghost" href="{b}/siem/events">{icon("search")} Ereignisse</a>'
               f'<button class="btn ghost" type="button" data-siem-wall>{icon("monitor")} Großbild</button>') + actions
    body = (page_head(f"{esc(org.org_name)} · Sicherheit", "SIEM · Live-Zentrale", "", actions) + flash(request)
            + LIVE_HTML.format(src=f"{b}/siem/data", org=org_id, base=b, chips=live_chips(),
                               alerts_link=f'<a class="btn sm ghost" href="{b}/alerts">Alle Alarme</a>')
            + f'<script src="/static/siem.js?v={esc(_v())}"></script>')
    return page(ctx, "SIEM", body, org=org, active="siem")


def _v() -> str:
    from ...config import APP_VERSION
    return APP_VERSION


@router.get("/o/{org_id}/siem/data")
async def live_data(org_id: int, request: Request, since: int = 0, minutes: int = 60):
    import asyncio
    await org_ctx(request, org_id, authz.SIEM)
    data = await asyncio.to_thread(siem.live, org_id, since, minutes=minutes)
    return JSONResponse(json.loads(json.dumps(data, default=str)), headers={"Cache-Control": "no-store"})


@router.get("/o/{org_id}/siem/events", response_class=HTMLResponse)
async def events_page(org_id: int, request: Request, q: str = "", kind: str = "", severity: str = "", agent: int = 0, before: int = 0):
    ctx, org = await org_ctx(request, org_id, authz.SIEM)
    b = f"/o/{org_id}"
    q = q.strip()[:80]
    rows = siem.search(org_id, q=q, kind=kind, severity=severity, agent_id=agent or None, before=before or None, limit=100)
    names = {a["id"]: a["name"] for a in db.all_("SELECT id, name FROM agents WHERE organization_id = %s", (org_id,))}
    from .common import fmt_ago
    trs = ""
    for e in rows:
        dev = esc(names.get(e["agent_id"], "–")) + (f' <span class="muted mono">· {esc(e["source_ip"])}</span>' if e["source_ip"] else "")
        detail = {k: v for k, v in (e["detail"] or {}).items() if k not in ("event_id",)}
        extra = "".join(f'<div><span class="muted">{esc(str(k))}:</span> <span class="mono">{esc(str(v))[:300]}</span></div>' for k, v in detail.items())
        trs += (f'<tr><td class="nowrap mono" title="{esc(str(e["at"]))}">{e["at"].astimezone(_tz()):%d.%m. %H:%M:%S}</td>'
                f'<td><span class="pill {SEV_PILL[e["severity"]]}">{SEV_LABEL[e["severity"]]}</span></td>'
                f'<td>{dev}</td><td><details><summary>{esc(e["title"])}</summary><div class="siem-detail">{extra or "–"}'
                f'<div><span class="muted">Art:</span> {esc(siem.KINDS.get(e["kind"], (e["kind"],))[0])}'
                f'{" · Ereignis-ID " + str(e["detail"].get("event_id")) if (e["detail"] or {}).get("event_id") else ""}</div></div></details></td>'
                f'<td class="mono">{esc(e["user_name"]) or "–"}</td><td class="mono">{esc(e["remote_addr"]) or "–"}</td></tr>')
    from urllib.parse import urlencode
    params = {k: v for k, v in {"q": q, "kind": kind, "severity": severity, "agent": agent or ""}.items() if v}
    more = (f'<div class="pager"><a class="btn sm" href="{b}/siem/events?{esc(urlencode(params | {"before": rows[-1]["id"]}))}">Ältere</a></div>'
            if len(rows) == 100 else "")
    kinds = "".join(f'<option value="{g}"{" selected" if kind == g else ""}>{label}</option>' for g, label in GROUPS)
    kinds += "".join(f'<option value="{k}"{" selected" if kind == k else ""}>· {label}</option>' for k, (label, _) in siem.KINDS.items())
    sevs = "".join(f'<option value="{k}"{" selected" if severity == k else ""}>{"Alle Stufen" if not k else "ab " + v}</option>'
                   for k, v in [("", ""), ("notice", "Hinweis"), ("warning", "Warnung"), ("critical", "Kritisch")])
    devs = '<option value="">Alle Geräte</option>' + "".join(f'<option value="{i}"{" selected" if agent == i else ""}>{esc(n)}</option>'
                                                          for i, n in sorted(names.items(), key=lambda x: x[1].lower()))
    body = f"""{page_head(f"{esc(org.org_name)} · SIEM", "Ereignisse", "Alle gesammelten Sicherheitsereignisse durchsuchen.",
                          f'<a class="btn ghost" href="{b}/siem">{icon("radar")} Live-Zentrale</a>')}
<section class="card"><form class="toolbar siem-search" method="get" action="{b}/siem/events">
<div class="search">{icon('search')}<input name="q" type="search" value="{esc(q)}" placeholder="Benutzer, Adresse oder Text …" aria-label="Suchen"></div>
<select name="kind" aria-label="Art">{kinds}</select><select name="severity" aria-label="Stufe">{sevs}</select>
<select name="agent" aria-label="Gerät">{devs}</select><button class="btn sm" type="submit">Filtern</button></form>
<div class="table-wrap"><table class="siem-table"><thead><tr><th>Zeit</th><th>Stufe</th><th>Gerät</th><th>Ereignis</th><th>Benutzer</th><th>Herkunft</th></tr></thead>
<tbody>{trs or '<tr><td colspan="6" class="muted">Keine Ereignisse gefunden.</td></tr>'}</tbody></table></div>{more}</section>"""
    return page(ctx, "SIEM-Ereignisse", body, org=org, active="siem")


def _tz():
    from ..maintenance import local_tz
    return local_tz()


@router.get("/o/{org_id}/siem/settings", response_class=HTMLResponse)
async def settings_page(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    b = f"/o/{org_id}"
    s = siem.settings(org_id)
    rules = "".join(f'<label class="check full"><input type="checkbox" name="rule_{k}" value="1"{" checked" if s["rules"][k] else ""}>'
                    f'<span><b>{esc(t)}</b> – {esc(d)}</span></label>' for k, t, d in siem.RULES)
    src = db.all_("""SELECT a.name, a.platform, a.agent_version, s.last_at, s.ok, s.error, s.total, s.syslog FROM siem_sources s
                     JOIN agents a ON a.id = s.agent_id WHERE s.organization_id = %s ORDER BY a.name""", (org_id,))
    from .common import fmt_ago
    srows = "".join(f'<tr><td>{esc(r["name"])}</td><td class="mono">{esc(r["agent_version"])}</td><td>{fmt_ago(r["last_at"])}</td>'
                    f'<td class="mono">{r["total"]}</td><td>{"<span class=\"pill online\">ok</span>" if r["ok"] else "<span class=\"pill warning\">unvollständig</span> " + esc(r["error"])}'
                    f'{" · Syslog UDP " + str((r["syslog"] or {}).get("port")) if (r["syslog"] or {}).get("running") else ""}</td></tr>' for r in src)
    body = f"""{page_head(f"{esc(org.org_name)} · SIEM", "SIEM-Einstellungen", "Was gesammelt, wie lange es gespeichert und wann gemeldet wird.",
                          f'<a class="btn ghost" href="{b}/siem">{icon("radar")} Live-Zentrale</a>')}
{flash(request)}
<form method="post" action="{b}/siem/settings">{csrf_field(ctx)}
<section class="card"><div class="card-head"><div><span class="eyebrow">Sammeln</span><h2>Allgemein</h2></div></div>
<div class="form-grid">
<label class="check full"><input type="checkbox" name="enabled" value="1"{" checked" if s["enabled"] else ""}><span><b>SIEM eingeschaltet</b> – Agenten dieser Organisation schicken Sicherheitsereignisse.</span></label>
<label class="field">Aufbewahrung (Tage)<input name="retention_days" type="number" min="1" max="365" value="{int(s["retention_days"])}"></label>
<label class="field">Fehlanmeldungen bis Alarm<input name="brute_count" type="number" min="3" max="1000" value="{int(s["brute_count"])}"></label>
<label class="field">… innerhalb von Minuten<input name="brute_minutes" type="number" min="1" max="120" value="{int(s["brute_minutes"])}"></label>
<label class="check full"><input type="checkbox" name="syslog" value="1"{" checked" if s["syslog"] else ""}><span><b>Syslog empfangen</b> – Agenten, die Standort-Probe sind,
nehmen Syslog per UDP von Geräten aus ihren freigegebenen Netzen an (Firewall, Switch, NAS) und leiten es weiter.</span></label>
<label class="field">Syslog-Port (UDP)<input name="syslog_port" type="number" min="1" max="65535" value="{int(s["syslog_port"])}"></label>
<label class="field">Nacht von (Uhr)<input name="night_from" type="number" min="0" max="23" value="{int(s["night_from"])}"></label>
<label class="field">Nacht bis (Uhr)<input name="night_to" type="number" min="0" max="23" value="{int(s["night_to"])}"></label>
</div></section>
<section class="card"><div class="card-head"><div><span class="eyebrow">Auswertung</span><h2>Regeln</h2></div></div>
<p class="muted" style="margin-bottom:12px">Treffer erscheinen in der Problemliste und werden wie jedes Problem gemeldet.</p>
<div class="form-grid">{rules}</div></section>
<div style="margin:0 0 22px"><button class="btn primary" type="submit">Speichern</button></div></form>
<section class="card"><div class="card-head"><div><span class="eyebrow">Quellen</span><h2>Liefernde Agenten</h2></div></div>
<div class="table-wrap"><table><thead><tr><th>Gerät</th><th>Agent</th><th>Zuletzt</th><th>Ereignisse</th><th>Stand</th></tr></thead>
<tbody>{srows or '<tr><td colspan="5" class="muted">Noch kein Agent hat geliefert. Agent 1.1 oder neuer nötig; erste Lieferung etwa eine Minute nach dem Einschalten.</td></tr>'}</tbody></table></div></section>"""
    return page(ctx, "SIEM-Einstellungen", body, org=org, active="siem")


@router.post("/o/{org_id}/siem/settings")
async def settings_save(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    form = await request.form()
    old = siem.settings(org_id)
    if form.get("quick"):
        enabled, new = True, {k: old[k] for k in siem.DEFAULTS}
    else:
        def num(k, lo, hi):
            try:
                return max(lo, min(hi, int(str(form.get(k) or old[k]))))
            except ValueError:
                return old[k]
        enabled = bool(form.get("enabled"))
        new = {"retention_days": num("retention_days", 1, 365), "brute_count": num("brute_count", 3, 1000),
               "brute_minutes": num("brute_minutes", 1, 120), "syslog": bool(form.get("syslog")), "syslog_port": num("syslog_port", 1, 65535),
               "night_from": num("night_from", 0, 23), "night_to": num("night_to", 0, 23),
               "rules": {k: bool(form.get(f"rule_{k}")) for k in siem.DEFAULTS["rules"]}}
    with db.tx() as con:
        con.execute("UPDATE organizations SET siem_enabled = %s, siem_settings = %s WHERE id = %s", (enabled, json.dumps(new), org_id))
    changed = {k: new[k] for k in new if new[k] != old.get(k)}
    if enabled != old["enabled"]:
        changed["eingeschaltet"] = enabled
    audit.write("siem.settings", actor=ctx.user, org_id=org_id, ip=ctx.ip, details=changed)
    return redirect(f"/o/{org_id}/siem" if form.get("quick") else f"/o/{org_id}/siem/settings", msg="saved")
