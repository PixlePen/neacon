"""0.9.0: Leistungsdaten der Agenten (Graphen), überwachte Dienste und Schwellwerte (Trigger)."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

from ...templates import esc, icon
from .. import agents, audit, authz, db, metrics
from .common import Ctx, csrf_field, flash, fmt_ago, fmt_dt, page, page_head, redirect
from .health_views import settings_card
from .org_views import org_ctx

router = APIRouter()
METRIC_NAMES = {"cpu": "CPU-Auslastung", "mem": "Arbeitsspeicher", "disk": "Laufwerke", "service": "Dienste",
                "swap": "Auslagerung (Swap)", "load": "Systemlast je CPU-Kern"}


def _get_agent(org_id: int, agent_id: int) -> dict:
    a = agents.get_agent(org_id, agent_id)
    if not a:
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    return a


def _uptime(sec) -> str:
    try:
        sec = int(sec)
    except (TypeError, ValueError):
        return "–"
    d, rest = divmod(sec, 86400)
    h, rest = divmod(rest, 3600)
    return f"{d} T {h} h" if d else f"{h} h {rest // 60} min"


def _sev_pill(sev: str) -> str:
    return '<span class="pill offline">Kritisch</span>' if sev == "critical" else '<span class="pill warning">Warnung</span>'


def _pct(v) -> str:
    return "–" if v is None else f"{v:.0f} %"


# --------------------------------------------------------------------------- Agent-Detail: Leistung + Dienste

def performance_section(org_id: int, a: dict) -> str:
    lm = a.get("last_metrics") or {}
    vals = lm.get("values") or {}
    b = f"/o/{org_id}"
    probs = [p for p in metrics.active_problems(org_id) if p["agent_id"] == a["id"]]
    prob_html = "".join(
        f"<li>{_sev_pill(p['severity'])} <b>{esc(metrics.problem_label(p))}</b> · {esc(metrics.problem_summary(p))}"
        f" <span class='muted'>seit {fmt_ago(p['since'])}</span></li>" for p in probs)
    disks = sorted(k for k in vals if k.startswith("disk:"))
    tiles = [("CPU", _pct(vals.get("cpu"))), ("Arbeitsspeicher", _pct(vals.get("mem")))]
    if vals.get("swap") is not None:
        tiles.append(("Auslagerung", _pct(vals.get("swap"))))
    if vals.get("load1") is not None:
        tiles.append(("Last je Kern", f"{vals['load1']:.2f}".replace(".", ",")))
    tiles += [(f"Laufwerk {k[5:]}", _pct(vals.get(k))) for k in disks[:3]]
    tiles.append(("Laufzeit seit Start", _uptime(lm.get("uptime"))))
    tile_html = "".join(f'<div class="mtile"><span class="v">{esc(v)}</span><span class="l">{esc(k)}</span></div>' for k, v in tiles)
    ranges = "".join(f'<button type="button" class="chip{" active" if r == "24h" else ""}" data-range="{r}">{label}</button>'
                     for r, label in (("24h", "24 Stunden"), ("7d", "7 Tage"), ("30d", "30 Tage"), ("1y", "1 Jahr")))
    if not a.get("metrics_at"):
        body = ('<div class="empty"><div class="big">$ neacon metrics</div>Noch keine Messwerte. Agenten ab Version 0.9.0 senden '
                'jede Minute CPU, Arbeitsspeicher, Laufwerke und Netzwerk – bitte den Agenten aktualisieren.</div>')
    else:
        body = f"""<div class="mtiles">{tile_html}</div>
{f'<ul class="problem-list">{prob_html}</ul>' if prob_html else ''}
<div class="chips" style="margin:18px 0 6px" data-metric-ranges>{ranges}</div>
<div class="mcharts" data-metrics-url="{b}/agents/{a['id']}/metrics">
  <figure class="mchart"><figcaption>CPU und Arbeitsspeicher <span class="muted">in %</span></figcaption><div class="mlegend" data-legend="load"></div><svg data-chart="load" role="img" aria-label="CPU und Arbeitsspeicher in Prozent"></svg></figure>
  <figure class="mchart"><figcaption>Laufwerke <span class="muted">belegt in %</span></figcaption><div class="mlegend" data-legend="disk"></div><svg data-chart="disk" role="img" aria-label="Belegung der Laufwerke in Prozent"></svg></figure>
  <figure class="mchart"><figcaption>Netzwerk <span class="muted">pro Sekunde</span></figcaption><div class="mlegend" data-legend="net"></div><svg data-chart="net" role="img" aria-label="Netzwerkdurchsatz"></svg></figure>
</div>
<p class="muted mono" style="font-size:.75rem;margin-top:8px">Letzter Messwert {fmt_ago(a['metrics_at'])} · gestrichelt: Schwellwerte (gelb Warnung, rot kritisch)</p>"""
    return f"""<section class="card" style="margin-top:20px">
  <div class="card-head"><div><span class="eyebrow">Leistung</span><h2>Auslastung &amp; Verlauf</h2></div>
  <a class="btn sm ghost" href="{b}/triggers?agent={a['id']}">{icon('gauge')} Schwellwerte</a></div>
  {body}
</section>"""


def templates_card(ctx: Ctx, org_id: int, a: dict) -> str:
    from .. import device_templates as dt
    b = f"/o/{org_id}"
    items = dt.templates_for_agent(org_id, a)
    if not items:
        return (f'<section class="card"><div class="card-head"><div><span class="eyebrow">Gerätetyp</span><h2>Vorlagen</h2></div></div>'
                f'<p class="muted" style="font-size:.85rem">Noch keine Vorlagen. Unter <a href="{b}/templates">Vorlagen</a> Dienste und '
                f'Schwellwerte für Gerätetypen festlegen – z. B. „Windows-Server“.</p></section>')
    boxes = "".join(
        f'<label class="svc-opt"><input type="checkbox" name="template" value="{t["id"]}"{" checked" if t["linked"] else ""}'
        f'{" disabled" if t["auto"] else ""}><span>{esc(t["name"])}</span><span class="muted">'
        f'{"gilt automatisch (" + esc(a["platform"]) + ")" if t["auto"] else esc(t["description"])}</span></label>' for t in items)
    return f"""<section class="card"><div class="card-head"><div><span class="eyebrow">Gerätetyp</span><h2>Vorlagen</h2></div>
<a class="btn sm ghost" href="{b}/templates">Vorlagen verwalten →</a></div>
<form method="post" action="{b}/agents/{a['id']}/templates">{csrf_field(ctx)}<div class="svc-list">{boxes}</div>
<p style="margin-top:12px"><button class="btn primary sm" type="submit">{icon('check')} Zuweisung speichern</button></p></form></section>"""


def services_section(ctx: Ctx, org_id: int, a: dict) -> str:
    b = f"/o/{org_id}"
    watched = list(a.get("watched_services") or [])
    with db.tx() as con:
        tpl_services = {}
        for t in metrics.agent_templates(con, a):
            for s in t["services"] or []:
                tpl_services.setdefault(s, t["name"])
    states = (a.get("last_metrics") or {}).get("services") or {}
    avail = [s for s in ((a.get("inventory") or {}).get("services") or []) if isinstance(s, dict) and s.get("name")]
    known = {s["name"] for s in avail}

    def state(name):
        st = states.get(name)
        if st is None or st in ("unknown", "invalid"):
            return '<span class="pill unknown">unbekannt</span>'
        label = {"running": "läuft", "stopped": "gestoppt", "missing": "nicht vorhanden", "failed": "fehlgeschlagen",
                 "paused": "angehalten", "start_pending": "startet", "stop_pending": "stoppt",
                 "on_demand": "bei Bedarf, gerade nicht aktiv", "disabled": "deaktiviert"}.get(st, st)
        cls = "online" if st == "running" else "unknown" if st in metrics.IDLE_STATES else "offline"
        return f'<span class="pill {cls}">{esc(label)}</span>'

    display = {s["name"]: s.get("display", "") for s in avail}
    start = {s["name"]: s.get("start", "") for s in avail}
    start_label = {"auto": "", "manual": "bei Bedarf", "disabled": "deaktiviert"}

    def start_hint(name):
        lbl = start_label.get(start.get(name, ""), "")
        return f' <span class="tag" title="Starttyp: Dieser Dienst läuft planmäßig nicht dauernd – gestoppt wird nicht gemeldet.">{lbl}</span>' if lbl else ""
    rows = "".join(f"<tr><td>{state(n)}</td><td class='mono'>{esc(n)}{start_hint(n)}</td><td>{esc(display.get(n, ''))}</td><td class='muted'>Agent</td></tr>" for n in watched)
    rows += "".join(f"<tr><td>{state(n)}</td><td class='mono'>{esc(n)}{start_hint(n)}</td><td>{esc(display.get(n, ''))}</td><td class='muted'>Vorlage {esc(tn)}</td></tr>"
                    for n, tn in tpl_services.items() if n not in watched)
    boxes = "".join(
        f'<label class="svc-opt" data-text="{esc((s["name"] + " " + s.get("display", "")).lower())}"><input type="checkbox" name="svc" value="{esc(s["name"])}"'
        f'{" checked" if s["name"] in watched else ""}><span class="mono">{esc(s["name"])}{start_hint(s["name"])}</span><span class="muted">{esc(s.get("display", ""))}</span></label>'
        for s in sorted(avail, key=lambda s: (s["name"] not in watched, s.get("display", s["name"]).lower())))
    extra = "\n".join(n for n in watched if n not in known)
    picker = (f"""<input type="search" class="svc-filter" placeholder="Dienste filtern, z. B. spooler, ssh, docker …" data-svc-filter>
<div class="svc-list">{boxes}</div>""" if avail else
              '<p class="muted" style="font-size:.85rem">Die Liste der Dienste dieses Geräts kommt mit dem nächsten Inventar (Agent ab 0.9.0). Namen können auch direkt eingetragen werden.</p>')
    return f"""<section class="card">
  <div class="card-head"><div><span class="eyebrow">Dienste</span><h2>Überwachte Dienste</h2></div></div>
  <p class="muted" style="font-size:.85rem">Läuft ein ausgewählter Dienst nicht, meldet Neacon das nach der unter <a href="{b}/triggers">Schwellwerte</a> eingestellten Dauer (Standard: 2 Minuten). Dienste mit Start „Manuell/Bei Bedarf“ oder „Deaktiviert“ lösen im gestoppten Zustand keine Meldung aus, und in den ersten 5 Minuten nach dem Hochfahren wird nichts gemeldet.</p>
  <div class="table-wrap" style="margin-top:10px"><table><thead><tr><th>Zustand</th><th>Dienst</th><th>Anzeigename</th><th>Quelle</th></tr></thead>
  <tbody>{rows or "<tr><td colspan=4><div class='empty'>Noch keine Dienste ausgewählt.</div></td></tr>"}</tbody></table></div>
  <details class="svc-edit" style="margin-top:14px"><summary>{icon('edit')} Auswahl ändern</summary>
  <form method="post" action="{b}/agents/{a['id']}/services">{csrf_field(ctx)}
    {picker}
    <label class="field" style="margin-top:12px">Weitere Dienste (ein Name pro Zeile)<textarea name="extra" rows="2" class="mono" placeholder="{'Spooler' if a['platform'] == 'windows' else 'ssh'}">{esc(extra)}</textarea>
    <span class="hint">Windows: Dienstname (nicht Anzeigename), z. B. <code>Spooler</code>. Linux: systemd-Unit, z. B. <code>ssh</code> oder <code>docker</code>.</span></label>
    <p style="margin-top:12px"><button class="btn primary sm" type="submit">{icon('check')} Speichern</button></p>
  </form></details>
</section>"""


@router.get("/o/{org_id}/agents/{agent_id}/metrics")
async def agent_metrics(org_id: int, agent_id: int, request: Request, range: str = "24h"):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    a = _get_agent(org_id, agent_id)
    data = metrics.series(agent_id, range)
    with db.tx() as con:
        trig = metrics.org_triggers(con, org_id, agent_id)
    th = {}
    for key, metric in (("cpu", "cpu"), ("mem", "mem")):
        t = metrics.resolve(trig, agent_id, metric, key)
        if t and t["enabled"]:
            th[key] = {"warn": t["warn_threshold"], "crit": t["crit_threshold"]}
    t = metrics.resolve(trig, agent_id, "disk", "disk:*")
    if t and t["enabled"]:
        th["disk"] = {"warn": t["warn_threshold"], "crit": t["crit_threshold"]}
    data["thresholds"] = th
    data["agent"] = a["name"]
    return JSONResponse(data, headers={"Cache-Control": "no-store"})


@router.post("/o/{org_id}/agents/{agent_id}/services")
async def agent_services(org_id: int, agent_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    a = _get_agent(org_id, agent_id)
    form = await request.form()
    names = [str(v) for v in form.getlist("svc")] + str(form.get("extra", "")).replace(",", "\n").splitlines()
    try:
        clean = metrics.set_watched_services(org_id, agent_id, names)
    except metrics.MetricsError as exc:
        return redirect(f"/o/{org_id}/agents/{agent_id}", err=str(exc))
    audit.write("agent.services", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="agent", object_id=agent_id,
                details={"dienste": clean, "vorher": list(a.get("watched_services") or [])})
    return redirect(f"/o/{org_id}/agents/{agent_id}", msg="services_saved")


# --------------------------------------------------------------------------- Schwellwerte

def _thr(t: dict) -> tuple[str, str]:
    if t["metric"] == "service":
        return ("ja" if t["warn_threshold"] is not None else "–", "ja" if t["crit_threshold"] is not None else "–")
    unit = "" if t["metric"] == "load" else " %"
    f = lambda v: "–" if v is None else f"ab {v:g}{unit}".replace(".", ",")  # noqa: E731
    return f(t["warn_threshold"]), f(t["crit_threshold"])


def _selector_label(t: dict) -> str:
    if t["metric"] in ("cpu", "mem", "swap", "load"):
        return "–"
    if t["selector"] == "*":
        return "alle Laufwerke" if t["metric"] == "disk" else "alle überwachten Dienste"
    return f"<code>{esc(t['selector'])}</code>"


def _trigger_fields(t: dict | None, agent_opts: str, fixed: bool) -> str:
    def v(k: str) -> str:
        return "" if t is None or t.get(k) is None else f"{t[k]:g}".replace(".", ",")

    dur = "" if t is None else f"{t['duration_seconds'] / 60:g}".replace(".", ",")
    if fixed:
        head = f"""<p class="muted" style="font-size:.85rem;margin:0 0 10px">{esc(METRIC_NAMES[t['metric']])} · {_selector_label(t)} ·
{esc(t['agent_name'] or '–') if t.get('agent_id') else ('Vorlage ' + esc(t['template_name'] or '')) if t.get('template_id') else 'alle Agenten'}</p><input type="hidden" name="metric" value="{esc(t['metric'])}">
<input type="hidden" name="selector" value="{esc(t['selector'])}">"""
    else:
        head = f"""<div class="form-grid">
<label class="field">Was<select name="metric" data-trigger-metric>
  <option value="disk">Laufwerk belegt</option><option value="cpu">CPU-Auslastung</option><option value="mem">Arbeitsspeicher</option>
  <option value="swap">Auslagerung (Swap) belegt</option><option value="load">Systemlast je CPU-Kern (Linux)</option>
  <option value="service">Dienst läuft nicht</option></select></label>
<label class="field">Gilt für<select name="scope">{agent_opts}</select></label>
<label class="field full" data-only="disk service">Auswahl<input name="selector" maxlength="120" placeholder="leer = alle (z. B. C: oder /var bzw. Spooler)">
<span class="hint">Leer lassen für alle Laufwerke bzw. alle überwachten Dienste. Ein genauer Eintrag ersetzt für dieses Laufwerk/diesen Dienst den allgemeinen Schwellwert.</span></label>
</div>"""
    is_service = t is not None and t["metric"] == "service"
    unit = "je Kern" if t is not None and t["metric"] == "load" else "%" if t is not None else "% bzw. je Kern"
    pct = "" if is_service else f"""<label class="field" data-only="cpu mem disk swap load">Warnung ab ({unit})<input name="warn" inputmode="decimal" value="{v('warn_threshold')}" placeholder="z. B. 85 (Last: 1,5)"></label>
<label class="field" data-only="cpu mem disk swap load">Kritisch ab ({unit})<input name="crit" inputmode="decimal" value="{v('crit_threshold')}" placeholder="z. B. 95 (Last: 3)"></label>"""
    sev = "" if (t is not None and not is_service) else f"""<label class="field" data-only="service">Meldung als<select name="severity">
<option value="critical"{' selected' if t is None or t['crit_threshold'] is not None else ''}>Kritisch</option>
<option value="warning"{' selected' if t is not None and t['warn_threshold'] is not None else ''}>Warnung</option></select></label>"""
    return f"""{head}<div class="form-grid">{pct}{sev}
<label class="field">Dauer (Minuten)<input name="duration" inputmode="decimal" value="{dur or '5'}" required>
<span class="hint">So lange muss der Zustand ununterbrochen bestehen.</span></label></div>
<div class="check-row"><label><input type="checkbox" name="enabled" value="1"{'' if t is not None and not t['enabled'] else ' checked'}> Aktiv
<span class="muted">(deaktiviert = für diesen Bereich keine Meldung, auch nicht vom allgemeinen Schwellwert)</span></label></div>"""


@router.get("/o/{org_id}/triggers", response_class=HTMLResponse)
async def triggers_page(org_id: int, request: Request, agent: int | None = None, template: int | None = None):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    b = f"/o/{org_id}"
    alist = agents.list_agents(org_id)
    from .. import device_templates as dt
    tlist = dt.list_templates(org_id)
    agent_opts = ('<option value="">Alle Agenten (Organisation)</option>'
                  + ('<optgroup label="Vorlage">' + "".join(
                      f'<option value="t:{x["id"]}"{" selected" if x["id"] == template else ""}>{esc(x["name"])}</option>' for x in tlist)
                     + "</optgroup>" if tlist else "")
                  + '<optgroup label="Einzelner Agent">' + "".join(
                      f'<option value="{g["id"]}"{" selected" if g["id"] == agent else ""}>{esc(g["name"])}</option>' for g in alist)
                  + "</optgroup>")
    probs = metrics.active_problems(org_id)
    prow = "".join(
        f"<tr class='clickable' data-href='{b}/agents/{p['agent_id']}'><td>{_sev_pill(p['severity'])}</td>"
        f"<td><span class='host-name'>{esc(p['agent_name'])}</span><span class='sub'>{esc(p['hostname'])}</span></td>"
        f"<td>{esc(metrics.problem_label(p))}</td><td>{esc(metrics.problem_summary(p))}</td><td>{fmt_ago(p['since'])}</td></tr>"
        for p in probs)
    rows, dialogs = "", ""
    for t in metrics.list_triggers(org_id):
        if agent and t["agent_id"] not in (None, agent):
            continue
        if template and t["template_id"] != template:
            continue
        warn, crit = _thr(t)
        scope = (f"<a href='{b}/agents/{t['agent_id']}'>{esc(t['agent_name'])}</a>" if t["agent_id"] else
                 f"Vorlage <a href='{b}/templates/{t['template_id']}'>{esc(t['template_name'])}</a>" if t["template_id"] else "Alle Agenten")
        state = ('<span class="pill online">aktiv</span>' if t["enabled"] else '<span class="pill paused">aus</span>')
        if t["active"]:
            state += f' <span class="tag"><b>{t["active"]}</b> offen</span>'
        rows += (f"<tr><td>{state}</td><td>{esc(METRIC_NAMES[t['metric']])}</td><td>{_selector_label(t)}</td><td>{scope}</td>"
                 f"<td>{warn}</td><td>{crit}</td><td>{metrics.fmt_duration(int(t['duration_seconds']))}</td>"
                 f"<td class='num' style='white-space:nowrap'><button class='btn sm' type='button' data-open-dialog='trg-{t['id']}'>{icon('edit')}</button>"
                 f"<form class='inline-form' method='post' action='{b}/triggers/{t['id']}/delete' data-confirm='Schwellwert löschen? "
                 f"{'Für diesen Bereich gibt es danach keine Meldungen mehr.' if not t['agent_id'] else 'Danach gilt wieder der allgemeine Schwellwert.'}' "
                 f"data-confirm-ok='Löschen'>{csrf_field(ctx)}<button class='btn sm danger' type='submit'>{icon('trash')}</button></form></td></tr>")
        dialogs += f"""<dialog id="trg-{t['id']}"><form method="post" action="{b}/triggers/{t['id']}">{csrf_field(ctx)}
  <div class="dlg-head"><div><span class="eyebrow">Schwellwert bearbeiten</span><h2>{esc(METRIC_NAMES[t['metric']])}</h2></div><button class="btn ghost sm" type="button" data-close>✕</button></div>
  <div class="dlg-body">{_trigger_fields(t, agent_opts, True)}</div>
  <div class="dlg-foot"><button class="btn ghost" type="button" data-close>Abbrechen</button><button class="btn primary" type="submit">{icon('check')} Speichern</button></div>
</form></dialog>"""
    filt = ""
    if agent:
        g = next((x for x in alist if x["id"] == agent), None)
        filt = (f'<div class="notice">{icon("agents")}<div>Gefiltert auf <b>{esc(g["name"]) if g else "–"}</b>: allgemeine und agentenspezifische Schwellwerte. '
                f'<a href="{b}/triggers">Alle anzeigen</a></div></div>')
    body = f"""{page_head(f"{esc(org.org_name)} · Monitoring", "Schwellwerte",
                          "Wann Neacon bei Auslastung, vollen Laufwerken oder gestoppten Diensten meldet. Ein Zustand zählt erst, wenn er die ganze Dauer anhält.")}
{flash(request)}
<section class="card"><div class="card-head"><div><span class="eyebrow">Jetzt</span><h2>Offene Meldungen</h2></div></div>
<div class="table-wrap"><table><thead><tr><th>Stufe</th><th>Agent</th><th>Betrifft</th><th>Wert</th><th>Seit</th></tr></thead>
<tbody>{prow or "<tr><td colspan=5><div class='empty'>Alle Werte im grünen Bereich.</div></td></tr>"}</tbody></table></div></section>
<section class="card"><div class="card-head"><div><span class="eyebrow">Regeln</span><h2>Schwellwerte</h2></div></div>
{filt}
<div class="table-wrap"><table><thead><tr><th>Status</th><th>Metrik</th><th>Auswahl</th><th>Gilt für</th><th>Warnung</th><th>Kritisch</th><th>Dauer</th><th></th></tr></thead>
<tbody>{rows or "<tr><td colspan=8><div class='empty'>Keine Schwellwerte – es wird nichts gemeldet.</div></td></tr>"}</tbody></table></div>
<p class="muted" style="font-size:.82rem;margin-top:10px">Es gilt immer der genaueste Schwellwert: Agent + bestimmtes Laufwerk/Dienst vor Agent allgemein vor
Organisation + bestimmtes Laufwerk/Dienst vor Organisation allgemein. Zurück auf „normal“ geht es erst 3 Prozentpunkte unter der Schwelle.</p></section>
<section class="card" id="neu"><div class="card-head"><div><span class="eyebrow">Neu</span><h2>Schwellwert anlegen</h2></div></div>
<form method="post" action="{b}/triggers" data-trigger-form>{csrf_field(ctx)}
{_trigger_fields(None, agent_opts, False)}
<p style="margin-top:14px"><button class="btn primary" type="submit">{icon('plus')} Schwellwert speichern</button></p>
</form></section>
{settings_card(ctx, org_id)}
{dialogs}"""
    return page(ctx, "Schwellwerte", body, org=org, active="triggers")


def _back(org_id: int, agent_id, template_id=None) -> str:
    if template_id:
        return f"/o/{org_id}/templates/{template_id}"
    return f"/o/{org_id}/triggers" + (f"?agent={agent_id}" if agent_id else "")


@router.post("/o/{org_id}/triggers")
async def trigger_create(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    form = await request.form()
    scope = str(form.get("scope", ""))
    agent_id = int(scope) if scope.isdigit() else None
    template_id = int(scope[2:]) if scope.startswith("t:") and scope[2:].isdigit() else None
    try:
        v = metrics.validate_trigger(str(form.get("metric", "")), str(form.get("selector", "")), str(form.get("warn", "")),
                                     str(form.get("crit", "")), str(form.get("duration", "")), str(form.get("severity", "critical")))
        tid = metrics.save_trigger(org_id, v, agent_id=agent_id, enabled=form.get("enabled") == "1", actor=ctx.user["email"],
                                   template_id=template_id)
    except metrics.MetricsError as exc:
        return redirect(_back(org_id, agent_id, template_id), err=str(exc))
    audit.write("trigger.created", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="trigger", object_id=tid,
                details={**v, "agent_id": agent_id, "vorlage_id": template_id})
    return redirect(_back(org_id, agent_id, template_id), msg="trigger_saved")


@router.post("/o/{org_id}/triggers/{trigger_id}")
async def trigger_update(org_id: int, trigger_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    t = metrics.get_trigger(org_id, trigger_id)
    if not t:
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    form = await request.form()
    try:
        v = metrics.validate_trigger(t["metric"], t["selector"], str(form.get("warn", "")), str(form.get("crit", "")),
                                     str(form.get("duration", "")), str(form.get("severity", "critical")))
        metrics.save_trigger(org_id, v, agent_id=t["agent_id"], enabled=form.get("enabled") == "1", actor=ctx.user["email"],
                             trigger_id=trigger_id)
    except metrics.MetricsError as exc:
        return redirect(_back(org_id, t["agent_id"], t["template_id"]), err=str(exc))
    audit.write("trigger.updated", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="trigger", object_id=trigger_id,
                details={**v, "aktiv": form.get("enabled") == "1",
                         "vorher": {"warn": t["warn_threshold"], "crit": t["crit_threshold"], "dauer": t["duration_seconds"], "aktiv": t["enabled"]}})
    return redirect(_back(org_id, t["agent_id"], t["template_id"]), msg="trigger_saved")


@router.post("/o/{org_id}/triggers/{trigger_id}/delete")
async def trigger_delete(org_id: int, trigger_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    t = metrics.delete_trigger(org_id, trigger_id)
    if t:
        audit.write("trigger.deleted", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="trigger", object_id=trigger_id,
                    details={"metrik": t["metric"], "auswahl": t["selector"], "agent_id": t["agent_id"]})
    return redirect(_back(org_id, t["agent_id"] if t else None, t["template_id"] if t else None), msg="trigger_deleted")
