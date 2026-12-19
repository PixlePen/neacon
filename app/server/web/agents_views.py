"""Verwaltung der Neacon Agents pro Organisation (Techniker und Org-Admins)."""
from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse

from ...templates import esc, icon
from .. import agent_updates, agents, audit, authz, db
from ..config import get_settings
from .common import Ctx, csrf_field, flash, fmt_ago, fmt_dt, page, page_head, redirect
from .health_views import agent_problems_card
from .metrics_views import performance_section, services_section, templates_card
from .remote_views import agent_remote_card
from .scripts_views import agent_scripts_card
from .inventory_views import agent_software_card, agent_update_notice, agents_header_actions, updates_pill, version_cell
from .scan_views import scan_card
from .ops_views import quick_maintenance_button
from .org_views import org_ctx

router = APIRouter()
WINDOWS_SETUP_URL = "https://www.nolden.tech/neacon/Neacon-Agent-Setup-{version}.exe"


def _size(n) -> str:
    try:
        n = float(n)
    except (TypeError, ValueError):
        return "–"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit in ("B", "KB") else f"{n:.1f} {unit}".replace(".", ",")
        n /= 1024
    return "–"


def _iso_local(value) -> str:
    try:
        return datetime.fromisoformat(str(value)).astimezone().strftime("%d.%m.%Y %H:%M")
    except (TypeError, ValueError):
        return "–"


def _state(a: dict) -> str:
    if a["status"] != "active":
        return '<span class="pill paused">Deaktiviert</span>'
    if a["online"]:
        return '<span class="pill online">Online</span>'
    if a.get("shutdown_at"):
        return (f'<span class="pill paused" title="seit {fmt_dt(a["shutdown_at"])} – keine Meldungen">'
                f'{esc(agents.SHUTDOWN_LABELS.get(a["shutdown_reason"], "Heruntergefahren"))}</span>')
    return '<span class="pill offline">Offline</span>'


def _platform(a: dict) -> str:
    return {"windows": "Windows", "linux": "Linux"}.get(a["platform"], a["platform"] or "–")


def install_box(code: str, expires: datetime) -> str:
    url = get_settings().public_url
    version = agent_updates.setup_version()
    win_silent = f'Neacon-Agent-Setup-{version}.exe /S /SERVER={url} /CODE={code}'
    linux = (f"curl -fsSL {url}/agent/download/neacon-agent-linux.tar.gz | tar xz\n"
             f"sudo ./neacon-agent/install.sh --server {url} --code {code}")
    return f"""<section class="card">
  <div class="notice ok">{icon('key')}<div><b>Registrierungscode erstellt.</b> Gültig bis {fmt_dt(expires)} und nur einmal verwendbar.
  Der Code bindet den Agenten an diese Organisation – gib ihn nur an Personen, die das Gerät einrichten dürfen.</div></div>
  <div class="toolbar" style="margin-top:14px"><input id="agent-code" class="mono token-once" readonly value="{esc(code)}">
  <button class="btn sm" type="button" data-copy="agent-code">Kopieren</button></div>
  <div class="grid grid-2" style="margin-top:18px">
    <div><h3 style="margin:0 0 6px;font-size:.95rem">{icon('monitor')} Windows</h3>
      <p class="muted" style="font-size:.85rem"><a href="{esc(WINDOWS_SETUP_URL.format(version=version))}" target="_blank" rel="noopener">Neacon-Agent-Setup-{esc(version)}.exe</a> als Administrator ausführen,
      Server-Adresse <code>{esc(url)}</code> und den Code eingeben. Für die Verteilung (GPO, RMM) unbeaufsichtigt:</p>
      <div class="toolbar" style="margin-top:8px"><input id="agent-win" class="mono" readonly value="{esc(win_silent)}"><button class="btn sm" type="button" data-copy="agent-win">Kopieren</button></div></div>
    <div><h3 style="margin:0 0 6px;font-size:.95rem">{icon('server')} Linux (Debian/Ubuntu, systemd)</h3>
      <p class="muted" style="font-size:.85rem">Als Benutzer mit sudo-Rechten:</p>
      <textarea id="agent-linux" class="mono" rows="3" readonly style="width:100%;margin-top:8px">{esc(linux)}</textarea>
      <p style="margin-top:6px"><button class="btn sm" type="button" data-copy="agent-linux">Kopieren</button></p></div>
  </div>
</section>"""


async def _agents_page(ctx: Ctx, org: authz.OrgAccess, request: Request, extra: str = "") -> HTMLResponse:
    org_id = org.org_id
    b = f"/o/{org_id}"
    rows = ""
    for a in agents.list_agents(org_id):
        inv = a["inventory"] or {}
        rows += f"""<tr class="clickable" data-href="{b}/agents/{a['id']}">
<td>{_state(a)}</td><td><span class="host-name">{esc(a['name'])}</span><span class="sub">{esc(a['hostname'])}</span></td>
<td>{esc(_platform(a))}<span class="sub">{esc(a['os_name'] or (inv.get('os') or {}).get('name', ''))}</span></td>
<td>{'<span class="tag"><b>Probe</b></span> ' + str(a['asset_count'] + a['monitor_count']) + ' Ziele' if a['probe_enabled'] else '<span class="muted">nur Inventar</span>'}</td>
<td><span class="muted">{fmt_ago(a['last_seen_at']) if a['last_seen_at'] else 'noch nie'}</span><span class="sub mono">{esc(a['last_ip'])}</span></td>
<td>{updates_pill(a)}</td><td class="mono">{version_cell(a)}</td></tr>"""
    codes = "".join(
        f"""<tr><td>{esc(c['note'] or '–')}</td><td>{fmt_dt(c['created_at'])} · {esc(c['created_by'])}</td><td>{fmt_dt(c['expires_at'])}</td>
<td class="num"><form class="inline-form" method="post" action="{b}/agents/codes/{c['id']}/revoke">{csrf_field(ctx)}<button class="btn sm danger" type="submit">Zurückziehen</button></form></td></tr>"""
        for c in agents.open_enrollments(org_id))
    body = f"""{page_head(f"{esc(org.org_name)} · Geräte", "Agenten",
                          "Neacon Agents melden Inventar, Software und Updates und prüfen als Standort-Probe Hosts und Dienste direkt im Netz vor Ort – nur ausgehend per HTTPS. Skripte nur signiert und nur, wenn eingeschaltet.",
                          agents_header_actions(ctx, org))}
{flash(request)}{agent_update_notice(ctx, org)}
{extra}
<section class="card">
  <div class="card-head"><div><span class="eyebrow">Verbunden</span><h2>Agenten</h2></div></div>
  <div class="table-wrap"><table><thead><tr><th>Status</th><th>Agent</th><th>System</th><th>Rolle</th><th>Zuletzt gemeldet</th><th>Updates</th><th>Version</th></tr></thead>
  <tbody>{rows or "<tr><td colspan=7><div class='empty'><div class='big'>$ neacon agents</div>Noch keine Agenten – unten einen Registrierungscode erstellen.</div></td></tr>"}</tbody></table></div>
</section>
<div class="grid grid-2">
<section class="card" style="margin:0">
  <div class="card-head"><div><span class="eyebrow">Neu</span><h2>Agent hinzufügen</h2></div></div>
  <form method="post" action="{b}/agents/codes">{csrf_field(ctx)}
    <label class="field">Name (optional)<input name="note" maxlength="80" placeholder="z. B. Server Büro Köln – sonst Rechnername"></label>
    <div class="check-row"><label><input type="checkbox" name="probe" value="1" checked><span>Als <b>Standort-Probe</b> nutzen (Hosts und Dienste im Netz vor Ort prüfen)</span></label></div>
    <p style="margin-top:14px"><button class="btn primary" type="submit">{icon('key')} Registrierungscode erstellen</button></p>
  </form>
  <p class="muted" style="font-size:.82rem;margin-top:10px">Der Code ist 24 Stunden gültig und nur einmal verwendbar. Danach hat der Agent eine eigene, jederzeit widerrufbare Identität.</p>
</section>
<section class="card" style="margin:0">
  <div class="card-head"><div><span class="eyebrow">Offen</span><h2>Unbenutzte Codes</h2></div></div>
  <div class="table-wrap"><table><thead><tr><th>Name</th><th>Erstellt</th><th>Gültig bis</th><th></th></tr></thead>
  <tbody>{codes or "<tr><td colspan=4><div class='empty'>Keine offenen Codes.</div></td></tr>"}</tbody></table></div>
</section>
</div>"""
    resp = page(ctx, "Agenten", body, org=org, active="agents")
    resp.headers["Cache-Control"] = "no-store"
    return resp


@router.get("/o/{org_id}/agents", response_class=HTMLResponse)
async def agents_page(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    return await _agents_page(ctx, org, request)


@router.post("/o/{org_id}/agents/codes", response_class=HTMLResponse)
async def create_code(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    form = await request.form()
    eid, code, expires = agents.create_enrollment(org_id, ctx.user["email"], str(form.get("note", "")), form.get("probe") == "1")
    audit.write("agent.code_created", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="enrollment", object_id=eid,
                details={"name": str(form.get("note", ""))[:80], "probe": form.get("probe") == "1"})
    return await _agents_page(ctx, org, request, install_box(code, expires))


@router.post("/o/{org_id}/agents/codes/{eid}/revoke")
async def revoke_code(org_id: int, eid: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    if agents.revoke_enrollment(org_id, eid):
        audit.write("agent.code_revoked", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="enrollment", object_id=eid)
    return redirect(f"/o/{org_id}/agents", msg="code_revoked")


def _get(org_id: int, agent_id: int) -> dict:
    a = agents.get_agent(org_id, agent_id)
    if not a:
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    return a


def _inventory_html(inv: dict, a: dict) -> str:
    if not inv:
        return '<div class="empty">Noch kein Inventar gemeldet – kommt mit dem ersten vollständigen Heartbeat.</div>'
    os_ = inv.get("os") or {}
    cpu = inv.get("cpu") or {}
    mem = inv.get("memory") or {}
    facts = [("Rechnername", inv.get("hostname")), ("Domäne/FQDN", inv.get("fqdn")),
             ("Betriebssystem", " ".join(str(x) for x in (os_.get("name"), os_.get("version")) if x)),
             ("Build / Kernel", os_.get("build") or os_.get("kernel")), ("Architektur", os_.get("arch")),
             ("Prozessor", cpu.get("model")), ("Kerne / Threads", f"{cpu.get('cores', '–')} / {cpu.get('threads', '–')}"),
             ("Arbeitsspeicher", _size(mem.get("total"))), ("Gestartet", _iso_local(inv.get("boot_time"))),
             ("Agent", f"{inv.get('agent_version', a['agent_version'])} · Python {inv.get('python', '–')}")]
    meta = "".join(f"<div><dt>{k}</dt><dd>{esc(v) if v else '–'}</dd></div>" for k, v in facts)
    disks = "".join(
        f"<tr><td class='mono'>{esc(d.get('mount'))}</td><td>{esc(d.get('fs', ''))}</td><td class='num'>{_size(d.get('total'))}</td>"
        f"<td class='num'>{_size((d.get('total') or 0) - (d.get('used') or 0))} frei</td>"
        f"<td style='min-width:140px'><div class='progress' style='height:8px'><span style='width:{min(100, round(100 * (d.get('used') or 0) / (d.get('total') or 1)))}%'></span></div></td></tr>"
        for d in (inv.get("disks") or [])[:20])
    nets = "".join(
        f"<tr><td>{esc(n.get('name'))}</td><td class='mono'>{esc(n.get('mac') or '–')}</td>"
        f"<td class='mono'>{esc(', '.join(n.get('ipv4') or []) or '–')}</td><td class='mono' style='font-size:.78rem'>{esc(', '.join((n.get('ipv6') or [])[:2]) or '–')}</td></tr>"
        for n in (inv.get("network") or [])[:20])
    return f"""<dl class="meta">{meta}</dl>
<h3 style="margin:22px 0 8px;font-size:.95rem">Laufwerke</h3>
<div class="table-wrap"><table><thead><tr><th>Laufwerk</th><th>Dateisystem</th><th class="num">Größe</th><th class="num">Frei</th><th>Belegt</th></tr></thead><tbody>{disks or "<tr><td colspan=5>–</td></tr>"}</tbody></table></div>
<h3 style="margin:22px 0 8px;font-size:.95rem">Netzwerk</h3>
<div class="table-wrap"><table><thead><tr><th>Adapter</th><th>MAC</th><th>IPv4</th><th>IPv6</th></tr></thead><tbody>{nets or "<tr><td colspan=4>–</td></tr>"}</tbody></table></div>
<p class="muted mono" style="font-size:.75rem;margin-top:10px">Inventar vom {fmt_dt(a['inventory_at'])}</p>"""


@router.get("/o/{org_id}/agents/{agent_id}", response_class=HTMLResponse)
async def agent_detail(org_id: int, agent_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    a = _get(org_id, agent_id)
    b = f"/o/{org_id}"
    targets = db.all_("""SELECT 'asset' AS t, id, COALESCE(NULLIF(label, ''), ip) AS name, ip AS detail, status FROM assets WHERE probe_agent_id = %s
                         UNION ALL SELECT 'monitor', id, name, kind, status FROM monitors WHERE probe_agent_id = %s ORDER BY 3""",
                      (agent_id, agent_id))
    trows = "".join(
        f"<tr class='clickable' data-href='{b}/{'hosts' if t['t'] == 'asset' else 'services'}/{t['id']}'><td><span class='pill {esc(t['status'])}'>{esc(t['status'])}</span></td>"
        f"<td>{esc(t['name'])}</td><td class='mono'>{esc(t['detail'])}</td><td>{'Host' if t['t'] == 'asset' else 'Dienst'}</td></tr>" for t in targets)
    dev = db.all_("SELECT id, ip, label FROM assets WHERE device_agent_id = %s AND organization_id = %s ORDER BY ip", (agent_id, org_id))
    dev_hosts = ", ".join(f"<a href='{b}/hosts/{h['id']}'>{esc(h['label'] or h['ip'])}</a>" for h in dev) or \
        "<span class='muted'>– (wird automatisch über die IP verknüpft)</span>"
    toggle = (f'<form class="inline-form" method="post" action="{b}/agents/{agent_id}/status">{csrf_field(ctx)}<input type="hidden" name="active" value="{"0" if a["status"] == "active" else "1"}">'
              f'<button class="btn" type="submit">{icon("pause" if a["status"] == "active" else "play")} {"Deaktivieren" if a["status"] == "active" else "Aktivieren"}</button></form>')
    delete = (f'<form class="inline-form" method="post" action="{b}/agents/{agent_id}/delete" data-confirm="Agent „{esc(a["name"])}“ entfernen? Er wird sofort abgewiesen; seine {len(targets)} Prüfziele prüft danach wieder der Server. Den Dienst auf dem Gerät bitte zusätzlich deinstallieren." data-confirm-ok="Entfernen">'
              f'{csrf_field(ctx)}<button class="btn danger" type="submit">{icon("trash")} Entfernen</button></form>')
    body = f"""{page_head(f"Agent · {esc(_platform(a))}", f"{esc(a['name'])} {_state(a)}", esc(a['hostname']),
                          f'<a class="btn ghost" href="{b}/agents">{icon("back")} Zurück</a>'
                          f'{quick_maintenance_button(ctx, org, f"g:{agent_id}", f"{b}/agents/{agent_id}")}{toggle}{delete}')}
{flash(request)}
<div class="grid grid-2">
<section class="card" style="margin:0">
  <div class="card-head"><div><span class="eyebrow">Verbindung</span><h2>Status</h2></div></div>
  <dl class="meta">
    <div><dt>Zuletzt gemeldet</dt><dd>{fmt_ago(a['last_seen_at']) if a['last_seen_at'] else 'noch nie'} ({fmt_dt(a['last_seen_at'])})</dd></div>
    <div><dt>Von IP</dt><dd class="mono">{esc(a['last_ip'] or '–')}</dd></div>
    <div><dt>Registriert</dt><dd>{fmt_dt(a['enrolled_at'])} · Code von {esc(a['enrolled_by'] or '–')}</dd></div>
    <div><dt>Agent-Version</dt><dd class="mono">{esc(a['agent_version'] or '–')}</dd></div>
    <div><dt>Als Host erfasst</dt><dd>{dev_hosts}</dd></div>
  </dl>
</section>
<section class="card" style="margin:0">
  <div class="card-head"><div><span class="eyebrow">Einstellungen</span><h2>Agent &amp; Standort-Probe</h2></div></div>
  <form method="post" action="{b}/agents/{agent_id}">{csrf_field(ctx)}
    <label class="field">Name<input name="name" maxlength="80" value="{esc(a['name'])}" required></label>
    <div class="check-row"><label><input type="checkbox" name="probe" value="1"{' checked' if a['probe_enabled'] else ''}> Als Standort-Probe nutzen</label></div>
    <label class="field" style="margin-top:10px">Freigegebene Netze für Host-Prüfungen<input name="networks" class="mono" value="{esc(a['allowed_networks'])}">
    <span class="hint">Kommagetrennt (CIDR). Hosts außerhalb dieser Netze prüft der Agent nicht – Schutz vor Missbrauch als Scanner.</span></label>
    <p style="margin-top:12px"><button class="btn primary sm" type="submit">{icon('check')} Speichern</button></p>
  </form>
</section>
</div>
{agent_problems_card(ctx, org, a)}
{performance_section(org_id, a)}
{services_section(ctx, org_id, a)}
{agent_remote_card(ctx, org, a)}
{agent_scripts_card(ctx, org, a)}
{agent_software_card(ctx, org, a)}
{templates_card(ctx, org_id, a)}
{scan_card(ctx, org_id, a)}
<section class="card">
  <div class="card-head"><div><span class="eyebrow">Gerät</span><h2>Inventar</h2></div></div>
  {_inventory_html(a['inventory'] or {}, a)}
</section>
<section class="card">
  <div class="card-head"><div><span class="eyebrow">Standort-Probe</span><h2>Prüfziele dieses Agenten</h2></div></div>
  <p class="muted" style="font-size:.85rem">Zuweisen beim Host bzw. Dienst unter „Bearbeiten → Geprüft von“.</p>
  <div class="table-wrap" style="margin-top:10px"><table><thead><tr><th>Status</th><th>Ziel</th><th>Adresse/Art</th><th>Typ</th></tr></thead>
  <tbody>{trows or "<tr><td colspan=4><div class='empty'>Noch keine Prüfziele zugewiesen.</div></td></tr>"}</tbody></table></div>
</section>"""
    return page(ctx, a["name"], body, org=org, active="agents")


@router.post("/o/{org_id}/agents/{agent_id}")
async def agent_update(org_id: int, agent_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    a = _get(org_id, agent_id)
    form = await request.form()
    try:
        agents.update_agent(org_id, agent_id, name=str(form.get("name", "")), probe_enabled=form.get("probe") == "1",
                            networks=str(form.get("networks", "")))
    except agents.AgentError as exc:
        return redirect(f"/o/{org_id}/agents/{agent_id}", err=str(exc))
    audit.write("agent.updated", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="agent", object_id=agent_id,
                details={"name": str(form.get("name", ""))[:80], "probe": form.get("probe") == "1",
                         "netze": str(form.get("networks", ""))[:200], "vorher_probe": a["probe_enabled"]})
    return redirect(f"/o/{org_id}/agents/{agent_id}", msg="agent_saved")


@router.post("/o/{org_id}/agents/{agent_id}/status")
async def agent_status(org_id: int, agent_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    _get(org_id, agent_id)
    active = (await request.form()).get("active") == "1"
    agents.set_status(org_id, agent_id, active)
    audit.write("agent.enabled" if active else "agent.disabled", actor=ctx.user, org_id=org_id, ip=ctx.ip,
                object_type="agent", object_id=agent_id)
    return redirect(f"/o/{org_id}/agents/{agent_id}", msg="agent_enabled" if active else "agent_disabled")


@router.post("/o/{org_id}/agents/{agent_id}/delete")
async def agent_delete(org_id: int, agent_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    a = _get(org_id, agent_id)
    moved = agents.delete_agent(org_id, agent_id)
    audit.write("agent.deleted", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="agent", object_id=agent_id,
                details={"name": a["name"], "hostname": a["hostname"], "ziele_zurueck": moved})
    return redirect(f"/o/{org_id}/agents", msg="agent_deleted")
