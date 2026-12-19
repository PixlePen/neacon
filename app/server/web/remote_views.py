"""0.9.3: Fernwartung (MeshCentral) – Geräteliste, Sitzung starten/beenden, Installation, Einstellungen."""
from __future__ import annotations

import asyncio
import hashlib
import hmac

from urllib.parse import urlencode, urlsplit

from fastapi import APIRouter, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from ...templates import esc, icon
from .. import agent_updates, audit, authz, db, mesh, rdp
from ..config import get_settings
from .common import Ctx, csrf_field, flash, fmt_ago, fmt_dt, load_session, page, page_head, redirect
from .org_views import org_ctx

router = APIRouter()


def launch_sig(ctx: Ctx, org_id: int) -> str:
    """0.9.8: Startet eine Fernwartung per Link (GET). Schutz wie CSRF: nur mit dem Sitzungsgeheimnis des Benutzers bildbar."""
    return hmac.new(ctx.csrf.encode(), f"remote-launch:{org_id}".encode(), hashlib.sha256).hexdigest()[:32]


def launch_url(ctx: Ctx, org_id: int, node_id: str, kind: str = "connect", ticket_id: int | None = None) -> str:
    q = {"node": node_id, "sig": launch_sig(ctx, org_id)}
    if ticket_id:
        q["ticket"] = str(ticket_id)
    return f"/o/{org_id}/remote/{kind}?{urlencode(q)}"


def connect_form(ctx: Ctx, org_id: int, node: dict | None, *, ticket_id: int | None = None, label: str = "Fernwartung",
                 small: bool = False, back: str = "") -> str:
    """Knopf „Fernwartung“ – öffnet die Sitzung in einem neuen Tab (Link statt Formular: kein „Method Not Allowed“, wenn der
    Browser das Formular verwirft, die Seite sich neu zeichnet oder der Tab wiederhergestellt wird)."""
    if not node:
        return ""
    cls = "btn sm" if small else "btn primary"
    if not node["online"]:
        return f'<button class="{cls}" type="button" disabled title="Gerät ist bei der Fernwartung gerade nicht verbunden">{icon("monitor")} {esc(label)} (offline)</button>'
    out = (f'<a class="{cls}" href="{esc(launch_url(ctx, org_id, node["node_id"], "connect", ticket_id))}" target="_blank" rel="noopener" '
           f'title="Bildschirm, Terminal (Administrator/root) und Dateien – der Benutzer sieht einen Hinweis">{icon("monitor")} {esc(label)}</a>')
    if rdp.enabled() and rdp.is_linux(node):
        out += (f' <a class="btn sm{"" if small else " ghost"}" href="{esc(launch_url(ctx, org_id, node["node_id"], "rdp", ticket_id))}" '
                f'target="_blank" rel="noopener" title="Linux mit Wayland (GNOME oder KDE Plasma): Bildschirm über RDP – Neacon schaltet die '
                f'Freigabe nur für diese Sitzung ein">{icon("monitor")} Bildschirm (RDP)</a>')
    return out


def agent_remote_card(ctx: Ctx, org, agent: dict) -> str:
    """Kachel auf der Agentenseite."""
    if not mesh.enabled() or not org.can(authz.REMOTE):
        return ""
    n = mesh.node_for_agent(org.org_id, agent["id"])
    b = f"/o/{org.org_id}"
    if n:
        state = f'<span class="pill {"online" if n["online"] else "paused"}">{"verbunden" if n["online"] else "nicht verbunden"}</span>'
        body = (f'<p style="margin:0 0 12px">{state} <span class="muted">MeshCentral-Gerät „{esc(n["name"])}“ · {esc(n["os"])}'
                f'{" · zuletzt " + fmt_ago(n["last_seen_at"]) if n["last_seen_at"] and not n["online"] else ""}</span></p>'
                f'{connect_form(ctx, org.org_id, n, label="Fernwartung starten")}')
    else:
        body = (f'<p class="muted" style="margin:0">Auf diesem Gerät ist die Fernwartung noch nicht installiert. Neacon-Agent-Setup erneut '
                f'ausführen und „Fernwartung mitinstallieren“ anhaken (oder <code>/MESH=1</code>), unter Linux '
                f'<code>install.sh … --remote</code>. <a href="{b}/remote">Mehr unter Fernwartung</a></p>')
    return f"""<section class="card"><div class="card-head"><div><span class="eyebrow">MeshCentral</span><h2>Fernwartung</h2></div></div>{body}</section>"""


def ticket_remote_box(ctx: Ctx, org, ticket: dict) -> str:
    """Kasten in der Ticket-Seitenleiste."""
    if not mesh.enabled() or not org.can(authz.REMOTE) or ticket["status"] == "geschlossen":
        return ""
    org_id = org.org_id
    preferred = None
    if ticket["asset_id"]:
        preferred = db.one("""SELECT rn.* FROM remote_nodes rn JOIN assets a ON a.device_agent_id = rn.agent_id
                              WHERE a.id = %s AND rn.organization_id = %s""", (ticket["asset_id"], org_id))
    nodes = mesh.nodes(org_id)
    if not nodes:
        return ""
    if preferred:
        inner = f'<p class="muted" style="font-size:.82rem;margin:0 0 8px">Betroffenes Gerät: <b>{esc(preferred["name"])}</b></p>' + \
            connect_form(ctx, org_id, preferred, ticket_id=ticket["id"], label="Fernwartung starten", small=True)
    else:
        opts = "".join(f'<option value="{esc(n["node_id"])}"{"" if n["online"] else " disabled"}>{esc(n["name"])}'
                       f'{"" if n["online"] else " (offline)"}</option>' for n in nodes)
        inner = (f'<form method="get" action="/o/{org_id}/remote/connect" target="_blank" rel="noopener">'
                 f'<input type="hidden" name="sig" value="{launch_sig(ctx, org_id)}">'
                 f'<input type="hidden" name="ticket" value="{ticket["id"]}"><select name="node" required style="width:100%">'
                 f'<option value="">— Gerät wählen —</option>{opts}</select>'
                 f'<p style="margin-top:8px"><button class="btn sm" type="submit">{icon("monitor")} Fernwartung starten</button></p></form>')
    return f'<section class="card"><span class="eyebrow">Fernwartung</span>{inner}</section>'


# --------------------------------------------------------------------------- Seite

@router.get("/o/{org_id}/remote", response_class=HTMLResponse)
async def remote_page(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.REMOTE)
    b = f"/o/{org_id}"
    o = db.one("SELECT remote_enabled, mesh_group_id FROM organizations WHERE id = %s", (org_id,))
    if not mesh.enabled():
        body = f"""{page_head(f"{esc(org.org_name)} · Support", "Fernwartung", "")}
<section class="card"><div class="notice">{icon("about")}<div>Die Fernwartung ist auf diesem Server noch nicht eingerichtet.
Ab Version 0.9.3 richtet <code>neacon update</code> MeshCentral automatisch ein (Container „meshcentral“, Adresse <code>/mesh/</code>).</div></div></section>"""
        return page(ctx, "Fernwartung", body, org=org, active="remote")
    rows = ""
    for n in mesh.nodes(org_id):
        agent = f"<a href='{b}/agents/{n['agent_id']}'>{esc(n['agent_name'])}</a>" if n["agent_id"] else "<span class='muted'>–</span>"
        rows += (f"<tr><td><span class='pill {'online' if n['online'] else 'paused'}'>{'verbunden' if n['online'] else 'offline'}</span></td>"
                 f"<td><span class='host-name'>{esc(n['name'])}</span><span class='sub'>{esc(n['os'])}</span></td>"
                 f"<td class='mono'>{esc(n['ip'] or '–')}</td><td>{agent}</td>"
                 f"<td>{fmt_ago(n['last_seen_at']) if n['last_seen_at'] else '–'}</td>"
                 f"<td class='num'>{connect_form(ctx, org_id, n, label='Verbinden', small=True) if o['remote_enabled'] else ''}</td></tr>")
    srows = ""
    for s in mesh.sessions(org_id):
        active = s["ended_at"] is None
        end = (f'<form class="inline-form" method="post" action="{b}/remote/sessions/{s["id"]}/end">{csrf_field(ctx)}'
               f'<button class="btn sm danger" type="submit">Beenden</button></form>') if active else ""
        ticket = f"<a href='{b}/tickets/{s['ticket_id']}'>{esc(s['ticket_number'])}</a>" if s["ticket_id"] else "–"
        kind = " <span class='tag'>RDP</span>" if s.get("method") == "rdp" else ""
        srows += (f"<tr><td>{fmt_dt(s['started_at'])}</td><td>{esc(s['user_label'])}</td><td>{esc(s['node_name'])}{kind}</td><td>{ticket}</td>"
                  f"<td>{'<span class=\"pill online\">aktiv bis ' + s['expires_at'].astimezone().strftime('%H:%M') + '</span>' if active else esc(s['ended_by']) + ' · ' + fmt_dt(s['ended_at'])}</td>"
                  f"<td class='num'>{end}</td></tr>")
    toggle = ""
    if org.can(authz.MEMBERS):
        toggle = (f'<form class="inline-form" method="post" action="{b}/remote/settings">{csrf_field(ctx)}'
                  f'<input type="hidden" name="enabled" value="{"0" if o["remote_enabled"] else "1"}">'
                  f'<button class="btn {"ghost" if o["remote_enabled"] else "primary"}" type="submit">'
                  f'{icon("pause" if o["remote_enabled"] else "play")} Fernwartung {"ausschalten" if o["remote_enabled"] else "einschalten"}</button></form>')
    public = get_settings().public_url
    off = "" if o["remote_enabled"] else f'<div class="notice err">{icon("alert")}<div>Die Fernwartung ist für diese Organisation ausgeschaltet – niemand kann sich verbinden.</div></div>'
    body = f"""{page_head(f"{esc(org.org_name)} · Support", "Fernwartung",
                          "Bildschirm, Terminal mit Administrator-/root-Rechten und Dateien – über MeshCentral. Der Benutzer sieht einen Hinweis, solange jemand verbunden ist.",
                          toggle)}
{flash(request)}{off}
<section class="card"><div class="card-head"><div><span class="eyebrow">Geräte</span><h2>Mit Fernwartung</h2></div></div>
<div class="table-wrap"><table><thead><tr><th>Status</th><th>Gerät</th><th>IP</th><th>Neacon-Agent</th><th>Zuletzt gesehen</th><th></th></tr></thead>
<tbody>{rows or "<tr><td colspan=6><div class='empty'><div class='big'>$ neacon remote</div>Noch kein Gerät – siehe „Installieren“ unten. Neue Geräte erscheinen nach etwa einer Minute.</div></td></tr>"}</tbody></table></div></section>
<section class="card"><div class="card-head"><div><span class="eyebrow">Protokoll</span><h2>Sitzungen</h2></div></div>
<p class="muted" style="font-size:.85rem">Eine Sitzung gilt {get_settings().remote_minutes} Minuten. „Beenden“ sperrt den Link sofort für neue Verbindungen.</p>
<div class="table-wrap"><table><thead><tr><th>Beginn</th><th>Techniker</th><th>Gerät</th><th>Ticket</th><th>Stand</th><th></th></tr></thead>
<tbody>{srows or "<tr><td colspan=6><div class='empty'>Noch keine Sitzungen.</div></td></tr>"}</tbody></table></div></section>
<section class="card"><div class="card-head"><div><span class="eyebrow">Einrichtung</span><h2>Installieren</h2></div></div>
<div class="grid grid-2">
<div><h3 style="font-size:.95rem;margin:0 0 6px">Zusammen mit dem Neacon Agent (empfohlen)</h3>
<p class="muted" style="font-size:.85rem;margin:0 0 8px">Windows: im Neacon-Agent-Setup „Fernwartung mitinstallieren“ anhaken – auch auf schon registrierten Geräten (Setup erneut ausführen, Felder leer lassen). Unbeaufsichtigt:</p>
<pre class="code">Neacon-Agent-Setup-{esc(agent_updates.setup_version())}.exe /S /SERVER={esc(public)} /CODE=NEAC-… /MESH=1</pre>
<p class="muted" style="font-size:.85rem;margin:8px 0">Linux: beim Installieren <code>--remote</code> anhängen.</p>
<pre class="code">sudo ./neacon-agent/install.sh --server {esc(public)} --code NEAC-… --remote</pre></div>
<div><h3 style="font-size:.95rem;margin:0 0 6px">Ohne Neacon Agent</h3>
<p class="muted" style="font-size:.85rem;margin:0 0 8px">Nur Fernwartung, z. B. für einen Rechner, der nicht überwacht werden soll. Das Programm ist fest an diese Organisation gebunden – nicht weitergeben.</p>
<p><a class="btn sm" href="{b}/remote/download?os=windows">{icon("download")} Windows (64 Bit)</a>
<a class="btn sm" href="{b}/remote/download?os=linux">{icon("download")} Linux-Agent</a>
<a class="btn sm ghost" href="{b}/remote/download?os=linux-msh">{icon("download")} Linux-Einstellungen (.msh)</a></p>
<p class="muted" style="font-size:.8rem">Windows: als Administrator starten → „Installieren“. Linux: beide Dateien in einen Ordner,
<code>chmod +x meshagent &amp;&amp; sudo ./meshagent -fullinstall --copy-msh=1</code>.</p></div>
</div></section>"""
    return page(ctx, "Fernwartung", body, org=org, active="remote")


def _ticket_of(org_id: int, raw) -> int | None:
    if str(raw or "").isdigit():
        t = db.one("SELECT id FROM tickets WHERE id = %s AND organization_id = %s", (int(raw), org_id))
        return t["id"] if t else None
    return None


def _launch_ok(ctx: Ctx, org_id: int, request: Request) -> bool:
    sig = str(request.query_params.get("sig") or "")
    return bool(sig) and bool(request.query_params.get("node")) and hmac.compare_digest(sig, launch_sig(ctx, org_id))


GET_HINT = ("Die Fernwartung wurde nicht gestartet – der Tab wurde neu geladen oder vom Browser wiederhergestellt. "
            "Bitte die Sitzung erneut über den Knopf „Fernwartung“ starten.")


@router.get("/o/{org_id}/remote/connect")
async def remote_connect_get(org_id: int, request: Request):
    """Start per Link (0.9.8). Ohne gültige Signatur (Tab neu geladen, Lesezeichen) wird nichts gestartet."""
    ctx, org = await org_ctx(request, org_id, authz.REMOTE)
    if not _launch_ok(ctx, org_id, request):
        return redirect(f"/o/{org_id}/remote", err=GET_HINT)
    q = request.query_params
    return await _start_mesh(ctx, org_id, str(q.get("node"))[:200], _ticket_of(org_id, q.get("ticket")))


@router.get("/o/{org_id}/remote/rdp")
async def rdp_start_get(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.REMOTE)
    if not _launch_ok(ctx, org_id, request):
        return redirect(f"/o/{org_id}/remote", err=GET_HINT)
    q = request.query_params
    return await _start_rdp(ctx, org_id, str(q.get("node"))[:200], _ticket_of(org_id, q.get("ticket")))


@router.post("/o/{org_id}/remote/connect")
async def remote_connect(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.REMOTE)
    form = await request.form()
    return await _start_mesh(ctx, org_id, str(form.get("node", ""))[:200], _ticket_of(org_id, form.get("ticket")))


async def _start_mesh(ctx: Ctx, org_id: int, node_id: str, ticket_id: int | None):
    try:
        sess, url = await asyncio.to_thread(mesh.start_session, org_id, node_id, ctx.user, ticket_id=ticket_id)
    except mesh.MeshError as exc:
        audit.write("remote.started", actor=ctx.user, org_id=org_id, ip=ctx.ip, outcome="error",
                    details={"geraet": node_id[-12:], "fehler": str(exc)[:200]})
        return redirect(f"/o/{org_id}/remote", err=f"Fernwartung nicht möglich: {exc}")
    audit.write("remote.started", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="remote_session", object_id=sess["id"],
                details={"geraet": sess["node_name"], "ticket": ticket_id, "bis": sess["expires_at"].isoformat()})
    return RedirectResponse(url, status_code=303, headers={"Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})


@router.post("/o/{org_id}/remote/sessions/{session_id}/end")
async def remote_end(org_id: int, session_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.REMOTE)
    s = await asyncio.to_thread(mesh.end_session, org_id, session_id, ctx.user.get("display_name") or ctx.user["email"])
    if s:
        audit.write("remote.ended", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="remote_session", object_id=session_id,
                    details={"geraet": s["node_name"]})
    return redirect(f"/o/{org_id}/remote", msg="saved")


@router.post("/o/{org_id}/remote/settings")
async def remote_settings(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MEMBERS)
    on = str((await request.form()).get("enabled")) == "1"
    with db.tx() as con:
        con.execute("UPDATE organizations SET remote_enabled = %s WHERE id = %s", (on, org_id))
        if not on:
            open_ids = [r["id"] for r in con.execute("SELECT id FROM remote_sessions WHERE organization_id = %s AND ended_at IS NULL",
                                                    (org_id,)).fetchall()]
        else:
            open_ids = []
    for sid in open_ids:
        await asyncio.to_thread(mesh.end_session, org_id, sid, "Fernwartung ausgeschaltet")
    audit.write("remote.settings", actor=ctx.user, org_id=org_id, ip=ctx.ip, details={"aktiv": on})
    return redirect(f"/o/{org_id}/remote", msg="saved")


@router.get("/o/{org_id}/remote/download")
async def remote_download(org_id: int, request: Request, os: str = "windows"):
    ctx, org = await org_ctx(request, org_id, authz.REMOTE)
    o = db.one("SELECT remote_enabled FROM organizations WHERE id = %s", (org_id,))
    if not o["remote_enabled"]:
        return redirect(f"/o/{org_id}/remote", err="Die Fernwartung ist für diese Organisation ausgeschaltet.")
    try:
        if os == "linux-msh":
            data, name = (await asyncio.to_thread(mesh.fetch_settings, org_id)).encode(), "meshagent.msh"
        elif os in ("windows", "linux"):
            data, name = await asyncio.to_thread(mesh.fetch_agent, org_id, os)
        else:
            raise HTTPException(status_code=404, detail="Nicht gefunden.")
    except mesh.MeshError as exc:
        return redirect(f"/o/{org_id}/remote", err=str(exc))
    audit.write("remote.download", actor=ctx.user, org_id=org_id, ip=ctx.ip, details={"system": os})
    return Response(data, media_type="application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store",
                             "X-Content-Type-Options": "nosniff"})



# --------------------------------------------------------------------------- 0.9.6: Bildschirm über RDP (Wayland)

def _own_rdp(org_id: int, session_id: int, ctx: Ctx) -> dict:
    sess = rdp.get(org_id, session_id)
    if not sess or sess["user_id"] != ctx.user["id"]:
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    return sess


@router.post("/o/{org_id}/remote/rdp")
async def rdp_start(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.REMOTE)
    form = await request.form()
    return await _start_rdp(ctx, org_id, str(form.get("node", ""))[:200], _ticket_of(org_id, form.get("ticket")))


async def _start_rdp(ctx: Ctx, org_id: int, node_id: str, ticket_id: int | None):
    try:
        sess, token = await asyncio.to_thread(rdp.start, org_id, node_id, ctx.user, ticket_id=ticket_id)
    except (rdp.RdpError, mesh.MeshError) as exc:
        audit.write("remote.started", actor=ctx.user, org_id=org_id, ip=ctx.ip, outcome="error",
                    details={"geraet": node_id[-12:], "art": "rdp", "fehler": str(exc)[:200]})
        return redirect(f"/o/{org_id}/remote", err=f"Bildschirm über RDP nicht möglich: {exc}")
    audit.write("remote.started", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="remote_session", object_id=sess["id"],
                details={"geraet": sess["node_name"], "art": "rdp", "ticket": ticket_id, "bis": sess["expires_at"].isoformat()})
    # Tunnel-Schlüssel nur im Fragment: wird nie an einen Server geschickt und landet in keinem Protokoll
    return RedirectResponse(f"/o/{org_id}/remote/rdp/{sess['id']}#t={token}", status_code=303,
                            headers={"Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})


@router.get("/o/{org_id}/remote/rdp/{session_id}", response_class=HTMLResponse)
async def rdp_page(org_id: int, session_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.REMOTE)
    sess = _own_rdp(org_id, session_id, ctx)
    from ...config import APP_VERSION as V
    html = f"""<!doctype html>
<html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="csrf" content="{esc(ctx.csrf)}"><meta name="referrer" content="no-referrer">
<title>Bildschirm · {esc(sess['node_name'])}</title><link rel="icon" href="/static/logo.png">
<link rel="stylesheet" href="/static/neacon.css?v={V}"></head>
<body class="rdp-body" data-org="{org_id}" data-session="{session_id}" data-active="{'1' if rdp.active(sess) else '0'}">
<header class="rdp-bar">
  <span class="rdp-title">{icon("monitor")} <b>{esc(sess['node_name'])}</b> <span class="muted">· Bildschirm über RDP · bis {sess['expires_at'].astimezone().strftime('%H:%M')} Uhr</span></span>
  <span class="rdp-status" id="rdp-status">Wird vorbereitet …</span>
  <span class="rdp-actions">
    <button class="btn sm ghost" type="button" id="rdp-full" title="Vollbild">{icon("monitor")} Vollbild</button>
    <button class="btn sm danger" type="button" id="rdp-end">Beenden</button>
  </span>
</header>
<main class="rdp-stage" id="rdp-stage"><div class="rdp-msg" id="rdp-msg"><div class="spinner"></div>
<p>Neacon schaltet auf <b>{esc(sess['node_name'])}</b> die Bildschirmfreigabe (GNOME bzw. KDE Plasma) für diese Sitzung ein …</p>
<p class="muted">Das dauert meist 5–20 Sekunden. Der Benutzer sieht oben rechts das Symbol „Bildschirm wird geteilt“.</p></div>
<div id="rdp-display" tabindex="0"></div></main>
<script src="/static/vendor/guacamole-common-1.5.0.min.js?v={V}"></script>
<script src="/static/rdp.js?v={V}"></script>
</body></html>"""
    return HTMLResponse(html, headers={"Cache-Control": "no-store"})


@router.post("/o/{org_id}/remote/rdp/{session_id}/prepare")
async def rdp_prepare(org_id: int, session_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.REMOTE)
    _own_rdp(org_id, session_id, ctx)
    try:
        res = await asyncio.to_thread(rdp.prepare, org_id, session_id)
    except rdp.RdpError as exc:
        res = {"ok": False, "error": str(exc)}
    if not res.get("ok"):
        audit.write("remote.rdp", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="remote_session", object_id=session_id,
                    outcome="error", details={"fehler": str(res.get("error"))[:200]})
    return JSONResponse(res, headers={"Cache-Control": "no-store"})


@router.post("/o/{org_id}/remote/rdp/{session_id}/end")
async def rdp_end(org_id: int, session_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.REMOTE)
    sess = _own_rdp(org_id, session_id, ctx)
    if sess["ended_at"] is None:
        await asyncio.to_thread(rdp.end, org_id, session_id, ctx.user.get("display_name") or ctx.user["email"])
        audit.write("remote.ended", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="remote_session", object_id=session_id,
                    details={"geraet": sess["node_name"], "art": "rdp"})
    return JSONResponse({"ok": True})


def _origin_ok(websocket: WebSocket) -> bool:
    origin = websocket.headers.get("origin", "")
    host = (urlsplit(origin).hostname or "").lower()
    return bool(host) and host in get_settings().allowed_hosts


@router.websocket("/o/{org_id}/remote/rdp/{session_id}/tunnel")
async def rdp_tunnel(websocket: WebSocket, org_id: int, session_id: int):
    """Guacamole-WebSocket-Tunnel. Prüft Herkunft, Anmeldung (inkl. 2FA), Recht „Fernwartung“, Besitz und Tunnel-Schlüssel."""
    q = websocket.query_params
    loaded = await asyncio.to_thread(load_session, websocket) if _origin_ok(websocket) else None
    sess = None
    if loaded and loaded[0]["mfa_passed"]:
        user = loaded[1]
        try:
            await asyncio.to_thread(authz.require_org, user, org_id, authz.REMOTE)
            sess = await asyncio.to_thread(rdp.get, org_id, session_id)
        except (authz.Forbidden, authz.NotAllowed):
            sess = None
        if sess and (sess["user_id"] != user["id"] or not rdp.check_token(sess, q.get("token", "")) or not rdp.active(sess)
                     or sess["rdp_state"] != "bereit"):
            sess = None
    if not sess:
        await websocket.close(code=1008)
        return
    await websocket.accept(subprotocol="guacamole")

    def num(name, default, lo, hi):
        try:
            return max(lo, min(hi, int(q.get(name, default))))
        except (TypeError, ValueError):
            return default
    try:
        await rdp.serve_tunnel(websocket, sess, num("width", 1280, 320, 7680), num("height", 800, 200, 4320), num("dpi", 96, 48, 300))
    except WebSocketDisconnect:
        pass
