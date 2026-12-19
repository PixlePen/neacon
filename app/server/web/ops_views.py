"""0.8: Benachrichtigungskanäle, Wartungsfenster, Statusseite (pro Organisation) und persönliche API-Tokens."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse
from starlette.concurrency import run_in_threadpool

from ...templates import esc, icon
from .. import audit, authz, db, maintenance, mailer, notifier, repo, statuspage, tokens
from ..config import get_settings
from ..security import verify_password
from .common import Ctx, csrf_field, flash, fmt_ago, fmt_dt, get_ctx, page, page_head, redirect
from .org_views import org_ctx

router = APIRouter()
EVENT_DE = {"outage": "Ausfall", "warning": "Warnung", "recovered": "Wieder ok", "info": "Info"}   # = Häkchen der Kanäle
EVENT_LOG = {**EVENT_DE, "problem_critical": "Kritisch", "problem_warning": "Warnung", "problem_info": "Info",
             "problem_ok": "Behoben", "problem_info_ok": "Info erledigt"}
STATE_DE = {"pending": ("unknown", "wartet"), "sent": ("online", "zugestellt"), "failed": ("offline", "fehlgeschlagen"),
            "skipped": ("paused", "übersprungen")}


def _checked(v: bool) -> str:
    return " checked" if v else ""


def _event_flags(ch: dict | None = None) -> str:
    ch = ch or {"on_outage": True, "on_warning": True, "on_recovered": True, "on_ticket": True}
    return f"""<div class="check-row"><span class="muted">Melden bei:</span>
<label><input type="checkbox" name="on_outage" value="1"{_checked(ch['on_outage'])}> Ausfall</label>
<label><input type="checkbox" name="on_warning" value="1"{_checked(ch['on_warning'])}> Warnung</label>
<label title="z. B. ausstehende Updates oder Neustart, geplanter Neustart erkannt"><input type="checkbox" name="on_info" value="1"{_checked(ch.get('on_info', False))}> Info <span class="muted">(Updates, Neustart ausstehend …)</span></label>
<label><input type="checkbox" name="on_recovered" value="1"{_checked(ch['on_recovered'])}> Wieder in Ordnung</label>
<label><input type="checkbox" name="on_ticket" value="1"{_checked(ch.get('on_ticket', True))}> Tickets <span class="muted">(neu, Kundenantwort, überfällig)</span></label></div>
<label class="field" style="margin-top:12px;max-width:420px">Zustellung<select name="escalate_minutes">{"".join(
        f'<option value="{m}"{" selected" if int(ch.get("escalate_minutes") or 0) == m else ""}>{label}</option>'
        for m, label in ((0, "sofort bei jedem Statuswechsel"), (5, "Eskalation: nach 5 min unbestätigt"),
                         (15, "Eskalation: nach 15 min unbestätigt"), (30, "Eskalation: nach 30 min unbestätigt"),
                         (60, "Eskalation: nach 1 h unbestätigt"), (240, "Eskalation: nach 4 h unbestätigt")))}</select>
<span class="hint">Eskalation = dieser Kanal meldet nur Alarme, die so lange offen sind und niemand bestätigt hat (z. B. Bereitschaft).</span></label>"""


def _channel_fields(kind: str, ch: dict | None = None) -> str:
    cfg = (ch or {}).get("config") or {}
    keep = ' placeholder="unverändert – nur ausfüllen zum Ändern"' if ch else ""
    name = esc((ch or {}).get("name", ""))
    if kind == "webhook":
        fmts = "".join(f'<option value="{k}"{" selected" if cfg.get("format", "neacon") == k else ""}>{v}</option>'
                       for k, v in notifier.WEBHOOK_FORMATS.items())
        return f"""<div class="form-grid">
<label class="field">Name<input name="name" maxlength="80" value="{name}" placeholder="z. B. Home Assistant"></label>
<label class="field">Format<select name="format">{fmts}</select></label>
<label class="field full">Webhook-URL<input name="url" type="url"{keep if ch else ' required placeholder="https://…"'}>
<span class="hint">Wird verschlüsselt gespeichert. Slack/Discord: Adresse des eingehenden Webhooks.</span></label>
<label class="field full">Geheimnis für die Signatur (optional, nur Neacon-JSON)<input name="secret" maxlength="200" autocomplete="off"{keep}>
<span class="hint">Neacon signiert dann jede Nachricht: Header <code>X-Neacon-Signature: sha256=HMAC(geheimnis, timestamp + "." + body)</code>.</span></label>
</div>"""
    if kind == "teams":
        return f"""<div class="form-grid">
<label class="field">Name<input name="name" maxlength="80" value="{name}" placeholder="z. B. Teams · IT-Kanal"></label>
<label class="field full">Workflow-URL<input name="url" type="url"{keep if ch else ' required placeholder="https://….logic.azure.com/… oder …powerautomate…"'}>
<span class="hint">In Teams am Kanal: <i>Workflows → „Post to a channel when a webhook request is received“</i> und die erzeugte URL hier eintragen.</span></label>
</div>"""
    return f"""<div class="form-grid">
<label class="field">Name<input name="name" maxlength="80" value="{name}" placeholder="z. B. Handy Dennis"></label>
<label class="field">ntfy-Server<input name="server" type="url" value="{esc(cfg.get('server', 'https://ntfy.sh'))}"></label>
<label class="field">Thema (Topic)<input name="topic" maxlength="64" autocomplete="off"{keep if ch else ' required placeholder="neacon-' + esc(_suggest_topic()) + '"'}>
<span class="hint">Auf ntfy.sh kann jeder ein Thema lesen, der den Namen kennt – daher zufällig wählen.</span></label>
<label class="field">Zugangstoken (optional)<input name="token" maxlength="200" autocomplete="off"{keep}>
<span class="hint">Für geschützte Themen oder eigene ntfy-Server.</span></label>
</div>"""


def _suggest_topic() -> str:
    import secrets
    return secrets.token_hex(6)


# --------------------------------------------------------------------------- Benachrichtigungen

@router.get("/o/{org_id}/notifications", response_class=HTMLResponse)
async def notifications_page(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MEMBERS)
    o = repo.get_organization(org_id)
    b = f"/o/{org_id}"
    channels = notifier.list_channels(org_id)
    smtp_ok = mailer.smtp_configured()
    private_ok = notifier.allow_private()
    rows = ""
    for ch in channels:
        evs = ", ".join(v for k, v in EVENT_DE.items() if ch[f"on_{k}"])
        if ch.get("escalate_minutes"):
            evs += f' <span class="tag"><b>Eskalation</b> nach {ch["escalate_minutes"]} min</span>'
        state = (f'<span class="pill offline" title="{esc(ch["last_error"])}">Fehler</span>' if ch["last_error"] else
                 f'<span class="muted">zuletzt {fmt_ago(ch["last_sent_at"])}</span>' if ch["last_sent_at"] else '<span class="muted">noch nichts gesendet</span>')
        rows += f"""<tr><td><span class="host-name">{esc(ch['name'])}</span><span class="sub ch-kind">{esc(notifier.KINDS[ch['kind']])}</span></td>
<td><span class="muted">{esc(notifier.describe(ch))}</span></td><td>{evs}</td>
<td>{'<span class="pill online">An</span>' if ch['enabled'] else '<span class="pill paused">Aus</span>'} {state}</td>
<td class="num" style="white-space:nowrap">
<form class="inline-form" method="post" action="{b}/notifications/channels/{ch['id']}/test">{csrf_field(ctx)}<button class="btn sm" type="submit">{icon('bell')} Test</button></form>
<a class="btn sm" href="{b}/notifications/channels/{ch['id']}">{icon('edit')}</a>
<form class="inline-form" method="post" action="{b}/notifications/channels/{ch['id']}/toggle">{csrf_field(ctx)}<button class="btn sm" type="submit">{icon('pause' if ch['enabled'] else 'play')}</button></form>
<form class="inline-form" method="post" action="{b}/notifications/channels/{ch['id']}/delete" data-confirm="Kanal „{esc(ch['name'])}“ löschen?" data-confirm-ok="Löschen">{csrf_field(ctx)}<button class="btn sm danger" type="submit">{icon('trash')}</button></form>
</td></tr>"""
    if not rows:
        rows = "<tr><td colspan=5><div class='empty'>Noch keine Kanäle – unten Webhook, Teams oder ntfy hinzufügen.</div></td></tr>"
    adds = ""
    for kind, label, ico, hint in (("ntfy", "ntfy – Push aufs Handy", "bell", "App „ntfy“ (Android/iOS) installieren, Thema abonnieren, hier eintragen."),
                                   ("teams", "Microsoft Teams", "users", "Nachricht als Karte in einen Teams-Kanal."),
                                   ("webhook", "Webhook (Home Assistant, Slack, Discord, eigene Skripte)", "external", "JSON per HTTPS-POST, optional HMAC-signiert.")):
        adds += f"""<details class="add-box"><summary>{icon(ico)} {label} <span class="muted" style="font-weight:400;font-size:.85rem">– {hint}</span></summary>
<form method="post" action="{b}/notifications/channels">{csrf_field(ctx)}<input type="hidden" name="kind" value="{kind}">
{_channel_fields(kind)}{_event_flags()}
<p style="margin-top:14px"><button class="btn primary" type="submit">{icon('plus')} Kanal anlegen</button></p></form></details>"""
    log_rows = "".join(
        f"<tr><td>{fmt_dt(r['created_at'])}</td><td>{esc(r['channel_name'] or 'E-Mail')}</td>"
        f"<td>{esc(EVENT_LOG.get(r['event_type'], r['event_type']))}: <span class='muted'>{esc(r['message'][:80])}</span></td>"
        f"<td><span class='pill {STATE_DE[r['state']][0]}'>{STATE_DE[r['state']][1]}</span>"
        f"{' <span class=muted title=\"' + esc(r['last_error']) + '\">(' + str(r['attempts']) + ' Versuche)</span>' if r['last_error'] else ''}</td></tr>"
        for r in notifier.org_delivery_log(org_id))
    body = f"""{page_head(f"{esc(org.org_name)} · Benachrichtigungen", "Benachrichtigungen",
                          "Wer wird wie informiert, wenn ein Ausfall bestätigt ist oder sich etwas erholt hat.")}
{flash(request)}
<section class="card">
  <div class="card-head"><div><span class="eyebrow">Kanäle</span><h2>Push, Teams &amp; Webhooks</h2></div></div>
  <div class="table-wrap"><table><thead><tr><th>Kanal</th><th>Ziel</th><th>Ereignisse</th><th>Status</th><th class="num">Aktion</th></tr></thead><tbody>{rows}</tbody></table></div>
  {'' if private_ok else '<p class="muted" style="font-size:.82rem;margin-top:10px">Ziele im eigenen Netz (z. B. Home Assistant oder ntfy im LAN) muss ein Plattform-Admin unter <i>Verwaltung → Einstellungen</i> freigeben.</p>'}
  {adds}
</section>
<div class="grid grid-2">
<section class="card" style="margin:0">
  <div class="card-head"><div><span class="eyebrow">E-Mail</span><h2>E-Mail-Empfänger</h2></div></div>
  {'' if smtp_ok else '<div class="notice err">' + icon('alert') + '<div>Auf dieser Plattform ist noch kein SMTP-Server eingerichtet – E-Mails werden erst verschickt, wenn ein Plattform-Admin ihn einträgt.</div></div>'}
  <form method="post" action="{b}/settings">{csrf_field(ctx)}
    <label class="field">Empfänger<input name="notify_emails" value="{esc(o['notify_emails'])}" placeholder="it@kunde.de, technik@nolden.tech">
    <span class="hint">Kommagetrennt, max. 10. Mehrere Ereignisse werden zu einer Mail gebündelt.</span></label>
    <div class="check-row"><label><input type="checkbox" name="notify_info" value="1"{' checked' if o.get('notify_info') else ''}> Auch Info-Meldungen
    <span class="muted">(ausstehende Updates, Neustart ausstehend, geplanter Neustart)</span></label></div>
    <p style="margin-top:12px"><button class="btn sm" type="submit">{icon('check')} Speichern</button></p>
  </form>
</section>
<section class="card" style="margin:0">
  <div class="card-head"><div><span class="eyebrow">Ruhe</span><h2>Wartungsfenster</h2></div></div>
  <p>Während einer geplanten Wartung werden Ausfälle weiter erfasst, aber nicht gemeldet.</p>
  <p style="margin-top:12px"><a class="btn sm" href="{b}/maintenance">{icon('tool')} Wartungsfenster verwalten</a></p>
</section>
</div>
<section class="card" style="margin-top:20px">
  <div class="card-head"><div><span class="eyebrow">Protokoll</span><h2>Letzte Zustellungen</h2></div></div>
  <div class="table-wrap"><table><thead><tr><th>Zeit</th><th>Kanal</th><th>Ereignis</th><th>Zustellung</th></tr></thead>
  <tbody>{log_rows or "<tr><td colspan=4><div class='empty'>Noch keine Benachrichtigungen.</div></td></tr>"}</tbody></table></div>
</section>"""
    return page(ctx, "Benachrichtigungen", body, org=org, active="notifications")


def _channel_form_dict(form) -> dict:
    return {k: form.get(k) for k in ("name", "format", "url", "secret", "server", "topic", "token", "on_outage", "on_warning", "on_recovered", "on_ticket", "on_info", "escalate_minutes")}


@router.post("/o/{org_id}/notifications/channels")
async def channel_create(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MEMBERS)
    form = await request.form()
    kind = str(form.get("kind", ""))
    try:
        cid = notifier.save_channel(org_id, kind, _channel_form_dict(form))
    except notifier.ChannelConfigError as exc:
        return redirect(f"/o/{org_id}/notifications", err=str(exc))
    audit.write("channel.created", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="channel", object_id=cid, details={"art": kind})
    return redirect(f"/o/{org_id}/notifications", msg="channel_saved")


@router.get("/o/{org_id}/notifications/channels/{ch_id}", response_class=HTMLResponse)
async def channel_edit(org_id: int, ch_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MEMBERS)
    ch = notifier.get_channel(org_id, ch_id)
    if not ch:
        return redirect(f"/o/{org_id}/notifications", err="Kanal nicht gefunden.")
    b = f"/o/{org_id}"
    body = f"""{page_head(f"{esc(org.org_name)} · Benachrichtigungen", f"Kanal bearbeiten · {esc(ch['name'])}", esc(notifier.KINDS[ch['kind']]),
                          f'<a class="btn" href="{b}/notifications">{icon("back")} Zurück</a>')}
{flash(request)}
<section class="card"><form method="post" action="{b}/notifications/channels/{ch_id}">{csrf_field(ctx)}
{_channel_fields(ch['kind'], ch)}{_event_flags(ch)}
<p style="margin-top:14px"><button class="btn primary" type="submit">{icon('check')} Speichern</button></p></form></section>"""
    return page(ctx, "Kanal bearbeiten", body, org=org, active="notifications")


@router.post("/o/{org_id}/notifications/channels/{ch_id}")
async def channel_update(org_id: int, ch_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MEMBERS)
    form = await request.form()
    try:
        notifier.save_channel(org_id, "", _channel_form_dict(form), ch_id)
    except notifier.ChannelConfigError as exc:
        return redirect(f"/o/{org_id}/notifications/channels/{ch_id}", err=str(exc))
    audit.write("channel.updated", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="channel", object_id=ch_id)
    return redirect(f"/o/{org_id}/notifications", msg="channel_saved")


@router.post("/o/{org_id}/notifications/channels/{ch_id}/toggle")
async def channel_toggle(org_id: int, ch_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MEMBERS)
    with db.tx() as con:
        row = con.execute("UPDATE notification_channels SET enabled = NOT enabled, updated_at = now() WHERE id = %s AND organization_id = %s RETURNING enabled",
                          (ch_id, org_id)).fetchone()
    if row:
        audit.write("channel.toggled", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="channel", object_id=ch_id, details={"aktiv": row["enabled"]})
    return redirect(f"/o/{org_id}/notifications", msg="saved")


@router.post("/o/{org_id}/notifications/channels/{ch_id}/delete")
async def channel_delete(org_id: int, ch_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MEMBERS)
    with db.tx() as con:
        n = con.execute("DELETE FROM notification_channels WHERE id = %s AND organization_id = %s", (ch_id, org_id)).rowcount
    if n:
        audit.write("channel.deleted", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="channel", object_id=ch_id)
    return redirect(f"/o/{org_id}/notifications", msg="deleted")


@router.post("/o/{org_id}/notifications/channels/{ch_id}/test")
async def channel_test(org_id: int, ch_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MEMBERS)
    ch = notifier.get_channel(org_id, ch_id)
    if not ch:
        return redirect(f"/o/{org_id}/notifications", err="Kanal nicht gefunden.")
    o = repo.get_organization(org_id)
    try:
        await run_in_threadpool(notifier.send, ch, o, [notifier.test_event(o)])
    except (notifier.NotifyError, notifier.ChannelConfigError) as exc:
        audit.write("channel.tested", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="channel", object_id=ch_id,
                    outcome="denied", details={"fehler": str(exc)[:200]})
        with db.tx() as con:
            con.execute("UPDATE notification_channels SET last_error = %s WHERE id = %s", (str(exc)[:300], ch_id))
        return redirect(f"/o/{org_id}/notifications", err=f"Test fehlgeschlagen: {exc}")
    with db.tx() as con:
        con.execute("UPDATE notification_channels SET last_sent_at = now(), last_error = '' WHERE id = %s", (ch_id,))
    audit.write("channel.tested", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="channel", object_id=ch_id)
    return redirect(f"/o/{org_id}/notifications", msg="channel_test")


# --------------------------------------------------------------------------- Wartungsfenster

def _local_input(dt: datetime) -> str:
    return dt.astimezone(maintenance.local_tz()).strftime("%Y-%m-%dT%H:%M")


def _fmt_local(dt: datetime) -> str:
    return dt.astimezone(maintenance.local_tz()).strftime("%d.%m.%Y %H:%M")


WEEKDAY = ["Mo", "Di", "Mi", "Do", "Fr", "Sa", "So"]


@router.get("/o/{org_id}/maintenance", response_class=HTMLResponse)
async def maintenance_page(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id)
    b = f"/o/{org_id}"
    can = org.can(authz.MANAGE)
    assets = {a["id"]: a for a in repo.list_assets(org_id)}
    monitors = {m["id"]: m for m in repo.list_monitors(org_id)}
    agent_rows = {g["id"]: g for g in db.all_("SELECT id, name, hostname FROM agents WHERE organization_id = %s ORDER BY lower(name)", (org_id,))}
    windows = db.all_("SELECT * FROM maintenance_windows WHERE organization_id = %s ORDER BY starts_at DESC", (org_id,))
    now = datetime.now(timezone.utc)
    active, upcoming, past = [], [], []
    for w in windows:
        occ = maintenance.occurrence(w, now)
        (active if occ and occ[0] <= now else upcoming if occ else past).append((w, occ))
    upcoming.sort(key=lambda x: x[1][0])

    def scope(w):
        if w["asset_id"]:
            a = assets.get(w["asset_id"])
            return f"Host {esc(a['label'] or a['ip']) if a else '–'}"
        if w["monitor_id"]:
            m = monitors.get(w["monitor_id"])
            return f"Dienst {esc(m['name']) if m else '–'}"
        if w.get("agent_id"):
            g = agent_rows.get(w["agent_id"])
            return f"Agent {esc(g['name']) if g else '–'}"
        return "<b>Gesamte Organisation</b>"

    def when(w, occ):
        if w["repeat_weekly"]:
            s = w["starts_at"].astimezone(maintenance.local_tz())
            e = w["ends_at"].astimezone(maintenance.local_tz())
            rule = f"jede Woche {WEEKDAY[s.weekday()]} {s:%H:%M} – {WEEKDAY[e.weekday()]} {e:%H:%M}"
            if occ and occ[0] <= now:
                return rule + f"<br><span class='muted'>läuft gerade, bis {occ[1].astimezone(maintenance.local_tz()):%H:%M}</span>"
            return rule + (f"<br><span class='muted'>nächstes Mal {_fmt_local(occ[0])}</span>" if occ else "")
        return f"{_fmt_local(w['starts_at'])} – {_fmt_local(w['ends_at'])}"

    def rows(items, kind):
        out = ""
        for w, occ in items:
            acts = ""
            if can and kind == "active" and not w["repeat_weekly"]:
                acts += f'<form class="inline-form" method="post" action="{b}/maintenance/{w["id"]}/end">{csrf_field(ctx)}<button class="btn sm" type="submit">{icon("check")} Jetzt beenden</button></form>'
            if can:
                acts += f'<form class="inline-form" method="post" action="{b}/maintenance/{w["id"]}/delete" data-confirm="Wartungsfenster „{esc(w["title"])}“ löschen?" data-confirm-ok="Löschen">{csrf_field(ctx)}<button class="btn sm danger" type="submit">{icon("trash")}</button></form>'
            out += (f"<tr><td><span class='host-name'>{esc(w['title'])}</span><span class='sub'>von {esc(w['created_by'] or '–')}</span></td>"
                    f"<td>{scope(w)}</td><td>{when(w, occ)}</td><td class='num' style='white-space:nowrap'>{acts}</td></tr>")
        return out

    def table(title, eyebrow, items, kind, empty):
        return f"""<section class="card"><div class="card-head"><div><span class="eyebrow">{eyebrow}</span><h2>{title}</h2></div></div>
<div class="table-wrap"><table><thead><tr><th>Titel</th><th>Gilt für</th><th>Zeitraum</th><th class="num">Aktion</th></tr></thead>
<tbody>{rows(items, kind) or f"<tr><td colspan=4><div class='empty'>{empty}</div></td></tr>"}</tbody></table></div></section>"""

    opts = '<option value="">Gesamte Organisation</option>'
    if assets:
        opts += '<optgroup label="Host (inkl. zugeordneter Dienste)">' + "".join(
            f'<option value="a:{a["id"]}">{esc(a["label"] or a["ip"])} · {esc(a["ip"])}</option>' for a in assets.values()) + "</optgroup>"
    if monitors:
        opts += '<optgroup label="Einzelner Dienst">' + "".join(
            f'<option value="m:{m["id"]}">{esc(m["name"])}</option>' for m in monitors.values()) + "</optgroup>"
    if agent_rows:
        opts += '<optgroup label="Agent (Schwellwerte und Dienste)">' + "".join(
            f'<option value="g:{g["id"]}">{esc(g["name"])} · {esc(g["hostname"])}</option>' for g in agent_rows.values()) + "</optgroup>"
    start = now.replace(second=0, microsecond=0)
    form = f"""<section class="card"><div class="card-head"><div><span class="eyebrow">Planen</span><h2>Wartungsfenster anlegen</h2></div></div>
<form method="post" action="{b}/maintenance">{csrf_field(ctx)}
<div class="form-grid">
<label class="field full">Titel<input name="title" required maxlength="120" placeholder="z. B. Firmware-Update Proxmox-Cluster"></label>
<label class="field">Beginn<input name="starts" type="datetime-local" required value="{_local_input(start)}"></label>
<label class="field">Ende<input name="ends" type="datetime-local" required value="{_local_input(start + timedelta(hours=1))}"></label>
<label class="field full">Gilt für<select name="target">{opts}</select></label>
</div>
<div class="check-row"><label><input type="checkbox" name="repeat_weekly" value="1"> Jede Woche wiederholen (z. B. nächtliche Sicherung, Neustart-Fenster)</label></div>
<p style="margin-top:14px"><button class="btn primary" type="submit">{icon('plus')} Wartungsfenster speichern</button>
<span class="muted" style="font-size:.8rem">&nbsp; Zeiten in Ortszeit ({esc(str(maintenance.local_tz()))}).</span></p>
</form></section>""" if can else ""
    body = f"""{page_head(f"{esc(org.org_name)} · Betrieb", "Wartung",
                          "Geplante Arbeiten: Prüfungen laufen weiter, Ausfälle werden erfasst, aber nicht gemeldet.")}
{flash(request)}
{table("Läuft gerade", "Aktiv", active, "active", "Gerade läuft keine Wartung.")}
{form}
{table("Geplant &amp; wiederkehrend", "Demnächst", upcoming, "upcoming", "Keine geplanten Wartungsfenster.")}
{table("Abgeschlossen", "Verlauf", past[:10], "past", "Noch keine abgeschlossenen Wartungsfenster.")}"""
    return page(ctx, "Wartung", body, org=org, active="maintenance")


def _target(org_id: int, raw: str) -> tuple[int | None, int | None, int | None]:
    """'a:<id>' Host, 'm:<id>' Dienst, 'g:<id>' Agent, '' Organisation → (asset_id, monitor_id, agent_id)."""
    if raw.startswith("a:") and raw[2:].isdigit() and repo.get_asset(org_id, int(raw[2:])):
        return int(raw[2:]), None, None
    if raw.startswith("m:") and raw[2:].isdigit() and db.one("SELECT 1 AS x FROM monitors WHERE id=%s AND organization_id=%s", (int(raw[2:]), org_id)):
        return None, int(raw[2:]), None
    if raw.startswith("g:") and raw[2:].isdigit() and db.one("SELECT 1 AS x FROM agents WHERE id=%s AND organization_id=%s", (int(raw[2:]), org_id)):
        return None, None, int(raw[2:])
    if raw:
        raise maintenance.MaintenanceError("Ziel nicht gefunden.")
    return None, None, None


def _create_window(org_id: int, ctx: Ctx, title: str, starts: datetime, ends: datetime, repeat: bool,
                   asset_id: int | None, monitor_id: int | None, agent_id: int | None = None) -> int:
    title = maintenance.validate(title, starts, ends, repeat)
    with db.tx() as con:
        wid = con.execute(
            """INSERT INTO maintenance_windows (organization_id, title, starts_at, ends_at, repeat_weekly, asset_id, monitor_id,
                                               agent_id, created_by)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id""",
            (org_id, title, starts, ends, repeat, asset_id, monitor_id, agent_id, ctx.user["email"])).fetchone()["id"]
    audit.write("maintenance.created", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="maintenance", object_id=wid,
                details={"titel": title, "woechentlich": repeat})
    statuspage.invalidate()
    return int(wid)


@router.post("/o/{org_id}/maintenance")
async def maintenance_create(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MANAGE)
    form = await request.form()
    try:
        asset_id, monitor_id, agent_id = _target(org_id, str(form.get("target", "")))
        _create_window(org_id, ctx, str(form.get("title", "")), maintenance.parse_local(str(form.get("starts", ""))),
                       maintenance.parse_local(str(form.get("ends", ""))), form.get("repeat_weekly") == "1", asset_id, monitor_id, agent_id)
    except maintenance.MaintenanceError as exc:
        return redirect(f"/o/{org_id}/maintenance", err=str(exc))
    return redirect(f"/o/{org_id}/maintenance", msg="maint_saved")


@router.post("/o/{org_id}/maintenance/quick")
async def maintenance_quick(org_id: int, request: Request):
    """„Wartung für 1 h“ direkt von der Host-/Dienst-Seite."""
    ctx, org = await org_ctx(request, org_id, authz.MANAGE)
    form = await request.form()
    back = str(form.get("back", f"/o/{org_id}/maintenance"))
    if not back.startswith(f"/o/{org_id}/"):
        back = f"/o/{org_id}/maintenance"
    minutes = int(form.get("minutes", "60")) if str(form.get("minutes", "60")).isdigit() else 60
    minutes = max(15, min(minutes, 24 * 60))
    try:
        asset_id, monitor_id, agent_id = _target(org_id, str(form.get("target", "")))
        name = (repo.get_asset(org_id, asset_id)["label"] or repo.get_asset(org_id, asset_id)["ip"]) if asset_id else \
               db.one("SELECT name FROM monitors WHERE id=%s", (monitor_id,))["name"] if monitor_id else \
               db.one("SELECT name FROM agents WHERE id=%s", (agent_id,))["name"] if agent_id else org.org_name
        now = datetime.now(timezone.utc)
        _create_window(org_id, ctx, f"Wartung {name}", now, now + timedelta(minutes=minutes), False, asset_id, monitor_id, agent_id)
    except maintenance.MaintenanceError as exc:
        return redirect(back, err=str(exc))
    return redirect(back, msg="maint_saved")


@router.post("/o/{org_id}/maintenance/{wid}/end")
async def maintenance_end(org_id: int, wid: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MANAGE)
    with db.tx() as con:
        n = con.execute("""UPDATE maintenance_windows SET ends_at = greatest(starts_at + interval '1 second', now())
                           WHERE id = %s AND organization_id = %s AND NOT repeat_weekly""", (wid, org_id)).rowcount
    if n:
        audit.write("maintenance.ended", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="maintenance", object_id=wid)
        statuspage.invalidate()
    return redirect(f"/o/{org_id}/maintenance", msg="maint_ended")


@router.post("/o/{org_id}/maintenance/{wid}/delete")
async def maintenance_delete(org_id: int, wid: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MANAGE)
    with db.tx() as con:
        n = con.execute("DELETE FROM maintenance_windows WHERE id = %s AND organization_id = %s", (wid, org_id)).rowcount
    if n:
        audit.write("maintenance.deleted", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="maintenance", object_id=wid)
        statuspage.invalidate()
    return redirect(f"/o/{org_id}/maintenance", msg="deleted")


def quick_maintenance_button(ctx: Ctx, org: authz.OrgAccess, target: str, back: str) -> str:
    if not org.can(authz.MANAGE):
        return ""
    return (f'<form class="inline-form" method="post" action="/o/{org.org_id}/maintenance/quick">{csrf_field(ctx)}'
            f'<input type="hidden" name="target" value="{esc(target)}"><input type="hidden" name="back" value="{esc(back)}">'
            f'<input type="hidden" name="minutes" value="60"><button class="btn" type="submit" title="Für 60 Minuten keine Benachrichtigungen">'
            f'{icon("tool")} Wartung 1 h</button></form>')


# --------------------------------------------------------------------------- Statusseite

@router.get("/o/{org_id}/statuspage", response_class=HTMLResponse)
async def statuspage_settings(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MEMBERS)
    o = repo.get_organization(org_id)
    b = f"/o/{org_id}"
    link = f"{get_settings().public_url}/status/{o['status_token']}" if o["status_token"] else ""
    assets = repo.list_assets(org_id)
    monitors = repo.list_monitors(org_id)
    a_list = "".join(f'<label><input type="checkbox" name="asset" value="{a["id"]}"{_checked(a["show_on_status"])}> {esc(a["label"] or a["ip"])}'
                     f'{"" if a["label"] else ""} <span class="muted">· {esc(a["ip"])}</span></label>' for a in assets) or '<span class="muted">Keine Hosts.</span>'
    m_list = "".join(f'<label><input type="checkbox" name="monitor" value="{m["id"]}"{_checked(m["show_on_status"])}> {esc(m["name"])}</label>'
                     for m in monitors) or '<span class="muted">Keine Dienste.</span>'
    link_box = (f"""<div class="toolbar" style="margin-top:12px"><input id="status-link" class="mono" readonly value="{esc(link)}">
<button class="btn sm" type="button" data-copy="status-link">Kopieren</button>
<a class="btn sm" href="{esc(link)}" target="_blank" rel="noopener">{icon('external')} Öffnen</a></div>
<form method="post" action="{b}/statuspage/rotate" style="margin-top:10px" data-confirm="Neuen Link erzeugen? Der bisherige Link funktioniert danach nicht mehr." data-confirm-ok="Neuer Link">
{csrf_field(ctx)}<button class="btn sm" type="submit">{icon('refresh')} Neuen Link erzeugen</button></form>""" if link else "")
    body = f"""{page_head(f"{esc(org.org_name)} · Kommunikation", "Statusseite",
                          "Eine öffentliche Seite für Kunden oder Mitbewohner: Läuft alles? Ohne Anmeldung, ohne interne Details.")}
{flash(request)}
<form method="post" action="{b}/statuspage">{csrf_field(ctx)}
<section class="card">
  <div class="card-head"><div><span class="eyebrow">Veröffentlichung</span><h2>{'<span class="pill online">Aktiv</span>' if o['status_enabled'] else '<span class="pill paused">Aus</span>'} Statusseite</h2></div></div>
  <div class="check-row"><label><input type="checkbox" name="enabled" value="1"{_checked(o['status_enabled'])}> Statusseite einschalten</label></div>
  <label class="field" style="margin-top:12px">Überschrift<input name="title" maxlength="80" value="{esc(o['status_title'])}" placeholder="{esc(o['name'])}"></label>
  {link_box}
  <p class="muted" style="font-size:.82rem;margin-top:12px">Angezeigt werden nur Name, Zustand und Verfügbarkeit der letzten 30 Tage – keine IP-Adressen, Ports oder Fehlermeldungen.
  Der Link ist zufällig und nicht erratbar. Zusätzlich gibt es die Daten als JSON unter <code>…/status/&lt;link&gt;.json</code>.</p>
</section>
<section class="card">
  <div class="card-head"><div><span class="eyebrow">Inhalt</span><h2>Was wird angezeigt?</h2></div></div>
  <h3 style="margin:6px 0 0;font-size:.95rem">Hosts</h3><div class="check-list">{a_list}</div>
  <h3 style="margin:18px 0 0;font-size:.95rem">Dienste</h3><div class="check-list">{m_list}</div>
  <p style="margin-top:18px"><button class="btn primary" type="submit">{icon('check')} Speichern</button></p>
</section>
</form>"""
    return page(ctx, "Statusseite", body, org=org, active="statuspage")


@router.post("/o/{org_id}/statuspage")
async def statuspage_save(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MEMBERS)
    form = await request.form()
    enabled = form.get("enabled") == "1"
    title = str(form.get("title", "")).strip()[:80]
    a_ids = [int(x) for x in form.getlist("asset") if str(x).isdigit()]
    m_ids = [int(x) for x in form.getlist("monitor") if str(x).isdigit()]
    with db.tx() as con:
        con.execute("""UPDATE organizations SET status_enabled = %s, status_title = %s,
                       status_token = COALESCE(status_token, %s), updated_at = now() WHERE id = %s""",
                    (enabled, title, statuspage.new_token(), org_id))
        con.execute("UPDATE assets SET show_on_status = (id = ANY(%s)) WHERE organization_id = %s", (a_ids, org_id))
        con.execute("UPDATE monitors SET show_on_status = (id = ANY(%s)) WHERE organization_id = %s", (m_ids, org_id))
    audit.write("statuspage.updated", actor=ctx.user, org_id=org_id, ip=ctx.ip,
                details={"aktiv": enabled, "hosts": len(a_ids), "dienste": len(m_ids)})
    statuspage.invalidate()
    return redirect(f"/o/{org_id}/statuspage", msg="status_saved")


@router.post("/o/{org_id}/statuspage/rotate")
async def statuspage_rotate(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MEMBERS)
    with db.tx() as con:
        con.execute("UPDATE organizations SET status_token = %s WHERE id = %s", (statuspage.new_token(), org_id))
    audit.write("statuspage.rotated", actor=ctx.user, org_id=org_id, ip=ctx.ip)
    statuspage.invalidate()
    return redirect(f"/o/{org_id}/statuspage", msg="status_rotated")


# --------------------------------------------------------------------------- API-Tokens

def _tokens_page(ctx: Ctx, request: Request, created: str = "", created_name: str = "") -> HTMLResponse:
    rows = "".join(
        f"""<tr><td><span class="host-name">{esc(t['name'])}</span><span class="sub mono">{esc(t['prefix'])}…</span></td>
<td>{esc(t['org_name'] or 'alle meine Organisationen')}</td><td>{esc(tokens.SCOPES[t['scope']])}</td>
<td><span class="muted">{fmt_dt(t['expires_at']) if t['expires_at'] else 'läuft nicht ab'}</span></td>
<td><span class="muted">{fmt_ago(t['last_used_at']) + ' · ' + esc(t['last_used_ip']) if t['last_used_at'] else 'noch nie'}</span></td>
<td class="num"><form class="inline-form" method="post" action="/account/tokens/{t['id']}/revoke" data-confirm="Token „{esc(t['name'])}“ widerrufen? Programme, die es nutzen, verlieren sofort den Zugriff." data-confirm-ok="Widerrufen">
{csrf_field(ctx)}<button class="btn sm danger" type="submit">Widerrufen</button></form></td></tr>"""
        for t in tokens.list_for_user(ctx.user["id"]))
    org_opts = '<option value="">Alle meine Organisationen</option>' + "".join(
        f'<option value="{o["id"]}">{esc(o["name"])}</option>' for o in ctx.orgs)
    once = (f"""<section class="card"><div class="notice ok">{icon('key')}<div><b>Token „{esc(created_name)}“ erstellt.</b>
Kopiere es jetzt – es wird <b>nur dieses eine Mal</b> angezeigt. Neacon speichert nur einen Hash.</div></div>
<div class="toolbar" style="margin-top:14px"><input id="new-token" class="mono token-once" readonly value="{esc(created)}">
<button class="btn sm" type="button" data-copy="new-token">Kopieren</button></div>
<p class="muted" style="font-size:.85rem;margin-top:10px">In Neacon Desktop: <i>System &amp; Info → Neacon Server verbinden</i> → Adresse <code>{esc(get_settings().public_url)}</code> und dieses Token eintragen.</p></section>"""
            if created else "")
    body = f"""{page_head("Konto", "API-Tokens", "Zugang für Neacon Desktop, Skripte oder Home Assistant – ohne dein Passwort weiterzugeben.",
                          f'<a class="btn" href="/account">{icon("back")} Konto</a>')}
{flash(request)}
{once}
<section class="card">
  <div class="card-head"><div><span class="eyebrow">Aktiv</span><h2>Meine Tokens</h2></div></div>
  <div class="table-wrap"><table><thead><tr><th>Name</th><th>Organisation</th><th>Umfang</th><th>Gültig bis</th><th>Zuletzt benutzt</th><th class="num">Aktion</th></tr></thead>
  <tbody>{rows or "<tr><td colspan=6><div class='empty'>Noch keine Tokens.</div></td></tr>"}</tbody></table></div>
</section>
<section class="card">
  <div class="card-head"><div><span class="eyebrow">Neu</span><h2>Token erstellen</h2></div></div>
  <form method="post" action="/account/tokens">{csrf_field(ctx)}
  <div class="form-grid">
    <label class="field">Name<input name="name" required maxlength="80" placeholder="z. B. Neacon Desktop · Büro-PC"></label>
    <label class="field">Organisation<select name="org">{org_opts}</select></label>
    <label class="field">Umfang<select name="scope">{''.join(f'<option value="{k}">{v}</option>' for k, v in tokens.SCOPES.items())}</select></label>
    <label class="field">Gültigkeit<select name="days"><option value="90">90 Tage</option><option value="30">30 Tage</option><option value="365">1 Jahr</option><option value="0">unbegrenzt</option></select></label>
    <label class="field full">Dein Passwort zur Bestätigung<input name="password" type="password" required autocomplete="current-password"></label>
  </div>
  <p class="muted" style="font-size:.82rem;margin-top:10px">Ein Token hat höchstens deine Rechte, gilt nur für die API (<code>/api/v1</code>) und kann weder Benutzer noch Einstellungen ändern.</p>
  <p style="margin-top:14px"><button class="btn primary" type="submit">{icon('key')} Token erstellen</button></p>
  </form>
</section>"""
    resp = page(ctx, "API-Tokens", body)
    resp.headers["Cache-Control"] = "no-store"
    return resp


@router.get("/account/tokens", response_class=HTMLResponse)
async def tokens_page(request: Request):
    ctx = await get_ctx(request)
    return _tokens_page(ctx, request)


@router.post("/account/tokens", response_class=HTMLResponse)
async def tokens_create(request: Request):
    ctx = await get_ctx(request)
    form = await request.form()
    u = repo.get_user(ctx.user["id"])
    ok, _ = verify_password(u["password_hash"], str(form.get("password", "")))
    if not ok:
        audit.write("token.created", actor=ctx.user, ip=ctx.ip, outcome="denied", details={"grund": "Passwort falsch"})
        return redirect("/account/tokens", err="Passwort falsch.")
    org_raw = str(form.get("org", ""))
    days = tokens.EXPIRY_DAYS.get(str(form.get("days", "90")), 90)
    try:
        tid, raw = tokens.create(ctx.user["id"], str(form.get("name", "")), int(org_raw) if org_raw.isdigit() else None,
                                 str(form.get("scope", "read")), days)
    except tokens.TokenError as exc:
        return redirect("/account/tokens", err=str(exc))
    audit.write("token.created", actor=ctx.user, org_id=int(org_raw) if org_raw.isdigit() else None, ip=ctx.ip,
                object_type="token", object_id=tid, details={"name": str(form.get("name", ""))[:80], "umfang": str(form.get("scope"))})
    return _tokens_page(ctx, request, created=raw, created_name=str(form.get("name", ""))[:80])


@router.post("/account/tokens/{token_id}/revoke")
async def tokens_revoke(token_id: int, request: Request):
    ctx = await get_ctx(request)
    if tokens.revoke(ctx.user["id"], token_id):
        audit.write("token.revoked", actor=ctx.user, ip=ctx.ip, object_type="token", object_id=token_id)
    return redirect("/account/tokens", msg="token_revoked")
