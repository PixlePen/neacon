"""0.9.4: Skriptbibliothek – verwalten, ausführen, Ergebnisse ansehen."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse

from ...templates import esc, icon
from urllib.parse import quote

from .. import audit, authz, db, script_catalog as CAT, scripts as S
from .common import Ctx, csrf_field, flash, fmt_ago, fmt_dt, page, page_head, redirect
from .org_views import org_ctx

router = APIRouter()
RUN_PILL = {"wartet": "unknown", "läuft": "warning", "fertig": "online", "fehler": "offline", "abgelaufen": "paused",
            "abgelehnt": "offline"}


def _pill(state: str) -> str:
    return f'<span class="pill {RUN_PILL.get(state, "unknown")}">{esc(state)}</span>'


def _runs_table(org_id: int, rows: list[dict], with_script: bool = True, with_agent: bool = True) -> str:
    b = f"/o/{org_id}"
    body = "".join(
        f"<tr class='clickable' data-href='{b}/scripts/runs/{r['id']}'><td>{fmt_dt(r['created_at'])}</td>"
        + (f"<td>{esc(r['script_name'])}</td>" if with_script else "")
        + (f"<td>{esc(r['agent_name'] or '–')}</td>" if with_agent else "")
        + f"<td>{_pill(r['state'])}</td><td class='mono'>{'' if r['exit_code'] is None else r['exit_code']}</td>"
          f"<td>{esc(r['started_by'])}</td></tr>" for r in rows)
    cols = "<th>Start</th>" + ("<th>Skript</th>" if with_script else "") + ("<th>Gerät</th>" if with_agent else "") + \
        "<th>Ergebnis</th><th>Code</th><th>Von</th>"
    return (f"<div class='table-wrap'><table><thead><tr>{cols}</tr></thead><tbody>"
            f"{body or '<tr><td colspan=6><div class=empty>Noch keine Läufe.</div></td></tr>'}</tbody></table></div>")


def _off_notice(ctx: Ctx, org) -> str:
    b = f"/o/{org.org_id}"
    btn = ""
    if org.can(authz.MEMBERS):
        btn = (f'<form class="inline-form" method="post" action="{b}/scripts/settings" style="margin-top:10px">{csrf_field(ctx)}'
               f'<input type="hidden" name="enabled" value="1"><button class="btn primary sm" type="submit">{icon("play")} Skripte einschalten</button></form>')
    return (f'<div class="notice">{icon("about")}<div><b>Skripte sind für diese Organisation ausgeschaltet.</b> Eingeschaltet können '
            f'Techniker und Org-Admins Skripte auf den Geräten ausführen – unter Windows als SYSTEM, unter Linux als root. '
            f'Jeder Auftrag ist vom Server signiert und steht im Audit-Log. {"" if btn else "Einschalten kann ein Org-Admin."}{btn}</div></div>')


@router.get("/o/{org_id}/scripts", response_class=HTMLResponse)
async def scripts_page(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    b = f"/o/{org_id}"
    on = S.enabled(org_id)
    rows = "".join(
        f"<tr class='clickable' data-href='{b}/scripts/{s['id']}'><td><span class='host-name'>{esc(s['name'])}</span>"
        + (" <span class='tag'>Katalog</span>" if s.get("catalog_key") else "") +
        f"<span class='sub'>{esc(s['description'])}</span></td><td>{esc(S.SHELLS[s['shell']][0])}</td>"
        f"<td>{fmt_ago(s['last_run']) if s['last_run'] else '–'}</td><td>{fmt_dt(s['updated_at'])} · {esc(s['updated_by'])}</td></tr>"
        for s in S.list_scripts(org_id))
    toggle = ""
    if org.can(authz.MEMBERS) and on:
        toggle = (f'<form class="inline-form" method="post" action="{b}/scripts/settings" data-confirm="Skripte ausschalten? Wartende Aufträge laufen ab." '
                  f'data-confirm-ok="Ausschalten">{csrf_field(ctx)}<input type="hidden" name="enabled" value="0">'
                  f'<button class="btn ghost" type="submit">{icon("pause")} Skripte ausschalten</button></form>')
    actions = toggle + (f'<a class="btn" href="{b}/scripts/catalog">{icon("folder")} Skriptkatalog</a>'
                        f'<a class="btn primary" href="{b}/scripts/new">{icon("plus")} Neues Skript</a>')
    examples = ""
    if not rows:
        examples = f'<a class="btn sm" href="{b}/scripts/catalog">{icon("folder")} {len(CAT.CATALOG)} fertige Skripte im Katalog</a>'
    body = f"""{page_head(f"{esc(org.org_name)} · Geräte", "Skripte",
                          "PowerShell-, cmd- und Bash-Skripte zentral ablegen und auf Geräten ausführen – mit Ausgabe, Rückgabewert und Protokoll.",
                          actions)}
{flash(request)}{'' if on else _off_notice(ctx, org)}
<section class="card"><div class="card-head"><div><span class="eyebrow">Bibliothek</span><h2>Skripte</h2></div>{examples}</div>
<div class="table-wrap"><table><thead><tr><th>Name</th><th>Sprache</th><th>Zuletzt ausgeführt</th><th>Geändert</th></tr></thead>
<tbody>{rows or "<tr><td colspan=4><div class='empty'><div class='big'>$ neacon scripts</div>Noch keine Skripte.</div></td></tr>"}</tbody></table></div></section>
<section class="card"><div class="card-head"><div><span class="eyebrow">Protokoll</span><h2>Letzte Läufe</h2></div></div>
{_runs_table(org_id, S.runs(org_id, limit=30))}</section>"""
    return page(ctx, "Skripte", body, org=org, active="scripts")


def _form(ctx: Ctx, org_id: int, s: dict | None) -> str:
    s = s or {"name": "", "description": "", "shell": "powershell", "body": "", "timeout_seconds": 300}
    opts = "".join(f'<option value="{k}"{" selected" if k == s["shell"] else ""}>{esc(v[0])} ({v[1].capitalize()})</option>'
                   for k, v in S.SHELLS.items())
    action = f"/o/{org_id}/scripts/{s['id']}" if s.get("id") else f"/o/{org_id}/scripts"
    return f"""<form method="post" action="{action}">{csrf_field(ctx)}
<div class="form-grid">
<label class="field">Name<input name="name" required maxlength="80" value="{esc(s['name'])}"></label>
<label class="field">Sprache<select name="shell">{opts}</select></label>
<label class="field full">Beschreibung<input name="description" maxlength="300" value="{esc(s['description'])}" placeholder="Wofür ist das Skript?"></label>
<label class="field full">Skript<textarea name="body" rows="16" class="mono code-edit" spellcheck="false" required>{esc(s['body'])}</textarea>
<span class="hint">Läuft unter Windows als SYSTEM, unter Linux als root – ohne Benutzeroberfläche. Ausgabe bis 64 KB wird gespeichert.</span></label>
<label class="field">Zeitlimit (Sekunden)<input name="timeout" type="number" min="5" max="3600" value="{s['timeout_seconds']}"></label>
</div>
<p style="margin-top:14px"><button class="btn primary" type="submit">{icon('check')} Speichern</button></p></form>"""


@router.get("/o/{org_id}/scripts/new", response_class=HTMLResponse)
async def script_new(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    body = f"""{page_head(f"{esc(org.org_name)} · Skripte", "Neues Skript", "", f'<a class="btn ghost" href="/o/{org_id}/scripts">{icon("back")} Zurück</a>')}
{flash(request)}<section class="card">{_form(ctx, org_id, None)}</section>"""
    return page(ctx, "Neues Skript", body, org=org, active="scripts")


@router.post("/o/{org_id}/scripts")
async def script_create(org_id: int, request: Request):
    return await _save(org_id, request, None)


@router.post("/o/{org_id}/scripts/examples")
async def script_examples(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    n = S.add_examples(org_id, ctx.user["email"])
    audit.write("script.saved", actor=ctx.user, org_id=org_id, ip=ctx.ip, details={"beispiele": n})
    return redirect(f"/o/{org_id}/scripts", msg="saved")


@router.post("/o/{org_id}/scripts/run")
async def script_run_selected(org_id: int, request: Request):
    """Von der Agentenseite: Skript aus der Auswahl auf diesem Gerät ausführen."""
    raw = str((await request.form()).get("script", ""))
    if not raw.isdigit():
        return redirect(f"/o/{org_id}/scripts", err="Bitte ein Skript wählen.")
    return await script_run(org_id, int(raw), request)


@router.post("/o/{org_id}/scripts/settings")
async def script_settings(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.MEMBERS)
    on = str((await request.form()).get("enabled")) == "1"
    with db.tx() as con:
        con.execute("UPDATE organizations SET scripts_enabled = %s WHERE id = %s", (on, org_id))
        if not on:
            con.execute("""UPDATE agent_jobs SET state = 'cancelled', finished_at = now()
                           WHERE organization_id = %s AND kind = 'script' AND state = 'queued'""", (org_id,))
    S.sync_expired()
    audit.write("script.settings", actor=ctx.user, org_id=org_id, ip=ctx.ip, details={"aktiv": on})
    return redirect(f"/o/{org_id}/scripts", msg="saved")


async def _save(org_id: int, request: Request, script_id: int | None):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    form = await request.form()
    back = f"/o/{org_id}/scripts/{script_id}" if script_id else f"/o/{org_id}/scripts/new"
    try:
        data = S.validate(form.get("name", ""), form.get("description", ""), str(form.get("shell", "")), form.get("body", ""),
                          form.get("timeout", 300))
        sid = S.save(org_id, data, ctx.user["email"], script_id)
    except S.ScriptError as exc:
        return redirect(back, err=str(exc))
    import hashlib
    audit.write("script.saved", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="script", object_id=sid,
                details={"name": data["name"], "sprache": data["shell"], "sha256": hashlib.sha256(data["body"].encode()).hexdigest()[:16]})
    return redirect(f"/o/{org_id}/scripts/{sid}", msg="saved")


def _agent_picker(org_id: int, script: dict) -> str:
    agents = db.all_("SELECT * FROM agents WHERE organization_id = %s ORDER BY lower(name)", (org_id,))
    rows = ""
    for a in agents:
        why = S.eligible(a, script["shell"])
        if why.startswith("nur "):
            continue
        online = "online" if a["online"] else "paused"
        rows += (f"<label class='pick{' disabled' if why else ''}'><input type='checkbox' name='agents' value='{a['id']}'"
                 f"{' disabled' if why else ''}> <span class='pill {online}' style='font-size:.6rem'>{'online' if a['online'] else 'offline'}</span> "
                 f"<b>{esc(a['name'])}</b> <span class='muted'>{esc(a['hostname'])}{(' · ' + esc(why)) if why else ''}</span></label>")
    return rows or "<p class='muted'>Kein passendes Gerät für diese Skriptsprache.</p>"


PLATFORM_LABEL = {"windows": "Windows", "linux": "Linux"}


@router.get("/o/{org_id}/scripts/catalog", response_class=HTMLResponse)
async def catalog_page(org_id: int, request: Request, p: str = ""):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    b = f"/o/{org_id}"
    p = p if p in PLATFORM_LABEL else ""
    state = S.catalog_state(org_id)
    tabs = "".join(f'<a class="btn sm{" primary" if p == k else " ghost"}" href="{b}/scripts/catalog{("?p=" + k) if k else ""}">{lbl}</a>'
                   for k, lbl in (("", "Alle"), ("windows", "Windows"), ("linux", "Linux")))
    sections = ""
    for cat, items in CAT.grouped(p):
        cards = ""
        for e in items:
            st = state.get(e["key"])
            if st:
                status = (f'<a class="btn sm ghost" href="{b}/scripts/{st["id"]}">{icon("check")} übernommen</a>'
                          + (' <span class="tag" title="Der Katalog enthält eine neuere Fassung – im Skript aktualisierbar.">neuere Fassung</span>'
                             if st["outdated"] else ""))
                pick = ""
            else:
                status = (f'<button class="btn sm" type="submit" name="key" value="{esc(e["key"])}">{icon("plus")} Übernehmen</button>')
                pick = f'<input type="checkbox" name="keys" value="{esc(e["key"])}" aria-label="auswählen">'
            kind = ('<span class="tag" title="Verändert etwas am Gerät">ändert das Gerät</span>' if e["changes"]
                    else '<span class="tag" title="Liest nur und berichtet">nur prüfen</span>')
            cards += f"""<div class="cat-item"><label class="cat-pick">{pick}</label><div class="cat-main">
<div class="cat-title"><b>{esc(e['name'])}</b> <span class="tag">{esc(S.SHELLS[e['shell']][0])}</span> {kind}</div>
<div class="muted cat-desc">{esc(e['description'])}</div>
<details class="cat-code"><summary>Skript ansehen · Zeitlimit {e['timeout'] // 60 if e['timeout'] >= 60 else e['timeout']} {'min' if e['timeout'] >= 60 else 's'}</summary><pre class="code">{esc(e['body'])}</pre></details>
</div><div class="cat-act">{status}</div></div>"""
        sections += f'<section class="card"><div class="card-head"><div><span class="eyebrow">Kategorie</span><h2>{esc(cat)}</h2></div></div>{cards}</section>'
    body = f"""{page_head(f"{esc(org.org_name)} · Skripte", "Skriptkatalog",
                          "Geprüfte Skripte für Windows und Linux. Übernommen landen sie in der eigenen Bibliothek, lassen sich dort anpassen "
                          "und laufen wie jedes Skript nur auf Auftrag – signiert und protokolliert. Prüf-Skripte melden Auffälligkeiten mit Rückgabewert 1.",
                          f'<a class="btn ghost" href="{b}/scripts">{icon("back")} Bibliothek</a>')}
{flash(request)}
<form method="post" action="{b}/scripts/catalog">{csrf_field(ctx)}
<div class="cat-bar"><div class="cat-tabs">{tabs}</div>
<button class="btn primary sm" type="submit">{icon("plus")} Ausgewählte übernehmen</button></div>
{sections}
</form>"""
    return page(ctx, "Skriptkatalog", body, org=org, active="scripts")


@router.post("/o/{org_id}/scripts/catalog")
async def catalog_adopt(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    form = await request.form()
    keys = [str(form["key"])] if form.get("key") else [str(k) for k in form.getlist("keys")]
    if not keys:
        return redirect(f"/o/{org_id}/scripts/catalog", err="Bitte mindestens ein Skript auswählen.")
    added, skipped = S.adopt(org_id, keys, ctx.user["email"])
    for a in added:
        audit.write("script.saved", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="script", object_id=a["id"],
                    details={"name": a["name"], "katalog": a["key"]})
    if len(added) == 1 and form.get("key"):
        return redirect(f"/o/{org_id}/scripts/{added[0]['id']}", msg="catalog_adopted")
    detail = ("Neu: " + ", ".join(a["name"] for a in added)) if added else "Nichts Neues."
    if skipped:
        detail += f" (schon vorhanden: {', '.join(skipped)})"
    return redirect(f"/o/{org_id}/scripts/catalog?detail={quote(detail[:300])}", msg="catalog_adopted")


@router.get("/o/{org_id}/scripts/{script_id}", response_class=HTMLResponse)
async def script_detail(org_id: int, script_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    s = S.get(org_id, script_id)
    if not s:
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    b = f"/o/{org_id}"
    run_box = _off_notice(ctx, org) if not S.enabled(org_id) else f"""<form method="post" action="{b}/scripts/{script_id}/run">{csrf_field(ctx)}
<p class="muted" style="font-size:.85rem;margin-top:0">Offline-Geräte führen den Auftrag aus, sobald sie sich melden (bis {s['timeout_seconds'] // 60 + 1 + S.GRACE_MINUTES} Minuten).</p>
<div class="picks">{_agent_picker(org_id, s)}</div>
<p style="margin-top:12px"><button class="btn primary" type="submit" data-confirm="„{esc(s['name'])}“ auf den ausgewählten Geräten ausführen?" data-confirm-ok="Ausführen">{icon('play')} Ausführen</button></p></form>"""
    delete = (f'<form class="inline-form" method="post" action="{b}/scripts/{script_id}/delete" data-confirm="Skript „{esc(s["name"])}“ löschen? Das Protokoll bleibt erhalten." '
              f'data-confirm-ok="Löschen">{csrf_field(ctx)}<button class="btn danger" type="submit">{icon("trash")} Löschen</button></form>')
    origin = ""
    entry = CAT.BY_KEY.get(s.get("catalog_key") or "")
    if entry:
        newer = s["body"] != entry["body"] or s["timeout_seconds"] != entry["timeout"]
        origin = (f'<div class="notice">{icon("folder")}<div>Aus dem <a href="{b}/scripts/catalog">Skriptkatalog</a>'
                  + (f' – der Katalog enthält eine andere Fassung (neuer oder hier geändert).'
                     f'<form class="inline-form" method="post" action="{b}/scripts/{script_id}/catalog-refresh" style="margin-top:8px" '
                     f'data-confirm="Skript durch die Katalogfassung ersetzen? Eigene Änderungen gehen verloren." data-confirm-ok="Ersetzen">'
                     f'{csrf_field(ctx)}<button class="btn sm" type="submit">{icon("refresh")} Auf Katalogstand bringen</button></form>'
                     if newer else " – entspricht dem aktuellen Katalogstand.") + "</div></div>")
    body = f"""{page_head(f"{esc(org.org_name)} · Skripte", esc(s['name']), esc(s['description']),
                          f'<a class="btn ghost" href="{b}/scripts">{icon("back")} Zurück</a>{delete}')}
{flash(request)}{origin}
<section class="card"><div class="card-head"><div><span class="eyebrow">Ausführen</span><h2>Auf Geräten starten</h2></div></div>{run_box}</section>
<section class="card"><div class="card-head"><div><span class="eyebrow">Protokoll</span><h2>Läufe dieses Skripts</h2></div></div>
{_runs_table(org_id, S.runs(org_id, script_id=script_id, limit=30), with_script=False)}</section>
<section class="card"><div class="card-head"><div><span class="eyebrow">Bearbeiten</span><h2>Skript</h2></div></div>{_form(ctx, org_id, s)}</section>"""
    return page(ctx, s["name"], body, org=org, active="scripts")


@router.post("/o/{org_id}/scripts/{script_id}")
async def script_update(org_id: int, script_id: int, request: Request):
    return await _save(org_id, request, script_id)


@router.post("/o/{org_id}/scripts/{script_id}/catalog-refresh")
async def script_catalog_refresh(org_id: int, script_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    try:
        data = S.refresh_from_catalog(org_id, script_id, ctx.user["email"])
    except S.ScriptError as exc:
        return redirect(f"/o/{org_id}/scripts/{script_id}", err=str(exc))
    audit.write("script.saved", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="script", object_id=script_id,
                details={"name": data["name"], "katalog": "aktualisiert"})
    return redirect(f"/o/{org_id}/scripts/{script_id}", msg="catalog_refreshed")


@router.post("/o/{org_id}/scripts/{script_id}/delete")
async def script_delete(org_id: int, script_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    s = S.delete(org_id, script_id)
    if s:
        audit.write("script.deleted", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="script", object_id=script_id,
                    details={"name": s["name"]})
    return redirect(f"/o/{org_id}/scripts", msg="deleted")


@router.post("/o/{org_id}/scripts/{script_id}/run")
async def script_run(org_id: int, script_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    s = S.get(org_id, script_id)
    if not s:
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    form = await request.form()
    ids = [int(x) for x in form.getlist("agents") if str(x).isdigit()]
    back = str(form.get("back") or "")
    try:
        run_ids = S.run(org_id, s, ids, ctx.user.get("display_name") or ctx.user["email"])
    except S.ScriptError as exc:
        return redirect(back if back.startswith(f"/o/{org_id}/") else f"/o/{org_id}/scripts/{script_id}", err=str(exc))
    audit.write("script.run", actor=ctx.user, org_id=org_id, ip=ctx.ip, object_type="script", object_id=script_id,
                details={"name": s["name"], "geraete": ids, "laeufe": run_ids})
    if len(run_ids) == 1:
        return redirect(f"/o/{org_id}/scripts/runs/{run_ids[0]}", msg="script_started")
    return redirect(f"/o/{org_id}/scripts/{script_id}", msg="script_started")


@router.get("/o/{org_id}/scripts/runs/{run_id}", response_class=HTMLResponse)
async def run_detail(org_id: int, run_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    r = S.get_run(org_id, run_id)
    if not r:
        raise HTTPException(status_code=404, detail="Nicht gefunden.")
    b = f"/o/{org_id}"
    pending = r["state"] in ("wartet", "läuft")
    reload = "<script>setTimeout(function(){location.reload()},3000)</script>" if pending else ""
    out = esc(r["output"]) if r["output"] else ("<span class='muted'>Wartet auf den Agenten …</span>" if pending else "<span class='muted'>(keine Ausgabe)</span>")
    script_link = f'<a href="{b}/scripts/{r["script_id"]}">{esc(r["script_name"])}</a>' if r["script_id"] else esc(r["script_name"])
    body = f"""{page_head(f"{esc(org.org_name)} · Skriptlauf", f"{esc(r['script_name'])} {_pill(r['state'])}",
                          f"auf {esc(r['agent_name'] or '–')} · gestartet {fmt_dt(r['created_at'])} von {esc(r['started_by'])}",
                          f'<a class="btn ghost" href="{b}/scripts">{icon("back")} Skripte</a>')}
{flash(request)}
<section class="card"><dl class="meta" style="margin-top:0">
<div><dt>Skript</dt><dd>{script_link}</dd></div>
<div><dt>Gerät</dt><dd>{f'<a href="{b}/agents/{r["agent_id"]}">{esc(r["agent_name"])}</a>' if r['agent_id'] else '–'}</dd></div>
<div><dt>Rückgabewert</dt><dd class="mono">{'–' if r['exit_code'] is None else r['exit_code']}</dd></div>
<div><dt>Beendet</dt><dd>{fmt_dt(r['finished_at']) if r['finished_at'] else '–'}</dd></div>
<div><dt>Prüfsumme</dt><dd class="mono" title="SHA-256 des ausgeführten Skripts">{esc(r['body_sha256'][:16])}…</dd></div></dl></section>
<section class="card"><div class="card-head"><div><span class="eyebrow">Ausgabe</span><h2>stdout + stderr</h2></div></div>
<pre class="code script-out">{out}</pre></section>{reload}"""
    return page(ctx, "Skriptlauf", body, org=org, active="scripts")


def agent_scripts_card(ctx: Ctx, org, agent: dict) -> str:
    """Kachel auf der Agentenseite: Skript ausführen + letzte Läufe."""
    if not org.can(authz.AGENTS):
        return ""
    b = f"/o/{org.org_id}"
    if not S.enabled(org.org_id):
        inner = f'<p class="muted" style="margin:0">Skripte sind für diese Organisation ausgeschaltet. <a href="{b}/scripts">Mehr</a></p>'
    else:
        opts = "".join(f'<option value="{s["id"]}">{esc(s["name"])}</option>' for s in S.list_scripts(org.org_id)
                       if S.SHELLS[s["shell"]][1] == agent["platform"])
        why = S.eligible(agent, "powershell" if agent["platform"] == "windows" else "bash")
        if why:
            inner = f'<p class="muted" style="margin:0">Auf diesem Gerät nicht möglich: {esc(why)}.</p>'
        elif not opts:
            inner = f'<p class="muted" style="margin:0">Noch kein Skript für dieses System. <a href="{b}/scripts/new">Skript anlegen</a></p>'
        else:
            inner = (f'<form class="inline-form" method="post" action="{b}/scripts/run">{csrf_field(ctx)}'
                     f'<input type="hidden" name="agents" value="{agent["id"]}"><input type="hidden" name="back" value="{b}/agents/{agent["id"]}">'
                     f'<select name="script" required>{opts}</select> '
                     f'<button class="btn sm primary" type="submit">{icon("play")} Ausführen</button></form>')
        rows = S.runs(org.org_id, agent_id=agent["id"], limit=5)
        if rows:
            inner += _runs_table(org.org_id, rows, with_agent=False)
    return f'<section class="card"><div class="card-head"><div><span class="eyebrow">Skripte</span><h2>Skript ausführen</h2></div></div>{inner}</section>'
