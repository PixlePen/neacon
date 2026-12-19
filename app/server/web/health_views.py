"""0.9.7: Problemerkennung – Einstellungen je Organisation, Dienste ausnehmen, Problemkarte auf der Agentenseite."""
from __future__ import annotations

from fastapi import APIRouter, Request

from ...templates import esc, icon
from .. import alerts, audit, authz, health
from .common import Ctx, csrf_field, fmt_ago, redirect
from .org_views import org_ctx

router = APIRouter()

SEV_PILL = {"critical": ("offline", "Kritisch"), "warning": ("warning", "Warnung"), "info": ("info", "Info")}


def sev_pill(sev: str) -> str:
    cls, label = SEV_PILL.get(sev, ("unknown", sev))
    return f'<span class="pill {cls}">{label}</span>'


def settings_card(ctx: Ctx, org_id: int) -> str:
    cfg = health.settings(org_id)
    b = f"/o/{org_id}"
    checks = "".join(f'<label><input type="checkbox" name="{k}" value="1"{" checked" if cfg[k] else ""}> {esc(label)}</label>'
                     for k, label in health.CHECKS.items())
    defaults = ", ".join(health.DEFAULT_EXCLUDE)
    return f"""<section class="card" id="problemerkennung"><div class="card-head"><div><span class="eyebrow">Agenten-Berichte</span>
<h2>Problemerkennung</h2></div></div>
<p class="muted" style="font-size:.85rem;margin-top:0">Zusätzlich zu den Schwellwerten erkennt Neacon aus den Berichten der Agenten
(ab Version 0.9.7): Autostart-Dienste, die nicht laufen, ausstehende Updates und Neustarts, geplante und unerwartete Neustarts,
abweichende Systemzeit, fehlende Messwerte sowie unter Windows einen ausgeschalteten Virenschutz, veraltete Virensignaturen und
eine ausgeschaltete Firewall. Info-Meldungen erscheinen in der Problemliste; benachrichtigt wird nur, wer beim Kanal „Info“ anhakt.</p>
<form method="post" action="{b}/health/settings">{csrf_field(ctx)}
<div class="check-row check-col">{checks}</div>
<div class="form-grid" style="margin-top:12px">
<label class="field">Erlaubte Uhrzeitabweichung (Sekunden)<input name="clock_seconds" inputmode="numeric" value="{cfg['clock_seconds']}">
<span class="hint">Standard 60 s. Darüber meldet Neacon eine Warnung.</span></label>
<label class="field">Ausgenommene Dienste (ein Name pro Zeile, * als Platzhalter)<textarea name="exclude" rows="4" class="mono"
 placeholder="z. B. MeinUpdater&#10;Backup*">{esc(chr(10).join(cfg['exclude']))}</textarea>
<span class="hint">Dienstname (nicht Anzeigename) bzw. systemd-Unit ohne „.service“. Gilt für alle Geräte dieser Organisation.</span></label>
</div>
<div class="check-row"><label><input type="checkbox" name="exclude_defaults" value="1"{" checked" if cfg["exclude_defaults"] else ""}>
Bekannte Dienste ausnehmen, die sich planmäßig selbst beenden</label></div>
<p class="hint mono" style="font-size:.72rem">{esc(defaults)}</p>
<p style="margin-top:12px"><button class="btn primary sm" type="submit">{icon('check')} Speichern</button></p>
</form></section>"""


@router.post("/o/{org_id}/health/settings")
async def save_settings(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    form = await request.form()
    values = {k: form.get(k) == "1" for k in health.CHECKS}
    values["exclude_defaults"] = form.get("exclude_defaults") == "1"
    values["clock_seconds"] = str(form.get("clock_seconds") or "60")
    values["exclude"] = str(form.get("exclude") or "")
    new = health.save_settings(org_id, values)
    health.recheck_org(org_id)
    audit.write("health.settings", actor=ctx.user, org_id=org_id, ip=ctx.ip,
                details={**{k: new[k] for k in health.CHECKS}, "ausnahmen": len(new["exclude"])})
    return redirect(f"/o/{org_id}/triggers#problemerkennung", msg="saved")


@router.post("/o/{org_id}/health/exclude")
async def exclude_service(org_id: int, request: Request):
    ctx, org = await org_ctx(request, org_id, authz.AGENTS)
    form = await request.form()
    name = str(form.get("name") or "").strip()
    back = str(form.get("back") or "")
    back = back if back.startswith(f"/o/{org_id}/") else f"/o/{org_id}/"
    if not name or not health.NAME_RE.match(name):
        return redirect(back, err="Ungültiger Dienstname.")
    health.add_exclusion(org_id, name)
    health.recheck_org(org_id)
    audit.write("health.exclude", actor=ctx.user, org_id=org_id, ip=ctx.ip, details={"dienst": name})
    return redirect(back, msg="saved")


def agent_problems_card(ctx: Ctx, org, a: dict) -> str:
    """Offene Probleme dieses Geräts (alle Arten) – oben auf der Agentenseite."""
    b = f"/o/{org.org_id}"
    mine = [p for p in alerts.problem_list(org.org_id) if p["kind"] in ("agent", "metric") and p["href"] == f"{b}/agents/{a['id']}"]
    rows = ""
    for p in mine:
        btn = ""
        if p["service"] and org.can(authz.AGENTS):
            btn = (f'<form class="inline-form" method="post" action="{b}/health/exclude" data-confirm="Dienst „{esc(p["service"])}“ '
                   f'für alle Geräte dieser Organisation von der Prüfung ausnehmen?" data-confirm-ok="Ausnehmen">{csrf_field(ctx)}'
                   f'<input type="hidden" name="name" value="{esc(p["service"])}"><input type="hidden" name="back" value="{b}/agents/{a["id"]}">'
                   f'<button class="btn sm ghost" type="submit" title="Diesen Dienst künftig nicht mehr prüfen">Ausnehmen</button></form>')
        state = ("still" if p["quiet"] else f"bestätigt · {esc(p['acked_by'])}" if p["acked"] else "unbestätigt")
        rows += (f"<tr><td>{sev_pill(p['severity'])}</td><td>{esc(p['problem'])}</td><td class='num'>{esc(p['duration'])}"
                 f"<span class='sub'>{esc(p['opened'])}</span></td><td class='muted'>{state}</td><td class='num'>{btn}</td></tr>")
    h = a.get("health") or {}
    meta = []
    if a.get("health_at"):
        meta.append(f"letzter Gesundheitsbericht {fmt_ago(a['health_at'])}")
    elif a.get("status") == "active":
        meta.append("noch kein Gesundheitsbericht – Agent ab 0.9.7 nötig für Dienste, Virenschutz und Firewall")
    if a.get("clock_skew") is not None:
        meta.append(f"Uhrzeit {'+' if a['clock_skew'] > 0 else '±' if a['clock_skew'] == 0 else '−'}{abs(a['clock_skew'])} s zum Server")
    if h.get("security") and isinstance(h["security"].get("defender"), dict) and h["security"]["defender"].get("age") is not None:
        meta.append(f"Defender-Signaturen {h['security']['defender']['age']} Tage alt")
    body = (f'<div class="table-wrap"><table><thead><tr><th>Stufe</th><th>Problem</th><th class="num">Seit</th><th>Status</th><th></th></tr></thead>'
            f'<tbody>{rows}</tbody></table></div>' if rows else
            '<p class="ok-line">' + icon("check") + ' Keine offenen Probleme auf diesem Gerät.</p>')
    return f"""<section class="card" style="margin-top:20px"><div class="card-head"><div><span class="eyebrow">Problemerkennung</span>
<h2>Probleme dieses Geräts</h2></div><a class="btn sm ghost" href="{b}/triggers#problemerkennung">{icon('gauge')} Einstellungen</a></div>
{body}<p class="muted mono" style="font-size:.75rem;margin-top:8px">{esc(' · '.join(meta))}</p></section>"""
