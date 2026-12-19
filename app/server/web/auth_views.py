"""Anmeldung, Zwei-Faktor, Einladungslinks und eigenes Konto."""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from ...templates import esc, icon
from .. import audit, authz, db, repo
from ..security import (PasswordPolicyError, check_password_policy, decrypt, encrypt, hash_password, new_recovery_codes,
                        new_totp_secret, qr_svg, recovery_hash, token_hash, totp_uri, verify_password, verify_totp)
from .common import (Ctx, client_ip, clear_session_cookie, create_session, csrf_field, end_other_sessions, end_session,
                     flash, get_ctx, load_session, page, page_head, redirect, set_session_cookie, fmt_dt)

router = APIRouter()

MAX_FAILED = 5
LOCK_MINUTES = 15
IP_LIMIT = 30          # Versuche pro IP …
IP_WINDOW = 15 * 60    # … in 15 Minuten
GENERIC_FAIL = ("Anmeldung fehlgeschlagen. Bitte E-Mail und Passwort prüfen. "
                "Nach mehreren Fehlversuchen wird das Konto für 15 Minuten gesperrt.")


def throttled(key: str, limit: int = IP_LIMIT, window: int = IP_WINDOW) -> bool:
    """Zählt einen Versuch und meldet, ob das Limit überschritten ist (DB-gestützt, prozessübergreifend)."""
    with db.tx() as con:
        row = con.execute(
            """INSERT INTO auth_throttle (key, count, reset_at) VALUES (%s, 1, now() + make_interval(secs => %s))
               ON CONFLICT (key) DO UPDATE SET
                 count = CASE WHEN auth_throttle.reset_at < now() THEN 1 ELSE auth_throttle.count + 1 END,
                 reset_at = CASE WHEN auth_throttle.reset_at < now() THEN excluded.reset_at ELSE auth_throttle.reset_at END
               RETURNING count""",
            (key, window),
        ).fetchone()
    return row["count"] > limit


def _safe_next(target: str | None) -> str:
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return "/"


def _register_failure(user: dict | None, ip: str, action: str = "auth.login_failed") -> None:
    if not user:
        audit.write(action, ip=ip, outcome="denied", details={"reason": "unbekanntes Konto"})
        return
    with db.tx() as con:
        row = con.execute(
            """UPDATE users SET failed_logins = failed_logins + 1,
                   locked_until = CASE WHEN failed_logins + 1 >= %s THEN now() + make_interval(mins => %s) ELSE locked_until END
               WHERE id = %s RETURNING failed_logins, locked_until""",
            (MAX_FAILED, LOCK_MINUTES, user["id"]),
        ).fetchone()
        audit.write(action, actor=user, ip=ip, outcome="denied", con=con)
        if row["failed_logins"] >= MAX_FAILED:
            con.execute("UPDATE users SET failed_logins = 0 WHERE id = %s", (user["id"],))
            con.execute("DELETE FROM sessions WHERE user_id = %s AND NOT mfa_passed", (user["id"],))
            audit.write("auth.locked", actor=user, ip=ip, outcome="denied", details={"minuten": LOCK_MINUTES}, con=con)


def _login_ok(user: dict, ip: str) -> None:
    with db.tx() as con:
        con.execute("UPDATE users SET failed_logins = 0, locked_until = NULL, last_login_at = now() WHERE id = %s", (user["id"],))
        audit.write("auth.login", actor=user, ip=ip, con=con)


def _locked(user: dict | None) -> bool:
    return bool(user and user["locked_until"] and user["locked_until"] > datetime.now(timezone.utc))


# --------------------------------------------------------------------------- Login

def login_form(request: Request, error: str = "", email: str = "") -> HTMLResponse:
    nxt = esc(_safe_next(request.query_params.get("next")))
    err = f'<div class="notice err">{icon("alert")}<div>{esc(error)}</div></div>' if error else flash(request)
    body = f"""<section class="card auth-card">
  <span class="eyebrow">Anmeldung</span><h1>Willkommen zurück</h1>
  <p>Melde dich mit deinem Neacon-Konto an.</p>
  {err}
  <form method="post" action="/login?next={nxt}" class="auth-form">
    <label class="field">E-Mail<input name="email" type="email" autocomplete="username" required autofocus value="{esc(email)}"></label>
    <label class="field">Passwort<input name="password" type="password" autocomplete="current-password" required></label>
    <button class="btn primary" type="submit">{icon("lock")} Anmelden</button>
  </form>
  <p class="muted" style="font-size:.8rem;margin-top:16px">Passwort vergessen? Wende dich an deinen Neacon-Administrator – er kann dir einen neuen Einrichtungslink erstellen.</p>
</section>"""
    resp = page(None, "Anmeldung", body, bare=True)
    if error:
        resp.status_code = 401
    return resp


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    if load_session(request):
        return RedirectResponse("/", status_code=303)
    return login_form(request)


@router.post("/login")
async def login(request: Request):
    form = await request.form()
    email = str(form.get("email", "")).strip()[:254]
    password = str(form.get("password", ""))[:256]
    ip = client_ip(request)
    if throttled(f"ip:{ip}"):
        audit.write("auth.login_failed", ip=ip, outcome="denied", details={"reason": "zu viele Versuche (IP)"})
        return login_form(request, "Zu viele Anmeldeversuche. Bitte warte einige Minuten.", email)
    user = repo.get_user_by_email(email) if email else None
    valid, rehash = verify_password(user["password_hash"] if user else None, password)
    if not user:
        _register_failure(None, ip)
        return login_form(request, GENERIC_FAIL, email)
    if _locked(user):
        audit.write("auth.login_failed", actor=user, ip=ip, outcome="denied", details={"reason": "gesperrt"})
        return login_form(request, GENERIC_FAIL, email)
    if not valid or user["status"] != "active":
        _register_failure(user, ip)
        return login_form(request, GENERIC_FAIL, email)
    if rehash:
        with db.tx() as con:
            con.execute("UPDATE users SET password_hash = %s WHERE id = %s", (hash_password(password), user["id"]))
    needs_second = bool(user["mfa_enabled"]) or authz.mfa_required(user)
    old = load_session(request)
    if old:
        end_session(old[0]["id"])
    token = create_session(user["id"], not needs_second, request)
    nxt = _safe_next(request.query_params.get("next"))
    if user["mfa_enabled"]:
        target = f"/login/mfa?next={nxt}"
    elif needs_second:
        _login_ok(user, ip)
        target = "/account/mfa/setup"
    else:
        _login_ok(user, ip)
        target = nxt
    resp = RedirectResponse(target, status_code=303)
    set_session_cookie(resp, token)
    return resp


def mfa_form(ctx: Ctx, error: str = "") -> HTMLResponse:
    nxt = esc(_safe_next(ctx.request.query_params.get("next")))
    err = f'<div class="notice err">{icon("alert")}<div>{esc(error)}</div></div>' if error else ""
    body = f"""<section class="card auth-card">
  <span class="eyebrow">Zwei-Faktor</span><h1>Bestätigungscode</h1>
  <p>Gib den 6-stelligen Code aus deiner Authenticator-App ein – oder einen Wiederherstellungscode.</p>
  {err}
  <form method="post" action="/login/mfa?next={nxt}" class="auth-form">
    {csrf_field(ctx)}
    <label class="field">Code<input name="code" inputmode="numeric" autocomplete="one-time-code" required autofocus maxlength="20" class="mono code-input"></label>
    <button class="btn primary" type="submit">{icon("check")} Bestätigen</button>
  </form>
  <form method="post" action="/logout" style="margin-top:14px">{csrf_field(ctx)}<button class="btn ghost sm" type="submit">Abbrechen</button></form>
</section>"""
    resp = page(None, "Zwei-Faktor", body, bare=True)
    if error:
        resp.status_code = 401
    return resp


@router.get("/login/mfa", response_class=HTMLResponse)
async def mfa_page(request: Request):
    ctx = await get_ctx(request, allow_mfa_pending=True)
    if ctx.session["mfa_passed"]:
        return RedirectResponse("/", status_code=303)
    if not ctx.user["mfa_enabled"]:
        return RedirectResponse("/account/mfa/setup", status_code=303)
    return mfa_form(ctx)


@router.post("/login/mfa")
async def mfa_verify(request: Request):
    ctx = await get_ctx(request, allow_mfa_pending=True)
    user = ctx.user
    if ctx.session["mfa_passed"] or not user["mfa_enabled"]:
        return RedirectResponse("/", status_code=303)
    if _locked(repo.get_user(user["id"])) or throttled(f"mfa:{user['id']}", 10, 15 * 60):
        end_session(ctx.session["id"])
        resp = redirect("/login", err="Zu viele Versuche. Bitte später erneut anmelden.")
        clear_session_cookie(resp)
        return resp
    code = str((await request.form()).get("code", "")).strip()
    step = verify_totp(decrypt(user["mfa_secret_enc"]), code, int(user["mfa_last_step"]))
    used_recovery = False
    with db.tx() as con:
        if step is not None:
            con.execute("UPDATE users SET mfa_last_step = %s WHERE id = %s", (step, user["id"]))
        elif "-" in code or len(code) >= 10:
            row = con.execute(
                "UPDATE recovery_codes SET used_at = now() WHERE user_id = %s AND code_hash = %s AND used_at IS NULL RETURNING id",
                (user["id"], recovery_hash(code)),
            ).fetchone()
            used_recovery = row is not None
    if step is None and not used_recovery:
        _register_failure(user, ctx.ip, "auth.mfa_failed")
        return mfa_form(ctx, "Der Code ist ungültig oder abgelaufen.")
    with db.tx() as con:
        con.execute("UPDATE sessions SET mfa_passed = true WHERE id = %s", (ctx.session["id"],))
        if used_recovery:
            audit.write("auth.recovery_used", actor=user, ip=ctx.ip, con=con)
    _login_ok(user, ctx.ip)
    return RedirectResponse(_safe_next(request.query_params.get("next")), status_code=303)


@router.post("/logout")
async def logout(request: Request):
    ctx = await get_ctx(request, allow_mfa_pending=True)
    end_session(ctx.session["id"])
    audit.write("auth.logout", actor=ctx.user, ip=ctx.ip)
    resp = RedirectResponse("/login", status_code=303)
    clear_session_cookie(resp)
    return resp


# --------------------------------------------------------------------------- Einrichtungslink

def _token_row(token: str) -> dict | None:
    if not token or len(token) > 200:
        return None
    return db.one(
        """SELECT t.*, u.email, u.status FROM user_tokens t JOIN users u ON u.id = t.user_id
           WHERE t.token_hash = %s AND t.used_at IS NULL AND t.expires_at > now() AND u.status = 'active'""",
        (token_hash(token),),
    )


def _setup_form(token: str, row: dict, error: str = "") -> HTMLResponse:
    title = "Konto einrichten" if row["purpose"] == "invite" else "Neues Passwort setzen"
    err = f'<div class="notice err">{icon("alert")}<div>{esc(error)}</div></div>' if error else ""
    body = f"""<section class="card auth-card">
  <span class="eyebrow">{'Einladung' if row['purpose'] == 'invite' else 'Passwort'}</span><h1>{title}</h1>
  <p>Für <b>{esc(row['email'])}</b>. Wähle ein Passwort mit mindestens 12 Zeichen – am besten eine Passphrase.</p>
  {err}
  <form method="post" action="/setup/{esc(token)}" class="auth-form">
    <label class="field">Neues Passwort<input name="password" type="password" autocomplete="new-password" required minlength="12" autofocus></label>
    <label class="field">Wiederholen<input name="password2" type="password" autocomplete="new-password" required minlength="12"></label>
    <button class="btn primary" type="submit">{icon("check")} Passwort speichern</button>
  </form>
</section>"""
    resp = page(None, title, body, bare=True)
    if error:
        resp.status_code = 400
    return resp


@router.get("/setup/{token}", response_class=HTMLResponse)
def setup_page(token: str):
    row = _token_row(token)
    if not row:
        body = f"""<section class="card auth-card"><span class="eyebrow">Link</span><h1>Link ungültig</h1>
<div class="notice err">{icon("alert")}<div>Dieser Link ist abgelaufen, wurde bereits benutzt oder ist ungültig. Bitte einen neuen Link beim Administrator anfordern.</div></div>
<p style="margin-top:16px"><a class="btn" href="/login">Zur Anmeldung</a></p></section>"""
        resp = page(None, "Link ungültig", body, bare=True)
        resp.status_code = 404
        return resp
    return _setup_form(token, row)


@router.post("/setup/{token}")
async def setup_submit(token: str, request: Request):
    row = _token_row(token)
    if not row:
        return redirect("/login", err="Der Link ist abgelaufen oder wurde bereits benutzt.")
    form = await request.form()
    pw, pw2 = str(form.get("password", "")), str(form.get("password2", ""))
    if pw != pw2:
        return _setup_form(token, row, "Die beiden Passwörter stimmen nicht überein.")
    try:
        check_password_policy(pw, row["email"])
    except PasswordPolicyError as exc:
        return _setup_form(token, row, str(exc))
    with db.tx() as con:
        con.execute("""UPDATE users SET password_hash = %s, password_changed_at = now(), failed_logins = 0,
                       locked_until = NULL, updated_at = now() WHERE id = %s""", (hash_password(pw), row["user_id"]))
        con.execute("UPDATE user_tokens SET used_at = now() WHERE user_id = %s AND used_at IS NULL", (row["user_id"],))
        con.execute("DELETE FROM sessions WHERE user_id = %s", (row["user_id"],))
        audit.write("auth.password_set", actor={"id": row["user_id"], "email": row["email"]}, ip=client_ip(request),
                    details={"zweck": row["purpose"]}, con=con)
    return redirect("/login", msg="pw_set")


# --------------------------------------------------------------------------- Konto

@router.get("/account", response_class=HTMLResponse)
async def account_page(request: Request):
    ctx = await get_ctx(request)
    u = repo.get_user(ctx.user["id"])
    required = authz.mfa_required(u)
    codes_left = db.one("SELECT count(*) AS n FROM recovery_codes WHERE user_id = %s AND used_at IS NULL", (u["id"],))["n"]
    sessions = db.all_("SELECT * FROM sessions WHERE user_id = %s AND expires_at > now() ORDER BY last_seen_at DESC", (u["id"],))
    srows = "".join(
        f"<tr><td>{fmt_dt(s['last_seen_at'])}</td><td class='mono'>{esc(s['ip'])}</td><td><span class='muted'>{esc(s['user_agent'][:70])}</span></td>"
        f"<td>{'<span class=\"tag\"><b>diese</b></span>' if s['id'] == ctx.session['id'] else ''}</td></tr>" for s in sessions)
    mems = "".join(f"<li>{esc(o['name'])} – {esc(authz.ROLE_LABELS.get(o['role'], o['role']))}</li>" for o in ctx.orgs) or "<li>keine</li>"
    mfa_box = (f"""<p><span class="pill online">Aktiv</span> &nbsp; {codes_left} Wiederherstellungscodes übrig.</p>
<div class="actions" style="margin-top:12px">
<form method="post" action="/account/recovery" class="inline-form">{csrf_field(ctx)}<input type="password" name="password" placeholder="Passwort" required style="width:180px">
<button class="btn sm" type="submit">{icon('key')} Neue Wiederherstellungscodes</button></form>
{'' if required else f'<form method="post" action="/account/mfa/disable" class="inline-form" data-confirm="Zwei-Faktor-Anmeldung wirklich deaktivieren?">{csrf_field(ctx)}<input type="password" name="password" placeholder="Passwort" required style="width:180px"><button class="btn sm danger" type="submit">Deaktivieren</button></form>'}
</div>""" if u["mfa_enabled"] else f"""<p><span class="pill unknown">Nicht aktiv</span>{' – <b>für deine Rolle Pflicht</b>' if required else ''}</p>
<p style="margin-top:12px"><a class="btn primary sm" href="/account/mfa/setup">{icon('shield')} Jetzt einrichten</a></p>""")
    tokens_n = db.one("SELECT count(*) AS n FROM api_tokens WHERE user_id = %s AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())", (u["id"],))["n"]
    body = f"""{page_head("Konto", esc(u['display_name'] or u['email']), esc(u['email']))}
{flash(request)}
<div class="grid grid-2">
<section class="card" style="margin:0">
  <div class="card-head"><div><span class="eyebrow">Sicherheit</span><h2>Passwort ändern</h2></div></div>
  <form method="post" action="/account/password">
    {csrf_field(ctx)}
    <div class="form-grid">
      <label class="field full">Aktuelles Passwort<input name="current" type="password" autocomplete="current-password" required></label>
      <label class="field">Neues Passwort<input name="password" type="password" autocomplete="new-password" minlength="12" required></label>
      <label class="field">Wiederholen<input name="password2" type="password" autocomplete="new-password" minlength="12" required></label>
    </div>
    <p style="margin-top:14px"><button class="btn primary" type="submit">{icon('check')} Ändern</button></p>
  </form>
</section>
<section class="card" style="margin:0">
  <div class="card-head"><div><span class="eyebrow">Zwei-Faktor</span><h2>Authenticator-App</h2></div></div>
  {mfa_box}
  <p style="margin-top:18px"><b>Mitgliedschaften</b></p><ul class="list-clean">{mems}</ul>
</section>
</div>
<section class="card" style="margin-top:20px">
  <div class="card-head"><div><span class="eyebrow">Geräte</span><h2>Aktive Sitzungen</h2></div>
  <form method="post" action="/account/sessions/end-others" class="inline-form">{csrf_field(ctx)}<button class="btn sm" type="submit">Alle anderen abmelden</button></form></div>
  <div class="table-wrap"><table><thead><tr><th>Zuletzt aktiv</th><th>IP</th><th>Browser</th><th></th></tr></thead><tbody>{srows}</tbody></table></div>
</section>
<section class="card" style="margin-top:20px">
  <div class="card-head"><div><span class="eyebrow">Programme</span><h2>API-Tokens</h2></div>
  <a class="btn sm" href="/account/tokens">{icon('key')} Tokens verwalten</a></div>
  <p>Für Neacon Desktop (Tray &amp; Windows-Benachrichtigungen für alle deine Organisationen), Skripte oder Home Assistant.
  Aktiv: {tokens_n} Token{'' if tokens_n == 1 else 's'}.</p>
</section>"""
    return page(ctx, "Konto", body, active="account")


@router.post("/account/password")
async def change_password(request: Request):
    ctx = await get_ctx(request)
    form = await request.form()
    u = repo.get_user(ctx.user["id"])
    ok, _ = verify_password(u["password_hash"], str(form.get("current", "")))
    if not ok:
        _register_failure(u, ctx.ip)
        return redirect("/account", err="Das aktuelle Passwort ist falsch.")
    pw, pw2 = str(form.get("password", "")), str(form.get("password2", ""))
    if pw != pw2:
        return redirect("/account", err="Die beiden neuen Passwörter stimmen nicht überein.")
    try:
        check_password_policy(pw, u["email"])
    except PasswordPolicyError as exc:
        return redirect("/account", err=str(exc))
    with db.tx() as con:
        con.execute("UPDATE users SET password_hash=%s, password_changed_at=now(), updated_at=now() WHERE id=%s",
                    (hash_password(pw), u["id"]))
        audit.write("auth.password_changed", actor=u, ip=ctx.ip, con=con)
    end_other_sessions(u["id"], ctx.session["id"])
    return redirect("/account", msg="pw_changed")


@router.post("/account/sessions/end-others")
async def end_others(request: Request):
    ctx = await get_ctx(request)
    end_other_sessions(ctx.user["id"], ctx.session["id"])
    return redirect("/account", msg="sessions_ended")


def _store_recovery_codes(user_id: int) -> list[str]:
    codes = new_recovery_codes()
    with db.tx() as con:
        con.execute("DELETE FROM recovery_codes WHERE user_id = %s", (user_id,))
        for c in codes:
            con.execute("INSERT INTO recovery_codes (user_id, code_hash) VALUES (%s, %s)", (user_id, recovery_hash(c)))
    return codes


def _codes_page(ctx: Ctx, codes: list[str], title: str) -> HTMLResponse:
    items = "".join(f"<li class='mono'>{esc(c)}</li>" for c in codes)
    body = f"""{page_head("Zwei-Faktor", title)}
<section class="card">
  <div class="notice">{icon('key')}<div><b>Wiederherstellungscodes – jetzt sicher aufbewahren!</b><br>
  Jeder Code funktioniert genau einmal, falls du keinen Zugriff auf deine Authenticator-App hast. Sie werden nur jetzt angezeigt.</div></div>
  <textarea id="codes" class="mono" readonly rows="6" style="margin-top:16px">{esc(chr(10).join(codes))}</textarea>
  <ol class="list-clean recovery">{items}</ol>
  <p style="margin-top:14px"><button class="btn sm" type="button" data-copy="codes">Kopieren</button> <a class="btn primary" href="/">{icon('check')} Weiter</a></p>
</section>"""
    return page(ctx, "Wiederherstellungscodes", body, active="account")


@router.get("/account/mfa/setup", response_class=HTMLResponse)
async def mfa_setup_page(request: Request):
    ctx = await get_ctx(request, allow_mfa_pending=True)
    u = repo.get_user(ctx.user["id"])
    if u["mfa_enabled"]:
        return RedirectResponse("/account", status_code=303)
    if u["mfa_secret_enc"]:
        secret = decrypt(u["mfa_secret_enc"])
    else:
        secret = new_totp_secret()
        with db.tx() as con:
            con.execute("UPDATE users SET mfa_secret_enc = %s WHERE id = %s", (encrypt(secret), u["id"]))
    uri = totp_uri(secret, u["email"], "Neacon")
    grouped = " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))
    required = authz.mfa_required(u)
    body = f"""{page_head("Sicherheit", "Zwei-Faktor einrichten",
                    "Für deine Rolle ist die Zwei-Faktor-Anmeldung Pflicht." if required else "Schützt dein Konto zusätzlich mit einem Code aus einer App.")}
{flash(request)}
<section class="card">
  <div class="grid grid-2">
    <div>
      <ol class="list-clean">
        <li>Öffne eine Authenticator-App (z. B. Aegis, 2FAS, Microsoft oder Google Authenticator, Bitwarden).</li>
        <li>Scanne den QR-Code – oder gib den Schlüssel manuell ein.</li>
        <li>Gib den angezeigten 6-stelligen Code unten ein.</li>
      </ol>
      <p style="margin-top:14px">Schlüssel:</p><p><code class="secret">{esc(grouped)}</code></p>
      <form method="post" action="/account/mfa/setup" class="auth-form" style="margin-top:18px">
        {csrf_field(ctx)}
        <label class="field">Code aus der App<input name="code" inputmode="numeric" autocomplete="one-time-code" required maxlength="7" class="mono code-input" autofocus></label>
        <button class="btn primary" type="submit">{icon('shield')} Aktivieren</button>
      </form>
    </div>
    <div class="qr-box">{qr_svg(uri)}</div>
  </div>
</section>"""
    return page(ctx if ctx.session["mfa_passed"] or not required else None, "Zwei-Faktor einrichten", body, active="account")


@router.post("/account/mfa/setup")
async def mfa_setup(request: Request):
    ctx = await get_ctx(request, allow_mfa_pending=True)
    u = repo.get_user(ctx.user["id"])
    if u["mfa_enabled"] or not u["mfa_secret_enc"]:
        return RedirectResponse("/account", status_code=303)
    # Wer mit MFA-Pflicht noch ohne zweiten Faktor angemeldet ist, darf genau das hier tun.
    code = str((await request.form()).get("code", ""))
    step = verify_totp(decrypt(u["mfa_secret_enc"]), code)
    if step is None:
        return redirect("/account/mfa/setup", err="Der Code passt nicht. Uhrzeit des Smartphones prüfen und erneut versuchen.")
    with db.tx() as con:
        con.execute("UPDATE users SET mfa_enabled = true, mfa_last_step = %s, updated_at = now() WHERE id = %s", (step, u["id"]))
        con.execute("UPDATE sessions SET mfa_passed = true WHERE id = %s", (ctx.session["id"],))
        audit.write("auth.mfa_enabled", actor=u, ip=ctx.ip, con=con)
    end_other_sessions(u["id"], ctx.session["id"])
    codes = _store_recovery_codes(u["id"])
    ctx.session["mfa_passed"] = True
    return _codes_page(ctx, codes, "Zwei-Faktor ist aktiv")


@router.post("/account/recovery")
async def regenerate_codes(request: Request):
    ctx = await get_ctx(request)
    u = repo.get_user(ctx.user["id"])
    ok, _ = verify_password(u["password_hash"], str((await request.form()).get("password", "")))
    if not ok or not u["mfa_enabled"]:
        return redirect("/account", err="Passwort falsch oder Zwei-Faktor nicht aktiv.")
    audit.write("auth.mfa_enabled", actor=u, ip=ctx.ip, details={"aktion": "neue Wiederherstellungscodes"})
    return _codes_page(ctx, _store_recovery_codes(u["id"]), "Neue Wiederherstellungscodes")


@router.post("/account/mfa/disable")
async def mfa_disable(request: Request):
    ctx = await get_ctx(request)
    u = repo.get_user(ctx.user["id"])
    if authz.mfa_required(u):
        return redirect("/account", err="Für deine Rolle ist die Zwei-Faktor-Anmeldung Pflicht.")
    ok, _ = verify_password(u["password_hash"], str((await request.form()).get("password", "")))
    if not ok:
        return redirect("/account", err="Das Passwort ist falsch.")
    with db.tx() as con:
        con.execute("UPDATE users SET mfa_enabled=false, mfa_secret_enc=NULL, mfa_last_step=0 WHERE id=%s", (u["id"],))
        con.execute("DELETE FROM recovery_codes WHERE user_id=%s", (u["id"],))
        audit.write("auth.mfa_reset", actor=u, ip=ctx.ip, details={"durch": "selbst"}, con=con)
    return redirect("/account", msg="mfa_off")
