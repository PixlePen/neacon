"""Systemseite: Datensicherung/Wiederherstellung und Updates."""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse

from . import backup, runtime, storage, updater
from . import main as m
from .config import APP_VERSION
from .templates import esc, icon

router = APIRouter()
MAX_UPLOAD = 1024 * 1024 * 1024


def _size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n} B"


KIND_DE = {"manuell": "Manuell", "automatisch": "Automatisch", "vor-wiederherstellung": "Vor Wiederherstellung",
           "vor-update": "Vor Update", "beschädigt": "Beschädigt"}


def system_cards() -> str:
    st = storage.get_settings()
    backups = backup.list_backups()
    rows = "".join(
        f"""<tr><td>{m.fmt_time(b['mtime'])}</td><td><span class="tag">{esc(KIND_DE.get(b['kind'], b['kind'] or '–'))}</span></td>
<td class="mono">{esc(b['app_version'] or '–')}</td><td class="num">{_size(b['size'])}</td>
<td class="num" style="white-space:nowrap">
  <a class="btn sm" href="/backups/download/{esc(b['name'])}">{icon('download')} Laden</a>
  <form class="inline-form" method="post" action="/backups/restore/{esc(b['name'])}" data-confirm="Stand vom {m.fmt_time(b['mtime'])} wiederherstellen? Der aktuelle Stand wird vorher automatisch gesichert." data-confirm-ok="Wiederherstellen">{m.csrf_field()}<button class="btn sm" type="submit">{icon('restore')} Wiederherstellen</button></form>
</td></tr>"""
        for b in backups[:12]
    ) or "<tr><td colspan='5'><div class='empty'><div class='big'>$ neacon backup --list</div>Noch keine Sicherungen vorhanden.</div></td></tr>"
    desktop_win = os.environ.get("NEACON_DESKTOP") == "1" and sys.platform == "win32"
    backup_card = f"""<section class="card">
  <div class="card-head"><div><span class="eyebrow">Datensicherung</span><h2>Sicherung &amp; Wiederherstellung</h2></div>
    <form class="inline-form" method="post" action="/backups/create">{m.csrf_field()}<button class="btn primary sm" type="submit">{icon('download')} Jetzt sichern</button></form></div>
  <p>Eine Sicherung enthält alle Hosts, Dienste, Verläufe, Ereignisse und Einstellungen. Ablage: <code>{esc(backup.backup_dir())}</code>{' <button class="btn sm ghost" type="button" data-action="open-backups">' + icon('folder') + ' Ordner öffnen</button>' if desktop_win else ''}</p>
  <div class="table-wrap" style="margin-top:12px"><table>
    <thead><tr><th>Erstellt</th><th>Art</th><th>Version</th><th class="num">Größe</th><th class="num">Aktion</th></tr></thead>
    <tbody>{rows}</tbody></table></div>
  <div class="grid grid-2" style="margin-top:18px">
    <form method="post" action="/backups/settings">
      {m.csrf_field()}
      <label class="check"><input type="checkbox" name="backup_auto" value="1"{' checked' if st['backup_auto'] == '1' else ''}><span><b>Täglich automatisch sichern</b></span></label>
      <label class="field" style="margin-top:10px">Automatische Sicherungen aufbewahren<input name="backup_keep" type="number" min="1" max="60" value="{esc(st['backup_keep'])}"></label>
      <p><button class="btn sm" type="submit">{icon('check')} Speichern</button></p>
    </form>
    <form method="post" action="/backups/upload" enctype="multipart/form-data" data-confirm="Hochgeladene Sicherung wiederherstellen? Der aktuelle Stand wird vorher automatisch gesichert." data-confirm-ok="Wiederherstellen">
      {m.csrf_field()}
      <label class="field">Sicherung von anderem Rechner wiederherstellen<input type="file" name="file" accept=".zip" required></label>
      <p><button class="btn sm" type="submit">{icon('upload')} Hochladen &amp; wiederherstellen</button></p>
      <span class="hint muted" style="font-size:.78rem">Hinweis: Ein gespeichertes SMTP-Passwort ist an das Windows-Konto gebunden und muss auf einem anderen Rechner neu eingegeben werden.</span>
    </form>
  </div>
</section>"""

    last = storage.get_internal("update_last_check")
    latest = storage.get_internal("update_latest")
    found = updater.cached_update()
    status = (f"Zuletzt geprüft {m.fmt_ago(float(last))}" + (f" · neueste Version: <code>{esc(latest)}</code>" if latest else "")) if last else "Noch nicht geprüft."
    update_box = ""
    if found:
        can_install = desktop_win and runtime.desktop_active()
        update_box = f"""<div class="notice ok" style="margin:14px 0">{icon('download')}<div><b>Neacon {esc(found.version)} ist verfügbar</b> ({_size(found.size)}, signiert von Nolden.Tech)
<div class="notes" style="margin-top:8px">{esc(found.notes) or 'Keine Hinweise.'}</div>
<p style="margin-top:12px">{f'<form class="inline-form" method="post" action="/updates/install" data-confirm="Neacon {esc(found.version)} herunterladen, prüfen und installieren? Neacon wird dafür kurz beendet." data-confirm-ok="Installieren">{m.csrf_field()}<button class="btn primary" type="submit">{icon("download")} Herunterladen &amp; installieren</button></form>' if can_install else '<span class="muted">Installation über die Desktop-Version unter Windows.</span>'}</p></div></div>"""
    update_card = f"""<section class="card">
  <div class="card-head"><div><span class="eyebrow">Updates</span><h2>Neacon {APP_VERSION}</h2></div>
    <form class="inline-form" method="post" action="/updates/check">{m.csrf_field()}<button class="btn sm" type="submit">{icon('refresh')} Nach Updates suchen</button></form></div>
  <p class="mono" style="font-size:.8rem">{status}</p>
  {update_box}
  <form method="post" action="/updates/settings" style="margin-top:12px">
    {m.csrf_field()}
    <div class="form-grid">
      <label class="check full"><input type="checkbox" name="update_auto" value="1"{' checked' if st['update_auto'] == '1' else ''}><span><b>Täglich automatisch nach Updates suchen</b> – es wird nur der Update-Feed abgerufen, es werden keine Daten übertragen</span></label>
      <label class="field full">Update-Feed<input name="update_url" class="mono" value="{esc(st['update_url'])}"><span class="hint">Updates werden nur installiert, wenn ihre Ed25519-Signatur zum eingebauten Schlüssel von Nolden.Tech passt und Größe und SHA-256 stimmen.</span></label>
    </div>
    <p style="margin-top:12px"><button class="btn sm" type="submit">{icon('check')} Speichern</button></p>
  </form>
</section>"""
    return backup_card + update_card


# --------------------------------------------------------------------------- Sicherung


def _pause() -> None:
    if m.monitor.running:
        m.monitor.stop()
        m.notifier.stop()
        _pause.was_running = True
    else:
        _pause.was_running = False


def _resume() -> None:
    if getattr(_pause, "was_running", False):
        m.monitor.start()
        m.notifier.start()


@router.post("/backups/create", dependencies=m.CSRF)
def create_backup():
    try:
        backup.create_backup("manuell")
    except Exception:
        return m.redirect("/about", err="Die Sicherung konnte nicht erstellt werden. Details stehen im Log.")
    return m.redirect("/about", msg="backup_created")


@router.get("/backups/download/{name}")
def download_backup(name: str):
    try:
        path = backup.safe_backup_path(name)
    except backup.BackupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return FileResponse(path, media_type="application/zip", filename=path.name)


@router.post("/backups/restore/{name}", dependencies=m.CSRF)
def restore_existing(name: str):
    try:
        path = backup.safe_backup_path(name)
        backup.restore_backup(path, pause=_pause, resume=_resume)
    except backup.BackupError as exc:
        return m.redirect("/about", err=str(exc))
    return m.redirect("/about", msg="restored")


@router.post("/backups/upload", dependencies=m.CSRF)
async def restore_upload(request: Request):
    form = await request.form()
    upload = form.get("file")
    if upload is None or not hasattr(upload, "read"):
        return m.redirect("/about", err="Bitte eine Sicherungsdatei auswählen.")
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "upload.zip"
        size = 0
        with open(target, "wb") as fh:
            while chunk := await upload.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_UPLOAD:
                    return m.redirect("/about", err="Die Datei ist zu groß.")
                fh.write(chunk)
        try:
            backup.restore_backup(target, pause=_pause, resume=_resume)
        except backup.BackupError as exc:
            return m.redirect("/about", err=str(exc))
    return m.redirect("/about", msg="restored")


@router.post("/backups/settings", dependencies=m.CSRF)
async def backup_settings(request: Request):
    form = await request.form()
    try:
        storage.set_settings({"backup_auto": "1" if form.get("backup_auto") else "0",
                              "backup_keep": str(form.get("backup_keep", "7"))})
    except ValueError as exc:
        return m.redirect("/about", err=str(exc))
    return m.redirect("/about", msg="settings")


@router.post("/system/open-backups", dependencies=m.CSRF)
def open_backups():
    if sys.platform != "win32":
        raise HTTPException(status_code=400, detail="Nur unter Windows verfügbar.")
    os.startfile(str(backup.backup_dir()))  # type: ignore[attr-defined]
    return {"ok": True}


# --------------------------------------------------------------------------- Updates


@router.post("/updates/check", dependencies=m.CSRF)
def check_updates():
    try:
        info = updater.check()
    except updater.UpdateError as exc:
        storage.set_internal({"update_last_check": str(time.time())})
        return m.redirect("/about", err=f"Update-Prüfung: {exc}")
    return m.redirect("/about", msg="update_found" if info else "update_none")


@router.post("/updates/settings", dependencies=m.CSRF)
async def update_settings(request: Request):
    form = await request.form()
    try:
        storage.set_settings({"update_auto": "1" if form.get("update_auto") else "0",
                              "update_url": str(form.get("update_url", ""))})
    except ValueError as exc:
        return m.redirect("/about", err=str(exc))
    return m.redirect("/about", msg="settings")


@router.post("/updates/install", dependencies=m.CSRF)
def install_update():
    info = updater.cached_update()
    if info is None:
        return m.redirect("/about", err="Kein geprüftes Update vorhanden. Bitte erneut nach Updates suchen.")
    if sys.platform != "win32" or not runtime.desktop_active():
        return m.redirect("/about", err="Die Installation ist nur in der Desktop-Version unter Windows möglich.")
    try:
        backup.create_backup("vor-update")
        path = updater.download(info)
        if not updater.verify_downloaded(path, info):
            raise updater.UpdateError("Prüfsumme stimmt nicht.")
        updater.launch_installer(path)
    except (updater.UpdateError, backup.BackupError) as exc:
        return m.redirect("/about", err=f"Update: {exc}")
    # Der Installer beendet Neacon über --quit; zur Sicherheit auch selbst beenden.
    threading.Timer(4.0, lambda: runtime.request_quit and runtime.request_quit()).start()
    body = m.page_head("Update", f"Neacon {esc(info.version)} wird installiert …",
                       "Das Setup wurde geprüft und gestartet. Neacon beendet sich jetzt und startet nach der Installation neu.")
    return m.HTMLResponse(m.page("Update", body, csrf=m.CSRF_TOKEN))
