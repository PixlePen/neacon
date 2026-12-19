"""Symbol im Infobereich (Tray) – Neacon läuft im Hintergrund weiter.

Menü: Neacon öffnen (Standard, auch per Doppelklick) · Status · Beenden.
Das Symbol zeigt einen roten Punkt, sobald ein Host bestätigt offline ist, und
meldet bestätigte Ausfälle bzw. Wiederherstellungen als Windows-Benachrichtigung.
"""
from __future__ import annotations

import logging
import threading
from pathlib import Path
from typing import Callable

log = logging.getLogger("neacon.tray")

LOGO = Path(__file__).resolve().parent / "static" / "logo.png"


def _images():
    from PIL import Image, ImageDraw

    base = Image.open(LOGO).convert("RGBA").resize((64, 64), Image.LANCZOS)
    alert = base.copy()
    d = ImageDraw.Draw(alert)
    d.ellipse((38, 2, 62, 26), fill=(255, 107, 107, 255), outline=(6, 16, 12, 255), width=3)
    return base, alert


class Tray:
    def __init__(self, on_open: Callable[[], None], on_quit: Callable[[], None]) -> None:
        import pystray

        self._pystray = pystray
        self._on_open = on_open
        self._on_quit = on_quit
        self._status = "Monitoring startet …"
        self._img_ok, self._img_alert = _images()
        self._alert = False
        menu = pystray.Menu(
            pystray.MenuItem("Neacon öffnen", self._open, default=True),
            pystray.MenuItem(lambda _item: self._status, None, enabled=False),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Neacon beenden", self._quit),
        )
        self.icon = pystray.Icon("Neacon", self._img_ok, "Neacon · Nolden.Tech", menu)
        self._thread: threading.Thread | None = None

    # pystray ruft Menü-Callbacks im Tray-Thread auf.
    def _open(self, *_args) -> None:
        try:
            self._on_open()
        except Exception:
            log.exception("Fenster konnte nicht geöffnet werden")

    def _quit(self, *_args) -> None:
        self._on_quit()

    def start(self) -> None:
        self._thread = threading.Thread(target=self.icon.run, name="neacon-tray", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        try:
            self.icon.stop()
        except Exception:
            pass

    def update(self, online: int, offline: int, unknown: int, svc: dict | None = None) -> None:
        self._status = f"Hosts: {online} online · {offline} offline" + (f" · {unknown} unbekannt" if unknown else "")
        svc_bad = 0
        if svc and svc.get("total"):
            ok = svc["online"] + svc["warning"]
            svc_bad = svc["offline"]
            self._status += f" | Dienste: {ok}/{svc['total']} OK" + (f", {svc['warning']} Warnung" if svc["warning"] else "")
        try:
            self.icon.title = f"Neacon – {self._status}"[:127]
            alert = offline > 0 or svc_bad > 0
            if alert != self._alert:
                self._alert = alert
                self.icon.icon = self._img_alert if alert else self._img_ok
            self.icon.update_menu()
        except Exception:
            log.debug("Tray-Aktualisierung fehlgeschlagen", exc_info=True)

    def update_text(self, status: str, alert: bool) -> None:
        self._status = status
        try:
            self.icon.title = f"Neacon – {status}"[:127]
            if alert != self._alert:
                self._alert = alert
                self.icon.icon = self._img_alert if alert else self._img_ok
            self.icon.update_menu()
        except Exception:
            log.debug("Tray-Aktualisierung fehlgeschlagen", exc_info=True)

    def notify(self, title: str, message: str) -> None:
        try:
            self.icon.notify(message[:255], title[:63])
        except Exception:
            log.debug("Benachrichtigung fehlgeschlagen", exc_info=True)


class StatusWatcher:
    """Aktualisiert das Tray-Symbol und meldet neue bestätigte Ausfälle."""

    def __init__(self, tray: Tray, stop: threading.Event, interval: float = 5.0) -> None:
        self.tray = tray
        self.stop = stop
        self.interval = interval
        self._last_event_id: int | None = None
        self.thread = threading.Thread(target=self._loop, name="neacon-tray-status", daemon=True)

    def start(self) -> None:
        self.thread.start()

    def _loop(self) -> None:
        from app import remote, services, storage

        while not self.stop.is_set():
            try:
                if remote.mode() == "server":
                    self._last_event_id = None  # nach Rückkehr in den Eigenbetrieb keine alten Meldungen
                    snap = remote.STATE.snapshot()
                    ov = snap["overview"]
                    if ov and not snap["error"]:
                        t = ov["totals"]
                        self.tray.update_text(f"Server: {t['offline']} Störungen · {t['warning']} Warnungen · {len(ov['organizations'])} Organisationen",
                                              t["offline"] > 0)
                    elif snap["error"]:
                        self.tray.update_text("Server nicht erreichbar", True)
                    else:
                        self.tray.update_text("Verbinde mit Neacon Server …", False)
                    self.stop.wait(self.interval)
                    continue
                s = storage.summary()
                self.tray.update(s["online"], s["offline"], s["unknown"], services.monitor_summary())
                events = storage.recent_events(20)
                newest = events[0]["id"] if events else 0
                if self._last_event_id is None:
                    self._last_event_id = newest  # beim Start keine alten Meldungen
                else:
                    fresh = [e for e in events if e["id"] > self._last_event_id and e["event_type"] in ("outage", "recovered", "warning")]
                    self._last_event_id = max(self._last_event_id, newest)
                    if fresh and storage.get_settings().get("notify_desktop", "1") == "1":
                        self._announce(list(reversed(fresh)))
            except Exception:
                log.debug("Statusabfrage für Tray fehlgeschlagen", exc_info=True)
            self.stop.wait(self.interval)

    def _announce(self, events) -> None:
        if len(events) > 3:
            outages = sum(1 for e in events if e["event_type"] == "outage")
            self.tray.notify("Neacon", f"{len(events)} Statuswechsel, davon {outages} Ausfälle.")
            return
        for e in events:
            name = e["monitor_name"] or e["host_label"] or e["host_ip"] or "Unbekannt"
            if e["event_type"] == "outage":
                self.tray.notify(f"Störung: {name}", e["message"])
            elif e["event_type"] == "warning":
                self.tray.notify(f"Warnung: {name}", e["message"])
            else:
                self.tray.notify(f"Wieder in Ordnung: {name}", e["message"])
