"""Desktop-Start von Neacon: lokaler Server + eigenes Programmfenster.

Ablauf
1. Nur eine Instanz: läuft Neacon schon, wird das vorhandene Fenster nach vorn geholt
   (lokale IPC über den eigenen Server, abgesichert mit einem Instanz-Schlüssel).
2. Der FastAPI-Server samt Monitoring startet in einem Hintergrund-Thread auf 127.0.0.1.
3. Unter Windows erscheint ein Tray-Symbol. Das Fenster öffnet sich über pywebview
   (Microsoft Edge WebView2); Fallbacks: Edge im App-Modus → Standardbrowser.
4. Fenster schließen ≠ Beenden: Standardmäßig läuft Neacon im Tray weiter und
   überwacht. „Neacon beenden“ (Tray oder System-Seite) stoppt alles sauber.

Aufruf:  python -m app.desktop            (Fenster)
         python -m app.desktop --server   (ohne Fenster, z. B. Homelab-Server)
"""
from __future__ import annotations

import argparse
import logging
import logging.handlers
import os
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path

WINDOW_TITLE = "Neacon · Nolden.Tech"
APP_ID = "NoldenTech.Neacon"
PREFERRED_PORT = 8765
IS_WINDOWS = sys.platform == "win32"

log = logging.getLogger("neacon.desktop")


# --------------------------------------------------------------------------- Hilfen


def setup_logging(data_dir: Path, verbose: bool = False) -> Path:
    log_file = data_dir / "neacon.log"
    handler = logging.handlers.RotatingFileHandler(log_file, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s"))
    root = logging.getLogger()
    root.setLevel(logging.DEBUG if verbose else logging.INFO)
    root.addHandler(handler)
    if sys.stderr is not None and (not IS_WINDOWS or verbose):
        stream = logging.StreamHandler()
        stream.setFormatter(logging.Formatter("%(levelname)-7s %(message)s"))
        root.addHandler(stream)
    return log_file


def message_box(text: str, title: str = "Neacon", error: bool = False) -> None:
    if IS_WINDOWS:
        import ctypes

        flags = 0x10 if error else 0x40  # MB_ICONERROR / MB_ICONINFORMATION
        ctypes.windll.user32.MessageBoxW(None, text, title, flags | 0x10000)  # MB_SETFOREGROUND
    else:
        print(f"{title}: {text}", file=sys.stderr)


def port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def pick_port(requested: int | None) -> int:
    if requested:
        return requested
    if port_free(PREFERRED_PORT):
        return PREFERRED_PORT
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class SingleInstance:
    """Benannter Mutex unter Windows, Lock-Datei sonst."""

    def __init__(self, data_dir: Path) -> None:
        self.handle = None
        self.lock_file = data_dir / "neacon.lock"
        self._fh = None

    def acquire(self) -> bool:
        if IS_WINDOWS:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            self.handle = kernel32.CreateMutexW(None, False, "Local\\NoldenTech.Neacon.SingleInstance")
            return kernel32.GetLastError() != 183  # ERROR_ALREADY_EXISTS
        try:
            import fcntl

            self._fh = open(self.lock_file, "w")
            fcntl.flock(self._fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            return False


def instance_file(data_dir: Path) -> Path:
    return data_dir / "instance.json"


def write_instance_file(data_dir: Path, port: int, key: str) -> None:
    import json

    path = instance_file(data_dir)
    path.write_text(json.dumps({"port": port, "key": key, "pid": os.getpid()}), encoding="utf-8")


def _instance_call(data_dir: Path, path: str) -> bool:
    import json
    import urllib.request

    try:
        info = json.loads(instance_file(data_dir).read_text(encoding="utf-8"))
        req = urllib.request.Request(
            f"http://127.0.0.1:{int(info['port'])}{path}",
            data=b"",
            method="POST",
            headers={"X-Instance-Key": str(info["key"])},
        )
        with urllib.request.urlopen(req, timeout=5) as res:
            return res.status == 200
    except Exception:
        log.debug("Vorhandene Instanz nicht erreichbar", exc_info=True)
        return False


def focus_existing_instance(data_dir: Path) -> bool:
    """Bittet die laufende Instanz, ihr Fenster zu zeigen."""
    return _instance_call(data_dir, "/system/show-window")


def quit_existing_instance(data_dir: Path, timeout: float = 20) -> int:
    """Beendet eine laufende Instanz (für Installer/Updates) und wartet auf ihr Ende."""
    if not instance_file(data_dir).exists():
        return 0
    if not _instance_call(data_dir, "/system/quit-ipc"):
        return 0
    deadline = time.time() + timeout
    while instance_file(data_dir).exists() and time.time() < deadline:
        time.sleep(0.25)
    return 0 if not instance_file(data_dir).exists() else 1


def set_app_user_model_id() -> None:
    """Eigene Taskleisten-Gruppe und eigenes Icon statt „Python“."""
    if IS_WINDOWS:
        try:
            import ctypes

            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_ID)
        except Exception:  # pragma: no cover
            pass


# --------------------------------------------------------------------------- Server


class ServerThread:
    def __init__(self, port: int) -> None:
        import uvicorn

        from app.main import app

        config = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_config=None,
            access_log=False,
            lifespan="on",
            workers=1,
        )
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self._run, name="neacon-server", daemon=True)
        self.error: BaseException | None = None

    def _run(self) -> None:
        try:
            self.server.run()
        except BaseException as exc:  # noqa: BLE001
            self.error = exc
            log.exception("Server wurde unerwartet beendet")

    def start(self, timeout: float = 20) -> None:
        self.thread.start()
        deadline = time.time() + timeout
        while not self.server.started:
            if self.error is not None or not self.thread.is_alive():
                raise RuntimeError("Der lokale Neacon-Server konnte nicht gestartet werden.")
            if time.time() > deadline:
                raise RuntimeError("Zeitüberschreitung beim Start des lokalen Servers.")
            time.sleep(0.05)

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=15)


# --------------------------------------------------------------------------- Hülle (Fenster + Tray)


class Shell:
    """Hält Fenster, Tray und den Beenden-Zustand zusammen."""

    def __init__(self, url: str, data_dir: Path) -> None:
        self.url = url
        self.data_dir = data_dir
        self.quit_event = threading.Event()
        self.window = None  # pywebview-Fenster, falls vorhanden
        self.remote_window = None  # zweites Fenster: Oberfläche des Neacon Servers
        self.tray = None
        self.mode = "webview"
        self._hint_shown = False
        self._edge_proc: subprocess.Popen | None = None

    # -------------------------------------------------- Aktionen
    def open(self) -> None:
        if self.window is not None:
            self.window.show()
            if IS_WINDOWS:
                _bring_to_front(_window_handle(self.window))
        elif self.mode == "edge":
            if self._edge_proc is None or self._edge_proc.poll() is not None:
                self._edge_proc = launch_edge_app(self.url, self.data_dir)
            if self._edge_proc is None:
                webbrowser.open(self.url)
        else:
            webbrowser.open(self.url)

    def open_remote(self, url: str) -> None:
        """Öffnet die Oberfläche des verbundenen Neacon Servers in einem eigenen Programmfenster.

        Im WebView-Betrieb ein zweites Fenster (gleicher Speicher → Anmeldung bleibt erhalten),
        sonst ein Edge-App-Fenster bzw. der Standardbrowser. Das Fenster nutzt den
        Windows-Zertifikatsspeicher – bei interner CA muss deren Stammzertifikat importiert sein.
        """
        if self.window is not None:
            try:
                import webview

                if self.remote_window is not None:
                    self.remote_window.load_url(url)
                    self.remote_window.show()
                    if IS_WINDOWS:
                        _bring_to_front(_window_handle(self.remote_window))
                    return
                win = webview.create_window("Neacon Server", url, width=1380, height=900, min_size=(980, 640),
                                            background_color="#06100c", text_select=True)

                def closed(*_a):
                    self.remote_window = None
                win.events.closed += closed
                self.remote_window = win
                return
            except Exception:
                log.warning("Server-Fenster konnte nicht geöffnet werden – nutze Browser", exc_info=True)
        if self.mode == "edge":
            if launch_edge_app(url, self.data_dir) is not None:
                return
        webbrowser.open(url)

    def quit(self) -> None:
        if self.quit_event.is_set():
            return
        log.info("Beenden angefordert")
        self.quit_event.set()
        if self.remote_window is not None:
            try:
                self.remote_window.destroy()
            except Exception:
                log.debug("Server-Fenster bereits geschlossen", exc_info=True)
            self.remote_window = None
        if self.window is not None:
            try:
                self.window.destroy()
            except Exception:
                log.debug("Fenster bereits geschlossen", exc_info=True)

    # -------------------------------------------------- Fenster schließen
    def on_closing(self, *_args) -> bool:
        """pywebview-Ereignis. False bricht das Schließen ab (Fenster wird versteckt)."""
        if self.quit_event.is_set() or self.tray is None:
            self.quit_event.set()
            return True
        try:
            from app import storage

            action = storage.get_settings().get("close_action", "tray")
        except Exception:
            action = "tray"
        if action == "quit":
            self.quit_event.set()
            return True
        threading.Thread(target=self._hide, daemon=True).start()
        return False

    def _hide(self) -> None:
        try:
            self.window.hide()
        except Exception:
            log.warning("Fenster konnte nicht versteckt werden", exc_info=True)
        if not self._hint_shown and self.tray is not None:
            self._hint_shown = True
            self.tray.notify(
                "Neacon läuft im Hintergrund weiter",
                "Das Monitoring bleibt aktiv. Öffnen oder Beenden über das Neacon-Symbol im Infobereich.",
            )


def _window_handle(window) -> int | None:
    """Natives Fensterhandle (WinForms). Der Titel taugt nicht: er folgt dem Seitentitel."""
    try:
        return int(window.native.Handle.ToInt64())
    except Exception:
        return None


def _bring_to_front(hwnd: int | None) -> None:
    if not hwnd:
        return
    try:
        import ctypes

        user32 = ctypes.windll.user32
        if user32.IsIconic(hwnd):
            user32.ShowWindow(hwnd, 9)  # SW_RESTORE – nur wenn minimiert, Maximierung bleibt erhalten
        user32.SetForegroundWindow(hwnd)
    except Exception:
        pass


# --------------------------------------------------------------------------- Fenster


def open_with_webview(shell: Shell, debug: bool = False, hidden: bool = False) -> bool:
    """Öffnet das Programmfenster. Blockiert, bis das Fenster endgültig geschlossen ist.

    Schutz vor harten Abstürzen (z. B. defekte .NET-Laufzeit): Hat der letzte
    Versuch den Prozess beendet, bevor er zurückkehrte, nutzt Neacon für diese
    Version direkt den Fallback.
    """
    from app.config import APP_VERSION

    data_dir = shell.data_dir
    marker = data_dir / "webview.pending"
    disabled = data_dir / "webview.disabled"
    if disabled.exists() and disabled.read_text(encoding="utf-8", errors="ignore").strip() == APP_VERSION:
        log.warning("Programmfenster für diese Version deaktiviert (früherer Absturz) – nutze Fallback")
        return False
    if marker.exists():
        disabled.write_text(APP_VERSION, encoding="utf-8")
        marker.unlink(missing_ok=True)
        log.warning("Letzter Fensterstart ist abgestürzt – WebView für Version %s deaktiviert", APP_VERSION)
        return False
    if IS_WINDOWS and not probe_webview(data_dir, APP_VERSION):
        return False
    try:
        import webview  # pywebview
    except Exception:
        log.warning("pywebview nicht verfügbar – nutze Fallback", exc_info=True)
        return False
    marker.write_text(str(time.time()), encoding="utf-8")
    try:
        return _start_webview(webview, shell, debug, hidden)
    finally:
        marker.unlink(missing_ok=True)


def probe_webview(data_dir: Path, version: str) -> bool:
    """Prüft einmal pro Version in einem eigenen Prozess, ob .NET/WebView2 nutzbar sind."""
    ok_file = data_dir / "webview.ok"
    if ok_file.exists() and ok_file.read_text(encoding="utf-8", errors="ignore").strip() == version:
        return True
    exe = sys.executable
    cmd = [exe, "--probe-webview"] if Path(exe).name.lower() == "neacon.exe" else [exe, "-m", "app.desktop", "--probe-webview"]
    try:
        rc = subprocess.run(
            cmd, timeout=45, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        ).returncode
    except (OSError, subprocess.TimeoutExpired):
        rc = -1
    if rc == 0:
        ok_file.write_text(version, encoding="utf-8")
        return True
    log.warning("WebView2/.NET-Prüfung fehlgeschlagen (Code %s) – nutze Fallback", rc)
    return False


def run_probe() -> int:
    import webview  # noqa: F401
    import clr  # noqa: F401  (.NET Framework über pythonnet)
    from webview.platforms import winforms  # noqa: F401
    return 0


def _start_webview(webview, shell: Shell, debug: bool, hidden: bool) -> bool:
    try:
        webview.settings["ALLOW_DOWNLOADS"] = True
        webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = True
    except Exception:
        pass
    try:
        window = webview.create_window(
            WINDOW_TITLE,
            shell.url,
            width=1380,
            height=900,
            min_size=(980, 640),
            background_color="#06100c",
            text_select=True,
            hidden=hidden,
        )
    except Exception:
        log.warning("Programmfenster konnte nicht angelegt werden – nutze Fallback", exc_info=True)
        return False
    window.events.closing += shell.on_closing
    shell.window = window
    shell.mode = "webview"
    kwargs = {"private_mode": False, "storage_path": str(shell.data_dir / "webview"), "debug": debug}
    if IS_WINDOWS:
        kwargs["gui"] = "edgechromium"
    try:
        webview.start(**kwargs)
        return True
    except Exception:
        shell.window = None
        log.warning("Programmfenster (WebView2) konnte nicht geöffnet werden – nutze Fallback", exc_info=True)
        return False
    finally:
        if shell.window is not None:
            shell.window = None
            shell.quit_event.set()


def find_edge() -> str | None:
    candidates = [shutil.which("msedge")]
    for env in ("PROGRAMFILES(X86)", "PROGRAMFILES", "LOCALAPPDATA"):
        base = os.environ.get(env)
        if base:
            candidates.append(str(Path(base) / "Microsoft" / "Edge" / "Application" / "msedge.exe"))
    return next((c for c in candidates if c and Path(c).exists()), None)


def launch_edge_app(url: str, data_dir: Path) -> subprocess.Popen | None:
    edge = find_edge()
    if not edge:
        return None
    try:
        return subprocess.Popen(
            [edge, f"--app={url}", f"--user-data-dir={data_dir / 'edge-profile'}", "--window-size=1380,900", "--no-first-run"],
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except OSError:
        log.warning("Edge konnte nicht gestartet werden", exc_info=True)
        return None


def run_fallback_without_tray(shell: Shell) -> None:
    """Kein Tray verfügbar: Edge-Fenster bzw. Hinweisdialog bestimmen die Laufzeit."""
    proc = launch_edge_app(shell.url, shell.data_dir) if IS_WINDOWS else None
    if proc is not None:
        proc.wait()  # eigenes Profil → eigener Prozess, endet mit dem Fenster
        return
    webbrowser.open(shell.url)
    if IS_WINDOWS:
        message_box(
            f"Neacon läuft jetzt in deinem Browser:\n\n{shell.url}\n\nKlicke auf OK, um Neacon zu beenden.",
            "Neacon läuft",
        )
    else:
        print(f"Neacon läuft unter {shell.url} – beenden mit Strg+C")
        try:
            shell.quit_event.wait()
        except KeyboardInterrupt:
            pass


def create_tray(shell: Shell):
    if not IS_WINDOWS or os.environ.get("NEACON_NO_TRAY") == "1":
        return None
    try:
        from app.tray import StatusWatcher, Tray

        tray = Tray(on_open=shell.open, on_quit=shell.quit)
        tray.start()
        from app import runtime

        runtime.notify = tray.notify
        StatusWatcher(tray, shell.quit_event).start()
        return tray
    except Exception:
        log.warning("Tray-Symbol nicht verfügbar – Neacon endet mit dem Fenster", exc_info=True)
        return None


# --------------------------------------------------------------------------- Main


def main(argv: list[str] | None = None) -> int:
    # Unter Neacon.exe (GUI-Subsystem) gibt es keine Konsole.
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")

    parser = argparse.ArgumentParser(prog="neacon", description="Neacon – lokales Netzwerk-Monitoring von Nolden.Tech")
    parser.add_argument("--server", action="store_true", help="ohne Fenster starten (nur lokaler Webserver)")
    parser.add_argument("--browser", action="store_true", help="im Standardbrowser statt im Programmfenster öffnen")
    parser.add_argument("--port", type=int, default=None, help=f"Port auf 127.0.0.1 (Standard {PREFERRED_PORT} oder frei)")
    parser.add_argument("--data-dir", default=None, help="eigener Datenordner")
    parser.add_argument("--minimized", action="store_true", help="nur im Tray starten (Autostart)")
    parser.add_argument("--debug", action="store_true", help="ausführliches Log und Entwicklerwerkzeuge")
    parser.add_argument("--probe-webview", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--quit", action="store_true", help="laufende Neacon-Instanz beenden (für Installer)")
    args = parser.parse_args(argv)
    if args.probe_webview:
        return run_probe()

    if args.data_dir:
        os.environ["NEACON_DATA_DIR"] = str(Path(args.data_dir).resolve())
    os.environ["NEACON_DESKTOP"] = "0" if args.server else "1"
    os.environ.setdefault("NEACON_CSRF", secrets.token_urlsafe(32))

    from app.config import APP_VERSION, data_dir as get_data_dir

    data = get_data_dir()
    if args.quit:
        return quit_existing_instance(data)
    log_file = setup_logging(data, args.debug)
    log.info("Neacon %s startet (Python %s, Daten: %s)", APP_VERSION, sys.version.split()[0], data)
    set_app_user_model_id()

    instance = SingleInstance(data)
    if not instance.acquire():
        log.info("Neacon läuft bereits – hole vorhandenes Fenster nach vorn")
        if not focus_existing_instance(data):
            message_box("Neacon läuft bereits (siehe Symbol im Infobereich).", "Neacon")
        return 0

    try:
        port = pick_port(args.port)
        if not port_free(port):
            raise RuntimeError(f"Port {port} ist bereits belegt.")
        server = ServerThread(port)
        server.start()
    except Exception as exc:
        log.exception("Start fehlgeschlagen")
        message_box(f"Neacon konnte nicht gestartet werden.\n\n{exc}\n\nDetails: {log_file}", "Neacon – Fehler", error=True)
        return 1

    from app import runtime

    url = f"http://127.0.0.1:{port}/"
    log.info("Oberfläche erreichbar unter %s", url)
    write_instance_file(data, port, runtime.instance_key)
    shell = Shell(url, data)
    try:
        if args.server:
            print(f"Neacon {APP_VERSION} läuft unter {url} – beenden mit Strg+C")
            try:
                while server.thread.is_alive():
                    time.sleep(1)
            except KeyboardInterrupt:
                pass
        else:
            runtime.show_window = shell.open
            runtime.request_quit = shell.quit
            runtime.open_remote = shell.open_remote
            shell.tray = create_tray(shell)
            hidden = bool(args.minimized and shell.tray is not None)
            used_window = not args.browser and open_with_webview(shell, args.debug, hidden)
            if not used_window:
                if shell.tray is not None:
                    shell.mode = "edge" if (IS_WINDOWS and find_edge() and not args.browser) else "browser"
                    log.info("Betrieb mit Tray, Oberfläche über %s", shell.mode)
                    if not args.minimized:
                        shell.open()
                    shell.quit_event.wait()
                else:
                    run_fallback_without_tray(shell)
    finally:
        log.info("Neacon wird beendet")
        shell.quit_event.set()
        runtime.show_window = None
        runtime.request_quit = None
        runtime.open_remote = None
        runtime.notify = None
        if shell.tray is not None:
            shell.tray.stop()
        server.stop()
        try:
            instance_file(data).unlink(missing_ok=True)
        except OSError:
            pass
        log.info("Neacon beendet")
    return 0


if __name__ == "__main__":
    sys.exit(main())
