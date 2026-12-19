"""Brücke zwischen Web-Oberfläche und Desktop-Hülle (Fenster, Tray).

Der Desktop-Starter registriert hier seine Funktionen. Im reinen Servermodus
bleiben sie leer, und die entsprechenden Schaltflächen werden ausgeblendet.
"""
from __future__ import annotations

import secrets
from typing import Callable

instance_key: str = secrets.token_urlsafe(24)
show_window: Callable[[], None] | None = None
request_quit: Callable[[], None] | None = None
notify: Callable[[str, str], None] | None = None  # Tray-Benachrichtigung (Titel, Text)
open_remote: Callable[[str], None] | None = None  # Server-Oberfläche in eigenem Programmfenster öffnen


def desktop_active() -> bool:
    return request_quit is not None
