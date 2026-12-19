"""Zustandsautomat für Prüfungen (Entprellung) – gemeinsam für Desktop und Server.

Bewusst ohne Abhängigkeiten, damit beide Betriebsarten dieselbe Logik nutzen.
"""
from __future__ import annotations

CONFIRM_INTERVAL_SECONDS = 60  # Bestätigungsprüfungen laufen höchstens im Minutentakt


def next_state(
    effective: str, fail_streak: int, ok_streak: int, raw: str, failure_threshold: int, recovery_threshold: int
) -> tuple[str, int, int]:
    """Entprellung: Aus Rohergebnis und Serien den bestätigten Zustand ableiten.

    - ``unknown`` (technischer Fehler) zählt weder als Erfolg noch als Fehlschlag.
    - Ohne bisherigen Zustand (``unknown``) gilt das erste echte Ergebnis sofort.
    - ``online``/``warning`` → ``offline`` erst nach ``failure_threshold`` Fehlschlägen in Folge,
      ``offline`` → ``online``/``warning`` erst nach ``recovery_threshold`` Erfolgen in Folge.
    - ``warning`` (z. B. Zertifikat läuft bald ab) zählt als erreichbar; der Wechsel
      zwischen ``online`` und ``warning`` gilt sofort.
    """
    if raw in ("online", "warning"):
        fail_streak, ok_streak = 0, ok_streak + 1
        if effective in ("unknown", "online", "warning") or ok_streak >= recovery_threshold:
            effective = raw
    elif raw == "offline":
        fail_streak, ok_streak = fail_streak + 1, 0
        if effective == "unknown" or fail_streak >= failure_threshold:
            effective = "offline"
    return effective, fail_streak, ok_streak


def is_confirming(host) -> bool:
    """True, solange ein Zustandswechsel noch bestätigt werden muss."""
    try:
        return (host["status"] in ("online", "warning") and int(host["fail_streak"]) > 0) or (
            host["status"] == "offline" and int(host["ok_streak"]) > 0
        )
    except (KeyError, IndexError):
        return False
