"""Kryptografische Bausteine: Passwörter, Tokens, TOTP, Verschlüsselung ruhender Geheimnisse."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .config import get_settings

# Argon2id (Standard von argon2-cffi, RFC 9106 „low memory“ Profil: 64 MiB, t=3, p=4)
_ph = PasswordHasher()
_DUMMY_HASH = _ph.hash("neacon-dummy-password-for-timing")

PASSWORD_MIN = 12
PASSWORD_MAX = 256


class PasswordPolicyError(ValueError):
    pass


def check_password_policy(password: str, email: str = "") -> None:
    if len(password) < PASSWORD_MIN:
        raise PasswordPolicyError(f"Das Passwort muss mindestens {PASSWORD_MIN} Zeichen lang sein.")
    if len(password) > PASSWORD_MAX:
        raise PasswordPolicyError("Das Passwort ist zu lang.")
    if email and password.lower() == email.lower():
        raise PasswordPolicyError("Das Passwort darf nicht der E-Mail-Adresse entsprechen.")
    if len(set(password)) < 5:
        raise PasswordPolicyError("Das Passwort ist zu einfach.")


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(stored: str | None, password: str) -> tuple[bool, bool]:
    """Rückgabe: (gültig, Hash sollte erneuert werden). Konstante Laufzeit auch ohne Konto."""
    try:
        _ph.verify(stored or _DUMMY_HASH, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False, False
    if stored is None:
        return False, False
    return True, _ph.check_needs_rehash(stored)


# --------------------------------------------------------------------------- Tokens

def new_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def token_hash(token: str) -> bytes:
    """Gespeichert wird nur der SHA-256 des Tokens – ein Datenbank-Leak verrät keine Sitzungen."""
    return hashlib.sha256(token.encode("utf-8")).digest()


# --------------------------------------------------------------------------- Ruhende Geheimnisse

def _fernet() -> Fernet:
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"neacon-server-v1", info=b"secrets-at-rest").derive(
        get_settings().secret_key.encode("utf-8")
    )
    return Fernet(base64.urlsafe_b64encode(key))


def encrypt(value: str) -> str:
    return _fernet().encrypt(value.encode("utf-8")).decode("ascii")


def decrypt(value: str) -> str:
    try:
        return _fernet().decrypt(value.encode("ascii")).decode("utf-8")
    except InvalidToken as exc:
        raise ValueError("Geheimnis kann nicht entschlüsselt werden (NEACON_SECRET_KEY geändert?).") from exc


# --------------------------------------------------------------------------- TOTP (RFC 6238)

TOTP_DIGITS = 6
TOTP_PERIOD = 30


def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _hotp(secret_b32: str, counter: int, digits: int = TOTP_DIGITS) -> str:
    pad = "=" * (-len(secret_b32) % 8)
    key = base64.b32decode(secret_b32.upper() + pad)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp_now(secret_b32: str, at: float | None = None) -> str:
    return _hotp(secret_b32, int((at or time.time()) // TOTP_PERIOD))


def verify_totp(secret_b32: str, code: str, last_step: int = 0, at: float | None = None, window: int = 1) -> int | None:
    """Prüft einen Code (±1 Zeitschritt). Gibt den verwendeten Zeitschritt zurück oder None.

    ``last_step`` verhindert, dass ein bereits benutzter Code erneut akzeptiert wird.
    """
    code = "".join(ch for ch in (code or "") if ch.isdigit())
    if len(code) != TOTP_DIGITS:
        return None
    step = int((at or time.time()) // TOTP_PERIOD)
    for candidate in range(step - window, step + window + 1):
        if candidate <= last_step:
            continue
        if hmac.compare_digest(_hotp(secret_b32, candidate), code):
            return candidate
    return None


def totp_uri(secret_b32: str, account: str, issuer: str = "Neacon") -> str:
    label = quote(f"{issuer}:{account}")
    return f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer)}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD}"


def qr_svg(data: str) -> str:
    """QR-Code als SVG (lokal erzeugt, kein externer Dienst)."""
    import io

    import segno

    buf = io.BytesIO()
    segno.make(data, error="m").save(buf, kind="svg", scale=5, border=2, dark="#041008", light="#eafff1",
                                       xmldecl=False, svgns=True, nl=False)
    return buf.getvalue().decode("utf-8")


# --------------------------------------------------------------------------- Wiederherstellungscodes

def new_recovery_codes(n: int = 10) -> list[str]:
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    return ["-".join("".join(secrets.choice(alphabet) for _ in range(5)) for _ in range(2)) for _ in range(n)]


def recovery_hash(code: str) -> bytes:
    normalized = "".join(ch for ch in code.lower() if ch.isalnum())
    return hmac.new(get_settings().secret_key.encode(), normalized.encode(), hashlib.sha256).digest()
