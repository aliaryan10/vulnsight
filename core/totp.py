"""
core/totp.py - Time-based one-time passwords (RFC 6238 / RFC 4226) for two-factor sign-in.

Works with any authenticator app (Google Authenticator, Microsoft Authenticator, Aegis,
1Password, ...) and needs no network: the app and the server derive the same 6-digit code
from a shared secret and the current 30-second time step.

  * secret            20 random bytes, shown base32-encoded (and as a QR code) once at set-up
  * verification      the current step +/- 1 (clock drift), and a step is accepted only once
                      (users.totp_last_step) so a captured code cannot be replayed
  * recovery codes    10 single-use codes, stored only as salted hashes
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote, urlencode

from werkzeug.security import check_password_hash, generate_password_hash

STEP = 30
DIGITS = 6
RECOVERY_CODES = 10


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _key(secret: str) -> bytes:
    s = secret.replace(" ", "").upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def hotp(key: bytes, counter: int, digits: int = DIGITS, digest=hashlib.sha1) -> str:
    mac = hmac.new(key, struct.pack(">Q", counter), digest).digest()
    offset = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % 10 ** digits
    return str(code).zfill(digits)


def current_step(now: float | None = None) -> int:
    return int((time.time() if now is None else now) // STEP)


def code_at(secret: str, now: float | None = None) -> str:
    return hotp(_key(secret), current_step(now))


def verify(secret: str, code: str, last_step: int | None = None, now: float | None = None, window: int = 1):
    """Return the matching time step, or None. Steps at or before `last_step` are refused (replay)."""
    code = "".join(ch for ch in (code or "") if ch.isdigit())
    if len(code) != DIGITS or not secret:
        return None
    key, step = _key(secret), current_step(now)
    for s in range(step - window, step + window + 1):
        if last_step is not None and s <= last_step:
            continue
        if hmac.compare_digest(hotp(key, s), code):
            return s
    return None


def provisioning_uri(secret: str, account: str, issuer: str) -> str:
    label = quote(f"{issuer}:{account}")
    return f"otpauth://totp/{label}?" + urlencode({"secret": secret, "issuer": issuer, "digits": DIGITS,
                                                    "period": STEP})


def grouped(secret: str) -> str:
    """JBSW Y3DP EHPK ... for typing the key by hand."""
    return " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))


# ---- recovery codes --------------------------------------------------------------------------
_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"        # no 0/o, 1/l/i


def new_recovery_codes(n: int = RECOVERY_CODES) -> list[str]:
    def one():
        raw = "".join(secrets.choice(_ALPHABET) for _ in range(10))
        return f"{raw[:5]}-{raw[5:]}"
    return [one() for _ in range(n)]


def normalise_recovery(code: str) -> str:
    raw = "".join(ch for ch in (code or "").lower() if ch.isalnum())
    return f"{raw[:5]}-{raw[5:]}" if len(raw) == 10 else ""


def hash_recovery(code: str) -> str:
    return generate_password_hash(normalise_recovery(code))


def check_recovery(code_hash: str, code: str) -> bool:
    norm = normalise_recovery(code)
    return bool(norm) and check_password_hash(code_hash, norm)
