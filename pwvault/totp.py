"""RFC 6238 TOTP for vault entries (like Bitwarden's built-in authenticator).

Stdlib-only. Accepts raw base32 seeds (spaces/dashes/case ignored) or full
otpauth:// URIs.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time
import urllib.parse
from typing import Optional, Tuple

from .errors import VaultError

_ALGOS = {"sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha512": hashlib.sha512}


def _decode_secret(secret: str) -> bytes:
    cleaned = secret.replace(" ", "").replace("-", "").upper()
    padding = "=" * (-len(cleaned) % 8)
    try:
        return base64.b32decode(cleaned + padding)
    except Exception as exc:
        raise VaultError(f"invalid base32 TOTP secret: {exc}") from exc


def parse_otpauth(uri: str) -> dict:
    """Extract secret/digits/period/algorithm from an otpauth:// URI."""
    parsed = urllib.parse.urlparse(uri)
    if parsed.scheme != "otpauth":
        raise VaultError("not an otpauth:// URI")
    query = urllib.parse.parse_qs(parsed.query)

    def _one(key: str, default):
        return query[key][0] if key in query else default

    secret = _one("secret", "")
    if not secret:
        raise VaultError("otpauth URI has no secret")
    return {
        "secret": secret,
        "digits": int(_one("digits", 6)),
        "period": int(_one("period", 30)),
        "algorithm": str(_one("algorithm", "sha1")).lower(),
    }


def hotp(key: bytes, counter: int, digits: int = 6, algorithm: str = "sha1") -> str:
    algo = _ALGOS.get(algorithm)
    if algo is None:
        raise VaultError(f"unsupported TOTP algorithm {algorithm!r}")
    mac = hmac.new(key, struct.pack(">Q", counter), algo).digest()
    offset = mac[-1] & 0x0F
    code = struct.unpack(">I", mac[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10**digits)).zfill(digits)


def totp_now(secret_or_uri: str, *, at: Optional[float] = None) -> Tuple[str, int]:
    """Current code and seconds until it rolls over."""
    if secret_or_uri.startswith("otpauth://"):
        cfg = parse_otpauth(secret_or_uri)
    else:
        cfg = {"secret": secret_or_uri, "digits": 6, "period": 30, "algorithm": "sha1"}
    now = time.time() if at is None else at
    period = cfg["period"]
    code = hotp(_decode_secret(cfg["secret"]), int(now // period), cfg["digits"], cfg["algorithm"])
    remaining = period - int(now % period)
    return code, remaining
