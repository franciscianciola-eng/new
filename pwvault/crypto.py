"""Cryptographic primitives for pwvault.

Key hierarchy (the same envelope model Bitwarden uses):

- A random 256-bit *data encryption key* (DEK) encrypts the vault payload
  with AES-256-GCM.
- Each enrolled unlock method owns a *key slot* holding the DEK wrapped
  (AES-256-GCM again) under a *key encryption key* (KEK) derived from that
  method's secret material: Argon2id over the master password, HKDF over a
  USB keyfile, HKDF over a machine-protected secret released after a
  biometric match, and so on.

Because every slot wraps the same DEK, any single method can unlock the
vault, and enrolling or removing methods never requires re-encrypting the
vault payload itself.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
from typing import Mapping, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import IntegrityError, ProviderUnavailable, VaultCorrupt

try:
    from argon2.low_level import Type as _Argon2Type
    from argon2.low_level import hash_secret_raw as _argon2_raw
except ImportError:  # pragma: no cover - depends on install
    _argon2_raw = None
    _Argon2Type = None

KEY_LEN = 32  # 256-bit keys throughout
NONCE_LEN = 12  # AES-GCM standard nonce size
SALT_LEN = 16

KDF_ARGON2ID = "argon2id"
KDF_PBKDF2 = "pbkdf2-sha256"

# OWASP-recommended Argon2id baseline, same ballpark as Bitwarden's defaults.
DEFAULT_ARGON2 = {"kdf": KDF_ARGON2ID, "time_cost": 3, "memory_cost": 65536, "parallelism": 4}
DEFAULT_PBKDF2 = {"kdf": KDF_PBKDF2, "iterations": 600_000}


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except Exception as exc:
        raise VaultCorrupt(f"invalid base64 field: {exc}") from exc


def random_key() -> bytes:
    return os.urandom(KEY_LEN)


def random_salt() -> bytes:
    return os.urandom(SALT_LEN)


def consteq(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)


def argon2_available() -> bool:
    return _argon2_raw is not None


def default_kdf_params() -> dict:
    """Best KDF available on this machine (recorded per-slot so unlock replays it)."""
    return dict(DEFAULT_ARGON2) if argon2_available() else dict(DEFAULT_PBKDF2)


def kdf_derive(secret: bytes, salt: bytes, params: Mapping) -> bytes:
    """Stretch a low-entropy secret (password/PIN) into a 256-bit key."""
    kdf = params.get("kdf")
    if kdf == KDF_ARGON2ID:
        if _argon2_raw is None:
            raise ProviderUnavailable(
                "this vault slot uses Argon2id but the 'argon2-cffi' package is not installed"
            )
        return _argon2_raw(
            secret=secret,
            salt=salt,
            time_cost=int(params["time_cost"]),
            memory_cost=int(params["memory_cost"]),
            parallelism=int(params["parallelism"]),
            hash_len=KEY_LEN,
            type=_Argon2Type.ID,
        )
    if kdf == KDF_PBKDF2:
        return hashlib.pbkdf2_hmac("sha256", secret, salt, int(params["iterations"]), dklen=KEY_LEN)
    raise VaultCorrupt(f"unknown KDF {kdf!r} in key slot")


def hkdf_derive(ikm: bytes, *, salt: Optional[bytes], info: bytes, length: int = KEY_LEN) -> bytes:
    """Derive a purpose-bound key from already-strong input key material."""
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> dict:
    """AES-256-GCM encrypt; returns a JSON-serializable blob {nonce, ct}."""
    nonce = os.urandom(NONCE_LEN)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    return {"nonce": b64e(nonce), "ct": b64e(ct)}


def aead_decrypt(key: bytes, blob: Mapping, aad: bytes) -> bytes:
    """AES-256-GCM decrypt. Raises IntegrityError on wrong key or tampering."""
    if not isinstance(blob, Mapping) or "nonce" not in blob or "ct" not in blob:
        raise VaultCorrupt("malformed ciphertext blob")
    nonce = b64d(blob["nonce"])
    ct = b64d(blob["ct"])
    try:
        return AESGCM(key).decrypt(nonce, ct, aad)
    except InvalidTag as exc:
        raise IntegrityError("authenticated decryption failed") from exc
