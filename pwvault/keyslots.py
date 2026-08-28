"""Key slots: one wrapped copy of the vault's data encryption key per unlock method.

The model is the same as LUKS key slots or Bitwarden's protected symmetric
key: ``slot.wrapped_key`` is the DEK encrypted with AES-256-GCM under the
KEK that the slot's auth provider derives. The GCM tag doubles as the
credential check — a wrong password/keyfile/secret simply fails to
authenticate, so no separate verifier hash is stored.

The slot id is bound into the AEAD associated data, so a wrapped key cannot
be transplanted between slots undetected.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Mapping, Optional

from .crypto import aead_decrypt, aead_encrypt
from .errors import AuthFailed, IntegrityError


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_slot_id() -> str:
    return uuid.uuid4().hex


def slot_aad(slot_id: str) -> bytes:
    return f"pwvault/slot:{slot_id}".encode("utf-8")


def wrap_dek(dek: bytes, kek: bytes, slot_id: str) -> dict:
    return aead_encrypt(kek, dek, slot_aad(slot_id))


def unwrap_dek(slot: Mapping, kek: bytes) -> bytes:
    try:
        return aead_decrypt(kek, slot["wrapped_key"], slot_aad(slot["id"]))
    except IntegrityError as exc:
        raise AuthFailed(
            f"credential rejected for slot '{slot.get('label', slot.get('type', '?'))}'"
        ) from exc


def new_slot(
    slot_type: str,
    label: str,
    params: dict,
    wrapped_key: dict,
    slot_id: Optional[str] = None,
) -> dict:
    return {
        "id": slot_id or new_slot_id(),
        "type": slot_type,
        "label": label,
        "created": now_iso(),
        "params": params,
        "wrapped_key": wrapped_key,
    }
