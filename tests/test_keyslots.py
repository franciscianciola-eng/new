import pytest

from pwvault import keyslots
from pwvault.crypto import random_key
from pwvault.errors import AuthFailed


def test_wrap_unwrap_roundtrip():
    dek, kek = random_key(), random_key()
    slot = keyslots.new_slot("password", "test", {}, {})
    slot["wrapped_key"] = keyslots.wrap_dek(dek, kek, slot["id"])
    assert keyslots.unwrap_dek(slot, kek) == dek


def test_wrong_kek_rejected():
    dek, kek = random_key(), random_key()
    slot = keyslots.new_slot("password", "test", {}, {})
    slot["wrapped_key"] = keyslots.wrap_dek(dek, kek, slot["id"])
    with pytest.raises(AuthFailed):
        keyslots.unwrap_dek(slot, random_key())


def test_wrapped_key_bound_to_slot_id():
    """A wrapped key transplanted into a different slot must not unwrap."""
    dek, kek = random_key(), random_key()
    slot_a = keyslots.new_slot("password", "a", {}, {})
    slot_a["wrapped_key"] = keyslots.wrap_dek(dek, kek, slot_a["id"])
    slot_b = keyslots.new_slot("password", "b", {}, slot_a["wrapped_key"])
    with pytest.raises(AuthFailed):
        keyslots.unwrap_dek(slot_b, kek)
