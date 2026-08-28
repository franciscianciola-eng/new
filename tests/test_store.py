import json
import os
import stat
import sys

import pytest

from pwvault.auth import get_provider
from pwvault.crypto import random_key
from pwvault.errors import SlotNotFound, VaultCorrupt, VaultError
from pwvault.store import Throttle, UnlockedVault, VaultStore

from conftest import FAST_KDF


def test_create_save_load_roundtrip(vault):
    path, password, dek = vault
    store = VaultStore.load(path)
    assert store.vault_id
    assert len(store.keyslots) == 1
    data = store.decrypt_payload(dek)
    assert data.entries == []


def test_refuses_to_overwrite(vault):
    path, _, _ = vault
    with pytest.raises(VaultError):
        VaultStore.create(path)


def test_wrong_dek_rejected(vault):
    path, _, _ = vault
    store = VaultStore.load(path)
    with pytest.raises(VaultCorrupt):
        store.decrypt_payload(random_key())


def test_tampered_payload_rejected(vault):
    path, _, dek = vault
    doc = json.loads(path.read_text())
    ct = doc["payload"]["ct"]
    doc["payload"]["ct"] = ("A" if ct[0] != "A" else "B") + ct[1:]
    path.write_text(json.dumps(doc))
    with pytest.raises(VaultCorrupt):
        VaultStore.load(path).decrypt_payload(dek)


def test_payload_not_transplantable_between_vaults(tmp_path, vault):
    """The payload AAD binds ciphertext to the vault id."""
    path, _, dek = vault
    other_path = tmp_path / "other.pwv"
    other, other_dek = VaultStore.create(other_path)
    get_provider("password").enroll(other, other_dek, password="x", kdf_params=FAST_KDF)
    other.save()

    victim = json.loads(path.read_text())
    donor = json.loads(other_path.read_text())
    victim["payload"] = donor["payload"]
    path.write_text(json.dumps(victim))
    with pytest.raises(VaultCorrupt):
        VaultStore.load(path).decrypt_payload(other_dek)


def test_entry_content_never_plaintext_on_disk(vault):
    path, _, dek = vault
    store = VaultStore.load(path)
    uv = UnlockedVault(store, dek)
    uv.data.new_entry("TopSecretSiteName", username="alice@example.com", password="hunter2-xyz")
    uv.save()
    raw = path.read_text()
    assert "TopSecretSiteName" not in raw
    assert "hunter2-xyz" not in raw
    assert "alice@example.com" not in raw


@pytest.mark.skipif(sys.platform == "win32", reason="posix permissions")
def test_vault_file_permissions(vault):
    path, _, _ = vault
    mode = stat.S_IMODE(os.stat(path).st_mode)
    assert mode == 0o600


def test_backup_created_on_resave(vault):
    path, _, dek = vault
    store = VaultStore.load(path)
    store.save()
    assert path.with_name(path.name + ".bak").exists()


def test_get_slot_selectors(vault):
    path, _, dek = vault
    store = VaultStore.load(path)
    slot = store.keyslots[0]
    assert store.get_slot(slot["id"]) is slot
    assert store.get_slot(slot["id"][:8]) is slot
    assert store.get_slot("Master password") is slot
    assert store.get_slot("password") is slot
    with pytest.raises(SlotNotFound):
        store.get_slot("nope")


def test_malformed_file_rejected(tmp_path):
    bad = tmp_path / "bad.pwv"
    bad.write_text("not json at all")
    with pytest.raises(VaultCorrupt):
        VaultStore.load(bad)
    bad.write_text(json.dumps({"format": "something-else/9"}))
    with pytest.raises(VaultCorrupt):
        VaultStore.load(bad)


def test_throttle(tmp_path):
    throttle = Throttle(tmp_path / "v.pwv")
    assert throttle.delay_remaining() == 0.0
    for _ in range(Throttle.FREE_ATTEMPTS):
        throttle.record_failure()
    assert throttle.delay_remaining() > 0.0
    throttle.reset()
    assert throttle.delay_remaining() == 0.0
