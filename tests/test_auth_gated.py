"""The gated (biometric) key flow, exercised via the mock fingerprint driver —
no hardware involved, but the full machine-key/protected-secret path runs."""

import shutil

import pytest

from pwvault.auth.fingerprint import FingerprintProvider
from pwvault.errors import AuthFailed, ProviderUnavailable
from pwvault.machine import MachineKeyStore
from pwvault.store import VaultStore


@pytest.fixture
def fp_vault(vault, monkeypatch):
    monkeypatch.setenv("PWVAULT_MOCK_FINGERPRINT", "match")
    path, password, dek = vault
    store = VaultStore.load(path)
    provider = FingerprintProvider()
    slot = provider.enroll(store, dek, driver="mock", label="Test finger")
    store.save()
    return path, dek, slot["id"]


def test_enroll_and_unlock(fp_vault):
    path, dek, slot_id = fp_vault
    store = VaultStore.load(path)
    provider = FingerprintProvider()
    assert provider.unlock(store, store.get_slot(slot_id)) == dek


def test_biometric_mismatch_rejected(fp_vault, monkeypatch):
    path, dek, slot_id = fp_vault
    monkeypatch.setenv("PWVAULT_MOCK_FINGERPRINT", "nomatch")
    store = VaultStore.load(path)
    provider = FingerprintProvider()
    with pytest.raises(AuthFailed):
        provider.unlock(store, store.get_slot(slot_id))


def test_vault_file_alone_is_not_enough(fp_vault):
    """Deleting the machine key simulates the vault file being stolen and
    opened elsewhere: the gated slot must refuse, not fall open."""
    path, dek, slot_id = fp_vault
    MachineKeyStore().delete(VaultStore.load(path).vault_id)
    store = VaultStore.load(path)
    with pytest.raises(ProviderUnavailable):
        FingerprintProvider().unlock(store, store.get_slot(slot_id))


def test_machine_key_stored_outside_vault_file(fp_vault):
    path, dek, slot_id = fp_vault
    store = VaultStore.load(path)
    machine_key = MachineKeyStore().get(store.vault_id)
    assert machine_key is not None
    assert machine_key.hex() not in path.read_text()


def test_rewrap_without_human(fp_vault):
    path, dek, slot_id = fp_vault
    store = VaultStore.load(path)
    provider = FingerprintProvider()
    new_dek = b"\x03" * 32
    provider.rewrap(store, store.get_slot(slot_id), new_dek)
    assert provider.unlock(store, store.get_slot(slot_id)) == new_dek


def test_unknown_driver_rejected(vault):
    path, _, dek = vault
    store = VaultStore.load(path)
    with pytest.raises(ProviderUnavailable):
        FingerprintProvider().enroll(store, dek, driver="no-such-driver")


def test_command_driver_verify(vault, monkeypatch):
    """The 'command' driver bridges any vendor tool: exit 0 == match."""
    if shutil.which("true") is None or shutil.which("false") is None:
        pytest.skip("needs /bin/true and /bin/false")
    path, _, dek = vault
    store = VaultStore.load(path)
    provider = FingerprintProvider()
    slot = provider.enroll(store, dek, driver="command", driver_params={"verify_cmd": "true"})
    assert provider.unlock(store, slot) == dek

    slot["params"]["driver_params"]["verify_cmd"] = "false"
    with pytest.raises(AuthFailed):
        provider.unlock(store, slot)
