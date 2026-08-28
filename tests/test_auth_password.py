import pytest

from pwvault.auth import get_provider
from pwvault.errors import AuthFailed
from pwvault.store import VaultStore

from conftest import FAST_KDF


def test_enroll_and_unlock(vault):
    path, password, dek = vault
    store = VaultStore.load(path)
    provider = get_provider("password")
    slot = store.slots_of_type("password")[0]
    assert provider.unlock(store, slot, password=password) == dek


def test_wrong_password(vault):
    path, _, _ = vault
    store = VaultStore.load(path)
    provider = get_provider("password")
    slot = store.slots_of_type("password")[0]
    with pytest.raises(AuthFailed):
        provider.unlock(store, slot, password="wrong")
    with pytest.raises(AuthFailed):
        provider.unlock(store, slot, password="")


def test_change_password(vault):
    path, password, dek = vault
    store = VaultStore.load(path)
    provider = get_provider("password")
    slot = store.slots_of_type("password")[0]
    old_salt = slot["params"]["salt"]

    provider.change_password(store, slot, dek, "new password 123")
    store.save()

    store = VaultStore.load(path)
    slot = store.slots_of_type("password")[0]
    assert slot["params"]["salt"] != old_salt
    assert provider.unlock(store, slot, password="new password 123") == dek
    with pytest.raises(AuthFailed):
        provider.unlock(store, slot, password=password)


def test_rewrap_verifies_before_replacing(vault):
    path, password, dek = vault
    store = VaultStore.load(path)
    provider = get_provider("password")
    slot = store.slots_of_type("password")[0]
    new_dek = b"\x01" * 32

    with pytest.raises(AuthFailed):
        provider.rewrap(store, slot, new_dek, password="typo")
    # slot untouched by the failed attempt
    assert provider.unlock(store, slot, password=password) == dek

    provider.rewrap(store, slot, new_dek, password=password)
    assert provider.unlock(store, slot, password=password) == new_dek


def test_two_password_slots_coexist(vault):
    path, password, dek = vault
    store = VaultStore.load(path)
    provider = get_provider("password")
    provider.enroll(store, dek, password="backup pw", kdf_params=FAST_KDF, label="Backup")
    store.save()

    store = VaultStore.load(path)
    assert len(store.slots_of_type("password")) == 2
    backup = store.get_slot("Backup")
    assert provider.unlock(store, backup, password="backup pw") == dek
