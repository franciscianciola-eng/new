import pytest

from pwvault.auth.usbkey import KEYFILE_BYTES, UsbKeyProvider, candidate_mounts
from pwvault.errors import AuthFailed, ProviderUnavailable
from pwvault.store import VaultStore


@pytest.fixture
def usb_drive(tmp_path, monkeypatch):
    drive = tmp_path / "usb-stick"
    drive.mkdir()
    monkeypatch.setenv("PWVAULT_USB_DIRS", str(drive))
    return drive


def test_candidate_mounts_env_override(usb_drive):
    assert usb_drive in candidate_mounts()


def test_enroll_writes_keyfile_and_unlocks(vault, usb_drive):
    path, _, dek = vault
    store = VaultStore.load(path)
    provider = UsbKeyProvider()
    slot = provider.enroll(store, dek, drive=usb_drive)
    store.save()

    keyfile = usb_drive / slot["params"]["keyfile"]
    assert keyfile.is_file()
    assert len(keyfile.read_bytes()) == KEYFILE_BYTES

    store = VaultStore.load(path)
    slot = store.slots_of_type("usb")[0]
    # explicit drive and auto-discovery via PWVAULT_USB_DIRS both work
    assert provider.unlock(store, slot, drive=usb_drive) == dek
    assert provider.unlock(store, slot) == dek


def test_missing_drive(vault, usb_drive, monkeypatch):
    path, _, dek = vault
    store = VaultStore.load(path)
    provider = UsbKeyProvider()
    slot = provider.enroll(store, dek, drive=usb_drive)
    monkeypatch.setenv("PWVAULT_USB_DIRS", str(usb_drive.parent / "not-there"))
    with pytest.raises(ProviderUnavailable):
        provider.unlock(store, slot)


def test_tampered_keyfile_rejected(vault, usb_drive):
    path, _, dek = vault
    store = VaultStore.load(path)
    provider = UsbKeyProvider()
    slot = provider.enroll(store, dek, drive=usb_drive)
    keyfile = usb_drive / slot["params"]["keyfile"]
    blob = bytearray(keyfile.read_bytes())
    blob[0] ^= 0xFF
    keyfile.write_bytes(bytes(blob))
    with pytest.raises(AuthFailed):
        provider.unlock(store, slot)


def test_pin_mode(vault, usb_drive):
    path, _, dek = vault
    store = VaultStore.load(path)
    provider = UsbKeyProvider()
    slot = provider.enroll(store, dek, drive=usb_drive, pin="4242")

    assert provider.unlock(store, slot, pin="4242") == dek
    with pytest.raises(AuthFailed):
        provider.unlock(store, slot, pin="0000")
    with pytest.raises(AuthFailed):  # PIN required but absent
        provider.unlock(store, slot)


def test_pin_rejected_when_not_enrolled(vault, usb_drive):
    path, _, dek = vault
    store = VaultStore.load(path)
    provider = UsbKeyProvider()
    slot = provider.enroll(store, dek, drive=usb_drive)
    with pytest.raises(AuthFailed):
        provider.unlock(store, slot, pin="4242")


def test_rewrap_rotates_wrapping(vault, usb_drive):
    path, _, dek = vault
    store = VaultStore.load(path)
    provider = UsbKeyProvider()
    slot = provider.enroll(store, dek, drive=usb_drive)
    new_dek = b"\x02" * 32
    provider.rewrap(store, slot, new_dek)
    assert provider.unlock(store, slot) == new_dek


def test_remove_deletes_keyfile(vault, usb_drive):
    path, _, dek = vault
    store = VaultStore.load(path)
    provider = UsbKeyProvider()
    slot = provider.enroll(store, dek, drive=usb_drive)
    keyfile = usb_drive / slot["params"]["keyfile"]
    provider.remove(store, slot)
    assert not keyfile.exists()
