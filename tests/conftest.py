import pytest

from pwvault.auth import get_provider
from pwvault.store import VaultStore

# Cheap KDF for unit tests that enroll slots directly (never used for real vaults).
FAST_KDF = {"kdf": "pbkdf2-sha256", "iterations": 1000}
PASSWORD = "correct horse battery staple"


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    """Point pwvault's data dir at a temp dir and scrub credential env vars."""
    home = tmp_path / "pwvault-home"
    monkeypatch.setenv("PWVAULT_HOME", str(home))
    for var in (
        "PWVAULT_PASSWORD",
        "PWVAULT_NEW_PASSWORD",
        "PWVAULT_EXPORT_PASSWORD",
        "PWVAULT_USB_PIN",
        "PWVAULT_USB_DIRS",
        "PWVAULT_MOCK_FINGERPRINT",
        "PWVAULT_PATH",
    ):
        monkeypatch.delenv(var, raising=False)
    return home


@pytest.fixture
def vault(tmp_path):
    """A saved vault with one fast-KDF password slot. Returns (path, password, dek)."""
    path = tmp_path / "test.pwv"
    store, dek = VaultStore.create(path)
    get_provider("password").enroll(store, dek, password=PASSWORD, kdf_params=FAST_KDF)
    store.save()
    return path, PASSWORD, dek
