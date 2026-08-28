"""Machine-local key storage used by biometric ("gated") unlock methods.

Biometrics cannot derive encryption keys — a face or fingerprint match is a
yes/no decision, not stable secret bytes. Like Bitwarden's biometric unlock
(and Windows Hello / Touch ID unlock generally), pwvault therefore keeps a
random *machine key* outside the vault file. A biometric slot stores its own
random secret encrypted under that machine key; the biometric match gates
whether the app will use it. Stealing the vault file alone is not enough to
open a biometric slot — the thief would also need this machine key — but the
cryptographic root of trust remains the master password / USB keyfile slots.

Backends, in order of preference:
1. The OS keyring (macOS Keychain, Windows Credential Locker, Secret
   Service/KWallet on Linux) via the optional ``keyring`` package.
2. A file under the pwvault data directory with 0600 permissions.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

try:
    import keyring as _keyring
    from keyring.errors import KeyringError as _KeyringError
except ImportError:  # pragma: no cover - depends on install
    _keyring = None
    _KeyringError = Exception

from .crypto import KEY_LEN

_SERVICE = "pwvault"


def data_dir() -> Path:
    """Application data directory. Override with PWVAULT_HOME (used by tests)."""
    override = os.environ.get("PWVAULT_HOME")
    if override:
        base = Path(override)
    else:
        xdg = os.environ.get("XDG_DATA_HOME")
        base = (Path(xdg) if xdg else Path.home() / ".local" / "share") / "pwvault"
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    return base


def _secure_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


class MachineKeyStore:
    """Fetch/create the per-vault machine key from the best available backend."""

    def __init__(self) -> None:
        self._keyring_ok = _keyring is not None

    def _keyring_get(self, vault_id: str) -> Optional[bytes]:
        if not self._keyring_ok:
            return None
        try:
            stored = _keyring.get_password(_SERVICE, f"machine-key:{vault_id}")
        except _KeyringError:
            self._keyring_ok = False
            return None
        return bytes.fromhex(stored) if stored else None

    def _keyring_set(self, vault_id: str, key: bytes) -> bool:
        if not self._keyring_ok:
            return False
        try:
            _keyring.set_password(_SERVICE, f"machine-key:{vault_id}", key.hex())
            return True
        except _KeyringError:
            self._keyring_ok = False
            return False

    def _file_path(self, vault_id: str) -> Path:
        return data_dir() / "machine" / f"{vault_id}.key"

    def _file_get(self, vault_id: str) -> Optional[bytes]:
        path = self._file_path(vault_id)
        if not path.exists():
            return None
        return bytes.fromhex(path.read_text().strip())

    def get(self, vault_id: str) -> Optional[bytes]:
        """Return the machine key for this vault, or None if never created here."""
        return self._keyring_get(vault_id) or self._file_get(vault_id)

    def get_or_create(self, vault_id: str) -> bytes:
        existing = self.get(vault_id)
        if existing is not None:
            return existing
        key = os.urandom(KEY_LEN)
        if not self._keyring_set(vault_id, key):
            _secure_write(self._file_path(vault_id), key.hex().encode("ascii"))
        return key

    def delete(self, vault_id: str) -> None:
        if self._keyring_ok:
            try:
                _keyring.delete_password(_SERVICE, f"machine-key:{vault_id}")
            except Exception:
                pass
        path = self._file_path(vault_id)
        if path.exists():
            path.unlink()

    @property
    def backend_name(self) -> str:
        return "os-keyring" if self._keyring_ok else "protected-file"
