"""Exception hierarchy for pwvault."""


class VaultError(Exception):
    """Base class for all pwvault errors."""


class VaultCorrupt(VaultError):
    """The vault file is malformed, or its authenticated payload failed verification."""


class AuthFailed(VaultError):
    """The presented credential (password, keyfile, biometric, ...) was rejected."""


class ProviderUnavailable(VaultError):
    """An unlock method cannot run here (missing hardware, driver, library, or key material)."""


class SlotNotFound(VaultError):
    """No key slot matches the given selector."""


class EntryNotFound(VaultError):
    """No vault entry matches the given query."""


class IntegrityError(VaultError):
    """An AEAD decryption failed authentication (wrong key or tampered data)."""


class ClipboardUnavailable(VaultError):
    """No usable clipboard backend was found on this system."""
