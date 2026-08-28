"""Auth provider plugin interface.

An auth provider is one way to unlock the vault. Providers are deliberately
non-interactive at the API level: the CLI (or a GUI) gathers credentials
and passes them in as keyword arguments, which keeps every provider unit-
testable without hardware. Hardware-facing providers accept injectable
sources/drivers for the same reason.

To add a new unlock method, subclass AuthProvider and register it in
``pwvault.auth.PROVIDERS`` (see fingerprint.py's driver registry for the
lighter-weight option of plugging a new sensor into an existing provider).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Tuple

if TYPE_CHECKING:
    from ..store import VaultStore


class AuthProvider(ABC):
    #: machine name used in slot["type"] and `--auth <name>`
    type_name: str = ""
    #: human-facing name for menus
    display_name: str = ""
    #: True if this method can attempt an unlock without prompting a human
    silent: bool = False

    @classmethod
    def available(cls) -> Tuple[bool, str]:
        """(usable_here, reason_if_not). Never raises."""
        return True, ""

    @abstractmethod
    def enroll(self, store: "VaultStore", dek: bytes, **options) -> dict:
        """Create and return a new key slot wrapping *dek*. Must not save the store."""

    @abstractmethod
    def unlock(self, store: "VaultStore", slot: dict, **options) -> bytes:
        """Return the DEK, or raise AuthFailed / ProviderUnavailable."""

    @abstractmethod
    def rewrap(self, store: "VaultStore", slot: dict, new_dek: bytes, **options) -> None:
        """Re-wrap *new_dek* into *slot* in place (used by key rotation).

        Implementations must verify the presented credential against the
        slot's current wrapped key first, so a typo can never wedge the slot.
        """

    def remove(self, store: "VaultStore", slot: dict) -> None:
        """Best-effort cleanup of side artifacts (keyfiles, templates, secrets)."""

    def describe(self, slot: dict) -> str:
        """One-line human description of an enrolled slot."""
        return self.display_name
