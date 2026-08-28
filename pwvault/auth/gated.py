"""Shared base for biometric ("gated") unlock methods: face and fingerprint.

A biometric match is a local yes/no decision — it cannot produce stable key
bytes. So, exactly like Bitwarden's biometric unlock, a gated slot works
this way:

  enroll:  secret  = 256 random bits
           slot stores AES-GCM(machine_key, secret); KEK = HKDF(secret)
  unlock:  biometric verifier says yes
           -> decrypt secret with the machine key -> KEK -> unwrap DEK

The *machine key* lives outside the vault file (OS keyring, or a 0600 file
— see pwvault.machine), so a stolen vault file alone cannot open a gated
slot. The honest fine print: on this machine, the biometric check gates the
application's willingness to use the secret; it is a convenience factor
whose floor is the OS's protection of the machine key, not independent
cryptography. Keep a strong master password slot as the root of trust.
"""

from __future__ import annotations

from abc import abstractmethod
from typing import TYPE_CHECKING, Optional

from ..crypto import aead_decrypt, aead_encrypt, b64d, b64e, hkdf_derive, random_key, random_salt
from ..errors import AuthFailed, IntegrityError, ProviderUnavailable
from ..keyslots import new_slot, new_slot_id, unwrap_dek, wrap_dek
from ..machine import MachineKeyStore
from .base import AuthProvider

if TYPE_CHECKING:
    from ..store import VaultStore

_KEK_INFO = b"pwvault-kek:gated:v1"


class GatedProvider(AuthProvider):
    """Subclasses implement the human verification; this class does the keys."""

    def __init__(self, machine_keys: Optional[MachineKeyStore] = None):
        self.machine_keys = machine_keys or MachineKeyStore()

    # -- subclass contract -------------------------------------------------

    @abstractmethod
    def _human_enroll(self, store: "VaultStore", slot_id: str, **options) -> dict:
        """Capture/enroll the biometric; return extra slot params."""

    @abstractmethod
    def _human_verify(self, store: "VaultStore", slot: dict, **options) -> bool:
        """Run the biometric check. True on match."""

    def _cleanup(self, store: "VaultStore", slot: dict) -> None:
        """Delete templates/models created at enrollment."""

    # -- key plumbing ------------------------------------------------------

    def _secret_aad(self, store: "VaultStore", slot_id: str) -> bytes:
        return f"pwvault-gated:{store.vault_id}:{slot_id}".encode("utf-8")

    def _machine_key(self, store: "VaultStore") -> bytes:
        key = self.machine_keys.get(store.vault_id)
        if key is None:
            raise ProviderUnavailable(
                f"machine key for this vault is missing — the '{self.display_name}' slot was "
                "enrolled on a different machine (or its key store was wiped); unlock with "
                "your master password instead"
            )
        return key

    def _kek_from_secret(self, secret: bytes, params: dict) -> bytes:
        return hkdf_derive(secret, salt=b64d(params["salt"]), info=_KEK_INFO)

    def enroll(self, store: "VaultStore", dek: bytes, *, label: str = "", **options) -> dict:
        slot_id = new_slot_id()
        extras = self._human_enroll(store, slot_id, **options)

        machine_key = self.machine_keys.get_or_create(store.vault_id)
        secret = random_key()
        params = {
            "salt": b64e(random_salt()),
            "protected_secret": aead_encrypt(machine_key, secret, self._secret_aad(store, slot_id)),
            "machine_backend": self.machine_keys.backend_name,
        }
        params.update(extras)
        slot = new_slot(
            self.type_name,
            label or self.display_name,
            params,
            wrap_dek(dek, self._kek_from_secret(secret, params), slot_id),
            slot_id=slot_id,
        )
        store.add_slot(slot)
        return slot

    def _release_secret(self, store: "VaultStore", slot: dict) -> bytes:
        machine_key = self._machine_key(store)
        try:
            return aead_decrypt(
                machine_key, slot["params"]["protected_secret"], self._secret_aad(store, slot["id"])
            )
        except IntegrityError as exc:
            raise ProviderUnavailable(
                "the machine-protected secret for this slot failed to decrypt "
                "(machine key changed?) — unlock with your master password"
            ) from exc

    def unlock(self, store: "VaultStore", slot: dict, **options) -> bytes:
        if not self._human_verify(store, slot, **options):
            raise AuthFailed(f"{self.display_name} verification failed")
        secret = self._release_secret(store, slot)
        return unwrap_dek(slot, self._kek_from_secret(secret, slot["params"]))

    def rewrap(self, store: "VaultStore", slot: dict, new_dek: bytes, **options) -> None:
        # No human interaction needed: the biometric gates the app flow, not the
        # crypto. The machine-protected secret is sufficient (and verified via
        # the old wrapped key before we touch anything).
        secret = self._release_secret(store, slot)
        unwrap_dek(slot, self._kek_from_secret(secret, slot["params"]))
        params = dict(slot["params"])
        params["salt"] = b64e(random_salt())
        slot["params"] = params
        slot["wrapped_key"] = wrap_dek(new_dek, self._kek_from_secret(secret, params), slot["id"])

    def remove(self, store: "VaultStore", slot: dict) -> None:
        self._cleanup(store, slot)
