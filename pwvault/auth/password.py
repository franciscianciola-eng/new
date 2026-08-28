"""Master password unlock — the cryptographic root of trust.

KEK = HKDF(Argon2id(password, salt)). The Argon2id parameters live in the
slot so they can be tuned per-vault and replayed on any machine.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Optional, Tuple

from ..crypto import b64d, b64e, default_kdf_params, hkdf_derive, kdf_derive, random_salt
from ..errors import AuthFailed
from ..keyslots import new_slot, unwrap_dek, wrap_dek
from .base import AuthProvider

if TYPE_CHECKING:
    from ..store import VaultStore

_KEK_INFO = b"pwvault-kek:password:v1"


class PasswordProvider(AuthProvider):
    type_name = "password"
    display_name = "Master password"
    silent = False

    @classmethod
    def available(cls) -> Tuple[bool, str]:
        return True, ""

    def _kek(self, password: str, params: dict) -> bytes:
        if not password:
            raise AuthFailed("empty password")
        stretched = kdf_derive(password.encode("utf-8"), b64d(params["salt"]), params)
        return hkdf_derive(stretched, salt=None, info=_KEK_INFO)

    def enroll(
        self,
        store: "VaultStore",
        dek: bytes,
        *,
        password: str,
        label: str = "Master password",
        kdf_params: Optional[dict] = None,
    ) -> dict:
        params = dict(kdf_params or default_kdf_params())
        params["salt"] = b64e(random_salt())
        slot = new_slot(self.type_name, label, params, {})
        slot["wrapped_key"] = wrap_dek(dek, self._kek(password, params), slot["id"])
        store.add_slot(slot)
        return slot

    def unlock(self, store: "VaultStore", slot: dict, *, password: str, **_) -> bytes:
        return unwrap_dek(slot, self._kek(password, slot["params"]))

    def rewrap(self, store: "VaultStore", slot: dict, new_dek: bytes, *, password: str, **_) -> None:
        # Prove the password is correct against the current wrapped key first.
        unwrap_dek(slot, self._kek(password, slot["params"]))
        params = dict(slot["params"])
        params["salt"] = b64e(random_salt())
        slot["params"] = params
        slot["wrapped_key"] = wrap_dek(new_dek, self._kek(password, params), slot["id"])

    def change_password(self, store: "VaultStore", slot: dict, dek: bytes, new_password: str) -> None:
        """Replace the password on an already-unlocked vault (fresh salt)."""
        params = dict(slot["params"])
        params.update({k: v for k, v in default_kdf_params().items()})
        params["salt"] = b64e(random_salt())
        slot["params"] = params
        slot["wrapped_key"] = wrap_dek(dek, self._kek(new_password, params), slot["id"])

    def describe(self, slot: dict) -> str:
        kdf = slot["params"].get("kdf", "?")
        return f"{self.display_name} ({kdf})"
