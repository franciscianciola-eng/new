"""On-disk vault file: plaintext header + key slots + encrypted payload.

File layout (JSON):

    {
      "format": "pwvault/1",
      "vault_id": "<uuid hex>",
      "created": "...", "modified": "...",
      "keyslots": [ {id, type, label, created, params, wrapped_key}, ... ],
      "payload": {"nonce": ..., "ct": ...}   # AES-256-GCM under the DEK
    }

The payload AAD binds the ciphertext to the format version and vault id, so
a payload cannot be grafted into a different vault file undetected. Key
slots are individually authenticated by their own GCM tags (see keyslots).
An attacker who can edit the file can still *delete* slots or the payload —
that is denial of service, not disclosure; keep backups.

Writes are atomic (tmp file + rename), 0600, and keep a ``.bak`` of the
previous version.
"""

from __future__ import annotations

import json
import os
import shutil
import time
import uuid
from pathlib import Path
from typing import List, Optional

from .crypto import aead_decrypt, aead_encrypt
from .errors import IntegrityError, SlotNotFound, VaultCorrupt, VaultError
from .keyslots import now_iso
from .vault import VaultData

FORMAT = "pwvault/1"


def _secure_write(path: Path, data: bytes) -> None:
    """Atomically replace *path* with *data*, never widening permissions past 0600."""
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


class VaultStore:
    """A vault file: header metadata, key slots, and the encrypted payload."""

    def __init__(
        self,
        path: Path,
        vault_id: str,
        created: str,
        modified: str,
        keyslots: List[dict],
        payload: Optional[dict],
    ):
        self.path = Path(path)
        self.vault_id = vault_id
        self.created = created
        self.modified = modified
        self.keyslots = keyslots
        self.payload = payload

    # -- lifecycle ---------------------------------------------------------

    @classmethod
    def create(cls, path: Path) -> "tuple[VaultStore, bytes]":
        """Create a new empty vault. Returns (store, dek); caller must enroll
        at least one key slot and call save()."""
        path = Path(path)
        if path.exists():
            raise VaultError(f"refusing to overwrite existing vault at {path}")
        from .crypto import random_key

        dek = random_key()
        ts = now_iso()
        store = cls(
            path=path,
            vault_id=uuid.uuid4().hex,
            created=ts,
            modified=ts,
            keyslots=[],
            payload=None,
        )
        store.encrypt_payload(dek, VaultData.empty())
        return store, dek

    @classmethod
    def load(cls, path: Path) -> "VaultStore":
        path = Path(path)
        if not path.exists():
            raise VaultError(f"no vault found at {path} (run 'pwvault init' first)")
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except ValueError as exc:
            raise VaultCorrupt(f"vault file is not valid JSON: {exc}") from exc
        if raw.get("format") != FORMAT:
            raise VaultCorrupt(f"unsupported vault format {raw.get('format')!r}")
        for field in ("vault_id", "keyslots", "payload"):
            if field not in raw:
                raise VaultCorrupt(f"vault file is missing {field!r}")
        return cls(
            path=path,
            vault_id=raw["vault_id"],
            created=raw.get("created", ""),
            modified=raw.get("modified", ""),
            keyslots=list(raw["keyslots"]),
            payload=raw["payload"],
        )

    def save(self) -> None:
        self.modified = now_iso()
        doc = {
            "format": FORMAT,
            "vault_id": self.vault_id,
            "created": self.created,
            "modified": self.modified,
            "keyslots": self.keyslots,
            "payload": self.payload,
        }
        data = json.dumps(doc, indent=2).encode("utf-8")
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.path.exists():
            shutil.copy2(self.path, self.path.with_name(self.path.name + ".bak"))
        _secure_write(self.path, data)

    # -- payload crypto ----------------------------------------------------

    @property
    def payload_aad(self) -> bytes:
        return f"{FORMAT}:{self.vault_id}".encode("utf-8")

    def encrypt_payload(self, dek: bytes, data: VaultData) -> None:
        self.payload = aead_encrypt(dek, data.to_json(), self.payload_aad)

    def decrypt_payload(self, dek: bytes) -> VaultData:
        try:
            raw = aead_decrypt(dek, self.payload, self.payload_aad)
        except IntegrityError as exc:
            raise VaultCorrupt(
                "vault payload failed authentication (corrupted file or mismatched key)"
            ) from exc
        return VaultData.from_json(raw)

    # -- key slot management ----------------------------------------------

    def add_slot(self, slot: dict) -> None:
        self.keyslots.append(slot)

    def remove_slot(self, slot: dict) -> None:
        self.keyslots.remove(slot)

    def slots_of_type(self, slot_type: str) -> List[dict]:
        return [s for s in self.keyslots if s["type"] == slot_type]

    def get_slot(self, selector: str) -> dict:
        """Find one slot by exact id, unique id prefix, exact label, or unique type."""
        for slot in self.keyslots:
            if slot["id"] == selector:
                return slot
        prefix = [s for s in self.keyslots if s["id"].startswith(selector)]
        if len(prefix) == 1:
            return prefix[0]
        label = [s for s in self.keyslots if s.get("label", "").lower() == selector.lower()]
        if len(label) == 1:
            return label[0]
        typed = self.slots_of_type(selector)
        if len(typed) == 1:
            return typed[0]
        available = ", ".join(f"{s['type']}:{s.get('label')} ({s['id'][:8]})" for s in self.keyslots)
        raise SlotNotFound(f"no unique key slot matches {selector!r}; available: {available or 'none'}")


class UnlockedVault:
    """A store plus its released DEK and decrypted data — the working session."""

    def __init__(self, store: VaultStore, dek: bytes, slot: Optional[dict] = None):
        self.store = store
        self.dek = dek
        self.slot = slot  # which slot performed the unlock, for display
        self.data = store.decrypt_payload(dek)

    def save(self) -> None:
        self.store.encrypt_payload(self.dek, self.data)
        self.store.save()


class Throttle:
    """Soft brute-force throttle for interactive unlocks, kept in a sidecar file.

    This slows online guessing through the CLI. It cannot stop an attacker
    who copied the vault file — offline guessing is bounded only by the
    slot KDF (Argon2id), which is why the master password must be strong.
    """

    FREE_ATTEMPTS = 3
    MAX_DELAY = 60.0

    def __init__(self, vault_path: Path):
        self.path = Path(str(vault_path) + ".throttle")

    def _read(self) -> dict:
        try:
            return json.loads(self.path.read_text())
        except (OSError, ValueError):
            return {"failures": 0, "last": 0.0}

    def delay_remaining(self) -> float:
        state = self._read()
        failures = int(state.get("failures", 0))
        if failures < self.FREE_ATTEMPTS:
            return 0.0
        delay = min(2.0 ** (failures - self.FREE_ATTEMPTS + 1), self.MAX_DELAY)
        elapsed = time.time() - float(state.get("last", 0.0))
        return max(0.0, delay - elapsed)

    def record_failure(self) -> None:
        state = self._read()
        state["failures"] = int(state.get("failures", 0)) + 1
        state["last"] = time.time()
        _secure_write(self.path, json.dumps(state).encode("utf-8"))

    def reset(self) -> None:
        if self.path.exists():
            try:
                self.path.unlink()
            except OSError:
                pass
