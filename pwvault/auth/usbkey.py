"""USB-drive keyfile unlock — "something you have" as real key material.

Enrollment writes a random 512-bit keyfile to the drive at
``<mount>/.pwvault/<vault_id>/<slot_id>.key``; the KEK is derived from the
keyfile bytes with HKDF, so unlike biometric slots this factor is
cryptographically strong on its own: without the drive (or a copy of the
keyfile) the slot is exactly as hard as AES-256.

Optionally a short PIN is mixed in (Argon2id-stretched, then concatenated
into the HKDF input), turning the slot into have+know two-factor: a stolen
drive alone is not enough, and the PIN alone is not enough.

Drive discovery is deliberately dumb and overridable: common removable
mount roots, psutil when installed, the PWVAULT_USB_DIRS environment
variable (path-separator separated), or an explicit --drive path. Any
mounted filesystem works — a hardware-encrypted USB key is a fine choice.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING, List, Optional, Tuple

from ..crypto import b64d, b64e, default_kdf_params, hkdf_derive, kdf_derive, random_salt
from ..errors import AuthFailed, ProviderUnavailable
from ..keyslots import new_slot, new_slot_id, unwrap_dek, wrap_dek
from .base import AuthProvider

if TYPE_CHECKING:
    from ..store import VaultStore

try:
    import psutil as _psutil
except ImportError:  # pragma: no cover - depends on install
    _psutil = None

_KEK_INFO = b"pwvault-kek:usb:v1"
KEYFILE_BYTES = 64

_LINUX_PREFIXES = ("/media/", "/run/media/", "/mnt/")


def candidate_mounts() -> List[Path]:
    """Mount points that plausibly are removable drives, best first."""
    found: List[Path] = []

    def _add(p: Path) -> None:
        if p.is_dir() and p not in found:
            found.append(p)

    env = os.environ.get("PWVAULT_USB_DIRS")
    if env:
        for part in env.split(os.pathsep):
            if part:
                _add(Path(part))

    if _psutil is not None:
        try:
            for part in _psutil.disk_partitions(all=False):
                opts = part.opts.split(",")
                mp = Path(part.mountpoint)
                if "removable" in opts or str(mp).startswith(_LINUX_PREFIXES) or str(mp).startswith("/Volumes/"):
                    _add(mp)
        except Exception:
            pass

    if os.name == "posix":
        for prefix in _LINUX_PREFIXES + ("/Volumes/",):
            root = Path(prefix)
            if root.is_dir():
                for child in sorted(root.iterdir()):
                    _add(child)
                    # /media/<user>/<label> and /run/media/<user>/<label>
                    if child.is_dir() and prefix in ("/media/", "/run/media/"):
                        for grandchild in sorted(child.iterdir()):
                            _add(grandchild)
    elif os.name == "nt":  # pragma: no cover - windows only
        for letter in "DEFGHIJKLMNOPQRSTUVWXYZ":
            _add(Path(f"{letter}:\\"))

    return found


class UsbKeyProvider(AuthProvider):
    type_name = "usb"
    display_name = "USB keyfile"
    silent = True  # can attempt without prompting when the drive is plugged in

    @classmethod
    def available(cls) -> Tuple[bool, str]:
        return True, ""

    # -- helpers -----------------------------------------------------------

    def _rel_path(self, store: "VaultStore", slot_id: str) -> str:
        return str(Path(".pwvault") / store.vault_id / f"{slot_id}.key")

    def locate_keyfile(self, store: "VaultStore", slot: dict, drive: Optional[Path] = None) -> Optional[Path]:
        rel = slot["params"]["keyfile"]
        mounts = [Path(drive)] if drive else candidate_mounts()
        for mount in mounts:
            candidate = Path(mount) / rel
            if candidate.is_file():
                return candidate
        return None

    def _kek(self, keyfile_bytes: bytes, pin: Optional[str], params: dict) -> bytes:
        ikm = keyfile_bytes
        pin_params = params.get("pin")
        if pin_params:
            if not pin:
                raise AuthFailed("this USB key slot requires a PIN")
            ikm = ikm + kdf_derive(pin.encode("utf-8"), b64d(pin_params["salt"]), pin_params)
        elif pin:
            raise AuthFailed("this USB key slot was enrolled without a PIN")
        return hkdf_derive(ikm, salt=b64d(params["salt"]), info=_KEK_INFO)

    # -- provider API ------------------------------------------------------

    def enroll(
        self,
        store: "VaultStore",
        dek: bytes,
        *,
        drive: Path,
        pin: Optional[str] = None,
        label: str = "USB key",
    ) -> dict:
        drive = Path(drive)
        if not drive.is_dir():
            raise ProviderUnavailable(f"{drive} is not a mounted directory")

        slot_id = new_slot_id()
        rel = self._rel_path(store, slot_id)
        keyfile_path = drive / rel
        keyfile_path.parent.mkdir(parents=True, exist_ok=True)
        keyfile_bytes = os.urandom(KEYFILE_BYTES)
        fd = os.open(keyfile_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, keyfile_bytes)
            os.fsync(fd)
        finally:
            os.close(fd)

        params: dict = {"salt": b64e(random_salt()), "keyfile": rel, "pin": None}
        if pin:
            pin_params = default_kdf_params()
            pin_params["salt"] = b64e(random_salt())
            params["pin"] = pin_params

        kek = self._kek(keyfile_bytes, pin, params)
        slot = new_slot(self.type_name, label, params, wrap_dek(dek, kek, slot_id), slot_id=slot_id)
        store.add_slot(slot)
        return slot

    def unlock(
        self,
        store: "VaultStore",
        slot: dict,
        *,
        drive: Optional[Path] = None,
        pin: Optional[str] = None,
        **_,
    ) -> bytes:
        keyfile = self.locate_keyfile(store, slot, drive)
        if keyfile is None:
            raise ProviderUnavailable(
                "enrolled USB key not found — insert the drive (looked for "
                f"'{slot['params']['keyfile']}' on {len(candidate_mounts()) or 'no'} mounted candidates)"
            )
        kek = self._kek(keyfile.read_bytes(), pin, slot["params"])
        return unwrap_dek(slot, kek)

    def rewrap(
        self,
        store: "VaultStore",
        slot: dict,
        new_dek: bytes,
        *,
        drive: Optional[Path] = None,
        pin: Optional[str] = None,
        **_,
    ) -> None:
        keyfile = self.locate_keyfile(store, slot, drive)
        if keyfile is None:
            raise ProviderUnavailable("enrolled USB key not found — insert the drive to rotate this slot")
        keyfile_bytes = keyfile.read_bytes()
        unwrap_dek(slot, self._kek(keyfile_bytes, pin, slot["params"]))  # verify first
        params = dict(slot["params"])
        params["salt"] = b64e(random_salt())
        slot["params"] = params
        slot["wrapped_key"] = wrap_dek(new_dek, self._kek(keyfile_bytes, pin, params), slot["id"])

    def remove(self, store: "VaultStore", slot: dict) -> None:
        keyfile = self.locate_keyfile(store, slot)
        if keyfile is not None:
            try:
                keyfile.unlink()
            except OSError:
                pass

    def describe(self, slot: dict) -> str:
        pin = " + PIN" if slot["params"].get("pin") else ""
        return f"{self.display_name}{pin} ({slot['params']['keyfile']})"
