"""Fingerprint unlock with pluggable sensor drivers.

Fingerprint hardware is wildly heterogeneous, so this provider delegates
the actual match to a *driver* and only handles the key plumbing (via
GatedProvider). Drivers shipped in-tree:

- ``fprintd``  — Linux's fprintd/libfprint D-Bus service, which supports
  most plug-in USB fingerprint readers (Eikon, DigitalPersona, Elan,
  Goodix, ...). Verification shells out to ``fprintd-verify``.
- ``command`` — run any external command; exit code 0 means "matched".
  This is the escape hatch for vendor SDKs: wrap the vendor's verify tool
  in a script and point this driver at it.
- ``mock``    — deterministic driver for tests and demos, controlled by
  the PWVAULT_MOCK_FINGERPRINT environment variable ("match"/"nomatch").

Third-party code can register more drivers at import time:

    from pwvault.auth.fingerprint import DRIVERS
    DRIVERS["myvendor"] = MyVendorDriver
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Dict, Optional, Tuple, Type

from ..errors import ProviderUnavailable
from .gated import GatedProvider

if TYPE_CHECKING:
    from ..store import VaultStore


class FingerprintDriver(ABC):
    name: str = ""

    @classmethod
    def available(cls) -> Tuple[bool, str]:
        return True, ""

    @abstractmethod
    def enroll(self, driver_params: dict) -> dict:
        """Enroll a finger with the sensor; return params needed to verify later."""

    @abstractmethod
    def verify(self, driver_params: dict) -> bool:
        """Ask the sensor for a match. True on success, False on mismatch."""


class FprintdDriver(FingerprintDriver):
    name = "fprintd"
    _TIMEOUT = 60

    @classmethod
    def available(cls) -> Tuple[bool, str]:
        if shutil.which("fprintd-verify") is None:
            return False, "fprintd not installed (e.g. 'sudo apt install fprintd libpam-fprintd')"
        return True, ""

    def enroll(self, driver_params: dict) -> dict:
        finger = driver_params.get("finger", "right-index-finger")
        # fprintd-enroll is interactive on the sensor; inherit the terminal.
        result = subprocess.run(["fprintd-enroll", "-f", finger], timeout=self._TIMEOUT * 5)
        if result.returncode != 0:
            raise ProviderUnavailable(f"fprintd-enroll failed (exit {result.returncode})")
        return {"finger": finger}

    def verify(self, driver_params: dict) -> bool:
        finger = driver_params.get("finger", "right-index-finger")
        try:
            result = subprocess.run(
                ["fprintd-verify", "-f", finger],
                timeout=self._TIMEOUT,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired:
            return False
        return result.returncode == 0


class CommandDriver(FingerprintDriver):
    """Bridge to any vendor CLI: configure a verify (and optional enroll) command."""

    name = "command"
    _TIMEOUT = 120

    def _run(self, command: str) -> int:
        argv = shlex.split(command)
        try:
            return subprocess.run(argv, timeout=self._TIMEOUT).returncode
        except FileNotFoundError as exc:
            raise ProviderUnavailable(f"fingerprint command not found: {argv[0]}") from exc
        except subprocess.TimeoutExpired:
            return 1

    def enroll(self, driver_params: dict) -> dict:
        verify_cmd = driver_params.get("verify_cmd")
        if not verify_cmd:
            raise ProviderUnavailable("the 'command' driver needs verify_cmd (--verify-cmd '...')")
        enroll_cmd = driver_params.get("enroll_cmd")
        if enroll_cmd and self._run(enroll_cmd) != 0:
            raise ProviderUnavailable(f"enroll command failed: {enroll_cmd}")
        return {"verify_cmd": verify_cmd, "enroll_cmd": enroll_cmd}

    def verify(self, driver_params: dict) -> bool:
        return self._run(driver_params["verify_cmd"]) == 0


class MockDriver(FingerprintDriver):
    """Test/demo driver: PWVAULT_MOCK_FINGERPRINT=match|nomatch decides the result."""

    name = "mock"

    def enroll(self, driver_params: dict) -> dict:
        return {}

    def verify(self, driver_params: dict) -> bool:
        return os.environ.get("PWVAULT_MOCK_FINGERPRINT", "match") == "match"


DRIVERS: Dict[str, Type[FingerprintDriver]] = {
    FprintdDriver.name: FprintdDriver,
    CommandDriver.name: CommandDriver,
    MockDriver.name: MockDriver,
}


def default_driver_name() -> Optional[str]:
    """Best real driver present on this machine, if any."""
    ok, _ = FprintdDriver.available()
    return FprintdDriver.name if ok else None


def get_driver(name: str) -> FingerprintDriver:
    try:
        driver_cls = DRIVERS[name]
    except KeyError:
        raise ProviderUnavailable(
            f"unknown fingerprint driver {name!r}; known: {', '.join(sorted(DRIVERS))}"
        ) from None
    ok, reason = driver_cls.available()
    if not ok:
        raise ProviderUnavailable(f"fingerprint driver {name!r} unavailable: {reason}")
    return driver_cls()


class FingerprintProvider(GatedProvider):
    type_name = "fingerprint"
    display_name = "Fingerprint"
    silent = False

    @classmethod
    def available(cls) -> Tuple[bool, str]:
        # The provider is always installable; whether a *driver* works is
        # checked per-slot (mock/command are always loadable).
        return True, ""

    def _human_enroll(
        self,
        store: "VaultStore",
        slot_id: str,
        *,
        driver: Optional[str] = None,
        driver_params: Optional[dict] = None,
        **_,
    ) -> dict:
        name = driver or default_driver_name()
        if name is None:
            raise ProviderUnavailable(
                "no fingerprint driver detected — install fprintd, or use "
                "--driver command --verify-cmd '<vendor tool>' to plug in your sensor"
            )
        stored = get_driver(name).enroll(dict(driver_params or {}))
        return {"driver": name, "driver_params": stored}

    def _human_verify(self, store: "VaultStore", slot: dict, **_) -> bool:
        params = slot["params"]
        return get_driver(params["driver"]).verify(dict(params.get("driver_params", {})))

    def describe(self, slot: dict) -> str:
        return f"{self.display_name} (driver: {slot['params'].get('driver', '?')})"
