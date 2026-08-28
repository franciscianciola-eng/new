"""Auth provider registry.

``PROVIDERS`` maps slot/provider type names to classes; ``get_provider``
instantiates one. External packages can extend pwvault by inserting into
PROVIDERS before the CLI runs (or, for fingerprint sensors specifically,
by registering a driver in pwvault.auth.fingerprint.DRIVERS).
"""

from __future__ import annotations

from typing import Dict, Type

from ..errors import ProviderUnavailable
from .base import AuthProvider
from .face import FaceProvider
from .fingerprint import FingerprintProvider
from .password import PasswordProvider
from .usbkey import UsbKeyProvider

PROVIDERS: Dict[str, Type[AuthProvider]] = {
    PasswordProvider.type_name: PasswordProvider,
    UsbKeyProvider.type_name: UsbKeyProvider,
    FaceProvider.type_name: FaceProvider,
    FingerprintProvider.type_name: FingerprintProvider,
}

# Preferred ordering when several methods are enrolled: convenient first,
# password always last as the fallback root of trust.
UNLOCK_ORDER = ("usb", "fingerprint", "face", "password")


def get_provider(type_name: str) -> AuthProvider:
    try:
        return PROVIDERS[type_name]()
    except KeyError:
        raise ProviderUnavailable(
            f"unknown auth method {type_name!r}; known: {', '.join(sorted(PROVIDERS))}"
        ) from None


__all__ = [
    "AuthProvider",
    "PROVIDERS",
    "UNLOCK_ORDER",
    "get_provider",
    "PasswordProvider",
    "UsbKeyProvider",
    "FaceProvider",
    "FingerprintProvider",
]
