import base64

import pytest

from pwvault.errors import VaultError
from pwvault.totp import hotp, parse_otpauth, totp_now

# RFC 6238 test secret: ASCII "12345678901234567890"
RFC_SECRET_B32 = base64.b32encode(b"12345678901234567890").decode()


def test_rfc6238_vectors():
    key = b"12345678901234567890"
    # Appendix B: T=59 -> counter 1 -> 94287082 (8 digits, SHA-1)
    assert hotp(key, 1, digits=8) == "94287082"
    assert hotp(key, 37037036, digits=8) == "07081804"  # T=1111111109


def test_totp_now_at_fixed_time():
    code, remaining = totp_now(RFC_SECRET_B32, at=59)
    assert code == "287082"  # last 6 digits of the RFC vector
    assert remaining == 1


def test_secret_normalization():
    spaced = " ".join(RFC_SECRET_B32[i : i + 4] for i in range(0, len(RFC_SECRET_B32), 4)).lower()
    assert totp_now(spaced, at=59)[0] == "287082"


def test_otpauth_uri():
    uri = (
        "otpauth://totp/Example:alice@site.com?secret="
        + RFC_SECRET_B32
        + "&issuer=Example&digits=8&period=30"
    )
    cfg = parse_otpauth(uri)
    assert cfg["digits"] == 8 and cfg["period"] == 30
    code, _ = totp_now(uri, at=59)
    assert code == "94287082"


def test_invalid_secret():
    with pytest.raises(VaultError):
        totp_now("not base32 !!!")
    with pytest.raises(VaultError):
        parse_otpauth("https://not-otpauth")
