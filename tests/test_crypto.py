import pytest

from pwvault import crypto
from pwvault.errors import IntegrityError, VaultCorrupt


def test_kdf_pbkdf2_deterministic():
    params = {"kdf": "pbkdf2-sha256", "iterations": 1000}
    salt = b"s" * 16
    a = crypto.kdf_derive(b"pw", salt, params)
    b = crypto.kdf_derive(b"pw", salt, params)
    assert a == b and len(a) == 32
    assert crypto.kdf_derive(b"pw", b"t" * 16, params) != a
    assert crypto.kdf_derive(b"other", salt, params) != a


def test_kdf_argon2id_deterministic():
    pytest.importorskip("argon2")
    params = {"kdf": "argon2id", "time_cost": 1, "memory_cost": 8192, "parallelism": 1}
    salt = b"s" * 16
    a = crypto.kdf_derive(b"pw", salt, params)
    assert a == crypto.kdf_derive(b"pw", salt, params)
    assert len(a) == 32
    assert crypto.kdf_derive(b"pw2", salt, params) != a


def test_kdf_unknown_rejected():
    with pytest.raises(VaultCorrupt):
        crypto.kdf_derive(b"pw", b"s" * 16, {"kdf": "md5"})


def test_hkdf_domain_separation():
    ikm = b"k" * 32
    a = crypto.hkdf_derive(ikm, salt=b"salt", info=b"purpose-a")
    b = crypto.hkdf_derive(ikm, salt=b"salt", info=b"purpose-b")
    assert a != b and len(a) == 32


def test_aead_roundtrip_and_tamper():
    key = crypto.random_key()
    blob = crypto.aead_encrypt(key, b"secret data", b"aad")
    assert crypto.aead_decrypt(key, blob, b"aad") == b"secret data"

    with pytest.raises(IntegrityError):
        crypto.aead_decrypt(crypto.random_key(), blob, b"aad")
    with pytest.raises(IntegrityError):
        crypto.aead_decrypt(key, blob, b"other-aad")

    ct = bytearray(crypto.b64d(blob["ct"]))
    ct[0] ^= 0xFF
    tampered = {"nonce": blob["nonce"], "ct": crypto.b64e(bytes(ct))}
    with pytest.raises(IntegrityError):
        crypto.aead_decrypt(key, tampered, b"aad")


def test_aead_nonces_unique_per_encryption():
    key = crypto.random_key()
    a = crypto.aead_encrypt(key, b"x", b"")
    b = crypto.aead_encrypt(key, b"x", b"")
    assert a["nonce"] != b["nonce"] and a["ct"] != b["ct"]


def test_b64_validation():
    with pytest.raises(VaultCorrupt):
        crypto.b64d("!!! not base64 !!!")
