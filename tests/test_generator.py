import string

import pytest

from pwvault.generator import (
    AMBIGUOUS,
    SYMBOLS,
    WORDLIST,
    generate_passphrase,
    generate_password,
    passphrase_entropy_bits,
    password_entropy_bits,
)


def test_password_length_and_classes():
    for _ in range(20):
        pw = generate_password(length=16)
        assert len(pw) == 16
        assert any(c in string.ascii_lowercase for c in pw)
        assert any(c in string.ascii_uppercase for c in pw)
        assert any(c in string.digits for c in pw)
        assert any(c in SYMBOLS for c in pw)


def test_password_class_toggles():
    pw = generate_password(length=30, symbols=False, upper=False)
    assert not any(c in SYMBOLS for c in pw)
    assert not any(c in string.ascii_uppercase for c in pw)


def test_password_excludes_ambiguous():
    for _ in range(10):
        pw = generate_password(length=40, exclude_ambiguous=True)
        assert not any(c in AMBIGUOUS for c in pw)


def test_password_validation():
    with pytest.raises(ValueError):
        generate_password(length=2)  # shorter than enabled classes
    with pytest.raises(ValueError):
        generate_password(lower=False, upper=False, digits=False, symbols=False)


def test_passphrase():
    phrase = generate_passphrase(words=5, separator=".")
    parts = phrase.split(".")
    assert len(parts) == 5
    assert all(p in WORDLIST for p in parts)

    with_digit = generate_passphrase(words=3, add_digit=True)
    assert with_digit.rsplit("-", 1)[1].isdigit()

    capped = generate_passphrase(words=3, capitalize=True)
    assert all(p[0].isupper() for p in capped.split("-"))


def test_wordlist_quality():
    assert len(WORDLIST) >= 256, "need at least 8 bits per word"
    assert len(set(WORDLIST)) == len(WORDLIST), "duplicates reduce entropy"
    assert all(w.isalpha() and w.islower() and 3 <= len(w) <= 8 for w in WORDLIST)


def test_entropy_estimates():
    assert password_entropy_bits(20, 86) > 100
    assert passphrase_entropy_bits(7) > 50
