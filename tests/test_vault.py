import pytest

from pwvault.errors import EntryNotFound
from pwvault.vault import HISTORY_MAX, VaultData


def _sample() -> VaultData:
    data = VaultData.empty()
    data.new_entry("GitHub", username="alice", password="a1", url="https://github.com", tags=["dev"])
    data.new_entry("GitLab", username="alice", password="a2", url="https://gitlab.com", tags=["dev"])
    data.new_entry("Bank", username="al", password="a3", tags=["finance"])
    return data


def test_serialization_roundtrip():
    data = _sample()
    again = VaultData.from_json(data.to_json())
    assert [e.to_dict() for e in again.entries] == [e.to_dict() for e in data.entries]


def test_search():
    data = _sample()
    assert {e.name for e in data.search("git")} == {"GitHub", "GitLab"}
    assert [e.name for e in data.search("", tags=["finance"])] == ["Bank"]
    assert data.search("") == sorted(data.entries, key=lambda e: e.name.lower())
    assert data.search("nothing-matches") == []


def test_resolve():
    data = _sample()
    assert data.resolve("bank").name == "Bank"
    assert data.resolve("GitHub").name == "GitHub"  # exact name wins over substring
    entry = data.entries[0]
    assert data.resolve(entry.id) is entry
    with pytest.raises(EntryNotFound):
        data.resolve("git")  # ambiguous
    with pytest.raises(EntryNotFound):
        data.resolve("zzz")


def test_update_pushes_password_history():
    data = _sample()
    entry = data.resolve("Bank")
    for i in range(HISTORY_MAX + 5):
        data.update(entry, password=f"pw-{i}")
    assert entry.password == f"pw-{HISTORY_MAX + 4}"
    assert len(entry.history) == HISTORY_MAX
    assert entry.history[0]["password"] == f"pw-{HISTORY_MAX + 3}"


def test_update_ignores_none_and_rejects_unknown():
    data = _sample()
    entry = data.resolve("Bank")
    data.update(entry, username=None, notes="hello")
    assert entry.username == "al" and entry.notes == "hello"
    with pytest.raises(ValueError):
        data.update(entry, bogus_field="x")


def test_remove():
    data = _sample()
    data.remove(data.resolve("Bank"))
    assert len(data.entries) == 2
