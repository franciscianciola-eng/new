"""The decrypted vault data model: login entries, search, and history.

Everything in this module operates on plaintext already released by the
crypto layer; nothing here touches disk or keys.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from typing import Iterable, List, Optional

from .errors import EntryNotFound, VaultCorrupt
from .keyslots import now_iso

HISTORY_MAX = 10


@dataclass
class Entry:
    id: str
    name: str
    username: str = ""
    password: str = ""
    url: str = ""
    notes: str = ""
    totp: str = ""  # base32 TOTP seed or otpauth:// URI
    tags: List[str] = field(default_factory=list)
    fields: dict = field(default_factory=dict)  # free-form custom fields
    created: str = field(default_factory=now_iso)
    modified: str = field(default_factory=now_iso)
    history: List[dict] = field(default_factory=list)  # [{"password", "retired"}]

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "username": self.username,
            "password": self.password,
            "url": self.url,
            "notes": self.notes,
            "totp": self.totp,
            "tags": list(self.tags),
            "fields": dict(self.fields),
            "created": self.created,
            "modified": self.modified,
            "history": list(self.history),
        }

    @classmethod
    def from_dict(cls, raw: dict) -> "Entry":
        return cls(
            id=raw.get("id") or uuid.uuid4().hex,
            name=raw.get("name", ""),
            username=raw.get("username", ""),
            password=raw.get("password", ""),
            url=raw.get("url", ""),
            notes=raw.get("notes", ""),
            totp=raw.get("totp", ""),
            tags=list(raw.get("tags", [])),
            fields=dict(raw.get("fields", {})),
            created=raw.get("created", now_iso()),
            modified=raw.get("modified", now_iso()),
            history=list(raw.get("history", [])),
        )


class VaultData:
    """In-memory vault contents plus entry operations."""

    def __init__(self, entries: Optional[List[Entry]] = None, settings: Optional[dict] = None):
        self.entries: List[Entry] = entries or []
        self.settings: dict = settings or {}

    # -- serialization -----------------------------------------------------

    @classmethod
    def empty(cls) -> "VaultData":
        return cls()

    def to_json(self) -> bytes:
        payload = {
            "entries": [e.to_dict() for e in self.entries],
            "settings": self.settings,
        }
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    @classmethod
    def from_json(cls, raw: bytes) -> "VaultData":
        try:
            payload = json.loads(raw.decode("utf-8"))
            entries = [Entry.from_dict(e) for e in payload.get("entries", [])]
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise VaultCorrupt(f"vault payload is not valid vault JSON: {exc}") from exc
        return cls(entries=entries, settings=payload.get("settings", {}))

    # -- entry operations --------------------------------------------------

    def add(self, entry: Entry) -> Entry:
        self.entries.append(entry)
        return entry

    def new_entry(self, name: str, **kwargs) -> Entry:
        entry = Entry(id=uuid.uuid4().hex, name=name, **kwargs)
        return self.add(entry)

    def get_by_id(self, entry_id: str) -> Optional[Entry]:
        for entry in self.entries:
            if entry.id == entry_id:
                return entry
        return None

    def search(self, query: str, tags: Optional[Iterable[str]] = None) -> List[Entry]:
        """Case-insensitive substring match over name/username/url/tags; '' matches all."""
        q = query.strip().lower()
        wanted_tags = {t.lower() for t in tags} if tags else set()
        results = []
        for entry in self.entries:
            if wanted_tags and not wanted_tags.issubset({t.lower() for t in entry.tags}):
                continue
            haystacks = (entry.name, entry.username, entry.url, " ".join(entry.tags))
            if not q or entry.id == query or any(q in h.lower() for h in haystacks):
                results.append(entry)
        return sorted(results, key=lambda e: e.name.lower())

    def resolve(self, query: str) -> Entry:
        """Resolve a query to exactly one entry, preferring id and exact-name matches."""
        by_id = self.get_by_id(query)
        if by_id:
            return by_id
        matches = self.search(query)
        exact = [e for e in matches if e.name.lower() == query.strip().lower()]
        if len(exact) == 1:
            return exact[0]
        if len(matches) == 1:
            return matches[0]
        if not matches:
            raise EntryNotFound(f"no entry matches {query!r}")
        names = ", ".join(f"{e.name} ({e.id[:8]})" for e in matches[:8])
        raise EntryNotFound(f"{query!r} is ambiguous; matches: {names}")

    def update(self, entry: Entry, **changes) -> Entry:
        """Apply field changes; a password change retires the old one into history."""
        new_password = changes.get("password")
        if new_password is not None and new_password != entry.password and entry.password:
            entry.history.insert(0, {"password": entry.password, "retired": now_iso()})
            del entry.history[HISTORY_MAX:]
        for key, value in changes.items():
            if value is None:
                continue
            if not hasattr(entry, key):
                raise ValueError(f"unknown entry field {key!r}")
            setattr(entry, key, value)
        entry.modified = now_iso()
        return entry

    def remove(self, entry: Entry) -> None:
        self.entries.remove(entry)
