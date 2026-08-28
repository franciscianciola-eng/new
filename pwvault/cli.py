"""pwvault command-line interface.

One-shot commands (``pwvault get github --copy``) unlock, act, and exit.
``pwvault unlock`` opens an interactive session that auto-locks when idle.

Credential input rules:
- Passwords/PINs are prompted with no echo. For automation only, the
  environment variables PWVAULT_PASSWORD / PWVAULT_USB_PIN /
  PWVAULT_EXPORT_PASSWORD are honored (mind your shell history and CI logs).
- ``--auth <method-or-slot>`` forces a specific unlock method; otherwise a
  menu is shown when several are enrolled (USB and fingerprint first,
  master password always available as fallback).
"""

from __future__ import annotations

import argparse
import csv
import getpass
import io
import json
import os
import shlex
import sys
import time
from pathlib import Path
from typing import List, Optional

from . import __version__
from .auth import PROVIDERS, UNLOCK_ORDER, get_provider
from .auth.fingerprint import DRIVERS as FP_DRIVERS
from .auth.fingerprint import default_driver_name
from .auth.usbkey import UsbKeyProvider, candidate_mounts
from .crypto import (
    aead_decrypt,
    aead_encrypt,
    b64d,
    b64e,
    default_kdf_params,
    kdf_derive,
    random_key,
    random_salt,
)
from .errors import (
    AuthFailed,
    ClipboardUnavailable,
    IntegrityError,
    ProviderUnavailable,
    VaultError,
)
from .generator import (
    generate_passphrase,
    generate_password,
    passphrase_entropy_bits,
    password_entropy_bits,
)
from .machine import data_dir
from .store import Throttle, UnlockedVault, VaultStore
from .totp import totp_now
from .vault import Entry

EXPORT_FORMAT = "pwvault-export/1"
PASSWORD_TRIES = 3


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------

def _err(msg: str) -> None:
    print(f"pwvault: {msg}", file=sys.stderr)


def _vault_path(args) -> Path:
    if getattr(args, "vault", None):
        return Path(args.vault)
    env = os.environ.get("PWVAULT_PATH")
    if env:
        return Path(env)
    return data_dir() / "vault.pwv"


def _prompt_secret(prompt: str, *, confirm: bool = False, env_var: str = "PWVAULT_PASSWORD") -> str:
    env = os.environ.get(env_var)
    if env is not None:
        return env
    while True:
        first = getpass.getpass(prompt)
        if not first:
            _err("empty input, try again")
            continue
        if not confirm:
            return first
        second = getpass.getpass("Confirm: ")
        if first == second:
            return first
        _err("inputs do not match, try again")


def _interactive() -> bool:
    return sys.stdin.isatty()


# ---------------------------------------------------------------------------
# unlocking
# ---------------------------------------------------------------------------

def _ordered_slots(store: VaultStore, auth_selector: Optional[str]) -> List[dict]:
    if auth_selector:
        if auth_selector in PROVIDERS:
            slots = store.slots_of_type(auth_selector)
            if not slots:
                raise VaultError(f"no '{auth_selector}' unlock method is enrolled in this vault")
        else:
            slots = [store.get_slot(auth_selector)]
        return slots
    rank = {name: i for i, name in enumerate(UNLOCK_ORDER)}
    return sorted(store.keyslots, key=lambda s: rank.get(s["type"], len(rank)))


def _wait_for_throttle(throttle: Throttle) -> None:
    remaining = throttle.delay_remaining()
    if remaining > 0:
        _err(f"too many failed attempts — waiting {remaining:.0f}s")
        time.sleep(remaining)


def _attempt_slot(
    store: VaultStore,
    slot: dict,
    args,
    throttle: Throttle,
    *,
    interactive: bool,
) -> Optional[bytes]:
    """Try to unlock one slot. Returns the DEK, or None if the method should
    be skipped here (unavailable / no way to prompt). Raises AuthFailed only
    after its own retry budget is spent."""
    provider = get_provider(slot["type"])
    stype = slot["type"]

    if stype == "password":
        for attempt in range(PASSWORD_TRIES):
            _wait_for_throttle(throttle)
            if os.environ.get("PWVAULT_PASSWORD") is None and not interactive:
                _err("no way to prompt for the master password (set PWVAULT_PASSWORD or run in a terminal)")
                return None
            password = _prompt_secret(f"Master password [{slot.get('label')}]: ")
            try:
                dek = provider.unlock(store, slot, password=password)
                throttle.reset()
                return dek
            except AuthFailed:
                throttle.record_failure()
                if os.environ.get("PWVAULT_PASSWORD") is not None:
                    raise  # env password is wrong; retrying is pointless
                _err(f"wrong password ({attempt + 1}/{PASSWORD_TRIES})")
        raise AuthFailed("master password attempts exhausted")

    if stype == "usb":
        usb: UsbKeyProvider = provider  # type: ignore[assignment]
        drive = Path(args.drive) if getattr(args, "drive", None) else None
        keyfile = usb.locate_keyfile(store, slot, drive)
        if keyfile is None:
            _err(f"USB key for slot '{slot.get('label')}' not present "
                 f"(checked {len(candidate_mounts())} mounted candidates)")
            return None
        pin = None
        if slot["params"].get("pin"):
            pin = os.environ.get("PWVAULT_USB_PIN")
            if pin is None:
                if not interactive:
                    _err("USB slot needs a PIN (set PWVAULT_USB_PIN or run in a terminal)")
                    return None
                _wait_for_throttle(throttle)
                pin = getpass.getpass(f"PIN for USB key [{slot.get('label')}]: ")
        try:
            dek = provider.unlock(store, slot, drive=drive, pin=pin)
            throttle.reset()
            return dek
        except AuthFailed:
            throttle.record_failure()
            raise

    if stype in ("face", "fingerprint"):
        try:
            dek = provider.unlock(store, slot, on_status=lambda m: print(m, file=sys.stderr))
            throttle.reset()
            return dek
        except ProviderUnavailable as exc:
            _err(str(exc))
            return None

    # Unknown/third-party provider: hand over as-is.
    return provider.unlock(store, slot)


def _unlock(store: VaultStore, args) -> UnlockedVault:
    throttle = Throttle(store.path)
    slots = _ordered_slots(store, getattr(args, "auth", None))
    if not slots:
        raise VaultError("this vault has no key slots — it cannot be unlocked")

    interactive = _interactive()
    explicit = getattr(args, "auth", None) is not None

    # Menu selection when several methods are enrolled and a human is present.
    if interactive and not explicit and len(slots) > 1:
        print("Unlock with:", file=sys.stderr)
        for i, slot in enumerate(slots, 1):
            provider = get_provider(slot["type"])
            ok, reason = provider.available()
            note = "" if ok else f"  [unavailable: {reason}]"
            print(f"  {i}. {provider.describe(slot)}{note}", file=sys.stderr)
        while True:
            try:
                choice = input(f"Method [1-{len(slots)}, Enter=1]: ").strip() or "1"
            except EOFError:
                raise VaultError("unlock aborted") from None
            try:
                slot = slots[int(choice) - 1]
            except (ValueError, IndexError):
                _err("invalid choice")
                continue
            try:
                dek = _attempt_slot(store, slot, args, throttle, interactive=True)
            except AuthFailed as exc:
                _err(str(exc))
                continue
            if dek is not None:
                return UnlockedVault(store, dek, slot)
            # method unavailable here; let the user pick another

    # Automatic path: try methods in order.
    last_error: Optional[Exception] = None
    for slot in slots:
        # Face/fingerprint need a human; don't grab the camera/sensor unless
        # a person asked for it (menu or --auth) or a mock driver is in play.
        if slot["type"] in ("face", "fingerprint") and not explicit:
            if slot["type"] == "fingerprint" and slot["params"].get("driver") == "mock":
                pass
            elif not interactive:
                continue
        try:
            dek = _attempt_slot(store, slot, args, throttle, interactive=interactive)
        except (AuthFailed, ProviderUnavailable) as exc:
            last_error = exc
            _err(str(exc))
            continue
        if dek is not None:
            return UnlockedVault(store, dek, slot)

    if last_error is not None:
        raise AuthFailed("could not unlock the vault") from last_error
    raise VaultError(
        "no usable unlock method here — run in a terminal, insert the enrolled USB key, "
        "or set PWVAULT_PASSWORD for automation"
    )


# ---------------------------------------------------------------------------
# output formatting
# ---------------------------------------------------------------------------

def _mask(secret: str) -> str:
    return "•" * min(max(len(secret), 8), 16) if secret else "(none)"


def _print_entry(entry: Entry, *, show: bool = False) -> None:
    print(f"  Name:      {entry.name}")
    print(f"  Id:        {entry.id}")
    if entry.username:
        print(f"  Username:  {entry.username}")
    print(f"  Password:  {entry.password if show else _mask(entry.password)}")
    if entry.url:
        print(f"  Url:       {entry.url}")
    if entry.tags:
        print(f"  Tags:      {', '.join(entry.tags)}")
    if entry.totp:
        code, remaining = totp_now(entry.totp)
        print(f"  TOTP:      {code} (valid {remaining}s)")
    for key, value in entry.fields.items():
        print(f"  {key}:  {value}")
    if entry.notes:
        print(f"  Notes:     {entry.notes}")
    print(f"  Modified:  {entry.modified}")
    if entry.history:
        print(f"  History:   {len(entry.history)} previous password(s)")


def _print_table(entries: List[Entry]) -> None:
    if not entries:
        print("(no entries)")
        return
    name_w = max(len(e.name) for e in entries)
    user_w = max((len(e.username) for e in entries), default=0)
    for e in entries:
        tags = f"  [{', '.join(e.tags)}]" if e.tags else ""
        print(f"  {e.name:<{name_w}}  {e.username:<{user_w}}  {e.id[:8]}{tags}")


# ---------------------------------------------------------------------------
# command handlers — one-shot and REPL share these
# ---------------------------------------------------------------------------

def cmd_add(uv: UnlockedVault, args) -> bool:
    password = args.password
    generated = False
    if args.generate:
        password = generate_password(length=args.length)
        generated = True
    elif password is None:
        if _interactive():
            typed = getpass.getpass("Password (empty to autogenerate): ")
            if typed:
                confirm = getpass.getpass("Confirm: ")
                if typed != confirm:
                    raise VaultError("passwords do not match")
                password = typed
            else:
                password = generate_password(length=args.length)
                generated = True
        else:
            password = generate_password(length=args.length)
            generated = True

    entry = uv.data.new_entry(
        args.name,
        username=args.username or "",
        password=password,
        url=args.url or "",
        notes=args.notes or "",
        totp=args.totp or "",
        tags=args.tag or [],
    )
    note = " (password autogenerated)" if generated else ""
    print(f"added '{entry.name}' ({entry.id[:8]}){note}")
    return True


def cmd_get(uv: UnlockedVault, args) -> bool:
    entry = uv.data.resolve(args.query)
    if args.field:
        value = _field_value(entry, args.field)
        if args.copy:
            _copy_secret(value)
        else:
            print(value)
        return False
    if args.copy:
        _copy_secret(entry.password)
        print(f"password for '{entry.name}' copied", file=sys.stderr)
        return False
    _print_entry(entry, show=args.show)
    return False


def _field_value(entry: Entry, field: str) -> str:
    if field == "totp":
        if not entry.totp:
            raise VaultError(f"'{entry.name}' has no TOTP secret")
        return totp_now(entry.totp)[0]
    if hasattr(entry, field) and isinstance(getattr(entry, field), str):
        return getattr(entry, field)
    if field in entry.fields:
        return entry.fields[field]
    raise VaultError(f"unknown field {field!r}")


def _copy_secret(value: str) -> None:
    try:
        from .clipboard import copy_with_clear

        backend = copy_with_clear(value, clear_after=30)
        print(f"(copied via {backend}; clipboard clears in 30s)", file=sys.stderr)
    except ClipboardUnavailable as exc:
        raise VaultError(str(exc)) from exc


def cmd_list(uv: UnlockedVault, args) -> bool:
    _print_table(uv.data.search("", tags=args.tag))
    return False


def cmd_search(uv: UnlockedVault, args) -> bool:
    _print_table(uv.data.search(args.query, tags=args.tag))
    return False


def cmd_edit(uv: UnlockedVault, args) -> bool:
    entry = uv.data.resolve(args.query)
    changes = {
        "name": args.name,
        "username": args.username,
        "password": args.password,
        "url": args.url,
        "notes": args.notes,
        "totp": args.totp,
    }
    if args.tag is not None:
        changes["tags"] = args.tag
    if args.generate:
        changes["password"] = generate_password(length=args.length)
    if all(v is None for v in changes.values()):
        raise VaultError("nothing to change — pass at least one field flag (see 'edit -h')")
    uv.data.update(entry, **changes)
    print(f"updated '{entry.name}'" + (" (new password generated)" if args.generate else ""))
    return True


def cmd_rm(uv: UnlockedVault, args) -> bool:
    entry = uv.data.resolve(args.query)
    if not args.yes and _interactive():
        answer = input(f"delete '{entry.name}' ({entry.id[:8]})? [y/N] ").strip().lower()
        if answer != "y":
            print("aborted")
            return False
    uv.data.remove(entry)
    print(f"deleted '{entry.name}'")
    return True


def cmd_totp(uv: UnlockedVault, args) -> bool:
    entry = uv.data.resolve(args.query)
    if not entry.totp:
        raise VaultError(f"'{entry.name}' has no TOTP secret (add one with: edit {entry.name} --totp ...)")
    code, remaining = totp_now(entry.totp)
    if args.copy:
        _copy_secret(code)
    print(f"{code}  (valid {remaining}s)")
    return False


def cmd_history(uv: UnlockedVault, args) -> bool:
    entry = uv.data.resolve(args.query)
    if not entry.history:
        print("(no previous passwords)")
        return False
    for item in entry.history:
        secret = item["password"] if args.show else _mask(item["password"])
        print(f"  retired {item['retired']}: {secret}")
    return False


# -- auth management -------------------------------------------------------

def cmd_auth_list(store: VaultStore) -> None:
    print(f"Vault: {store.path}")
    print("Enrolled unlock methods:")
    for slot in store.keyslots:
        provider = get_provider(slot["type"])
        ok, reason = provider.available()
        status = "" if ok else f"  [unavailable here: {reason}]"
        print(f"  {slot['id'][:8]}  {provider.describe(slot)}  (added {slot['created']}){status}")
    print("\nAvailable method types on this machine:")
    for name, cls in sorted(PROVIDERS.items()):
        ok, reason = cls.available()
        print(f"  {name:<12} {'ready' if ok else 'unavailable: ' + reason}")
    fp = default_driver_name()
    print(f"  fingerprint drivers: {', '.join(sorted(FP_DRIVERS))}"
          + (f" (detected: {fp})" if fp else " (no sensor service detected)"))


def cmd_auth_enroll(uv: UnlockedVault, args) -> bool:
    method = args.method
    provider = get_provider(method)
    ok, reason = provider.available()
    if not ok:
        raise ProviderUnavailable(f"cannot enroll {method!r}: {reason}")

    options: dict = {}
    if args.label:
        options["label"] = args.label

    if method == "password":
        options["password"] = _prompt_secret("New additional password: ", confirm=True)
    elif method == "usb":
        drive = Path(args.drive) if args.drive else _pick_drive()
        options["drive"] = drive
        if args.pin:
            options["pin"] = _prompt_secret("PIN for this USB key: ", confirm=True, env_var="PWVAULT_USB_PIN")
    elif method == "face":
        options.update(
            camera_index=args.camera,
            threshold=args.threshold,
            samples=args.samples,
            on_status=lambda m: print(m, file=sys.stderr),
        )
    elif method == "fingerprint":
        driver = args.driver or default_driver_name()
        if driver is None:
            raise ProviderUnavailable(
                "no fingerprint sensor service detected — install fprintd (Linux), or bridge "
                "your sensor's tool with: auth enroll fingerprint --driver command --verify-cmd '...'"
            )
        driver_params: dict = {}
        if args.finger:
            driver_params["finger"] = args.finger
        if args.verify_cmd:
            driver_params["verify_cmd"] = args.verify_cmd
        if args.enroll_cmd:
            driver_params["enroll_cmd"] = args.enroll_cmd
        options.update(driver=driver, driver_params=driver_params)

    slot = provider.enroll(uv.store, uv.dek, **options)
    print(f"enrolled: {provider.describe(slot)} (slot {slot['id'][:8]})")
    if slot["type"] in ("face", "fingerprint"):
        print(
            "note: biometric unlock is a convenience gate on this machine — keep your "
            "master password safe; it remains the cryptographic root of trust.",
            file=sys.stderr,
        )
    return True


def _pick_drive() -> Path:
    mounts = candidate_mounts()
    if not mounts:
        raise ProviderUnavailable(
            "no removable drives detected — pass one explicitly with --drive /path/to/mount"
        )
    if len(mounts) == 1 or not _interactive():
        return mounts[0]
    print("Removable drives:", file=sys.stderr)
    for i, mount in enumerate(mounts, 1):
        print(f"  {i}. {mount}", file=sys.stderr)
    choice = input(f"Drive [1-{len(mounts)}, Enter=1]: ").strip() or "1"
    try:
        return mounts[int(choice) - 1]
    except (ValueError, IndexError):
        raise VaultError("invalid drive choice") from None


def cmd_auth_remove(uv: UnlockedVault, args) -> bool:
    slot = uv.store.get_slot(args.selector)
    if len(uv.store.keyslots) == 1:
        raise VaultError("refusing to remove the last key slot — the vault would become unopenable")
    password_slots = uv.store.slots_of_type("password")
    if slot["type"] == "password" and len(password_slots) == 1 and not args.force:
        raise VaultError(
            "this is the only password slot; removing it leaves no cryptographic fallback "
            "(biometric slots depend on this machine). Pass --force if you really mean it."
        )
    provider = get_provider(slot["type"])
    provider.remove(uv.store, slot)
    uv.store.remove_slot(slot)
    print(f"removed slot {slot['id'][:8]} ({provider.describe(slot)})")
    return True


def cmd_auth_test(store: VaultStore, args) -> None:
    slot = store.get_slot(args.selector)
    throttle = Throttle(store.path)
    dek = _attempt_slot(store, slot, args, throttle, interactive=_interactive())
    if dek is None:
        raise ProviderUnavailable("method not usable here (see message above)")
    store.decrypt_payload(dek)  # proves the DEK is the real one
    print(f"ok — slot {slot['id'][:8]} unlocks this vault")


# -- vault-level operations ------------------------------------------------

def cmd_change_password(uv: UnlockedVault, args) -> bool:
    slots = uv.store.slots_of_type("password")
    if not slots:
        raise VaultError("no password slot exists; enroll one with: auth enroll password")
    slot = slots[0] if len(slots) == 1 else uv.store.get_slot(args.slot or "")
    provider = get_provider("password")

    if not args.reset:
        current = _prompt_secret("Current master password: ")
        provider.unlock(uv.store, slot, password=current)  # verify
    elif uv.slot is slot:
        raise VaultError("--reset requires unlocking with a different method (e.g. --auth usb)")

    new_password = _prompt_secret("New master password: ", confirm=True, env_var="PWVAULT_NEW_PASSWORD")
    provider.change_password(uv.store, slot, uv.dek, new_password)
    print("master password changed")
    return True


def cmd_rotate(uv: UnlockedVault, args) -> bool:
    """Generate a fresh DEK, re-encrypt the payload, re-wrap every slot."""
    new_dek = random_key()
    drop = set(args.drop or [])
    kept: List[dict] = []
    removed: List[dict] = []

    for slot in list(uv.store.keyslots):
        provider = get_provider(slot["type"])
        selector_names = {slot["id"], slot["id"][:8], slot.get("label", ""), slot["type"]}
        try:
            if slot["type"] == "password":
                pw = _prompt_secret(f"Master password for slot '{slot.get('label')}': ")
                provider.rewrap(uv.store, slot, new_dek, password=pw)
            elif slot["type"] == "usb":
                pin = None
                if slot["params"].get("pin"):
                    pin = os.environ.get("PWVAULT_USB_PIN") or getpass.getpass(
                        f"PIN for USB key '{slot.get('label')}': "
                    )
                provider.rewrap(uv.store, slot, new_dek, drive=args.drive, pin=pin)
            else:
                provider.rewrap(uv.store, slot, new_dek)
            kept.append(slot)
        except (AuthFailed, ProviderUnavailable) as exc:
            if selector_names & drop:
                provider.remove(uv.store, slot)
                uv.store.remove_slot(slot)
                removed.append(slot)
            else:
                raise VaultError(
                    f"cannot re-wrap slot {slot['id'][:8]} ({slot['type']}): {exc}. "
                    "Make the credential available, or pass --drop <slot> to remove it."
                ) from exc

    uv.dek = new_dek
    print(f"vault key rotated; re-wrapped {len(kept)} slot(s)"
          + (f", dropped {len(removed)}" if removed else ""))
    return True


def cmd_export(uv: UnlockedVault, args) -> bool:
    out = Path(args.out)
    if args.format == "csv":
        if not args.yes_plaintext:
            raise VaultError(
                "CSV export is PLAINTEXT. Re-run with --yes-plaintext if you accept that, "
                "and shred the file after use."
            )
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["name", "username", "password", "url", "notes", "totp", "tags"])
        for e in sorted(uv.data.entries, key=lambda e: e.name.lower()):
            writer.writerow([e.name, e.username, e.password, e.url, e.notes, e.totp, ";".join(e.tags)])
        out.write_text(buffer.getvalue(), encoding="utf-8")
        try:
            out.chmod(0o600)
        except OSError:
            pass
        print(f"exported {len(uv.data.entries)} entries to {out} (PLAINTEXT — handle with care)")
        return False

    password = _prompt_secret("Export password: ", confirm=True, env_var="PWVAULT_EXPORT_PASSWORD")
    params = default_kdf_params()
    params["salt"] = b64e(random_salt())
    key = kdf_derive(password.encode("utf-8"), b64d(params["salt"]), params)
    doc = {
        "format": EXPORT_FORMAT,
        "kdf": params,
        "blob": aead_encrypt(key, uv.data.to_json(), EXPORT_FORMAT.encode()),
    }
    out.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    try:
        out.chmod(0o600)
    except OSError:
        pass
    print(f"exported {len(uv.data.entries)} entries to {out} (encrypted)")
    return False


def cmd_import(uv: UnlockedVault, args) -> bool:
    src = Path(args.file)
    raw = src.read_text(encoding="utf-8")
    fmt = args.format
    if fmt == "auto":
        first_line = raw.splitlines()[0] if raw.splitlines() else ""
        if raw.lstrip().startswith("{") and EXPORT_FORMAT in raw[:200]:
            fmt = "pwvault"
        elif "login_username" in first_line:
            fmt = "bitwarden-csv"
        else:
            fmt = "csv"

    incoming: List[Entry] = []
    if fmt == "pwvault":
        doc = json.loads(raw)
        if doc.get("format") != EXPORT_FORMAT:
            raise VaultError(f"not a pwvault export (format={doc.get('format')!r})")
        password = _prompt_secret("Export password: ", env_var="PWVAULT_EXPORT_PASSWORD")
        key = kdf_derive(password.encode("utf-8"), b64d(doc["kdf"]["salt"]), doc["kdf"])
        try:
            payload = aead_decrypt(key, doc["blob"], EXPORT_FORMAT.encode())
        except IntegrityError as exc:
            raise AuthFailed("wrong export password (or corrupted export)") from exc
        from .vault import VaultData

        incoming = VaultData.from_json(payload).entries
    elif fmt == "bitwarden-csv":
        for row in csv.DictReader(io.StringIO(raw)):
            if (row.get("type") or "login") != "login":
                incoming.append(Entry.from_dict({
                    "name": row.get("name", ""),
                    "notes": row.get("notes", ""),
                    "tags": [t for t in [row.get("folder", "")] if t],
                }))
                continue
            incoming.append(Entry.from_dict({
                "name": row.get("name", ""),
                "username": row.get("login_username", "") or "",
                "password": row.get("login_password", "") or "",
                "url": (row.get("login_uri", "") or "").split(",")[0],
                "notes": row.get("notes", "") or "",
                "totp": row.get("login_totp", "") or "",
                "tags": [t for t in [row.get("folder", "")] if t],
            }))
    elif fmt == "csv":
        for row in csv.DictReader(io.StringIO(raw)):
            incoming.append(Entry.from_dict({
                "name": row.get("name", ""),
                "username": row.get("username", ""),
                "password": row.get("password", ""),
                "url": row.get("url", ""),
                "notes": row.get("notes", ""),
                "totp": row.get("totp", ""),
                "tags": [t for t in (row.get("tags", "") or "").split(";") if t],
            }))
    else:
        raise VaultError(f"unknown import format {fmt!r}")

    added = updated = 0
    for entry in incoming:
        if not entry.name:
            continue
        existing = uv.data.get_by_id(entry.id)
        if existing is None:
            uv.data.add(entry)
            added += 1
        elif entry.modified > existing.modified:
            uv.data.entries[uv.data.entries.index(existing)] = entry
            updated += 1
    print(f"imported {added} new / {updated} updated entries from {src} ({fmt})")
    return added > 0 or updated > 0


# ---------------------------------------------------------------------------
# top-level commands
# ---------------------------------------------------------------------------

def cmd_init(args) -> int:
    path = _vault_path(args)
    store, dek = VaultStore.create(path)
    password = _prompt_secret("Master password: ", confirm=True)
    kdf = default_kdf_params()
    if args.kdf_time:
        kdf["time_cost"] = args.kdf_time
    if args.kdf_memory:
        kdf["memory_cost"] = args.kdf_memory
    get_provider("password").enroll(store, dek, password=password, kdf_params=kdf)
    store.save()
    print(f"vault created at {store.path}")
    print(f"  kdf: {kdf.get('kdf')}  slots: 1 (master password)")
    print("next steps:")
    print("  pwvault auth enroll usb          # keyfile on a USB drive")
    print("  pwvault auth enroll face         # webcam face recognition")
    print("  pwvault auth enroll fingerprint  # fprintd or a vendor sensor tool")
    print("  pwvault add <name> --generate    # first entry")
    return 0


def cmd_status(args) -> int:
    store = VaultStore.load(_vault_path(args))
    size = store.path.stat().st_size
    print(f"Vault:     {store.path} ({size} bytes)")
    print(f"Format:    pwvault/1   id {store.vault_id[:8]}")
    print(f"Created:   {store.created}")
    print(f"Modified:  {store.modified}")
    print(f"Key slots: {len(store.keyslots)}")
    for slot in store.keyslots:
        provider = get_provider(slot["type"])
        print(f"  - {slot['id'][:8]}  {provider.describe(slot)}")
    return 0


def cmd_gen(args) -> int:
    if args.passphrase:
        secret = generate_passphrase(
            words=args.words, separator=args.separator, capitalize=args.capitalize, add_digit=args.digit
        )
        bits = passphrase_entropy_bits(args.words)
    else:
        secret = generate_password(
            length=args.length,
            symbols=not args.no_symbols,
            digits=not args.no_digits,
            upper=not args.no_upper,
            exclude_ambiguous=args.exclude_ambiguous,
        )
        alphabet = 26 + (0 if args.no_upper else 26) + (0 if args.no_digits else 10) + (0 if args.no_symbols else 24)
        bits = password_entropy_bits(args.length, alphabet)
    if args.copy:
        _copy_secret(secret)
    else:
        print(secret)
    print(f"(~{bits:.0f} bits of entropy)", file=sys.stderr)
    return 0


# ---------------------------------------------------------------------------
# interactive session
# ---------------------------------------------------------------------------

REPL_BLOCKED = {"init", "unlock"}
REPL_EXITS = {"quit", "exit", "lock", "q"}


def cmd_repl(store: VaultStore, args, parser: argparse.ArgumentParser) -> int:
    uv = _unlock(store, args)
    label = uv.slot.get("label") if uv.slot else "?"
    timeout = args.idle_timeout
    print(f"unlocked with '{label}' — type 'help' for commands, 'lock' to quit"
          + (f" (auto-locks after {timeout}s idle)" if timeout else ""))
    last_activity = time.monotonic()

    while True:
        try:
            line = input("pwvault> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if timeout and time.monotonic() - last_activity > timeout:
            print("session locked after inactivity — run 'pwvault unlock' again")
            break
        last_activity = time.monotonic()
        if not line:
            continue
        if line in REPL_EXITS:
            break
        if line in ("help", "?"):
            print("entry commands:  list, search <q>, get <q> [--show|--copy], add <name> [...],")
            print("                 edit <q> [...], rm <q>, totp <q>, history <q>, gen [...]")
            print("vault commands:  auth list|enroll|remove|test, export, import, change-password,")
            print("                 rotate, status, lock")
            continue
        try:
            words = shlex.split(line)
        except ValueError as exc:
            _err(f"parse error: {exc}")
            continue
        if words[0] in REPL_BLOCKED:
            _err(f"'{words[0]}' is not available inside a session")
            continue
        try:
            sub = parser.parse_args(words)
        except SystemExit:
            continue  # argparse already printed usage
        # Inherit the session's global flags unless the line overrode them.
        for flag in ("vault", "auth", "drive"):
            if getattr(sub, flag, None) is None:
                setattr(sub, flag, getattr(args, flag, None))
        try:
            mutated = _dispatch_unlocked(uv, sub, parser)
            if mutated:
                uv.save()
        except VaultError as exc:
            _err(str(exc))
        except KeyboardInterrupt:
            print()
    # Drop references to secrets; Python cannot guarantee wiping, but don't linger.
    uv.dek = b""
    uv.data = None
    print("locked")
    return 0


# ---------------------------------------------------------------------------
# dispatch plumbing
# ---------------------------------------------------------------------------

UNLOCKED_HANDLERS = {
    "add": cmd_add,
    "get": cmd_get,
    "list": cmd_list,
    "search": cmd_search,
    "edit": cmd_edit,
    "rm": cmd_rm,
    "totp": cmd_totp,
    "history": cmd_history,
    "export": cmd_export,
    "import": cmd_import,
    "change-password": cmd_change_password,
    "rotate": cmd_rotate,
}


def _dispatch_unlocked(uv: UnlockedVault, args, parser) -> bool:
    if args.command == "auth":
        if args.auth_command == "list":
            cmd_auth_list(uv.store)
            return False
        if args.auth_command == "enroll":
            return cmd_auth_enroll(uv, args)
        if args.auth_command == "remove":
            return cmd_auth_remove(uv, args)
        if args.auth_command == "test":
            cmd_auth_test(uv.store, args)
            return False
        raise VaultError("usage: auth {list,enroll,remove,test}")
    if args.command == "status":
        cmd_status(args)
        return False
    if args.command == "gen":
        cmd_gen(args)
        return False
    handler = UNLOCKED_HANDLERS.get(args.command)
    if handler is None:
        raise VaultError(f"unknown command {args.command!r}")
    return handler(uv, args)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pwvault",
        description="Local, offline password manager with multi-factor unlock "
        "(master password, USB keyfile, face, fingerprint).",
    )
    parser.add_argument("--vault", help="vault file path (default: $PWVAULT_PATH or the app data dir)")
    parser.add_argument("--auth", help="unlock method: password|usb|face|fingerprint, or a slot id/label")
    parser.add_argument("--drive", help="mount point of the USB key drive (skip auto-detection)")
    parser.add_argument("--version", action="version", version=f"pwvault {__version__}")
    sub = parser.add_subparsers(dest="command")

    p = sub.add_parser("init", help="create a new vault")
    p.add_argument("--kdf-time", type=int, help="Argon2id time cost (default 3)")
    p.add_argument("--kdf-memory", type=int, help="Argon2id memory cost in KiB (default 65536)")

    sub.add_parser("status", help="show vault header info (no unlock needed)")

    p = sub.add_parser("unlock", help="open an interactive session (auto-locks when idle)")
    p.add_argument("--idle-timeout", type=int, default=300, help="seconds of inactivity before locking (0=never)")

    p = sub.add_parser("add", help="add an entry")
    p.add_argument("name")
    p.add_argument("--username", "-u")
    p.add_argument("--password", "-p", help="(visible in shell history — prefer the prompt or --generate)")
    p.add_argument("--generate", "-g", action="store_true", help="autogenerate a strong password")
    p.add_argument("--length", type=int, default=20)
    p.add_argument("--url")
    p.add_argument("--notes")
    p.add_argument("--totp", help="base32 seed or otpauth:// URI")
    p.add_argument("--tag", action="append")

    p = sub.add_parser("get", help="show one entry")
    p.add_argument("query")
    p.add_argument("--show", action="store_true", help="reveal the password")
    p.add_argument("--copy", "-c", action="store_true", help="copy the password (auto-clears in 30s)")
    p.add_argument("--field", help="print a single field: password|username|url|notes|totp|<custom>")

    p = sub.add_parser("list", help="list entries")
    p.add_argument("--tag", action="append")

    p = sub.add_parser("search", help="search entries")
    p.add_argument("query")
    p.add_argument("--tag", action="append")

    p = sub.add_parser("edit", help="modify an entry")
    p.add_argument("query")
    p.add_argument("--name")
    p.add_argument("--username", "-u")
    p.add_argument("--password", "-p")
    p.add_argument("--generate", "-g", action="store_true")
    p.add_argument("--length", type=int, default=20)
    p.add_argument("--url")
    p.add_argument("--notes")
    p.add_argument("--totp")
    p.add_argument("--tag", action="append")

    p = sub.add_parser("rm", help="delete an entry")
    p.add_argument("query")
    p.add_argument("--yes", "-y", action="store_true")

    p = sub.add_parser("totp", help="show the current TOTP code for an entry")
    p.add_argument("query")
    p.add_argument("--copy", "-c", action="store_true")

    p = sub.add_parser("history", help="show an entry's previous passwords")
    p.add_argument("query")
    p.add_argument("--show", action="store_true")

    p = sub.add_parser("gen", help="generate a password or passphrase (no unlock needed)")
    p.add_argument("--length", "-l", type=int, default=20)
    p.add_argument("--no-symbols", action="store_true")
    p.add_argument("--no-digits", action="store_true")
    p.add_argument("--no-upper", action="store_true")
    p.add_argument("--exclude-ambiguous", action="store_true", help="drop Il1O0o etc.")
    p.add_argument("--passphrase", action="store_true", help="word-based passphrase instead")
    p.add_argument("--words", "-w", type=int, default=7)
    p.add_argument("--separator", default="-")
    p.add_argument("--capitalize", action="store_true")
    p.add_argument("--digit", action="store_true", help="append a random digit")
    p.add_argument("--copy", "-c", action="store_true")

    auth = sub.add_parser("auth", help="manage unlock methods")
    auth_sub = auth.add_subparsers(dest="auth_command")
    auth_sub.add_parser("list", help="show enrolled methods and machine capabilities")
    p = auth_sub.add_parser("enroll", help="add an unlock method")
    p.add_argument("method", choices=sorted(PROVIDERS))
    p.add_argument("--label", help="display name for this slot")
    p.add_argument("--drive", default=argparse.SUPPRESS, help="usb: mount point of the target drive")
    p.add_argument("--pin", action="store_true", help="usb: also require a PIN (two-factor)")
    p.add_argument("--camera", type=int, default=0, help="face: camera index")
    p.add_argument("--threshold", type=float, default=60.0, help="face: LBPH confidence threshold (lower=stricter)")
    p.add_argument("--samples", type=int, default=25, help="face: enrollment samples")
    p.add_argument("--driver", choices=sorted(FP_DRIVERS), help="fingerprint: sensor driver")
    p.add_argument("--finger", help="fingerprint (fprintd): e.g. right-index-finger")
    p.add_argument("--verify-cmd", help="fingerprint (command driver): command that exits 0 on match")
    p.add_argument("--enroll-cmd", help="fingerprint (command driver): optional enrollment command")
    p = auth_sub.add_parser("remove", help="remove an unlock method")
    p.add_argument("selector", help="slot id (prefix), label, or unique type")
    p.add_argument("--force", action="store_true")
    p = auth_sub.add_parser("test", help="verify a method can unlock the vault")
    p.add_argument("selector")
    p.add_argument("--drive", default=argparse.SUPPRESS, help="usb: mount point of the key drive")

    p = sub.add_parser("export", help="export entries")
    p.add_argument("--out", "-o", required=True)
    p.add_argument("--format", choices=["encrypted", "csv"], default="encrypted")
    p.add_argument("--yes-plaintext", action="store_true", help="required for csv export")

    p = sub.add_parser("import", help="import entries (pwvault export, Bitwarden CSV, or generic CSV)")
    p.add_argument("file")
    p.add_argument("--format", choices=["auto", "pwvault", "bitwarden-csv", "csv"], default="auto")

    p = sub.add_parser("change-password", help="change the master password")
    p.add_argument("--slot", help="which password slot, if several")
    p.add_argument("--reset", action="store_true",
                   help="recovery: skip the current-password check (must unlock via another method)")

    p = sub.add_parser("rotate", help="rotate the vault encryption key and re-wrap all slots")
    p.add_argument("--drop", action="append", help="slot to remove if its credential is unavailable")
    p.add_argument("--drive", default=argparse.SUPPRESS, help="usb: mount point of the key drive")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 1

    try:
        if args.command == "init":
            return cmd_init(args)
        if args.command == "gen":
            return cmd_gen(args)
        if args.command == "status":
            return cmd_status(args)
        if args.command == "auth" and args.auth_command == "list":
            cmd_auth_list(VaultStore.load(_vault_path(args)))
            return 0
        if args.command == "auth" and args.auth_command == "test":
            cmd_auth_test(VaultStore.load(_vault_path(args)), args)
            return 0
        if args.command == "auth" and args.auth_command is None:
            _err("usage: pwvault auth {list,enroll,remove,test}")
            return 1

        store = VaultStore.load(_vault_path(args))
        if args.command == "unlock":
            return cmd_repl(store, args, parser)

        uv = _unlock(store, args)
        mutated = _dispatch_unlocked(uv, args, parser)
        if mutated:
            uv.save()
        return 0
    except (KeyboardInterrupt, EOFError):
        print()
        return 130
    except VaultError as exc:
        _err(str(exc))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
