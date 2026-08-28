# pwvault

A local, offline password manager in the spirit of Bitwarden: your vault is a
single encrypted file on your own device, and you can unlock it with any of
several enrolled methods —

- **Master password** (Argon2id) — always available, the cryptographic root of trust
- **USB drive keyfile** — any mounted drive carries a random 512-bit keyfile; optionally combined with a PIN for have+know two-factor
- **Face recognition** — an ordinary webcam, processed fully on-device with OpenCV
- **Fingerprint** — pluggable sensor drivers: Linux `fprintd`/libfprint (covers most plug-in USB readers), or bridge any vendor tool via the `command` driver

Nothing ever touches a network. There is no server, no account, no telemetry.

## Install

```bash
pip install .            # core: master password + USB keyfile
pip install '.[all]'     # + face (OpenCV), keyring, psutil drive detection, clipboard
```

Requires Python ≥ 3.9. Face unlock needs `opencv-contrib-python`; fingerprint
unlock on Linux needs `fprintd` (`sudo apt install fprintd`) for
libfprint-supported readers.

## Quick start

```bash
pwvault init                          # create the vault, set the master password
pwvault add github -u alice --generate
pwvault get github --copy             # clipboard auto-clears after 30s
pwvault unlock                        # interactive session, auto-locks when idle

# enroll extra unlock methods (any one of them can open the vault)
pwvault auth enroll usb               # writes a keyfile to a mounted USB drive
pwvault auth enroll usb --pin         # same, but also require a PIN
pwvault auth enroll face              # capture ~25 webcam samples, train on-device
pwvault auth enroll fingerprint       # fprintd sensor
pwvault auth enroll fingerprint --driver command --verify-cmd '/opt/vendor/fp-verify'

pwvault auth list                     # what's enrolled, what this machine supports
pwvault --auth usb get github        # force a specific method
pwvault auth test face                # dry-run a method
```

More: `search`, `edit`, `rm`, `totp` (built-in RFC 6238 authenticator),
`history`, `gen`/`gen --passphrase`, `export` (encrypted by default; CSV only
with `--yes-plaintext`), `import` (pwvault exports, Bitwarden CSV, generic
CSV), `change-password` (with `--reset` recovery via another factor), and
`rotate` to re-key the whole vault.

## How the crypto works

pwvault uses the same envelope model as Bitwarden and LUKS:

```
                 vault file (JSON, all values encrypted or public)
  ┌──────────────────────────────────────────────────────────────┐
  │  payload: AES-256-GCM( DEK, vault entries )                  │
  │                                                              │
  │  key slots — each wraps the SAME random 256-bit DEK:         │
  │   • password slot: KEK = HKDF(Argon2id(password, salt))      │
  │   • usb slot:      KEK = HKDF(keyfile ‖ Argon2id(PIN?))      │
  │   • face slot:     KEK = HKDF(secretᶠ)                       │
  │   • fingerprint:   KEK = HKDF(secretᵖ)                       │
  └──────────────────────────────────────────────────────────────┘
       secretᶠ/secretᵖ = random 256-bit values stored in the slot,
       encrypted under a MACHINE KEY kept outside the vault file
       (OS keyring, or a 0600 file) and released only after the
       biometric matcher says yes.
```

- One random **data encryption key (DEK)** encrypts the entry payload with
  AES-256-GCM. Each unlock method owns a **key slot** holding the DEK wrapped
  under that method's **key encryption key (KEK)** — so any single method
  unlocks the vault, and enrolling/removing methods never re-encrypts data.
- GCM tags double as credential checks (no separate verifier hashes), the
  payload's AAD binds it to the vault id, and each wrapped key's AAD binds it
  to its slot — ciphertexts can't be transplanted undetected.
- Argon2id defaults: 64 MiB, t=3, p=4 (per-slot, tunable at `init`);
  PBKDF2-SHA256 (600k) is the fallback where argon2-cffi is unavailable.
- Failed interactive unlocks are throttled with exponential backoff
  (sidecar file); writes are atomic with a `.bak` of the previous version,
  files are 0600.

## Security model — read this part honestly

**Cryptographic factors.** The master password and the USB keyfile are real
key material. A stolen vault file without them can only be brute-forced
through Argon2id (password) or not at all (the 512-bit keyfile). A USB slot
with `--pin` is genuine two-factor: drive alone or PIN alone is insufficient.

**Biometric factors are convenience gates**, exactly like Bitwarden's
biometric unlock, Windows Hello, or Touch ID unlock: a face or fingerprint
match cannot produce stable key bytes, so a biometric slot stores a random
secret encrypted under a *machine key* held outside the vault file (OS
keyring when available, else a 0600 file). The match gates the app's
willingness to use that secret. Consequences:

- A stolen **vault file alone** cannot be opened via a biometric slot — the
  thief lacks the machine key (there's a test that proves this).
- An attacker with **full control of your machine and user account** can
  bypass the biometric gate — the floor is the OS's protection of the
  machine key, not the biometric itself. The password slot remains the root
  of trust; never rely on biometrics alone for a vault you care about.
- Plain 2D webcam face recognition has **no liveness detection** — a printed
  photo can defeat it. The LBPH threshold is tunable
  (`--threshold`, lower = stricter), but treat face unlock as a convenience
  on a machine you physically control.
- Biometric templates (face model, fingerprints) stay on-device: the face
  model is a local file; fprintd stores prints in its own system store.

**Other limits worth knowing.** Python cannot guarantee memory zeroization;
secrets may linger in RAM until GC (use full-disk encryption and lock your
screen). The unlock throttle slows online guessing through the CLI but not
offline attacks on a copied file — that's what Argon2id and a strong master
password are for. Deleting slots or the payload from the file is denial of
service, not disclosure; keep the automatic `.bak` and periodic `pwvault
export` backups somewhere safe.

## Extending it

New fingerprint hardware usually needs no code: wrap the vendor's verify
tool with the `command` driver (`exit 0` = match). Programmatic extension
points:

```python
# a new sensor driver
from pwvault.auth.fingerprint import DRIVERS, FingerprintDriver

class MyVendorDriver(FingerprintDriver):
    name = "myvendor"
    def enroll(self, params): ...
    def verify(self, params) -> bool: ...

DRIVERS["myvendor"] = MyVendorDriver

# or an entirely new unlock method
from pwvault.auth import PROVIDERS
from pwvault.auth.base import AuthProvider          # full control of the KEK
from pwvault.auth.gated import GatedProvider        # for yes/no verifiers

PROVIDERS["smartcard"] = MySmartcardProvider
```

Providers are non-interactive at the API level (credentials arrive as
arguments; hardware sources are injectable), which is what lets the entire
test suite — including face recognition and the biometric key flow — run
without any hardware.

## Automation

For scripts/CI only (mind shell history and process environments):
`PWVAULT_PATH`, `PWVAULT_PASSWORD`, `PWVAULT_USB_PIN`,
`PWVAULT_EXPORT_PASSWORD`, `PWVAULT_USB_DIRS` (extra drive search paths),
`PWVAULT_HOME` (data dir override). Example:
`pwvault get github --field password | some-tool`.

## Development

```bash
pip install -e '.[all,dev]'
pytest            # 85 tests, no hardware needed
```

Layout: `crypto.py` (KDFs, AEAD) · `keyslots.py` (DEK wrapping) · `store.py`
(file format, atomic IO, throttle) · `vault.py` (entry model) · `machine.py`
(machine key storage) · `auth/` (password, usbkey, gated, face, fingerprint,
registry) · `generator.py`, `totp.py`, `clipboard.py` · `cli.py`.
