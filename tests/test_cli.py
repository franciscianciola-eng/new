"""End-to-end CLI tests driving `pwvault.cli.main` with env-var credentials
(the automation path), including full unlock flows for every auth method
that can run without hardware."""

import builtins
import json

import pytest

from pwvault.cli import main

MASTER = "test-master-pw"
FAST_INIT = ["init", "--kdf-time", "1", "--kdf-memory", "8192"]


@pytest.fixture
def cli_vault(tmp_path, monkeypatch):
    path = tmp_path / "cli.pwv"
    monkeypatch.setenv("PWVAULT_PASSWORD", MASTER)
    assert main(["--vault", str(path), *FAST_INIT]) == 0
    return path


def run(path, *argv):
    return main(["--vault", str(path), *argv])


def test_init_refuses_twice(cli_vault, capsys):
    assert run(cli_vault, *FAST_INIT) == 2
    assert "refusing to overwrite" in capsys.readouterr().err


def test_status(cli_vault, capsys):
    assert run(cli_vault, "status") == 0
    out = capsys.readouterr().out
    assert "Key slots: 1" in out and "Master password" in out


def test_add_get_edit_rm(cli_vault, capsys):
    assert run(cli_vault, "add", "GitHub", "-u", "fran", "-p", "s3cret!", "--url", "https://github.com") == 0
    capsys.readouterr()
    assert run(cli_vault, "get", "github", "--field", "password") == 0
    assert capsys.readouterr().out.strip() == "s3cret!"

    # password is masked unless --show
    assert run(cli_vault, "get", "github") == 0
    out = capsys.readouterr().out
    assert "s3cret!" not in out and "fran" in out
    assert run(cli_vault, "get", "github", "--show") == 0
    assert "s3cret!" in capsys.readouterr().out

    assert run(cli_vault, "edit", "github", "-u", "francis") == 0
    capsys.readouterr()
    assert run(cli_vault, "get", "github", "--field", "username") == 0
    assert capsys.readouterr().out.strip() == "francis"

    assert run(cli_vault, "rm", "github", "--yes") == 0
    capsys.readouterr()
    assert run(cli_vault, "list") == 0
    assert "(no entries)" in capsys.readouterr().out


def test_add_generates_when_asked(cli_vault, capsys):
    assert run(cli_vault, "add", "Auto", "--generate", "--length", "24") == 0
    capsys.readouterr()
    assert run(cli_vault, "get", "Auto", "--field", "password") == 0
    assert len(capsys.readouterr().out.strip()) == 24


def test_search_and_tags(cli_vault, capsys):
    run(cli_vault, "add", "Work Mail", "-p", "x", "--tag", "work")
    run(cli_vault, "add", "Home Mail", "-p", "y", "--tag", "home")
    capsys.readouterr()
    assert run(cli_vault, "search", "mail", "--tag", "work") == 0
    out = capsys.readouterr().out
    assert "Work Mail" in out and "Home Mail" not in out


def test_wrong_password_is_rejected(cli_vault, monkeypatch, capsys):
    monkeypatch.setenv("PWVAULT_PASSWORD", "wrong")
    assert run(cli_vault, "list") == 2


def test_usb_enroll_and_unlock(cli_vault, tmp_path, monkeypatch, capsys):
    drive = tmp_path / "stick"
    drive.mkdir()
    monkeypatch.setenv("PWVAULT_USB_DIRS", str(drive))
    run(cli_vault, "add", "Site", "-p", "pw123")
    assert run(cli_vault, "auth", "enroll", "usb", "--drive", str(drive)) == 0

    # Now unlock with ONLY the USB key — no password in the environment.
    monkeypatch.delenv("PWVAULT_PASSWORD")
    capsys.readouterr()
    assert run(cli_vault, "--auth", "usb", "get", "Site", "--field", "password") == 0
    assert capsys.readouterr().out.strip() == "pw123"

    # Unplugged: the USB method alone must fail.
    monkeypatch.setenv("PWVAULT_USB_DIRS", str(tmp_path / "nowhere"))
    assert run(cli_vault, "--auth", "usb", "list") == 2


def test_fingerprint_mock_end_to_end(cli_vault, monkeypatch, capsys):
    run(cli_vault, "add", "Site", "-p", "fp-pw")
    assert run(cli_vault, "auth", "enroll", "fingerprint", "--driver", "mock") == 0

    monkeypatch.delenv("PWVAULT_PASSWORD")
    monkeypatch.setenv("PWVAULT_MOCK_FINGERPRINT", "match")
    capsys.readouterr()
    assert run(cli_vault, "--auth", "fingerprint", "get", "Site", "--field", "password") == 0
    assert capsys.readouterr().out.strip() == "fp-pw"

    monkeypatch.setenv("PWVAULT_MOCK_FINGERPRINT", "nomatch")
    assert run(cli_vault, "--auth", "fingerprint", "get", "Site") == 2


def test_auth_list_and_remove(cli_vault, tmp_path, monkeypatch, capsys):
    drive = tmp_path / "stick"
    drive.mkdir()
    monkeypatch.setenv("PWVAULT_USB_DIRS", str(drive))
    run(cli_vault, "auth", "enroll", "usb", "--drive", str(drive))
    capsys.readouterr()

    assert run(cli_vault, "auth", "list") == 0
    assert "USB keyfile" in capsys.readouterr().out
    assert run(cli_vault, "auth", "remove", "usb") == 0
    capsys.readouterr()
    run(cli_vault, "status")
    assert "Key slots: 1" in capsys.readouterr().out


def test_cannot_remove_last_slot(cli_vault, capsys):
    assert run(cli_vault, "auth", "remove", "password") == 2
    assert "last key slot" in capsys.readouterr().err


def test_export_import_encrypted(cli_vault, tmp_path, monkeypatch, capsys):
    run(cli_vault, "add", "One", "-p", "pw1")
    run(cli_vault, "add", "Two", "-p", "pw2")
    backup = tmp_path / "backup.pwvx"
    monkeypatch.setenv("PWVAULT_EXPORT_PASSWORD", "export-pw")
    assert run(cli_vault, "export", "--out", str(backup)) == 0
    raw = backup.read_text()
    assert "pw1" not in raw and "pw2" not in raw  # encrypted

    other = tmp_path / "other.pwv"
    assert main(["--vault", str(other), *FAST_INIT]) == 0
    assert run(other, "import", str(backup)) == 0
    capsys.readouterr()
    assert run(other, "get", "Two", "--field", "password") == 0
    assert capsys.readouterr().out.strip() == "pw2"

    # wrong export password
    monkeypatch.setenv("PWVAULT_EXPORT_PASSWORD", "wrong")
    assert run(other, "import", str(backup), "--format", "pwvault") == 2


def test_export_csv_needs_explicit_consent(cli_vault, tmp_path, capsys):
    run(cli_vault, "add", "One", "-p", "pw1")
    out = tmp_path / "plain.csv"
    assert run(cli_vault, "export", "--format", "csv", "--out", str(out)) == 2
    assert not out.exists()
    assert run(cli_vault, "export", "--format", "csv", "--out", str(out), "--yes-plaintext") == 0
    assert "pw1" in out.read_text()


def test_bitwarden_csv_import(cli_vault, tmp_path, capsys):
    csv_file = tmp_path / "bw.csv"
    csv_file.write_text(
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n"
        'Work,,login,Example,,,"",https://example.com,alice,bw-pass,\n'
    )
    assert run(cli_vault, "import", str(csv_file)) == 0
    capsys.readouterr()
    assert run(cli_vault, "get", "Example", "--field", "password") == 0
    assert capsys.readouterr().out.strip() == "bw-pass"


def test_change_password(cli_vault, monkeypatch, capsys):
    run(cli_vault, "add", "Site", "-p", "x")
    monkeypatch.setenv("PWVAULT_NEW_PASSWORD", "brand-new-master")
    assert run(cli_vault, "change-password") == 0

    monkeypatch.setenv("PWVAULT_PASSWORD", MASTER)  # old one
    assert run(cli_vault, "list") == 2
    monkeypatch.setenv("PWVAULT_PASSWORD", "brand-new-master")
    assert run(cli_vault, "list") == 0


def test_rotate(cli_vault, tmp_path, monkeypatch, capsys):
    drive = tmp_path / "stick"
    drive.mkdir()
    monkeypatch.setenv("PWVAULT_USB_DIRS", str(drive))
    run(cli_vault, "add", "Site", "-p", "keepme")
    run(cli_vault, "auth", "enroll", "usb", "--drive", str(drive))

    before = json.loads(cli_vault.read_text())["payload"]["ct"]
    assert run(cli_vault, "rotate") == 0
    after = json.loads(cli_vault.read_text())["payload"]["ct"]
    assert before != after  # payload actually re-encrypted under a new DEK

    capsys.readouterr()
    assert run(cli_vault, "get", "Site", "--field", "password") == 0
    assert capsys.readouterr().out.strip() == "keepme"
    monkeypatch.delenv("PWVAULT_PASSWORD")
    capsys.readouterr()
    assert run(cli_vault, "--auth", "usb", "get", "Site", "--field", "password") == 0
    assert capsys.readouterr().out.strip() == "keepme"


def test_totp_command(cli_vault, capsys):
    import base64

    secret = base64.b32encode(b"12345678901234567890").decode()
    run(cli_vault, "add", "OTP Site", "-p", "x", "--totp", secret)
    capsys.readouterr()
    assert run(cli_vault, "totp", "OTP Site") == 0
    code = capsys.readouterr().out.split()[0]
    assert len(code) == 6 and code.isdigit()


def test_history_command(cli_vault, capsys):
    run(cli_vault, "add", "Site", "-p", "first")
    run(cli_vault, "edit", "Site", "-p", "second")
    capsys.readouterr()
    assert run(cli_vault, "history", "Site", "--show") == 0
    assert "first" in capsys.readouterr().out


def test_gen_without_vault(tmp_path, capsys):
    assert main(["gen", "--length", "24"]) == 0
    assert len(capsys.readouterr().out.strip()) == 24
    assert main(["gen", "--passphrase", "--words", "4"]) == 0
    assert len(capsys.readouterr().out.strip().split("-")) == 4


def test_interactive_session(cli_vault, monkeypatch, capsys):
    lines = iter(["add foo --generate", "list", "get foo --show", "lock"])
    monkeypatch.setattr(builtins, "input", lambda prompt="": next(lines))
    assert run(cli_vault, "unlock") == 0
    out = capsys.readouterr().out
    assert "added 'foo'" in out and "locked" in out

    # the session's mutation was persisted
    capsys.readouterr()
    assert run(cli_vault, "get", "foo", "--field", "password") == 0
    assert capsys.readouterr().out.strip() != ""


def test_missing_vault_message(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PWVAULT_PASSWORD", MASTER)
    assert main(["--vault", str(tmp_path / "none.pwv"), "list"]) == 2
    assert "pwvault init" in capsys.readouterr().err
