"""Clipboard support with timed auto-clear.

Tries pyperclip first, then common platform tools (wl-copy, xclip, xsel,
pbcopy, clip.exe). Auto-clear runs in a detached helper process so it fires
even after a one-shot CLI command exits; it only clears if the clipboard
still holds what we put there. The secret is handed to the helper over
stdin — never via argv, which would be visible in the process list.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from typing import Optional, Tuple

from .errors import ClipboardUnavailable

try:
    import pyperclip as _pyperclip
except ImportError:  # pragma: no cover - depends on install
    _pyperclip = None

# (name, copy argv, paste argv) — paste may be None if reading back is unsupported.
_TOOLS = (
    ("wl-copy", ["wl-copy"], ["wl-paste", "--no-newline"]),
    ("xclip", ["xclip", "-selection", "clipboard"], ["xclip", "-selection", "clipboard", "-o"]),
    ("xsel", ["xsel", "--clipboard", "--input"], ["xsel", "--clipboard", "--output"]),
    ("pbcopy", ["pbcopy"], ["pbpaste"]),
    ("clip", ["clip"], None),
)


def _find_tool() -> Optional[Tuple[str, list, Optional[list]]]:
    for name, copy_cmd, paste_cmd in _TOOLS:
        if shutil.which(copy_cmd[0]):
            return name, copy_cmd, paste_cmd
    return None


def copy(text: str) -> str:
    """Copy *text*; returns the backend name used."""
    if _pyperclip is not None:
        try:
            _pyperclip.copy(text)
            return "pyperclip"
        except Exception:
            pass
    tool = _find_tool()
    if tool is None:
        raise ClipboardUnavailable(
            "no clipboard backend found (install pyperclip, or xclip/wl-clipboard)"
        )
    name, copy_cmd, _ = tool
    subprocess.run(copy_cmd, input=text.encode("utf-8"), check=True)
    return name


_CLEAR_HELPER = r"""
import subprocess, shutil, sys, time

expected = sys.stdin.buffer.read().decode("utf-8")
delay = int(sys.argv[1])
time.sleep(delay)


def read_clipboard():
    try:
        import pyperclip
        return pyperclip.paste()
    except Exception:
        pass
    tools = (
        (["wl-paste", "--no-newline"],),
        (["xclip", "-selection", "clipboard", "-o"],),
        (["xsel", "--clipboard", "--output"],),
        (["pbpaste"],),
    )
    for (argv,) in tools:
        if shutil.which(argv[0]):
            try:
                return subprocess.run(argv, capture_output=True, timeout=5).stdout.decode("utf-8")
            except Exception:
                return None
    return None


def write_clipboard(text):
    try:
        import pyperclip
        pyperclip.copy(text)
        return
    except Exception:
        pass
    tools = (["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"], ["pbcopy"], ["clip"])
    for argv in tools:
        if shutil.which(argv[0]):
            try:
                subprocess.run(argv, input=text.encode("utf-8"), timeout=5)
            except Exception:
                pass
            return


current = read_clipboard()
if current is None or current == expected:
    write_clipboard("")
"""


def copy_with_clear(text: str, clear_after: int = 30) -> str:
    """Copy *text* and schedule a detached best-effort clear in *clear_after* seconds."""
    backend = copy(text)
    try:
        proc = subprocess.Popen(
            [sys.executable, "-c", _CLEAR_HELPER, str(int(clear_after))],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        proc.stdin.write(text.encode("utf-8"))
        proc.stdin.close()
    except Exception:
        pass  # clearing is best-effort; the copy itself succeeded
    return backend
