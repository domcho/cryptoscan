"""Opens the operating system's own "choose a folder" dialog.

A web page cannot learn the real path of a folder picked in the browser, but
CryptoScan runs on the same computer as the browser, so it can show the native
dialog itself. The dialog runs in a short-lived child process (Tk must own its
thread), which prints the chosen path and exits.

The packaged app has no separate Python to start: there the child is the app
itself, started with ``PICK_FLAG`` (see ``packaging/app.py``).

On a Mac the dialog is the system's own, shown through ``osascript``. Tk's
dialog there is attached to its hidden window and opens partly off the screen,
where it can be neither moved nor closed.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

TIMEOUT = 600  # seconds a dialog may stay open
PICK_FLAG = "--pick-folder"

_DIALOG = "from cryptoscan.web.picker import run_dialog; run_dialog()"

# Prints the chosen folder, or nothing if the dialog was cancelled (error -128).
_MAC_DIALOG = """try
    activate
    POSIX path of (choose folder with prompt "CryptoScan - choose a folder to scan")
on error number -128
    return ""
end try"""


def run_dialog() -> None:
    """The child process: show the dialog and print the chosen path (nothing if cancelled)."""
    import tkinter
    from tkinter import filedialog

    root = tkinter.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    root.update()
    chosen = filedialog.askdirectory(
        parent=root, title="CryptoScan - choose a folder to scan", mustexist=True
    )
    emit(chosen)


def emit(text: str) -> None:
    """Print for the parent process. A windowed program has no sys.stdout, but the pipe
    it was started with is still there."""
    os.write(sys.stdout.fileno() if sys.stdout else 1, text.encode("utf-8"))


def _command() -> list[str]:
    if sys.platform == "darwin":
        return ["/usr/bin/osascript", "-e", _MAC_DIALOG]
    if getattr(sys, "frozen", False):
        return [sys.executable, PICK_FLAG]
    return [sys.executable, "-I", "-c", _DIALOG]


class PickerUnavailable(Exception):
    """No native dialog can be shown here (for example, Tk is not installed)."""


def pick_folder() -> Path | None:
    """Show the dialog; return the chosen folder, or None if it was cancelled."""
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        done = subprocess.run(  # noqa: S603 - fixed program and script, no user input
            _command(),
            capture_output=True,
            timeout=TIMEOUT,
            creationflags=flags,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PickerUnavailable(str(exc)) from exc
    if done.returncode != 0:
        raise PickerUnavailable("the folder dialog could not be opened on this computer")
    chosen = done.stdout.decode("utf-8", "replace").strip()
    if not chosen:
        return None
    path = Path(chosen)
    return path if path.is_dir() else None
