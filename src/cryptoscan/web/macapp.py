"""What makes the downloaded Mac app behave like an app.

macOS does not start a second copy of an app that is already running: it tells
the running one to "reopen". A program without an event loop never hears that,
and macOS then reports that the app "is not running" (error -600), so starting
CryptoScan a second time, the way back to it once its tab is closed, did not
work. An event loop also lets the app sit in the Dock, where it can be seen and
quit.

Tk supplies the event loop. No window is shown.
"""

from __future__ import annotations

import sys
import threading
import time
import webbrowser
from collections.abc import Callable
from importlib import util
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from cryptoscan.web.server import App

# A reopen can arrive with the first start; the browser is already being opened then.
_SETTLE = 3.0  # seconds


def available() -> bool:
    """True in the downloaded Mac app (not when run from a terminal or an install)."""
    return (
        sys.platform == "darwin"
        and bool(getattr(sys, "frozen", False))
        and util.find_spec("tkinter") is not None
    )


def run(
    app: App, serving: threading.Thread, open_url: Callable[[str], object] = webbrowser.open
) -> None:
    """Run the event loop on the main thread until Quit, or until ``serving`` ends.

    ``serving`` is the thread of the web server: it ends when CryptoScan is
    stopped from the page. Quit during a scan, or while the folder dialog is
    open, does not stop it: it opens the page that asks first.
    """
    import tkinter

    root = tkinter.Tk()
    root.withdraw()
    root.configure(menu=tkinter.Menu(root))  # the application menu only
    started = time.monotonic()

    def reopen(*_: object) -> None:
        # Started again, or its Dock icon was clicked: show the interface.
        if time.monotonic() - started > _SETTLE:
            print("cryptoscan: opened again", file=sys.stderr)
            open_url(app.open_url())

    def quit_app(*_: object) -> None:
        if app.busy():
            print("cryptoscan: asked before quitting", file=sys.stderr)
            open_url(app.open_url(quit=True))
        else:
            root.destroy()

    def watch() -> None:
        if serving.is_alive():
            root.after(300, watch)
        else:
            root.destroy()

    root.createcommand("::tk::mac::ReopenApplication", reopen)
    root.createcommand("::tk::mac::Quit", quit_app)  # Dock menu, Cmd-Q
    root.after(300, watch)
    root.mainloop()
