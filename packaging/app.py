"""Entry point of the downloadable app (built by ``demaratus.spec``).

Double-clicked, it starts the web interface and opens the browser. The two
flags are for the app's own use: the folder dialog, and the check that a build
contains everything it needs.
"""

from __future__ import annotations

import sys


def self_test() -> int:
    """Start the interface on a spare port, fetch a page and a bundled file, and stop.

    The Mac app also needs Tk for its event loop (``demaratus.web.macapp``):
    without it the app starts, but cannot be opened a second time.
    """
    import http.client
    import tempfile
    import threading
    from pathlib import Path

    from demaratus.web import make_server
    from demaratus.web.picker import emit
    from demaratus.web.server import COOKIE, HOST

    if sys.platform == "darwin" and getattr(sys, "frozen", False):
        from demaratus.web import macapp

        if not macapp.available():
            return 1
        import tkinter

        tkinter.Tcl()  # raises if Tcl was not bundled whole

    with tempfile.TemporaryDirectory() as folder:
        server, app = make_server(Path(folder) / "self-test.db", 0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            cookie = {"Cookie": f"{COOKIE}={app.session}"}
            pages = [app.base + path for path in ("/", "/help", "/settings", "/static/job.js")]
            for path in [*pages, "/static/app.css"]:
                connection = http.client.HTTPConnection(HOST, app.port, timeout=10)
                connection.request("GET", path, headers=cookie)
                response = connection.getresponse()
                body = response.read()
                connection.close()
                if response.status != 200 or not body:
                    return 1
            if not app.fonts:
                return 1
        finally:
            server.shutdown()
            server.server_close()
    emit("ok")  # the folder dialog hands its answer back the same way
    return 0


def main() -> int:
    from demaratus.web.picker import PICK_FLAG, run_dialog

    if sys.argv[1:] == [PICK_FLAG]:
        run_dialog()
        return 0
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    from demaratus.web import launch

    return launch()


if __name__ == "__main__":
    sys.exit(main())
