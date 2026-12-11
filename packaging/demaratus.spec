# PyInstaller recipe for the downloadable app. Run from the repository root:
#
#     pip install . -r packaging/requirements.txt
#     pyinstaller --noconfirm packaging/demaratus.spec
#
# Windows: dist/Demaratus/ (a folder with Demaratus.exe). macOS: dist/Demaratus.app.
# A folder, not a single self-unpacking file: it starts faster, antivirus products
# flag it less, and deleting the folder removes the program.

import sys

from PyInstaller.utils.hooks import collect_data_files

import demaratus

excludes = ["pytest", "mypy", "ruff", "playwright", "pip", "setuptools"]

analysis = Analysis(
    ["app.py"],
    datas=collect_data_files("demaratus"),  # catalogue, policy, rules, style sheet, fonts
    excludes=excludes,
)
archive = PYZ(analysis.pure)
program = EXE(
    archive,
    analysis.scripts,
    exclude_binaries=True,
    name="Demaratus",
    console=False,  # no terminal window: the browser is the interface
    upx=False,
)
folder = COLLECT(program, analysis.binaries, analysis.datas, name="Demaratus", upx=False)

if sys.platform == "darwin":
    BUNDLE(
        folder,
        name="Demaratus.app",
        bundle_identifier="org.demaratus.app",
        version=demaratus.__version__,
        info_plist={
            # In the Dock while it runs, so that it can be seen and quit. Tk gives it
            # the event loop an app needs for that (demaratus/web/macapp.py).
            "LSUIElement": False,
            "NSHighResolutionCapable": True,
        },
    )
