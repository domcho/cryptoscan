# PyInstaller recipe for the downloadable app. Run from the repository root:
#
#     pip install . -r packaging/requirements.txt
#     pyinstaller --noconfirm packaging/cryptoscan.spec
#
# Windows: dist/CryptoScan/ (a folder with CryptoScan.exe). macOS: dist/CryptoScan.app.
# A folder, not a single self-unpacking file: it starts faster, antivirus products
# flag it less, and deleting the folder removes the program.

import sys

from PyInstaller.utils.hooks import collect_data_files

import cryptoscan

excludes = ["pytest", "mypy", "ruff", "playwright", "pip", "setuptools"]
if sys.platform == "darwin":
    excludes.append("tkinter")  # the Mac folder dialog is the system's own, not Tk's

analysis = Analysis(
    ["app.py"],
    datas=collect_data_files("cryptoscan"),  # catalogue, policy, rules, style sheet, fonts
    excludes=excludes,
)
archive = PYZ(analysis.pure)
program = EXE(
    archive,
    analysis.scripts,
    exclude_binaries=True,
    name="CryptoScan",
    console=False,  # no terminal window: the browser is the interface
    upx=False,
)
folder = COLLECT(program, analysis.binaries, analysis.datas, name="CryptoScan", upx=False)

if sys.platform == "darwin":
    BUNDLE(
        folder,
        name="CryptoScan.app",
        bundle_identifier="org.cryptoscan.app",
        version=cryptoscan.__version__,
        info_plist={
            # No Dock icon or menu bar: the browser is the interface, and the app would
            # otherwise sit in the Dock looking unresponsive.
            "LSUIElement": True,
            "NSHighResolutionCapable": True,
        },
    )
