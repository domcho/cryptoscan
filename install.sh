#!/bin/sh
# Installs Demaratus on a Mac from the latest release, or replaces the copy
# that is there with the latest one:
#
#   curl -fsSL https://raw.githubusercontent.com/domcho/demaratus/main/install.sh | sh
#
# It downloads Demaratus-Mac.zip, checks it against the release's SHA256SUMS.txt,
# puts Demaratus in Applications and opens it. It needs no password and changes
# nothing else. To remove Demaratus, see "Remove" in the README.
set -eu

fail() {
    echo "Demaratus was not installed: $1" >&2
    exit 1
}

# Everything runs from main, called on the last line, so that a download of
# this file that stops half way runs nothing.
main() {
    base="https://github.com/domcho/demaratus/releases/latest/download"
    zip="Demaratus-Mac.zip"

    [ "$(uname -s)" = Darwin ] || fail "this installer is for a Mac."
    [ "$(sysctl -n hw.optional.arm64 2>/dev/null)" = 1 ] ||
        fail "it needs a Mac with an Apple chip (M1 or later)."
    if pgrep -f "Demaratus.app/Contents/MacOS/Demaratus" >/dev/null; then
        fail "it is running. Quit Demaratus in the Dock, then run this again."
    fi

    if [ -w /Applications ]; then
        dest="/Applications"
    else
        dest="$HOME/Applications"
        mkdir -p "$dest"
    fi

    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT

    echo "Downloading Demaratus..."
    curl -fL --proto "=https" --tlsv1.2 --progress-bar -o "$tmp/$zip" "$base/$zip" ||
        fail "the download failed. Check the internet connection and try again."
    curl -fsSL --proto "=https" --tlsv1.2 -o "$tmp/SHA256SUMS.txt" "$base/SHA256SUMS.txt" ||
        fail "the checksum file could not be downloaded."

    want="$(awk -v f="$zip" '$2 == f { print $1 }' "$tmp/SHA256SUMS.txt")"
    got="$(shasum -a 256 "$tmp/$zip" | awk '{ print $1 }')"
    [ -n "$want" ] && [ "$want" = "$got" ] ||
        fail "the download does not match its published checksum."
    echo "Checksum matches."

    ditto -x -k "$tmp/$zip" "$tmp/app"
    [ -d "$tmp/app/Demaratus.app" ] || fail "the download does not contain the app."
    rm -rf "$dest/Demaratus.app"
    mv "$tmp/app/Demaratus.app" "$dest/"

    echo "Demaratus is in $dest. Opening it..."
    open "$dest/Demaratus.app"
}

main
