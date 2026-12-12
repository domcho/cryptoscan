# Installs Demaratus on Windows from the latest release, or replaces the copy
# that is there with the latest one. In PowerShell:
#
#   irm https://raw.githubusercontent.com/domcho/demaratus/main/install.ps1 | iex
#
# It downloads Demaratus-Windows.zip, checks it against the release's
# SHA256SUMS.txt, puts Demaratus in %LOCALAPPDATA%\Programs\Demaratus, adds it
# to the Start menu and opens it. It needs no administrator rights and changes
# nothing else. To remove Demaratus, see "Remove it" in the README.
#
# Windows asks "Windows protected your PC" only for files that a browser
# downloaded. This script downloads the zip itself and installs it only when it
# matches the checksum published with the release, so there is nothing to
# confirm.

# Everything is in one block, run on its last line, so that a download of this
# file that stops half way does not parse and runs nothing.
& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'  # the progress bar makes Windows PowerShell 5.1 download slowly

    $base = 'https://github.com/domcho/demaratus/releases/latest/download'
    $zip = 'Demaratus-Windows.zip'
    $programs = Join-Path $env:LOCALAPPDATA 'Programs'
    $dest = Join-Path $programs 'Demaratus'

    function Fail([string] $why) {
        throw [System.InvalidOperationException]::new($why)
    }

    try {
        if (-not [Environment]::Is64BitOperatingSystem) {
            Fail 'it needs 64-bit Windows.'
        }
        if (Get-Process -Name 'Demaratus' -ErrorAction SilentlyContinue) {
            Fail 'it is running. Press Stop Demaratus at the foot of its sidebar, then run this again.'
        }

        # Windows PowerShell 5.1 does not always offer TLS 1.2 by itself.
        [Net.ServicePointManager]::SecurityProtocol =
            [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

        $tmp = Join-Path ([IO.Path]::GetTempPath()) ('demaratus-' + [Guid]::NewGuid())
        New-Item -ItemType Directory -Path $tmp | Out-Null
        try {
            Write-Host 'Downloading Demaratus...'
            try {
                Invoke-WebRequest -UseBasicParsing -Uri "$base/$zip" -OutFile "$tmp\$zip"
            } catch {
                Fail 'the download failed. Check the internet connection and try again.'
            }
            try {
                Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS.txt" -OutFile "$tmp\SHA256SUMS.txt"
            } catch {
                Fail 'the checksum file could not be downloaded.'
            }

            $want = $null
            foreach ($line in Get-Content "$tmp\SHA256SUMS.txt") {
                $parts = $line.Trim() -split '\s+'
                if ($parts.Count -eq 2 -and $parts[1].TrimStart('*') -eq $zip) {
                    $want = $parts[0]
                }
            }
            $got = (Get-FileHash -Algorithm SHA256 -Path "$tmp\$zip").Hash
            if (-not $want -or $want -ne $got) {
                Fail 'the download does not match its published checksum.'
            }
            Write-Host 'Checksum matches.'
            # A file PowerShell downloads is normally not marked as coming from
            # the internet. Make sure, now that the checksum shows it is the
            # published file, so that Windows does not ask about each start.
            Unblock-File -Path "$tmp\$zip"

            # Unpack next to the destination, so that the copy that replaces
            # the old one is a rename on the same drive.
            New-Item -ItemType Directory -Force -Path $programs | Out-Null
            $staging = Join-Path $programs ('Demaratus.new-' + [Guid]::NewGuid())
            try {
                Expand-Archive -Path "$tmp\$zip" -DestinationPath $staging
                $unpacked = Join-Path $staging 'Demaratus'
                if (-not (Test-Path (Join-Path $unpacked 'Demaratus.exe'))) {
                    Fail 'the download does not contain the app.'
                }
                if (Test-Path $dest) {
                    try {
                        Remove-Item -Recurse -Force $dest
                    } catch {
                        Fail "the old copy in $dest could not be removed. Close anything that uses it and run this again."
                    }
                }
                Move-Item -Path $unpacked -Destination $dest
            } finally {
                Remove-Item -Recurse -Force $staging -ErrorAction SilentlyContinue
            }
        } finally {
            Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
        }

        $exe = Join-Path $dest 'Demaratus.exe'
        $link = Join-Path ([Environment]::GetFolderPath('Programs')) 'Demaratus.lnk'
        $shell = New-Object -ComObject WScript.Shell
        $shortcut = $shell.CreateShortcut($link)
        $shortcut.TargetPath = $exe
        $shortcut.WorkingDirectory = $dest
        $shortcut.Description = 'Find weak cryptography in your network services and code'
        $shortcut.Save()

        Write-Host "Demaratus is in $dest and in the Start menu. Opening it..."
        Start-Process -FilePath $exe
    } catch {
        $why = if ($_.Exception -is [System.InvalidOperationException]) { $_.Exception.Message } else { "$_" }
        Write-Host "Demaratus was not installed: $why" -ForegroundColor Red
    }
}
