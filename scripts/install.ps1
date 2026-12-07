<#
.SYNOPSIS
    Installs Broomie CLI / TUI (or optional Desktop GUI) on Windows from GitHub Releases.

.DESCRIPTION
    Defaults to the latest GitHub Release from era-oss/broomie and verifies the published
    SHA-256 checksum before installing. Supports installing any specific release version.

.EXAMPLE
    irm https://raw.githubusercontent.com/era-oss/broomie/main/scripts/install.ps1 | iex

.EXAMPLE
    $env:BROOMIE_VERSION = "v1.0.0"; irm https://raw.githubusercontent.com/era-oss/broomie/main/scripts/install.ps1 | iex

.EXAMPLE
    .\scripts\install.ps1 -Version v1.0.0 -InstallDir "$env:LOCALAPPDATA\broomie\bin"
#>
[CmdletBinding()]
param(
    [string]$Version = $(if ($env:BROOMIE_VERSION) { $env:BROOMIE_VERSION } else { "latest" }),
    [string]$InstallDir = $(if ($env:BROOMIE_INSTALL_DIR) { $env:BROOMIE_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "broomie\bin" }),
    [string]$Repo = $(if ($env:BROOMIE_REPO) { $env:BROOMIE_REPO } else { "era-oss/broomie" }),
    [switch]$Gui,
    [switch]$NoModifyPath,
    [switch]$SkipChecksum
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
if ($Arch -ne "X64") {
    Write-Warning "Detected architecture '$Arch'; attempting x86_64-pc-windows-msvc release archive."
}

$Target = "x86_64-pc-windows-msvc"
$Package = if ($Gui) { "broomie-gui" } else { "broomie-cli" }
$Binary = if ($Gui) { "broomie-gui.exe" } else { "broomie.exe" }
$Archive = "$Package-$Target.zip"

$Tag = if ([string]::IsNullOrWhiteSpace($Version) -or $Version -eq "latest") {
    "latest"
} elseif ($Version.StartsWith("v")) {
    $Version
} else {
    "v$Version"
}

$BaseUrl = if ($Tag -eq "latest") {
    "https://github.com/$Repo/releases/latest/download"
} else {
    "https://github.com/$Repo/releases/download/$Tag"
}

$ArchiveUrl = "$BaseUrl/$Archive"
$ChecksumUrl = "$ArchiveUrl.sha256"

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("broomie-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TempDir -Force | Out-Null

try {
    $ArchivePath = Join-Path $TempDir $Archive
    Write-Host "Downloading $Binary ($Tag) for $Target..."
    Invoke-WebRequest -Uri $ArchiveUrl -OutFile $ArchivePath -UseBasicParsing

    if (-not $SkipChecksum) {
        $ChecksumPath = Join-Path $TempDir "$Archive.sha256"
        Invoke-WebRequest -Uri $ChecksumUrl -OutFile $ChecksumPath -UseBasicParsing
        $ExpectedHash = ((Get-Content -Path $ChecksumPath -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
        $ActualHash = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ([string]::IsNullOrWhiteSpace($ExpectedHash) -or $ExpectedHash -ne $ActualHash) {
            throw "SHA-256 mismatch for ${Archive}: expected '$ExpectedHash', got '$ActualHash'"
        }
        Write-Host "Verified SHA-256 checksum ($ActualHash)."
    }

    $ExtractDir = Join-Path $TempDir "extracted"
    Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force

    $FoundBin = Get-ChildItem -Path $ExtractDir -Filter $Binary -Recurse -File | Select-Object -First 1
    if (-not $FoundBin) {
        throw "Could not locate '$Binary' inside $Archive"
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $DestPath = Join-Path $InstallDir $Binary
    $TempDest = "$DestPath.tmp"
    Copy-Item -Path $FoundBin.FullName -Destination $TempDest -Force
    Move-Item -Path $TempDest -Destination $DestPath -Force

    if (-not $NoModifyPath) {
        $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
        $Entries = if ($UserPath) { $UserPath -split ';' | Where-Object { $_ -ne '' } } else { @() }
        if ($Entries -notcontains $InstallDir) {
            $NewPath = (($Entries + $InstallDir) -join ';')
            [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
            if (($env:Path -split ';') -notcontains $InstallDir) {
                $env:Path = "$InstallDir;$env:Path"
            }
            Write-Host "Added $InstallDir to your user PATH."
        }
    }

    Write-Host "Installed $Binary ($Tag) -> $DestPath"
    if ($Gui) {
        Write-Host "Run 'broomie-gui' to launch the Broomie Desktop GUI."
    } else {
        Write-Host "Run 'broomie' to launch the TUI or 'broomie --help' for CLI commands."
    }
} finally {
    if (Test-Path $TempDir) {
        Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
