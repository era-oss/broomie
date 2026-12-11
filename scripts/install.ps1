<#
.SYNOPSIS
    Installs Broomie CLI / TUI, Desktop GUI, and/or Opt-In Helper on Windows from GitHub Releases.

.DESCRIPTION
    Defaults to the latest GitHub Release from era-oss/broomie, selects x86_64 or arm64
    automatically, and verifies the published SHA-256 checksum before installing.

.EXAMPLE
    irm https://raw.githubusercontent.com/era-oss/broomie/main/scripts/install.ps1 | iex

.EXAMPLE
    $env:BROOMIE_VERSION = "v1.1.0"; irm https://raw.githubusercontent.com/era-oss/broomie/main/scripts/install.ps1 | iex

.EXAMPLE
    .\scripts\install.ps1 -Version v1.1.0 -Cli -Helper -InstallDir "$env:LOCALAPPDATA\broomie\bin"
#>
[CmdletBinding()]
param(
    [string]$Version = $(if ($env:BROOMIE_VERSION) { $env:BROOMIE_VERSION } else { "latest" }),
    [string]$InstallDir = $(if ($env:BROOMIE_INSTALL_DIR) { $env:BROOMIE_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "broomie\bin" }),
    [string]$Repo = $(if ($env:BROOMIE_REPO) { $env:BROOMIE_REPO } else { "era-oss/broomie" }),
    [string]$Target = "",
    [switch]$Cli,
    [switch]$Gui,
    [switch]$Helper,
    [switch]$NoModifyPath,
    [switch]$SkipChecksum
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

if ([string]::IsNullOrWhiteSpace($Target)) {
    $Arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    switch ($Arch) {
        "X64" {
            $Target = "x86_64-pc-windows-msvc"
        }
        "Arm64" {
            $Target = "aarch64-pc-windows-msvc"
        }
        default {
            Write-Warning "Detected architecture '$Arch'; attempting x86_64-pc-windows-msvc release archive."
            $Target = "x86_64-pc-windows-msvc"
        }
    }
}

$installCli = $Cli.IsPresent -or (-not $Gui.IsPresent -and -not $Helper.IsPresent)
$installGui = $Gui.IsPresent
$installHelper = $Helper.IsPresent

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

function Install-BroomieComponent {
    param(
        [Parameter(Mandatory = $true)][string]$Package,
        [Parameter(Mandatory = $true)][string]$Binary,
        [Parameter(Mandatory = $true)][string]$TempRoot
    )

    $archive = "$Package-$Target.zip"
    $archiveUrl = "$BaseUrl/$archive"
    $checksumUrl = "$archiveUrl.sha256"
    $stage = Join-Path $TempRoot $Package
    New-Item -ItemType Directory -Path $stage -Force | Out-Null

    $archivePath = Join-Path $stage $archive
    Write-Host "Downloading $Binary ($Tag) for $Target..."
    Invoke-WebRequest -Uri $archiveUrl -OutFile $archivePath -UseBasicParsing

    if (-not $SkipChecksum) {
        $checksumPath = Join-Path $stage "$archive.sha256"
        Invoke-WebRequest -Uri $checksumUrl -OutFile $checksumPath -UseBasicParsing
        $expectedHash = ((Get-Content -Path $checksumPath -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
        $actualHash = (Get-FileHash -Path $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ([string]::IsNullOrWhiteSpace($expectedHash) -or $expectedHash -ne $actualHash) {
            throw "SHA-256 mismatch for ${archive}: expected '$expectedHash', got '$actualHash'"
        }
        Write-Host "Verified SHA-256 checksum ($actualHash)."
    }

    $extractDir = Join-Path $stage "extracted"
    Expand-Archive -Path $archivePath -DestinationPath $extractDir -Force

    $foundBin = Get-ChildItem -Path $extractDir -Filter $Binary -Recurse -File | Select-Object -First 1
    if (-not $foundBin) {
        throw "Could not locate '$Binary' inside $archive"
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $destPath = Join-Path $InstallDir $Binary
    $tempDest = "$destPath.tmp"
    Copy-Item -Path $foundBin.FullName -Destination $tempDest -Force
    Move-Item -Path $tempDest -Destination $destPath -Force

    Write-Host "Installed $Binary ($Tag) -> $destPath"
}

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("broomie-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TempDir -Force | Out-Null

try {
    if ($installCli) {
        Install-BroomieComponent -Package "broomie-cli" -Binary "broomie.exe" -TempRoot $TempDir
    }
    if ($installGui) {
        Install-BroomieComponent -Package "broomie-gui" -Binary "broomie-gui.exe" -TempRoot $TempDir
    }
    if ($installHelper) {
        Install-BroomieComponent -Package "broomie-helper" -Binary "broomie-helper.exe" -TempRoot $TempDir
    }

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

    if ($installGui -and -not $installCli) {
        Write-Host "Run 'broomie-gui' to launch the Broomie Desktop GUI."
    } elseif ($installHelper -and -not $installCli -and -not $installGui) {
        Write-Host "Run 'broomie helper install' (after installing broomie) or 'broomie-helper --help' to configure the opt-in helper."
    } else {
        Write-Host "Run 'broomie' to launch the TUI or 'broomie --help' for CLI commands."
    }
} finally {
    if (Test-Path $TempDir) {
        Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
