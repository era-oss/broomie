[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Tag,

    [Parameter(Mandatory = $false)]
    [string]$ManifestDir = "packaging/windows/winget",

    [Parameter(Mandatory = $false)]
    [string]$PackageId = "EraOss.Broomie"
)

$ErrorActionPreference = "Stop"
$zeroSha256 = "0" * 64
$version = $Tag.Trim() -replace '^[vV]', ''

if ([string]::IsNullOrWhiteSpace($env:WINGET_PAT)) {
    Write-Error "Missing required secret WINGET_PAT for WinGet (microsoft/winget-pkgs) publishing."
    if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_STEP_SUMMARY)) {
        @(
            "### WinGet publishing failed"
            ""
            "Missing required secret ``WINGET_PAT`` for ``microsoft/winget-pkgs`` PR submission."
        ) | Add-Content -Path $env:GITHUB_STEP_SUMMARY -Encoding utf8
    }
    exit 1
}

if (-not (Test-Path -LiteralPath $ManifestDir)) {
    throw "WinGet manifest directory not found: $ManifestDir"
}

$installerYaml = Join-Path $ManifestDir "${PackageId}.installer.yaml"
$versionYaml = Join-Path $ManifestDir "${PackageId}.yaml"
$localeYaml = Join-Path $ManifestDir "${PackageId}.locale.en-US.yaml"
foreach ($file in @($versionYaml, $localeYaml, $installerYaml)) {
    if (-not (Test-Path -LiteralPath $file)) {
        throw "Missing backfilled WinGet manifest file: $file"
    }
    $raw = Get-Content -LiteralPath $file -Raw
    if ($raw.Contains($zeroSha256)) {
        throw "Refusing to publish WinGet manifest $file containing placeholder all-zero SHA-256."
    }
    if (-not ($raw -match "(?m)^PackageVersion:\s+$([regex]::Escape($version))\s*$")) {
        throw "WinGet manifest $file does not match PackageVersion: $version"
    }
}

$instRaw = Get-Content -LiteralPath $installerYaml -Raw
if (-not ($instRaw -match '(?m)^\s+ProductCode:\s+"\{[0-9A-Fa-f-]+\}"')) {
    throw "WinGet installer manifest $installerYaml is missing populated MSI ProductCode."
}

$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("broomie-winget-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
try {
    $wingetCreateExe = Join-Path $tempDir "wingetcreate.exe"
    Invoke-WebRequest -Uri "https://aka.ms/wingetcreate/latest" -OutFile $wingetCreateExe -UseBasicParsing
    & $wingetCreateExe --version
    if ($LASTEXITCODE -ne 0) {
        throw "wingetcreate.exe --version failed with exit code $LASTEXITCODE"
    }

    & $wingetCreateExe validate --manifests $ManifestDir
    if ($LASTEXITCODE -ne 0) {
        throw "wingetcreate.exe validate failed with exit code $LASTEXITCODE"
    }

    & $wingetCreateExe submit $ManifestDir --token $env:WINGET_PAT
    if ($LASTEXITCODE -ne 0) {
        throw "wingetcreate.exe submit failed with exit code $LASTEXITCODE"
    }

    if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_STEP_SUMMARY)) {
        @(
            "### WinGet PR submitted (${PackageId} ${version})"
            ""
            "- Target: ``microsoft/winget-pkgs``"
        ) | Add-Content -Path $env:GITHUB_STEP_SUMMARY -Encoding utf8
    }
}
finally {
    if (Test-Path -LiteralPath $tempDir) {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
