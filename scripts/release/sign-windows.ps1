[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$DistribDir,

    [Parameter(Mandatory = $false)]
    [string]$Target = ""
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $DistribDir)) {
    throw "DistribDir not found: $DistribDir"
}

$pfxBase64 = $env:WINDOWS_SIGN_PFX_BASE64
$pfxPassword = $env:WINDOWS_SIGN_PASSWORD

if ([string]::IsNullOrWhiteSpace($pfxBase64) -or [string]::IsNullOrWhiteSpace($pfxPassword)) {
    Write-Host "info: WINDOWS_SIGN_PFX_BASE64 / WINDOWS_SIGN_PASSWORD not configured; leaving Windows artifacts unsigned."
    exit 0
}

function Find-SignTool {
    $cmd = Get-Command "signtool.exe" -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }

    $kitsRoot = Join-Path ${env:ProgramFiles(x86)} "Windows Kits\10\bin"
    if (Test-Path -LiteralPath $kitsRoot) {
        $candidates = Get-ChildItem -Path $kitsRoot -Filter "signtool.exe" -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
            Sort-Object FullName -Descending
        if ($candidates -and $candidates.Count -gt 0) {
            return $candidates[0].FullName
        }
    }

    throw "signtool.exe was not found on PATH or under Windows Kits\10\bin."
}

function Update-Sha256File {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath
    )

    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $FilePath).Hash.ToLowerInvariant()
    $name = [System.IO.Path]::GetFileName($FilePath)
    $shaPath = "$FilePath.sha256"
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($shaPath, "$hash  $name`n", $utf8NoBom)
}

$signTool = Find-SignTool
$tempPfx = Join-Path ([System.IO.Path]::GetTempPath()) ("broomie-sign-" + [System.Guid]::NewGuid().ToString("N") + ".pfx")
$timestampUrl = "http://timestamp.digicert.com"

try {
    $pfxBytes = [System.Convert]::FromBase64String($pfxBase64)
    [System.IO.File]::WriteAllBytes($tempPfx, $pfxBytes)

    $targets = New-Object System.Collections.Generic.List[System.IO.FileInfo]

    $exeMatches = Get-ChildItem -Path $DistribDir -Filter "broomie-gui.exe" -Recurse -File -ErrorAction SilentlyContinue
    foreach ($item in $exeMatches) {
        $targets.Add($item)
    }

    $msiMatches = Get-ChildItem -Path $DistribDir -Filter "*.msi" -Recurse -File -ErrorAction SilentlyContinue
    foreach ($item in $msiMatches) {
        $targets.Add($item)
    }

    if ($targets.Count -eq 0) {
        Write-Host "info: No broomie-gui.exe or *.msi files found in $DistribDir to sign."
    }

    foreach ($file in $targets) {
        Write-Host "Signing $($file.FullName)..."
        & $signTool sign /f $tempPfx /p $pfxPassword /fd SHA256 /tr $timestampUrl /td SHA256 $file.FullName
        if ($LASTEXITCODE -ne 0) {
            throw "signtool.exe failed for $($file.FullName) with exit code $LASTEXITCODE"
        }
        Update-Sha256File -FilePath $file.FullName
    }
}
finally {
    if (Test-Path -LiteralPath $tempPfx) {
        Remove-Item -LiteralPath $tempPfx -Force -ErrorAction SilentlyContinue
    }
}
