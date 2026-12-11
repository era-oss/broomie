[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$DistribDir,

    [Parameter(Mandatory = $false)]
    [string]$Target = "",

    [Parameter(Mandatory = $false)]
    [string]$BinaryDir = "",

    [Parameter(Mandatory = $false)]
    [string]$WxsPath = "crates/broomie-gui/wix/main.wxs",

    [Parameter(Mandatory = $false)]
    [string]$Version = "",

    [switch]$SignBinariesOnly,

    [switch]$AllowUnsignedSmoke
)

$ErrorActionPreference = "Stop"

if (-not $SignBinariesOnly -and -not (Test-Path -LiteralPath $DistribDir)) {
    throw "DistribDir not found: $DistribDir"
}

$pfxBase64 = $env:WINDOWS_SIGN_PFX_BASE64
$pfxPassword = $env:WINDOWS_SIGN_PASSWORD
$isTagRelease = ($env:GITHUB_REF_TYPE -eq "tag") -or ($env:GITHUB_WORKFLOW -eq "Release")
$smokeAllowed = ($AllowUnsignedSmoke.IsPresent -or ($env:BROOMIE_ALLOW_UNSIGNED_SMOKE -eq "1")) -and (-not $isTagRelease)
# `BROOMIE_SIGNING_POLICY=required` makes a missing certificate a hard error; `optional` publishes
# unsigned artifacts with a loud warning. Verification after signing always fails closed: if
# signing was attempted, or the policy demands it, a missing secret never degrades silently.
$requireSigning = ($env:BROOMIE_SIGNING_POLICY -eq "required")

if ([string]::IsNullOrWhiteSpace($pfxBase64) -or [string]::IsNullOrWhiteSpace($pfxPassword)) {
    if ($smokeAllowed) {
        Write-Warning "WINDOWS_SIGN_PFX_BASE64 / WINDOWS_SIGN_PASSWORD unset; allowing unsigned output ONLY because non-release smoke mode is enabled."
        exit 0
    }
    if ($requireSigning) {
        throw "Fail-closed signing error: BROOMIE_SIGNING_POLICY=required but WINDOWS_SIGN_PFX_BASE64 and WINDOWS_SIGN_PASSWORD are unset."
    }
    Write-Warning "WINDOWS_SIGN_PFX_BASE64 / WINDOWS_SIGN_PASSWORD unset; publishing UNSIGNED Windows artifacts (BROOMIE_SIGNING_POLICY is not 'required'). Set both secrets and BROOMIE_SIGNING_POLICY=required to enforce signing."
    exit 0
}

function Find-SignTool {
    $cmd = Get-Command "signtool.exe" -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }

    $kitsRoot = Join-Path ${env:ProgramFiles(x86)} "Windows Kits\10\bin"
    if (Test-Path -LiteralPath $kitsRoot) {
        foreach ($archPattern in @('\\x64\\signtool\.exe$', '\\arm64\\signtool\.exe$')) {
            $candidates = Get-ChildItem -Path $kitsRoot -Filter "signtool.exe" -Recurse -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -match $archPattern } |
                Sort-Object FullName -Descending
            if ($candidates -and $candidates.Count -gt 0) {
                return $candidates[0].FullName
            }
        }
    }

    throw "signtool.exe was not found on PATH or under Windows Kits\10\bin."
}

function Find-WixTool {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ToolName
    )

    $cmd = Get-Command $ToolName -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }

    if (-not [string]::IsNullOrWhiteSpace($env:WIX)) {
        $wixBin = Join-Path $env:WIX "bin\$ToolName"
        if (Test-Path -LiteralPath $wixBin) {
            return $wixBin
        }
    }

    $programFilesX86 = ${env:ProgramFiles(x86)}
    if (-not [string]::IsNullOrWhiteSpace($programFilesX86) -and (Test-Path -LiteralPath $programFilesX86)) {
        $candidates = Get-ChildItem -Path $programFilesX86 -Filter $ToolName -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match 'WiX Toolset' } |
            Sort-Object FullName -Descending
        if ($candidates -and $candidates.Count -gt 0) {
            return $candidates[0].FullName
        }
    }

    throw "$ToolName was not found on PATH, WIX\bin, or under Program Files (x86)\WiX Toolset."
}

function Test-AuthenticodeSigned {
    param(
        [Parameter(Mandatory = $true)]
        [string]$SignTool,
        [Parameter(Mandatory = $true)]
        [string]$FilePath
    )

    & $SignTool verify /pa $FilePath *> $null
    return ($LASTEXITCODE -eq 0)
}

function Invoke-SignFile {
    param(
        [Parameter(Mandatory = $true)]
        [string]$SignTool,
        [Parameter(Mandatory = $true)]
        [string]$PfxPath,
        [Parameter(Mandatory = $true)]
        [string]$Password,
        [Parameter(Mandatory = $true)]
        [string]$TimestampUrl,
        [Parameter(Mandatory = $true)]
        [string]$FilePath
    )

    Write-Host "Signing $FilePath..."
    & $SignTool sign /f $PfxPath /p $Password /fd SHA256 /tr $TimestampUrl /td SHA256 $FilePath
    if ($LASTEXITCODE -ne 0) {
        throw "signtool.exe sign failed for $FilePath with exit code $LASTEXITCODE"
    }
    if (-not (Test-AuthenticodeSigned -SignTool $SignTool -FilePath $FilePath)) {
        throw "signtool.exe verify /pa failed after signing $FilePath"
    }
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

function Resolve-InstallerVersion {
    param(
        [Parameter(Mandatory = $false)]
        [string]$VersionArg = ""
    )

    $clean = $VersionArg.Trim() -replace '^[vV]', ''
    if (-not [string]::IsNullOrWhiteSpace($clean)) {
        return $clean
    }

    if (Test-Path -LiteralPath "Cargo.toml") {
        $cargoToml = Get-Content -LiteralPath "Cargo.toml" -Raw
        if ($cargoToml -match '(?m)^version\s*=\s*"([^"]+)"') {
            return $Matches[1]
        }
    }

    throw "Could not determine MSI version from -Version or Cargo.toml."
}

if ([string]::IsNullOrWhiteSpace($BinaryDir) -and -not [string]::IsNullOrWhiteSpace($Target)) {
    $distCandidate = Join-Path (Join-Path "target" $Target) "dist"
    $releaseCandidate = Join-Path (Join-Path "target" $Target) "release"
    if (Test-Path -LiteralPath $distCandidate) {
        $BinaryDir = $distCandidate
    } elseif (Test-Path -LiteralPath $releaseCandidate) {
        $BinaryDir = $releaseCandidate
    }
}

$signTool = Find-SignTool
$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("broomie-sign-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
$tempPfx = Join-Path $tempRoot "signing-cert.pfx"
$timestampUrl = "http://timestamp.digicert.com"

try {
    $pfxBytes = [System.Convert]::FromBase64String($pfxBase64)
    [System.IO.File]::WriteAllBytes($tempPfx, $pfxBytes)

    $binariesModified = $false
    if (-not [string]::IsNullOrWhiteSpace($BinaryDir) -and (Test-Path -LiteralPath $BinaryDir)) {
        foreach ($exeName in @("broomie.exe", "broomie-gui.exe", "broomie-helper.exe")) {
            $exePath = Join-Path $BinaryDir $exeName
            if (Test-Path -LiteralPath $exePath) {
                if ($SignBinariesOnly -or -not (Test-AuthenticodeSigned -SignTool $signTool -FilePath $exePath)) {
                    Invoke-SignFile -SignTool $signTool -PfxPath $tempPfx -Password $pfxPassword -TimestampUrl $timestampUrl -FilePath $exePath
                    $binariesModified = $true
                } else {
                    Write-Host "Verified existing signature on $exePath."
                }
            }
        }
    } elseif ($SignBinariesOnly) {
        throw "BinaryDir not found for -SignBinariesOnly: $BinaryDir"
    }

    if ($SignBinariesOnly) {
        exit 0
    }

    foreach ($exeName in @("broomie.exe", "broomie-gui.exe", "broomie-helper.exe")) {
        $looseMatches = Get-ChildItem -Path $DistribDir -Filter $exeName -Recurse -File -ErrorAction SilentlyContinue
        foreach ($item in $looseMatches) {
            if (-not (Test-AuthenticodeSigned -SignTool $signTool -FilePath $item.FullName)) {
                Invoke-SignFile -SignTool $signTool -PfxPath $tempPfx -Password $pfxPassword -TimestampUrl $timestampUrl -FilePath $item.FullName
                Update-Sha256File -FilePath $item.FullName
            }
        }
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zipFilter = if ([string]::IsNullOrWhiteSpace($Target)) { "*.zip" } else { "*$Target*.zip" }
    $zipMatches = Get-ChildItem -Path $DistribDir -Filter $zipFilter -File -ErrorAction SilentlyContinue
    foreach ($zip in $zipMatches) {
        $unpackDir = Join-Path $tempRoot ("zip-" + [System.Guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Path $unpackDir -Force | Out-Null
        [System.IO.Compression.ZipFile]::ExtractToDirectory($zip.FullName, $unpackDir)

        $zipUpdated = $false
        foreach ($exeName in @("broomie.exe", "broomie-gui.exe", "broomie-helper.exe")) {
            $innerExes = Get-ChildItem -Path $unpackDir -Filter $exeName -Recurse -File -ErrorAction SilentlyContinue
            foreach ($innerExe in $innerExes) {
                if (-not (Test-AuthenticodeSigned -SignTool $signTool -FilePath $innerExe.FullName)) {
                    Invoke-SignFile -SignTool $signTool -PfxPath $tempPfx -Password $pfxPassword -TimestampUrl $timestampUrl -FilePath $innerExe.FullName
                    $zipUpdated = $true
                }
            }
        }

        if ($zipUpdated) {
            $repackPath = Join-Path $tempRoot ($zip.Name + ".repack")
            if (Test-Path -LiteralPath $repackPath) {
                Remove-Item -LiteralPath $repackPath -Force
            }
            [System.IO.Compression.ZipFile]::CreateFromDirectory(
                $unpackDir,
                $repackPath,
                [System.IO.Compression.CompressionLevel]::Optimal,
                $false
            )
            Move-Item -LiteralPath $repackPath -Destination $zip.FullName -Force
            Update-Sha256File -FilePath $zip.FullName
            Write-Host "Repacked signed executables into $($zip.FullName) and updated checksum."
        } else {
            Write-Host "Verified signed executables inside $($zip.FullName)."
        }
    }

    $msiFilter = if ([string]::IsNullOrWhiteSpace($Target)) { "*.msi" } else { "*$Target*.msi" }
    $msiMatches = Get-ChildItem -Path $DistribDir -Filter $msiFilter -File -ErrorAction SilentlyContinue
    if (-not $msiMatches -or $msiMatches.Count -eq 0) {
        throw "Expected MSI artifact matching $msiFilter in $DistribDir to sign."
    }

    foreach ($msi in $msiMatches) {
        if ($binariesModified -and -not [string]::IsNullOrWhiteSpace($BinaryDir) -and (Test-Path -LiteralPath $BinaryDir) -and (Test-Path -LiteralPath $WxsPath)) {
            Write-Host "Rebuilding $($msi.FullName) from signed binaries in $BinaryDir..."
            $candle = Find-WixTool -ToolName "candle.exe"
            $light = Find-WixTool -ToolName "light.exe"
            $msiVersion = Resolve-InstallerVersion -VersionArg $Version
            $wixArch = if ($Target -like "aarch64-*") { "arm64" } else { "x64" }
            $targetDirAbs = (Resolve-Path -LiteralPath "target").Path.TrimEnd('\')
            $binDirAbs = (Resolve-Path -LiteralPath $BinaryDir).Path.TrimEnd('\')
            $wxsAbs = (Resolve-Path -LiteralPath $WxsPath).Path
            $wxsBaseDir = Split-Path -Parent (Split-Path -Parent $wxsAbs)
            $wixObj = Join-Path $tempRoot "main.wixobj"
            $rebuiltMsi = Join-Path $tempRoot $msi.Name

            & $candle -nologo -arch $wixArch `
                "-dVersion=$msiVersion" `
                "-dCargoTargetDir=$targetDirAbs" `
                "-dCargoTargetBinDir=$binDirAbs" `
                "-dCargoProfile=dist" `
                "-dTargetTriple=$Target" `
                "-dTargetEnv=msvc" `
                "-dTargetVendor=pc" `
                -out $wixObj $wxsAbs
            if ($LASTEXITCODE -ne 0) {
                throw "candle.exe failed with exit code $LASTEXITCODE"
            }

            & $light -nologo -spdb -ext WixUIExtension -cultures:en-us -b $wxsBaseDir -out $rebuiltMsi $wixObj
            if ($LASTEXITCODE -ne 0) {
                throw "light.exe failed with exit code $LASTEXITCODE"
            }

            Move-Item -LiteralPath $rebuiltMsi -Destination $msi.FullName -Force
        }

        Invoke-SignFile -SignTool $signTool -PfxPath $tempPfx -Password $pfxPassword -TimestampUrl $timestampUrl -FilePath $msi.FullName
        Update-Sha256File -FilePath $msi.FullName
    }
}
finally {
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
