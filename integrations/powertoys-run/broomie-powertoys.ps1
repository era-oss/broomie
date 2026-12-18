<#
.SYNOPSIS
PowerToys Run / Windows CLI JSON bridge for Broomie.

.DESCRIPTION
Invokes `broomie.exe <subcommand> --json` without shell string interpolation and emits
structured result objects consumable by PowerToys Run or Windows Terminal wrappers.
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet("menu", "smart-care", "space-lens", "uninstall", "dev-purge", "ai-burn", "health")]
    [string]$Action = "menu",

    [Parameter(Position = 1)]
    [string]$TargetPath = $env:USERPROFILE
)

$ErrorActionPreference = "Stop"
$env:BROOMIE_NO_UPDATE_CHECK = "1"

function Resolve-BroomieExe {
    $cmd = Get-Command "broomie.exe" -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $localApp = Join-Path $env:LOCALAPPDATA "Programs\Broomie\broomie.exe"
    if (Test-Path $localApp) { return $localApp }
    return "broomie.exe"
}

$Broomie = Resolve-BroomieExe

function Invoke-BroomieJson {
    param([string[]]$ArgsList)
    $raw = & $Broomie @ArgsList "--json"
    if ($LASTEXITCODE -ne 0) {
        throw "broomie exited with code $LASTEXITCODE"
    }
    return ($raw | ConvertFrom-Json)
}

switch ($Action) {
    "menu" {
        @(
            [pscustomobject]@{ Title = "Smart Care"; Subtitle = "Scan safe junk & system health"; Command = "care" }
            [pscustomobject]@{ Title = "Space Lens"; Subtitle = "Analyze disk usage tree"; Command = "analyze" }
            [pscustomobject]@{ Title = "Uninstall App"; Subtitle = "List apps & leftovers"; Command = "uninstall" }
            [pscustomobject]@{ Title = "Dev Purge"; Subtitle = "Scan stale dev build artifacts"; Command = "dev" }
            [pscustomobject]@{ Title = "AI Burn Status"; Subtitle = "5h rolling token/USD burn rate"; Command = "agents usage" }
            [pscustomobject]@{ Title = "System Health"; Subtitle = "Live host health & daemon IPC"; Command = "status" }
        ) | ConvertTo-Json -Depth 4
    }
    "smart-care" {
        $care = Invoke-BroomieJson @("care")
        [pscustomobject]@{
            title = "Smart Care: $($care.safe_clean_items.Count) safe items"
            reclaimable_bytes = $care.safe_reclaimable_bytes
            health_score = $care.pre_health.score
        } | ConvertTo-Json -Depth 4
    }
    "space-lens" {
        $lens = Invoke-BroomieJson @("analyze", $TargetPath, "--top", "15")
        [pscustomobject]@{
            root = $lens.root
            total_bytes = $lens.disk_tree.size_bytes
            top_children = $lens.disk_tree.children | Select-Object -First 5 name, size_bytes, path
        } | ConvertTo-Json -Depth 5
    }
    "uninstall" {
        $uninst = Invoke-BroomieJson @("uninstall")
        [pscustomobject]@{
            app_count = $uninst.apps.Count
            remnant_count = $uninst.remnants.Count
            apps = $uninst.apps | Select-Object -First 10 name, identifier, version
        } | ConvertTo-Json -Depth 4
    }
    "dev-purge" {
        $dev = Invoke-BroomieJson @("dev")
        [pscustomobject]@{
            profile = $dev.profile
            item_count = $dev.items.Count
            selected_bytes = $dev.selected_bytes
            total_bytes = $dev.total_bytes
        } | ConvertTo-Json -Depth 4
    }
    "ai-burn" {
        $burn = Invoke-BroomieJson @("agents", "usage", "--statusline")
        [pscustomobject]@{
            statusline = $burn.statusline_compact
            total_usd = $burn.totals.estimated_usd
            burn_usd_per_hour = $burn.rolling_window.burn_rate_usd_per_hour
        } | ConvertTo-Json -Depth 4
    }
    "health" {
        $st = Invoke-BroomieJson @("status")
        $dm = Invoke-BroomieJson @("daemon", "status")
        [pscustomobject]@{
            score = $st.health.score
            grade = $st.health.grade
            cpu_percent = $st.resources.cpu_total_percent
            daemon_running = $dm.running
        } | ConvertTo-Json -Depth 4
    }
}
