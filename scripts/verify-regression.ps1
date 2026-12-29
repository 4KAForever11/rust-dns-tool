<#
.SYNOPSIS
  RustDNS Automated Integration & Regression Verification Runner (Point 5)
.DESCRIPTION
  Runs frontend typecheck/build, full Cargo workspace tests, dedicated disconnect-rollback /
  WFP dynamic session / Port 53 conflict / cold-start resource budget regression tests,
  and optional release binary smoke verification.
#>
param(
    [string]$CliBinaryPath = "",
    [switch]$SkipFrontend
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

$results = @()

function Run-Check {
    param(
        [string]$Name,
        [scriptblock]$Action
    )
    Write-Host "`n==> [$Name]" -ForegroundColor Cyan
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        & $Action
        if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) {
            throw "Command exited with code $LASTEXITCODE"
        }
        $sw.Stop()
        Write-Host "[PASS] $Name ($([math]::Round($sw.Elapsed.TotalSeconds, 2))s)" -ForegroundColor Green
        $script:results += [PSCustomObject]@{ Step = $Name; Status = "PASS"; Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 2) }
    } catch {
        $sw.Stop()
        Write-Host "[FAIL] $Name : $_" -ForegroundColor Red
        $script:results += [PSCustomObject]@{ Step = $Name; Status = "FAIL"; Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 2) }
        throw
    }
}

if (-not $SkipFrontend) {
    Run-Check "Frontend TypeScript Check" { npx.cmd tsc --noEmit }
    Run-Check "Frontend Vite Production Build" { npm.cmd run build }
}

Run-Check "Cargo Workspace Unit Tests" { cargo test --workspace }
Run-Check "Dedicated Regression Suite (Rollback / Port 53 / WFP / Resource Budget)" {
    cargo test -p rust-dns-tool --test regression_suite -- --nocapture
}

if ($CliBinaryPath -and (Test-Path $CliBinaryPath)) {
    Run-Check "Packaged CLI Smoke Test" {
        $ver = & $CliBinaryPath --version
        Write-Host "CLI Version: $ver"
        $hash = (Get-FileHash $CliBinaryPath -Algorithm SHA256).Hash.ToLowerInvariant()
        Write-Host "CLI SHA-256: $hash"
    }
}

Write-Host "`n================ Verification Summary ================" -ForegroundColor Yellow
$results | Format-Table -AutoSize
