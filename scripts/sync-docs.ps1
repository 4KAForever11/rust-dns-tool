<#
.SYNOPSIS
  Two-way sync between RustDNS docs-site/wiki and the GitHub Wiki repository.
.DESCRIPTION
  Keeps both the standalone GitHub Pages documentation site (docs-site/) and the GitHub Wiki
  repository (rust-dns-tool.wiki.git) 100% synchronized from one command.
.EXAMPLE
  # After editing docs-site/wiki/*.md, rebuild docs-bundle.js and sync out to a local wiki clone:
  .\scripts\sync-docs.ps1 -Direction ToWiki -WikiDir "C:\path\to\wiki-live"
.EXAMPLE
  # Pull updates from a local wiki clone into docs-site/ and rebuild docs-bundle.js:
  .\scripts\sync-docs.ps1 -Direction FromWiki -WikiDir "C:\path\to\wiki-live"
#>
param(
    [ValidateSet("RebuildOnly", "ToWiki", "FromWiki")]
    [string]$Direction = "RebuildOnly",
    [string]$WikiDir = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$SiteWiki = Join-Path $RepoRoot "docs-site\wiki"
$SiteImg  = Join-Path $RepoRoot "docs-site\images"

if ($Direction -eq "FromWiki") {
    if (-not $WikiDir -or -not (Test-Path $WikiDir)) {
        throw "Specify an existing -WikiDir path to sync from."
    }
    New-Item -ItemType Directory -Force -Path $SiteWiki, $SiteImg | Out-Null
    Copy-Item (Join-Path $WikiDir "*.md") $SiteWiki -Force
    if (Test-Path (Join-Path $WikiDir "images")) {
        Copy-Item (Join-Path $WikiDir "images\*.png") $SiteImg -Force
    }
    Write-Host "[OK] Synced Wiki -> docs-site/wiki & docs-site/images" -ForegroundColor Green
}

node (Join-Path $RepoRoot "scripts\build-docs-site.mjs")
if ($LASTEXITCODE -ne 0) { throw "build-docs-site.mjs failed" }

if ($Direction -eq "ToWiki") {
    if (-not $WikiDir -or -not (Test-Path $WikiDir)) {
        throw "Specify an existing -WikiDir path to sync to."
    }
    $WikiImg = Join-Path $WikiDir "images"
    New-Item -ItemType Directory -Force -Path $WikiImg | Out-Null
    Copy-Item (Join-Path $SiteWiki "*.md") $WikiDir -Force
    Copy-Item (Join-Path $SiteImg "*.png") $WikiImg -Force
    Write-Host "[OK] Synced docs-site/wiki & docs-site/images -> $WikiDir" -ForegroundColor Green
}
