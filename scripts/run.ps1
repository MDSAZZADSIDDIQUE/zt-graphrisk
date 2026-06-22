<#
.SYNOPSIS
    ZT-GraphRisk Windows (PowerShell) entrypoint wrapper.
.DESCRIPTION
    Thin wrapper around `python -m zt_graphrisk.run`. The Python entrypoint is
    the canonical, OS-agnostic way to run the pipeline; this script just makes
    it convenient on native Windows 11 (no `make` required).
.EXAMPLE
    .\scripts\run.ps1
    .\scripts\run.ps1 -Config configs/scale_large.yaml
    .\scripts\run.ps1 -Stage data
#>
param(
    [string]$Config = "configs/scale_small.yaml",
    [string]$Stage  = "all",
    [string]$Device = ""
)

$ErrorActionPreference = "Stop"

# Resolve repo root (parent of this script's directory) and run from there.
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

# Work around duplicate OpenMP runtimes (torch + MKL) on Windows.
$env:KMP_DUPLICATE_LIB_OK = "TRUE"

$argsList = @("-m", "zt_graphrisk.run", "--config", $Config, "--stage", $Stage)
if ($Device -ne "") { $argsList += @("--device", $Device) }

Write-Host "[run.ps1] python $($argsList -join ' ')" -ForegroundColor Cyan
& python @argsList
exit $LASTEXITCODE
