<#
.SYNOPSIS
Builds a reproducible, zero-dependency portable zip bundle for pmhost v0.3.0 on Windows.
.DESCRIPTION
Packages the pmhost Python package, bundled offline UI assets, deployment scripts, and
launcher wrapper into dist/pmhost-<version>-windows-portable.zip using only built-in
Windows PowerShell cmdlets and Python 3.12+.
#>
[CmdletBinding()]
param(
    [string]$Version = "0.3.0",
    [string]$OutputDir = "dist"
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$OutRoot = if ([System.IO.Path]::IsPathRooted($OutputDir)) { $OutputDir } else { Join-Path $RepoRoot $OutputDir }
$StageDir = Join-Path $OutRoot "pmhost-$Version-windows-portable"
$ZipPath = Join-Path $OutRoot "pmhost-$Version-windows-portable.zip"

if (Test-Path $StageDir) { Remove-Item -Recurse -Force $StageDir }
if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

Copy-Item -Recurse -Force (Join-Path $RepoRoot "pmhost") (Join-Path $StageDir "pmhost")
Get-ChildItem -Path (Join-Path $StageDir "pmhost") -Recurse -Directory -Filter "__pycache__" | Remove-Item -Recurse -Force
Copy-Item -Force (Join-Path $RepoRoot "pyproject.toml") $StageDir
Copy-Item -Force (Join-Path $RepoRoot "README.md") $StageDir
Copy-Item -Recurse -Force (Join-Path $RepoRoot "deploy\windows") (Join-Path $StageDir "deploy-windows")

$Launcher = @"
@echo off
setlocal
set PYTHONPATH=%~dp0;%PYTHONPATH%
python -m pmhost %*
"@
Set-Content -Path (Join-Path $StageDir "pmhost.cmd") -Value $Launcher -Encoding ASCII

Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory($StageDir, $ZipPath, [System.IO.Compression.CompressionLevel]::Optimal, $false)
Write-Host "Built portable bundle: $ZipPath"
