[CmdletBinding()]
param(
    [ValidateSet("Release", "Debug")]
    [string]$Configuration = "Release",
    [switch]$SkipDriver
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = "Stop"

$Root = $PSScriptRoot
$BuildDir = Join-Path $Root "build"

Write-Host "Configuring Torium ($Configuration)..." -ForegroundColor Cyan
cmake -S $Root -B $BuildDir -G "Visual Studio 17 2022" -A x64
if ($LASTEXITCODE -ne 0) { throw "CMake configure failed" }

Write-Host "Building Torium user-mode binaries & tests..." -ForegroundColor Cyan
cmake --build $BuildDir --config $Configuration --parallel
if ($LASTEXITCODE -ne 0) { throw "CMake build failed" }

if (-not $SkipDriver) {
    Write-Host "Building WDK ToriumDrv.sys..." -ForegroundColor Cyan
    & (Join-Path $Root "driver\build_driver.ps1") -OutDir (Join-Path $BuildDir $Configuration)
}

Write-Host "Build completed: $(Join-Path $BuildDir $Configuration)" -ForegroundColor Green
