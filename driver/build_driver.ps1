[CmdletBinding()]
param(
    [string]$OutDir = "",
    [string]$WdkVersion = "10.0.26100.0"
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = "Stop"

$DriverDir = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path (Split-Path $DriverDir -Parent) "build\Release"
}
if (-not (Test-Path -LiteralPath $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
}

$vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
$vsPath = (& $vswhere -latest -products * -property installationPath).Trim()
if (-not $vsPath) { throw "Visual Studio 2022 not found." }

$vcvars = Join-Path $vsPath "VC\Auxiliary\Build\vcvars64.bat"
$wdkInc = "C:\Program Files (x86)\Windows Kits\10\Include\$WdkVersion"
$wdkLib = "C:\Program Files (x86)\Windows Kits\10\Lib\$WdkVersion\km\x64"
if (-not (Test-Path (Join-Path $wdkLib "ntoskrnl.lib"))) {
    throw "WDK $WdkVersion kernel libs not found at $wdkLib"
}

$srcFile = Join-Path $DriverDir "ToriumDrv.c"
$objFile = Join-Path $OutDir "ToriumDrv.obj"
$sysFile = Join-Path $OutDir "ToriumDrv.sys"

$cmd = "`"$vcvars`" >nul && cl.exe /c /W4 /WX /GS /guard:cf /Gy /O2 /Oi /I `"$wdkInc\km`" /I `"$wdkInc\km\crt`" /I `"$wdkInc\shared`" /I `"$DriverDir`" /D _AMD64_ /D _WIN64 /D _KERNEL_MODE /D POOL_NX_OPTIN=1 /Fo`"$objFile`" `"$srcFile`" && link.exe /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /GUARD:CF /INTEGRITYCHECK /OUT:`"$sysFile`" `"$objFile`" /LIBPATH:`"$wdkLib`" ntoskrnl.lib BufferOverflowK.lib wdmsec.lib"

cmd.exe /c $cmd
if ($LASTEXITCODE -ne 0) {
    throw "ToriumDrv.sys build failed with exit code $LASTEXITCODE"
}

Remove-Item -LiteralPath $objFile -Force -ErrorAction SilentlyContinue
Write-Host "Built WDK driver: $sysFile" -ForegroundColor Green
