[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$InputMetadataJson,
    [Parameter(Mandatory)]
    [string]$OutputSchemaJson,
    [string[]]$Modules = @("kernel32.dll", "kernelbase.dll", "advapi32.dll", "ws2_32.dll", "winhttp.dll", "bcrypt.dll", "crypt32.dll", "ntdll.dll")
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $InputMetadataJson)) {
    throw "Metadata file not found: $InputMetadataJson"
}

$raw = Get-Content -LiteralPath $InputMetadataJson -Raw | ConvertFrom-Json
$moduleSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($m in $Modules) { [void]$moduleSet.Add($m) }

function Map-Win32Type([string]$t) {
    if (-not $t) { return "PTR" }
    switch -Regex ($t) {
        "PWSTR|PCWSTR|LPWSTR|LPCWSTR" { return "LPCWSTR" }
        "PSTR|PCSTR|LPSTR|LPCSTR"     { return "LPCSTR" }
        "UNICODE_STRING"              { return "UNICODE_STRING" }
        "OBJECT_ATTRIBUTES"           { return "OBJECT_ATTRIBUTES" }
        "SOCKADDR"                    { return "SOCKADDR" }
        "HKEY"                        { return "HKEY" }
        "HANDLE|HMODULE|HINTERNET"    { return "HANDLE" }
        "BOOL|BOOLEAN"                { return "BOOL" }
        "SIZE_T|ULONG_PTR"            { return "SIZE_T" }
        "DWORD|ULONG|UINT32|INT"      { return "DWORD" }
        default                       { return "PTR" }
    }
}

$apis = [System.Collections.Generic.List[object]]::new()
$items = if ($raw.PSObject.Properties["Functions"]) { $raw.Functions } elseif ($raw -is [System.Array]) { $raw } else { @() }

foreach ($fn in $items) {
    $dll = [string]$fn.DllImport
    if ($dll -and -not $dll.EndsWith(".dll", [System.StringComparison]::OrdinalIgnoreCase)) { $dll += ".dll" }
    if ($dll -and -not $moduleSet.Contains($dll)) { continue }

    $args = [System.Collections.Generic.List[object]]::new()
    foreach ($p in @($fn.Params)) {
        $dir = "in"
        if ($p.Attrs -contains "Out" -and $p.Attrs -contains "In") { $dir = "inout" }
        elseif ($p.Attrs -contains "Out") { $dir = "out" }
        $args.Add([ordered]@{
            name = [string]$p.Name
            type = (Map-Win32Type ([string]$p.Type))
            dir  = $dir
        })
    }

    $apis.Add([ordered]@{
        module     = if ($dll) { $dll.ToLowerInvariant() } else { "kernel32.dll" }
        altModules = @("kernelbase.dll")
        name       = [string]$fn.Name
        category   = if ($fn.Category) { [string]$fn.Category } else { "Win32" }
        returnType = Map-Win32Type ([string]$fn.ReturnType)
        args       = $args
    })
}

$doc = [ordered]@{
    version = "2.0.0"
    enums   = @{}
    apis    = $apis
}

$doc | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $OutputSchemaJson -Encoding UTF8
Write-Host "Generated $($apis.Count) API schemas -> $OutputSchemaJson" -ForegroundColor Green
