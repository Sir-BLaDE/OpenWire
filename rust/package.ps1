#requires -version 5
<#
    Builds the Rust OpenWire (app + service, Release) and stages a runnable
    folder at rust/dist/OpenWire/ with the bundled GeoIP database beside the
    service executable (the resolver's Assets candidate), mirroring the C#
    publish layout. The GUI launches the engine elevated via UAC.

    Usage:
      ./package.ps1            # build + stage
      ./package.ps1 -NoBuild   # stage the last Release build
#>
param([switch]$NoBuild)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$repo = Split-Path $root -Parent
$workspace = Join-Path $root 'app'
$stage = Join-Path $root 'dist/OpenWire'

if (-not $NoBuild) {
    Write-Host "Building Rust workspace (Release)..." -ForegroundColor Cyan
    Push-Location $workspace
    try {
        cargo build --release -p openwire-app -p openwire-service
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed." }
    } finally { Pop-Location }
}

$release = Join-Path $workspace 'target/release'
$appExe = Join-Path $release 'openwire-app.exe'
$svcExe = Join-Path $release 'openwire-service.exe'
foreach ($exe in @($appExe, $svcExe)) {
    if (-not (Test-Path $exe)) { throw "Missing build output: $exe (run without -NoBuild first)" }
}

if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force (Join-Path $stage 'Assets') | Out-Null

Copy-Item $appExe (Join-Path $stage 'OpenWire.App.exe')
Copy-Item $svcExe (Join-Path $stage 'OpenWire.Service.exe')

$mmdb = Join-Path $repo 'src/OpenWire.Service/Assets/dbip-country-lite.mmdb'
if (-not (Test-Path $mmdb)) { throw "Bundled GeoIP database not found: $mmdb" }
Copy-Item $mmdb (Join-Path $stage 'Assets/dbip-country-lite.mmdb')

Copy-Item (Join-Path $repo 'LICENSE') (Join-Path $stage 'LICENSE') -ErrorAction SilentlyContinue
$notice = Join-Path $repo 'src/OpenWire.Service/Assets/NOTICE.md'
if (Test-Path $notice) { Copy-Item $notice (Join-Path $stage 'Assets/NOTICE.md') }

Write-Host "Staged: $stage" -ForegroundColor Green
Get-ChildItem -Recurse $stage | ForEach-Object {
    "{0,10:N0}  {1}" -f $_.Length, $_.FullName.Substring($stage.Length + 1)
}
