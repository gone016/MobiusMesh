$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$Root = Split-Path -Parent $PSScriptRoot
$Dist = Join-Path $Root "dist"
$PortableDir = Join-Path $Dist "MobiusMesh-Windows-Portable"
$PortableZip = Join-Path $Dist "MobiusMesh-Windows-Portable-x64.zip"

New-Item -ItemType Directory -Force -Path $Dist | Out-Null

Write-Host "[1/4] Building mobiusd.exe (CGO_ENABLED=0)..."
Push-Location $Root
$env:CGO_ENABLED = "0"
$env:GOOS = "windows"
$env:GOARCH = "amd64"
go build -trimpath -ldflags="-s -w" -o (Join-Path $Dist "mobiusd.exe") ./cmd/mobiusd
if ($LASTEXITCODE -ne 0) { throw "go build mobiusd.exe failed" }
Remove-Item Env:GOOS -ErrorAction SilentlyContinue
Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
Pop-Location

Write-Host "[2/4] Building UI & Desktop TypeScript..."
Push-Location (Join-Path $Root "ui")
npm run build
if ($LASTEXITCODE -ne 0) { throw "ui build failed" }
Pop-Location

Push-Location (Join-Path $Root "desktop")
npm run build
if ($LASTEXITCODE -ne 0) { throw "desktop build failed" }
Pop-Location

Write-Host "[3/4] Assembling offline-safe Electron portable bundle..."
$ElectronDist = Join-Path $Root "desktop\node_modules\electron\dist"
if (-not (Test-Path (Join-Path $ElectronDist "electron.exe"))) {
    throw "Electron dist not found at $ElectronDist"
}

if (Test-Path $PortableDir) { Remove-Item $PortableDir -Recurse -Force }
Copy-Item $ElectronDist $PortableDir -Recurse -Force

$OldExe = Join-Path $PortableDir "electron.exe"
$NewExe = Join-Path $PortableDir "MobiusMesh.exe"
if (Test-Path $OldExe) {
    Move-Item $OldExe $NewExe -Force
}

$ResDir = Join-Path $PortableDir "resources"
$DefaultAsar = Join-Path $ResDir "default_app.asar"
if (Test-Path $DefaultAsar) { Remove-Item $DefaultAsar -Force }

$AppDir = Join-Path $ResDir "app"
$BinDir = Join-Path $ResDir "bin"
$UIDir  = Join-Path $ResDir "ui"
New-Item -ItemType Directory -Force -Path $AppDir, $BinDir, $UIDir | Out-Null

Copy-Item (Join-Path $Root "desktop\package.json") (Join-Path $AppDir "package.json") -Force
Copy-Item (Join-Path $Root "desktop\dist") (Join-Path $AppDir "dist") -Recurse -Force
Copy-Item (Join-Path $Dist "mobiusd.exe") (Join-Path $BinDir "mobiusd.exe") -Force
Copy-Item (Join-Path $Root "ui\dist\*") $UIDir -Recurse -Force

Write-Host "[4/4] Creating portable zip archive..."
if (Test-Path $PortableZip) { Remove-Item $PortableZip -Force }
Compress-Archive -Path "$PortableDir\*" -DestinationPath $PortableZip -CompressionLevel Optimal
Write-Host "Portable bundle ready:" $NewExe
Write-Host "Portable zip ready:" $PortableZip
