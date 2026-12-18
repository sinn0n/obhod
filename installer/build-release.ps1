param(
    [string]$Version = "1.0.0"
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
$mingwBin = Join-Path $env:USERPROFILE ".local\mingw64\bin"
if (Test-Path $mingwBin) { $env:PATH = "$mingwBin;$env:PATH" }
if (Test-Path $cargoBin) { $env:PATH = "$cargoBin;$env:PATH" }

Set-Location $repoRoot

Write-Host "=== 1. Building release binaries ===" -ForegroundColor Cyan
cargo build --workspace --release
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$distDir = Join-Path $repoRoot "dist"
$portableDir = Join-Path $distDir "portable"
if (Test-Path $portableDir) { Remove-Item $portableDir -Recurse -Force }
New-Item -ItemType Directory -Path $portableDir -Force | Out-Null

Copy-Item (Join-Path $repoRoot "target\release\obhod-ui.exe") $portableDir -Force
Copy-Item (Join-Path $repoRoot "target\release\obhod-service.exe") $portableDir -Force
Copy-Item (Join-Path $repoRoot "bundle") (Join-Path $portableDir "bundle") -Recurse -Force
Copy-Item (Join-Path $repoRoot "LICENSE") $portableDir -Force
Copy-Item (Join-Path $repoRoot "README.md") $portableDir -Force

# Quick portable launcher helper for friends
$quickStart = @"
@echo off
start "" "%~dp0obhod-ui.exe"
"@
[System.IO.File]::WriteAllText((Join-Path $portableDir "Start-Obhod.cmd"), $quickStart, (New-Object System.Text.UTF8Encoding $false))

Write-Host "=== 2. Packaging portable ZIP ===" -ForegroundColor Cyan
$zipPath = Join-Path $distDir "Obhod-v$Version-win64-portable.zip"
if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
Compress-Archive -Path "$portableDir\*" -DestinationPath $zipPath -CompressionLevel Optimal

# Optional: compile Inno Setup installer if ISCC.exe is installed
$iscc = Get-Command "ISCC.exe" -ErrorAction SilentlyContinue
if (-not $iscc) {
    $defaultIscc = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe"
    if (Test-Path $defaultIscc) { $iscc = Get-Item $defaultIscc }
}
if ($iscc) {
    Write-Host "=== 3. Compiling Inno Setup installer ===" -ForegroundColor Cyan
    & $iscc.FullName (Join-Path $PSScriptRoot "setup.iss")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} else {
    Write-Host "=== 3. ISCC.exe not found (skipping .exe installer; portable ZIP ready) ===" -ForegroundColor Yellow
}

Write-Host "=== 4. Generating SHA256SUMS.txt ===" -ForegroundColor Cyan
$sumLines = @()
Get-ChildItem -Path $distDir -File | Where-Object { $_.Name -like "*.zip" -or $_.Name -like "Obhod_setup*.exe" } | Sort-Object Name | ForEach-Object {
    $h = (Get-FileHash -Path $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $sumLines += "$h  $($_.Name)"
}
[System.IO.File]::WriteAllLines((Join-Path $distDir "SHA256SUMS.txt"), $sumLines, (New-Object System.Text.UTF8Encoding $false))

Get-ChildItem -Path $distDir -File | Select-Object Name, Length | Format-Table -AutoSize
Get-Content (Join-Path $distDir "SHA256SUMS.txt")
