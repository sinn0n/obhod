param(
    [string]$Version = "1.1.2"
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
$mingwBin = Join-Path $env:USERPROFILE ".local\mingw64\bin"
if (Test-Path $mingwBin) { $env:PATH = "$mingwBin;$env:PATH" }
if (Test-Path $cargoBin) { $env:PATH = "$cargoBin;$env:PATH" }

Set-Location $repoRoot

Write-Host "=== 1. Building release binaries (v$Version) ===" -ForegroundColor Cyan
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

$quickStart = @"
@echo off
start "" "%~dp0obhod-ui.exe"
"@
[System.IO.File]::WriteAllText((Join-Path $portableDir "Start-Obhod.cmd"), $quickStart, (New-Object System.Text.UTF8Encoding $false))

Write-Host "=== 2. Packaging portable ZIP ===" -ForegroundColor Cyan
$zipPath = Join-Path $distDir "Obhod-win64-portable.zip"
if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
Compress-Archive -Path "$portableDir\*" -DestinationPath $zipPath -CompressionLevel Optimal

Write-Host "=== 3. Compiling Inno Setup installer (Obhod_setup.exe) ===" -ForegroundColor Cyan
$isccCandidates = @(
    (Get-Command "ISCC.exe" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source),
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
) | Where-Object { $_ -and (Test-Path $_) }

$isccPath = $isccCandidates | Select-Object -First 1
if ($isccPath) {
    Write-Host "Using ISCC: $isccPath" -ForegroundColor Green
    & $isccPath (Join-Path $PSScriptRoot "setup.iss")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} else {
    Write-Host "ISCC.exe not found; skipping .exe installer." -ForegroundColor Yellow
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
