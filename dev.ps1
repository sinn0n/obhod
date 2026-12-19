param(
    [Parameter(Position = 0)]
    [ValidateSet("test", "build", "release", "verify", "list", "dry-run", "status", "diagnose", "ping", "processes", "smart-dns", "simulate", "update-configs", "check-updates", "auto-test", "run", "daemon", "ui", "stop", "rollback")]
    [string]$Action = "verify",

    [Parameter(Position = 1)]
    [string]$Strategy = ""
)

$ErrorActionPreference = "Stop"
$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
$mingwBin = Join-Path $env:USERPROFILE ".local\mingw64\bin"
if (Test-Path $mingwBin) { $env:PATH = "$mingwBin;$env:PATH" }
if (Test-Path $cargoBin) { $env:PATH = "$cargoBin;$env:PATH" }

Set-Location $PSScriptRoot
$exe = Join-Path $PSScriptRoot "target\debug\obhod-service.exe"

function Ensure-Built {
    if (-not (Test-Path $exe)) {
        cargo build -p obhod-service
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
}

switch ($Action) {
    "test"    { cargo test --workspace; exit $LASTEXITCODE }
    "build"   { cargo build --workspace; exit $LASTEXITCODE }
    "release" { cargo build --workspace --release; exit $LASTEXITCODE }
    "verify"  { Ensure-Built; & $exe verify; exit $LASTEXITCODE }
    "list"    { Ensure-Built; & $exe list-strategies; exit $LASTEXITCODE }
    "status"    { Ensure-Built; & $exe status; exit $LASTEXITCODE }
    "diagnose"  { Ensure-Built; & $exe diagnose; exit $LASTEXITCODE }
    "ping"      { Ensure-Built; & $exe ping; exit $LASTEXITCODE }
    "processes" { Ensure-Built; & $exe processes; exit $LASTEXITCODE }
    "smart-dns"      { Ensure-Built; & $exe test-smart-dns; exit $LASTEXITCODE }
    "simulate"       { Ensure-Built; & $exe simulate-antigravity; exit $LASTEXITCODE }
    "update-configs" { Ensure-Built; & $exe update-configs --force; exit $LASTEXITCODE }
    "check-updates"  { Ensure-Built; & $exe check-updates; exit $LASTEXITCODE }
    "auto-test" {
        Ensure-Built
        $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if (-not $isAdmin) {
            Start-Process -FilePath $exe -ArgumentList "auto-test" -WorkingDirectory $PSScriptRoot -Verb RunAs
            exit 0
        }
        & $exe auto-test
        exit $LASTEXITCODE
    }
    "dry-run" {
        Ensure-Built
        if ($Strategy) { & $exe dry-run --strategy $Strategy } else { & $exe dry-run }
        exit $LASTEXITCODE
    }
    "run" {
        Ensure-Built
        $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if (-not $isAdmin) {
            Write-Host "Для запуска драйвера WinDivert требуются права администратора. Открываю повышенное окно..." -ForegroundColor Yellow
            $argsList = if ($Strategy) { "run --strategy $Strategy" } else { "run" }
            Start-Process -FilePath $exe -ArgumentList $argsList -WorkingDirectory $PSScriptRoot -Verb RunAs
            exit 0
        }
        if ($Strategy) { & $exe run --strategy $Strategy } else { & $exe run }
        exit $LASTEXITCODE
    }
    "daemon" {
        Ensure-Built
        $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if (-not $isAdmin) {
            Start-Process -FilePath $exe -ArgumentList "daemon --autostart" -WorkingDirectory $PSScriptRoot -Verb RunAs
            exit 0
        }
        & $exe daemon --autostart
        exit $LASTEXITCODE
    }
    "ui" {
        $uiExe = Join-Path $PSScriptRoot "target\debug\obhod-ui.exe"
        if (-not (Test-Path $uiExe)) {
            cargo build -p obhod-ui -p obhod-service
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        Start-Process -FilePath $uiExe -WorkingDirectory $PSScriptRoot
        exit 0
    }
    "stop" {
        Ensure-Built
        & $exe stop
        exit $LASTEXITCODE
    }
    "rollback" {
        Ensure-Built
        & $exe rollback
        exit $LASTEXITCODE
    }
}
