param(
    [Parameter(Position = 0)]
    [ValidateSet("test", "build", "release", "verify", "list", "dry-run", "status", "run", "stop", "rollback")]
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
    "status"  { Ensure-Built; & $exe status; exit $LASTEXITCODE }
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
