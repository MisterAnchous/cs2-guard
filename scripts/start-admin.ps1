#Requires -Version 7.0
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

$RepoRoot = Split-Path -Parent $PSScriptRoot
$DistDir = Join-Path $RepoRoot 'dist'
$DistExe = Join-Path $DistDir 'cs2-guard.exe'

if (-not (Test-Path -LiteralPath $DistExe)) {
    throw "Не найден исполняемый файл $DistExe. Сначала выполните scripts\deploy.ps1."
}

if (-not (Test-IsAdmin)) {
    $pwshPath = (Get-Process -Id $PID).Path
    if ([string]::IsNullOrWhiteSpace($pwshPath)) {
        $pwshPath = 'pwsh'
    }
    $proc = Start-Process -FilePath $pwshPath -Verb RunAs -ArgumentList @(
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-File', $PSCommandPath
    ) -Wait -PassThru
    exit $proc.ExitCode
}

$running = @(Get-Process -Name 'cs2-guard' -ErrorAction SilentlyContinue)
if ($running.Count -gt 0) {
    Write-Host "cs2-guard уже запущен (PID: $(($running.Id) -join ', '))."
    exit 0
}

$started = Start-Process -FilePath $DistExe -WorkingDirectory $DistDir -PassThru
Write-Host "cs2-guard запущен с правами администратора (PID: $($started.Id), WorkingDirectory: $DistDir)."
