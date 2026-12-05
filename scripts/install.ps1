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
$TaskName = 'CS2Guard'
$HkcuRunPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'

if (-not (Test-Path -LiteralPath $DistExe)) {
    throw "Не найден исполняемый файл $DistExe. Сначала выполните scripts\deploy.ps1."
}

# Удаляем временный ключ HKCU Run (если ставился до получения прав администратора)
if (Test-Path -LiteralPath $HkcuRunPath) {
    $existingRun = Get-ItemProperty -Path $HkcuRunPath -Name $TaskName -ErrorAction SilentlyContinue
    if ($null -ne $existingRun) {
        Remove-ItemProperty -Path $HkcuRunPath -Name $TaskName -ErrorAction SilentlyContinue
        Write-Host "Удалён временный ключ автозагрузки HKCU Run\$TaskName."
    }
}

if (-not (Test-IsAdmin)) {
    $pwshPath = (Get-Process -Id $PID).Path
    if ([string]::IsNullOrWhiteSpace($pwshPath)) {
        $pwshPath = 'pwsh'
    }
    Write-Host "Требуются права администратора. Запрашиваю UAC..."
    $proc = Start-Process -FilePath $pwshPath -Verb RunAs -ArgumentList @(
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-File', $PSCommandPath
    ) -Wait -PassThru
    exit $proc.ExitCode
}

$currentUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name

# Останавливаем прежний экземпляр (если был запущен без прав админа), чтобы задача Планировщика стала владельцем mutex
$running = @(Get-Process -Name 'cs2-guard' -ErrorAction SilentlyContinue)
if ($running.Count -gt 0) {
    Write-Host "Останавливаю текущий процесс cs2-guard (PID: $(($running.Id) -join ', ')) для перезапуска через Планировщик..."
    foreach ($proc in $running) {
        if (-not $proc.HasExited) {
            Stop-Process -Id $proc.Id -Force -ErrorAction Stop
            $proc.WaitForExit(5000) | Out-Null
        }
    }
    Start-Sleep -Milliseconds 200
}

$action = New-ScheduledTaskAction -Execute $DistExe -WorkingDirectory $DistDir
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $currentUser
$principal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -MultipleInstances IgnoreNew

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $action `
    -Trigger $trigger `
    -Principal $principal `
    -Settings $settings `
    -Description 'CS2 background process guard and blackbox monitor' `
    -Force | Out-Null

Write-Host "Задача Планировщика '$TaskName' зарегистрирована (пользователь: $currentUser, RunLevel: Highest, ExecutionTimeLimit: PT0S)."

Start-ScheduledTask -TaskName $TaskName
Start-Sleep -Milliseconds 500

$started = @(Get-Process -Name 'cs2-guard' -ErrorAction SilentlyContinue)
if ($started.Count -gt 0) {
    Write-Host "Демон cs2-guard запущен через Планировщик (PID: $(($started.Id) -join ', '))."
} else {
    Write-Warning "Задача '$TaskName' запущена, но процесс cs2-guard ещё не обнаружен. Проверьте scripts\status.ps1."
}
