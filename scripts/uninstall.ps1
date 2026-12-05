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

$TaskName = 'CS2Guard'
$HkcuRunPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'

# Удаляем временный ключ HKCU Run в контексте текущего пользователя (до возможного UAC)
if (Test-Path -LiteralPath $HkcuRunPath) {
    $existingRun = Get-ItemProperty -Path $HkcuRunPath -Name $TaskName -ErrorAction SilentlyContinue
    if ($null -ne $existingRun) {
        Remove-ItemProperty -Path $HkcuRunPath -Name $TaskName -ErrorAction SilentlyContinue
        Write-Host "Удалён ключ автозагрузки HKCU Run\$TaskName."
    }
}

$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
$running = @(Get-Process -Name 'cs2-guard' -ErrorAction SilentlyContinue)

$needsElevation = $false
if (-not (Test-IsAdmin)) {
    if ($null -ne $task) {
        $needsElevation = $true
    } elseif ($running.Count -gt 0) {
        foreach ($proc in $running) {
            try {
                Stop-Process -Id $proc.Id -Force -ErrorAction Stop
                $proc.WaitForExit(5000) | Out-Null
                Write-Host "Остановлен процесс cs2-guard (PID: $($proc.Id))."
            } catch {
                $needsElevation = $true
            }
        }
    }
}

if ($needsElevation) {
    $pwshPath = (Get-Process -Id $PID).Path
    if ([string]::IsNullOrWhiteSpace($pwshPath)) {
        $pwshPath = 'pwsh'
    }
    Write-Host "Для удаления задачи Планировщика / повышенного процесса требуются права администратора. Запрашиваю UAC..."
    $elevated = Start-Process -FilePath $pwshPath -Verb RunAs -ArgumentList @(
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-File', $PSCommandPath
    ) -Wait -PassThru
    exit $elevated.ExitCode
}

$runningAfter = @(Get-Process -Name 'cs2-guard' -ErrorAction SilentlyContinue)
foreach ($proc in $runningAfter) {
    if (-not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction Stop
        $proc.WaitForExit(5000) | Out-Null
        Write-Host "Остановлен процесс cs2-guard (PID: $($proc.Id))."
    }
}

$taskNow = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($null -ne $taskNow) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction Stop
    Write-Host "Задача Планировщика '$TaskName' удалена."
} else {
    Write-Host "Задача Планировщика '$TaskName' не найдена."
}

if (Test-Path -LiteralPath $HkcuRunPath) {
    $existingRunAfter = Get-ItemProperty -Path $HkcuRunPath -Name $TaskName -ErrorAction SilentlyContinue
    if ($null -ne $existingRunAfter) {
        Remove-ItemProperty -Path $HkcuRunPath -Name $TaskName -ErrorAction SilentlyContinue
        Write-Host "Удалён ключ автозагрузки HKCU Run\$TaskName."
    }
}
