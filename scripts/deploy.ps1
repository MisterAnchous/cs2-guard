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
$BuildExe = Join-Path $RepoRoot 'target\release\cs2-guard.exe'
$SourceRules = Join-Path $RepoRoot 'rules.json'
$DistDir = Join-Path $RepoRoot 'dist'
$DistExe = Join-Path $DistDir 'cs2-guard.exe'
$DistRules = Join-Path $DistDir 'rules.json'
$TaskName = 'CS2Guard'

if (-not (Test-Path -LiteralPath $BuildExe)) {
    throw "Собранный бинарник не найден: $BuildExe. Сначала выполните cargo build --release."
}

if (-not (Test-Path -LiteralPath $SourceRules)) {
    throw "Эталонный конфиг не найден: $SourceRules."
}

if (-not (Test-Path -LiteralPath $DistDir)) {
    New-Item -ItemType Directory -Path $DistDir -Force | Out-Null
}

# Останавливаем запущенный экземпляр cs2-guard перед заменой exe
$running = @(Get-Process -Name 'cs2-guard' -ErrorAction SilentlyContinue)
$wasRunning = $running.Count -gt 0
if ($wasRunning) {
    Write-Host "Останавливаю запущенный cs2-guard (PID: $(($running.Id) -join ', '))..."
    foreach ($proc in $running) {
        try {
            $proc.CloseMainWindow() | Out-Null
        } catch {
            # У оконного режима нет главного окна; переходим к Stop-Process
        }
    }

    foreach ($proc in $running) {
        try {
            if (-not $proc.HasExited) {
                Stop-Process -Id $proc.Id -ErrorAction Stop
            }
            try {
                $proc.WaitForExit(5000) | Out-Null
            } catch {
                # Игнорируем таймаут ожидания, проверим ниже
            }
            if (-not $proc.HasExited) {
                Stop-Process -Id $proc.Id -Force -ErrorAction Stop
                $proc.WaitForExit(3000) | Out-Null
            }
        } catch {
            throw "Не удалось остановить cs2-guard (PID=$($proc.Id)). Если демон запущен с правами администратора, запустите deploy.ps1 от имени администратора (или выполните scripts\uninstall.ps1). Детали: $_"
        }
    }
    Start-Sleep -Milliseconds 200
}

Copy-Item -LiteralPath $BuildExe -Destination $DistExe -Force
Write-Host "Скопирован бинарник: $DistExe"

if (-not (Test-Path -LiteralPath $DistRules)) {
    Copy-Item -LiteralPath $SourceRules -Destination $DistRules -Force
    Write-Host "Создан начальный конфиг: $DistRules"
} else {
    Write-Host "Рабочий конфиг сохранён без изменений: $DistRules"
}

$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($null -ne $task) {
    if (Test-IsAdmin) {
        Start-ScheduledTask -TaskName $TaskName
        Write-Host "Задача Планировщика '$TaskName' запущена."
    } else {
        Write-Host "Задача Планировщика '$TaskName' зарегистрирована. Для запуска повышенного демона выполните: pwsh -File scripts\start-admin.ps1"
    }
} elseif ($wasRunning) {
    Write-Host "Демон был остановлен для обновления. Запустите его снова через: pwsh -File scripts\start-admin.ps1"
}
