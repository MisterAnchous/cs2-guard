#Requires -Version 7.0
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

$RepoRoot = Split-Path -Parent $PSScriptRoot
$DistDir = Join-Path $RepoRoot 'dist'
$DistRules = Join-Path $DistDir 'rules.json'
$GuardLog = Join-Path $DistDir 'logs\guard.log'
$BlackboxLog = Join-Path $DistDir 'logs\blackbox.jsonl'
$TaskName = 'CS2Guard'
$HkcuRunPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'

Write-Host "=== Процесс cs2-guard ==="
$guardProcs = @(Get-Process -Name 'cs2-guard' -ErrorAction SilentlyContinue)
if ($guardProcs.Count -eq 0) {
    Write-Host "Статус: НЕ ЗАПУЩЕН"
} else {
    foreach ($p in $guardProcs) {
        $cpuTime = try { $p.TotalProcessorTime.ToString() } catch { 'n/a' }
        $startTime = try { $p.StartTime.ToString('yyyy-MM-dd HH:mm:ss') } catch { 'n/a (нет доступа / повышенные права)' }
        Write-Host ("Статус: ЗАПУЩЕН | PID={0} | TotalProcessorTime={1} | StartTime={2}" -f $p.Id, $cpuTime, $startTime)
    }
}

Write-Host ""
Write-Host "=== Автозагрузка ==="
$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($null -ne $task) {
    $taskInfo = Get-ScheduledTaskInfo -TaskName $TaskName -ErrorAction SilentlyContinue
    $lastRun = if ($null -ne $taskInfo) { $taskInfo.LastRunTime } else { 'n/a' }
    $lastResult = if ($null -ne $taskInfo) { $taskInfo.LastTaskResult } else { 'n/a' }
    Write-Host ("Задача Планировщика '{0}': State={1} | RunLevel={2} | LastRun={3} | LastResult={4}" -f `
        $TaskName, $task.State, $task.Principal.RunLevel, $lastRun, $lastResult)
} else {
    Write-Host "Задача Планировщика '$TaskName': не зарегистрирована"
}

$hkcuVal = $null
if (Test-Path -LiteralPath $HkcuRunPath) {
    $hkcuProp = Get-ItemProperty -Path $HkcuRunPath -Name $TaskName -ErrorAction SilentlyContinue
    if ($null -ne $hkcuProp) {
        $hkcuVal = $hkcuProp.$TaskName
    }
}
if ($null -ne $hkcuVal) {
    Write-Host "Fallback HKCU Run\${TaskName}: АКТИВЕН ($hkcuVal)"
} else {
    Write-Host "Fallback HKCU Run\${TaskName}: отсутствует"
}

Write-Host ""
Write-Host "=== Конфиг ($DistRules) ==="
function Get-JsonProp {
    param($Obj, [string]$Name, $Default = $null)
    if ($null -eq $Obj) { return $Default }
    $prop = $Obj.PSObject.Properties[$Name]
    if ($null -ne $prop) { return $prop.Value }
    return $Default
}

if (Test-Path -LiteralPath $DistRules) {
    try {
        $cfg = Get-Content -LiteralPath $DistRules -Raw -Encoding UTF8 | ConvertFrom-Json
        Write-Host ("trigger_processes     : {0}" -f (@(Get-JsonProp $cfg 'trigger_processes' @()) -join ', '))
        Write-Host ("target_tree_roots     : {0}" -f (@(Get-JsonProp $cfg 'target_tree_roots' @()) -join ', '))
        Write-Host ("target_processes      : {0}" -f (@(Get-JsonProp $cfg 'target_processes' @()) -join ', '))
        Write-Host ("affinity_cores        : [{0}]" -f (@(Get-JsonProp $cfg 'affinity_cores' @()) -join ', '))
        Write-Host ("cpu_priority / io     : {0} / {1}" -f (Get-JsonProp $cfg 'cpu_priority' 'n/a'), (Get-JsonProp $cfg 'io_priority' 'n/a'))
        Write-Host ("poll / active_poll ms : {0} / {1}" -f (Get-JsonProp $cfg 'poll_interval_ms' 'n/a'), (Get-JsonProp $cfg 'active_poll_interval_ms' 'n/a'))
        $bb = Get-JsonProp $cfg 'blackbox' $null
        if ($null -ne $bb) {
            Write-Host ("blackbox              : enabled={0}, interval={1}ms, cpu>={2}%, disk>={3}MB/s, ignore=[{4}]" -f `
                (Get-JsonProp $bb 'enabled' 'n/a'), (Get-JsonProp $bb 'sample_interval_ms' 'n/a'), (Get-JsonProp $bb 'cpu_threshold_percent' 'n/a'), (Get-JsonProp $bb 'disk_threshold_mb_s' 'n/a'), (@(Get-JsonProp $bb 'ignore' @()) -join ', '))
        }
    } catch {
        Write-Warning "Ошибка чтения/парсинга ${DistRules}: $_"
    }
} else {
    Write-Host "Файл $DistRules не найден."
}

Write-Host ""
Write-Host "=== Процессы Antigravity и language_server ==="
$watched = @(Get-Process -Name 'Antigravity', 'language_server' -ErrorAction SilentlyContinue)
if ($watched.Count -eq 0) {
    Write-Host "Процессы Antigravity / language_server не найдены."
} else {
    $watched | ForEach-Object {
        $affDec = try { $_.ProcessorAffinity.ToInt64() } catch { -1 }
        $affHex = if ($affDec -ge 0) { ('0x{0:X}' -f $affDec) } else { 'n/a' }
        $prio = try { $_.PriorityClass } catch { 'n/a' }
        [PSCustomObject]@{
            Name              = $_.ProcessName
            Id                = $_.Id
            ProcessorAffinity = if ($affDec -ge 0) { "$affDec ($affHex)" } else { 'n/a' }
            PriorityClass     = $prio
        }
    } | Format-Table -AutoSize
}

Write-Host "=== Хвост guard.log (последние 20 строк) ==="
if (Test-Path -LiteralPath $GuardLog) {
    Get-Content -LiteralPath $GuardLog -Tail 20 -Encoding UTF8
} else {
    Write-Host "(файл $GuardLog отсутствует)"
}

Write-Host ""
Write-Host "=== Хвост blackbox.jsonl (последние 10 строк) ==="
if (Test-Path -LiteralPath $BlackboxLog) {
    Get-Content -LiteralPath $BlackboxLog -Tail 10 -Encoding UTF8
} else {
    Write-Host "(файл $BlackboxLog отсутствует)"
}
