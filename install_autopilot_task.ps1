<#
.SYNOPSIS
  Installs (or removes) the Windows Scheduled Task that runs the headless
  3-agent autopilot Mon-Fri 08:25 IST until just after the 15:30 close.

.DESCRIPTION
  Without this, Shock / NewsNow / BUY-SELL alerts only fire while the
  Streamlit page is open (or the autopilot is started manually). This task
  runs stockapp\run_autopilot.ps1 -> trading_autopilot.py --exit-at-close
  every weekday, so alerts flow with the browser closed. The separate
  08:30 pre-market task (install_premarket_task.ps1) still sends the
  briefing; the autopilot's own briefing is dedupe-guarded by its
  in-memory state, so no double-send that day (worst case one duplicate
  if both run before either records delivery -- harmless).

  NOTE: task name must not contain ':' (Task Scheduler rejects it).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install_autopilot_task.ps1
  powershell -ExecutionPolicy Bypass -File .\install_autopilot_task.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
$TaskName = 'UniSync Stock Autopilot 0825'
$Root     = $PSScriptRoot
$Runner   = Join-Path $Root 'stockapp\run_autopilot_task.ps1'

if ($Uninstall) {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "Removed scheduled task '$TaskName'."
    } else {
        Write-Host "Task '$TaskName' is not installed; nothing to remove."
    }
    exit 0
}

if (-not (Test-Path -LiteralPath $Runner)) {
    throw "Runner script not found: $Runner"
}
New-Item -ItemType Directory -Path (Join-Path $Root 'stockapp\logs') -Force | Out-Null

$Action = New-ScheduledTaskAction -Execute 'powershell.exe' `
    -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$Runner`""

$Trigger = New-ScheduledTaskTrigger -Weekly -At '08:25' `
    -DaysOfWeek Monday, Tuesday, Wednesday, Thursday, Friday

# Long-running: allow up to 8h (08:25->15:35 + margin); IgnoreNew prevents a
# second instance if a previous run is somehow still alive.
$Settings = New-ScheduledTaskSettingsSet -StartWhenAvailable `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit (New-TimeSpan -Hours 8) -MultipleInstances IgnoreNew

$Principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" `
    -LogonType Interactive -RunLevel Limited

Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger `
    -Settings $Settings -Principal $Principal -Force | Out-Null

Write-Host "Installed scheduled task '$TaskName': Mon-Fri 08:25 -> $Runner (self-exits after 15:30 IST)"
Write-Host "Log: $(Join-Path $Root 'stockapp\logs\autopilot_task.out.log')"
