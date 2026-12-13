<#
.SYNOPSIS
  Installs (or removes) the Windows Scheduled Task that sends the 08:30 IST
  pre-market stock alert every weekday.

.DESCRIPTION
  The Streamlit fragment in ai_desk_ui.py only sends while the page is open,
  and trading_autopilot.py only runs when started manually -- so at 08:30
  nothing fired. This task runs stockapp\premarket_alert.py directly via the
  same interpreter run_stockapp.ps1 uses (py -3.14), with stdout/stderr
  captured to stockapp\logs\premarket_task.out.log.

  - Trigger: daily 08:30, Mon-Fri only (script also window-checks IST).
  - StartWhenAvailable: if the PC was off/asleep at 08:30, it runs on wake
    (still inside the 08:30-09:15 window, so the briefing is not lost).
  - Runs as the current user, only while logged on (no stored password);
    hidden window (pythonw) so no console pops up -- output goes to the log.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install_premarket_task.ps1
  powershell -ExecutionPolicy Bypass -File .\install_premarket_task.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
# NOTE: no ':' in the task name -- Task Scheduler rejects it (0x80070057).
$TaskName = 'UniSync Stock 0830 Pre-Market Alert'
$Root     = $PSScriptRoot
$Script   = Join-Path $Root 'stockapp\premarket_alert.py'
$LogDir   = Join-Path $Root 'stockapp\logs'
$OutLog   = Join-Path $LogDir 'premarket_task.out.log'

if ($Uninstall) {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "Removed scheduled task '$TaskName'."
    } else {
        Write-Host "Task '$TaskName' is not installed; nothing to remove."
    }
    exit 0
}

if (-not (Test-Path -LiteralPath $Script)) {
    throw "Alert script not found: $Script"
}
New-Item -ItemType Directory -Path $LogDir -Force | Out-Null

# Runner script does the actual work (python invocation + logging). Keeping
# the task action a plain -File call avoids the quoting/redirection in the
# action string that Task Scheduler rejects with 0x80070057.
$Runner = Join-Path $Root 'stockapp\run_premarket_alert.ps1'
if (-not (Test-Path -LiteralPath $Runner)) {
    throw "Runner script not found: $Runner"
}

$Action = New-ScheduledTaskAction -Execute 'powershell.exe' `
    -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$Runner`""

$Trigger = New-ScheduledTaskTrigger -Weekly -At '08:30' `
    -DaysOfWeek Monday, Tuesday, Wednesday, Thursday, Friday

$Settings = New-ScheduledTaskSettingsSet -StartWhenAvailable `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -MultipleInstances IgnoreNew

$Principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" `
    -LogonType Interactive -RunLevel Limited

Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger `
    -Settings $Settings -Principal $Principal -Force | Out-Null

Write-Host "Installed scheduled task '$TaskName': Mon-Fri 08:30 -> $Script"
Write-Host "Log: $OutLog"
Write-Host 'Verify:  Get-ScheduledTask -TaskName "UniSync Stock 0830 Pre-Market Alert" | Select TaskName,State'
Write-Host 'Test now: Start-ScheduledTask -TaskName "UniSync Stock 0830 Pre-Market Alert"   (window-checked; use --force manually outside window)'
