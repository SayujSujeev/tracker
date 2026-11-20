# Registers collection every 4 hours (COLLECT_INTERVAL_HOURS) and the 08:00 Teams brief.
# Run from an elevated PowerShell prompt after the virtual environment exists.
$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$Python = Join-Path $Root ".venv\Scripts\python.exe"
if (-not (Test-Path $Python)) {
    throw "Python was not found at $Python. Create the virtual environment first."
}

function Register-TipTask {
    param(
        [string]$Name,
        [string]$Job,
        [Microsoft.Management.Infrastructure.CimInstance]$Trigger
    )
    $Action = New-ScheduledTaskAction -Execute $Python -Argument "scripts\job.py $Job" -WorkingDirectory $Root
    $Settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable
    Register-ScheduledTask -TaskName $Name -Action $Action -Trigger $Trigger -Settings $Settings -Force | Out-Null
    Write-Host "Registered $Name"
}

$EveryFourHours = New-ScheduledTaskTrigger -Once -At (Get-Date).Date -RepetitionInterval (New-TimeSpan -Hours 4) -RepetitionDuration ([TimeSpan]::MaxValue)
Register-TipTask -Name "AlshayaTIP-Collect" -Job "collect_cycle" -Trigger $EveryFourHours

$DailyTeams = New-ScheduledTaskTrigger -Daily -At "08:00"
Register-TipTask -Name "AlshayaTIP-Teams" -Job "teams_summary" -Trigger $DailyTeams

$DailyRisk = New-ScheduledTaskTrigger -Daily -At "07:30"
Register-TipTask -Name "AlshayaTIP-Risk" -Job "risk_refresh" -Trigger $DailyRisk

Write-Host "Tasks registered. They use the global Python in .venv and the working directory $Root."
