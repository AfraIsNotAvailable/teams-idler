#requires -Version 5.1
<#
.SYNOPSIS
    Read-only verification of a Teams Idler installation.

.DESCRIPTION
    Checks whether TeamsIdler.ps1 was installed, whether its Scheduled Task is
    registered and running, whether the runtime process is alive, whether the
    power/sign-in changes took effect, and shows recent log lines.

    This script only reads system state. It does not change settings, does not
    need administrator rights, and does not open another terminal.

.PARAMETER OutFile
    Optional path. When supplied, the complete plain-text report is also saved
    there (useful for copying or attaching to a message).

.EXAMPLE
    .\Verify-TeamsIdler.ps1

.EXAMPLE
    .\Verify-TeamsIdler.ps1 -OutFile "$env:USERPROFILE\Desktop\teams-idler-verify.txt"
#>
[CmdletBinding()]
param(
    [string]$OutFile
)

$ErrorActionPreference = 'Continue'
$script:ReportLines = New-Object System.Collections.ArrayList
$script:Checks = New-Object System.Collections.ArrayList
$taskName = 'TeamsIdler'

function Add-ReportLine {
    param(
        [string]$Text = '',
        [string]$Color = ''
    )
    [void]$script:ReportLines.Add($Text)
    if ($Color) { Write-Host $Text -ForegroundColor $Color }
    else { Write-Host $Text }
}

function Add-Section {
    param([string]$Title)
    Add-ReportLine ''
    Add-ReportLine ("=== $Title ===") 'Cyan'
}

function Add-Check {
    param(
        [ValidateSet('PASS', 'FAIL', 'WARN', 'INFO')]
        [string]$Status,
        [string]$Name,
        [string]$Detail = ''
    )
    [void]$script:Checks.Add([pscustomobject]@{
        Status = $Status
        Name   = $Name
        Detail = $Detail
    })
    $color = 'Gray'
    if ($Status -eq 'PASS') { $color = 'Green' }
    elseif ($Status -eq 'FAIL') { $color = 'Red' }
    elseif ($Status -eq 'WARN') { $color = 'Yellow' }
    $line = "[$Status] $Name"
    if ($Detail) { $line = "${line}: $Detail" }
    Add-ReportLine $line $color
}

function Test-IsAdministrator {
    try {
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Format-PowerValue {
    param($Value)
    if ($null -eq $Value) { return 'unknown' }
    if ($Value -eq 0) { return 'Never (0)' }
    return ("{0} sec" -f $Value)
}

function Get-PowerIndex {
    param(
        [string]$SubAlias,
        [string]$SettingAlias
    )
    try {
        $lines = @(& powercfg.exe /query SCHEME_CURRENT $SubAlias $SettingAlias 2>$null)
    } catch {
        return $null
    }
    $values = @()
    foreach ($line in $lines) {
        if ("$line" -match '0x([0-9a-fA-F]{8})') {
            $values += [Convert]::ToUInt32($Matches[1], 16)
        }
    }

    # Some settings (notably CONSOLELOCK on certain modern-standby schemes) are not
    # returned by the short query. Fall back to locating the setting in the full dump.
    if ($values.Count -lt 2) {
        $values = @()
        try {
            $allLines = @(& powercfg.exe /query SCHEME_CURRENT 2>$null)
            $capturing = $false
            $aliasPattern = 'GUID Alias:\s*' + [regex]::Escape($SettingAlias) + '\s*$'
            foreach ($line in $allLines) {
                $text = [string]$line
                if ($text -match $aliasPattern) { $capturing = $true; continue }
                if ($capturing) {
                    if ($text -match 'Power Setting GUID:') { break }
                    if ($text -match '0x([0-9a-fA-F]{8})') {
                        $values += [Convert]::ToUInt32($Matches[1], 16)
                    }
                }
            }
        } catch { }
    }

    if ($values.Count -lt 2) { return $null }
    return [pscustomobject]@{
        AC = [uint32]$values[$values.Count - 2]
        DC = [uint32]$values[$values.Count - 1]
    }
}

# ---------------------------------------------------------------------------
# Header
# ---------------------------------------------------------------------------

$now = Get-Date
$currentUser = "$env:USERDOMAIN\$env:USERNAME"
try {
    $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
} catch { }

$osText = [Environment]::OSVersion.VersionString
try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $osText = "$($os.Caption) $($os.Version) (build $($os.BuildNumber))"
} catch { }

Add-ReportLine 'Teams Idler - Installation Verification' 'Cyan'
Add-ReportLine ("Generated  : {0:yyyy-MM-dd HH:mm:ss}" -f $now)
Add-ReportLine ("Computer   : {0}" -f $env:COMPUTERNAME)
Add-ReportLine ("User       : {0} (admin={1})" -f $currentUser, (Test-IsAdministrator))
Add-ReportLine ("Windows    : {0}" -f $osText)
Add-ReportLine ("PowerShell : {0}" -f $PSVersionTable.PSVersion.ToString())
Add-ReportLine 'Mode       : read-only; no administrator rights required'

$installDir = Join-Path $env:LOCALAPPDATA 'TeamsIdler'
$installedScript = Join-Path $installDir 'TeamsIdler.ps1'
$logPath = Join-Path $installDir 'teams-idler.log'

# ---------------------------------------------------------------------------
# 1. Installed files
# ---------------------------------------------------------------------------
Add-Section '1. Installed files'

if (Test-Path -LiteralPath $installedScript) {
    $file = Get-Item -LiteralPath $installedScript
    $hashText = '(hash unavailable)'
    try {
        $hash = (Get-FileHash -LiteralPath $installedScript -Algorithm SHA256 -ErrorAction Stop).Hash
        $hashText = 'SHA256 ' + $hash.Substring(0, 16) + '...'
    } catch { }
    Add-Check 'PASS' 'Installed script found' ("{0} ({1:N0} bytes, modified {2:yyyy-MM-dd HH:mm}, {3})" -f $installedScript, $file.Length, $file.LastWriteTime, $hashText)

    $looksRight = $false
    try { $looksRight = [bool](Select-String -LiteralPath $installedScript -Pattern 'TeamsIdlerNative' -Quiet -ErrorAction Stop) } catch { }
    if ($looksRight) { Add-Check 'PASS' 'Installed script looks like TeamsIdler.ps1' }
    else { Add-Check 'WARN' 'Installed script does not contain the expected TeamsIdlerNative block' $installedScript }
} else {
    Add-Check 'FAIL' 'Installed script not found' $installedScript
}

if (Test-Path -LiteralPath $logPath) {
    $logFile = Get-Item -LiteralPath $logPath
    Add-Check 'PASS' 'Log file found' ("{0} ({1:N0} bytes, modified {2:yyyy-MM-dd HH:mm})" -f $logPath, $logFile.Length, $logFile.LastWriteTime)

    $tail = @(Get-Content -LiteralPath $logPath -Tail 8 -ErrorAction SilentlyContinue)
    if ($tail.Count -eq 0) {
        Add-Check 'WARN' 'Log file is empty' 'The runtime may not have written anything yet.'
    } else {
        Add-ReportLine '  Recent log lines:' 'Gray'
        foreach ($line in $tail) { Add-ReportLine ("    $line") 'DarkGray' }
        $started = @($tail | Where-Object { $_ -match 'Runtime started' })
        if ($started.Count -gt 0) {
            Add-Check 'PASS' 'Log shows a recent runtime start' ([string]$started[$started.Count - 1])
        } else {
            Add-Check 'WARN' 'No "Runtime started" line in the last 8 log lines' 'Check the full log if the task is otherwise running.'
        }
    }
} else {
    Add-Check 'FAIL' 'Log file not found' $logPath
}

# ---------------------------------------------------------------------------
# 2. Scheduled task
# ---------------------------------------------------------------------------
Add-Section '2. Scheduled task'

$task = $null
try {
    $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue | Select-Object -First 1
} catch {
    Add-Check 'FAIL' 'Could not query Scheduled Tasks' $_.Exception.Message
}

if (-not $task) {
    Add-Check 'FAIL' "Scheduled task '$taskName' not found" 'Run the installer again.'
} else {
    Add-Check 'PASS' "Scheduled task '$taskName' exists" ("State={0}; Author={1}" -f $task.State, $task.Author)

    $stateText = [string]$task.State
    if ($stateText -eq 'Running') {
        Add-Check 'PASS' 'Task is currently running' 'State=Running'
    } elseif ($stateText -eq 'Disabled') {
        Add-Check 'FAIL' 'Task is disabled' 'State=Disabled'
    } else {
        Add-Check 'WARN' 'Task is registered but not currently running' ("State=$stateText. Start it with: Start-ScheduledTask -TaskName $taskName")
    }

    $triggers = @($task.Triggers)
    $enabledLogon = @($triggers | Where-Object {
        $_.Enabled -and $_.CimClass -and ($_.CimClass.CimClassName -eq 'MSFT_TaskLogonTrigger')
    })
    $triggerDescriptions = @()
    foreach ($trigger in $triggers) {
        $className = ''
        if ($trigger.CimClass) { $className = $trigger.CimClass.CimClassName }
        $triggerDescriptions += ("{0} (enabled={1}, user={2})" -f $className, $trigger.Enabled, $trigger.UserId)
    }
    if ($enabledLogon.Count -gt 0) {
        Add-Check 'PASS' 'Logon trigger is configured' ($enabledLogon[0].UserId)
    } else {
        Add-Check 'FAIL' 'No enabled logon trigger found' (($triggerDescriptions -join '; '))
    }
    if ($triggers.Count -gt 0) {
        Add-Check 'INFO' 'All triggers' (($triggerDescriptions -join '; '))
    }

    $principal = $task.Principal
    Add-Check 'INFO' 'Task principal' ("User={0}; LogonType={1}; RunLevel={2}" -f $principal.UserId, $principal.LogonType, $principal.RunLevel)
    $principalMatches = $false
    if ($principal.UserId) {
        $taskUserLeaf = ([string]$principal.UserId).Split('\')[-1]
        $currentUserLeaf = ([string]$currentUser).Split('\')[-1]
        $principalMatches = ($taskUserLeaf -ieq $currentUserLeaf)
    }
    if ($principalMatches) { Add-Check 'PASS' 'Task runs as the current user' $principal.UserId }
    else { Add-Check 'WARN' 'Task principal does not obviously match the current user' ("Task user={0}; current user={1}" -f $principal.UserId, $currentUser) }

    $actions = @($task.Actions)
    if ($actions.Count -eq 0) {
        Add-Check 'FAIL' 'Task has no action' ''
    } else {
        $action = $actions[0]
        Add-Check 'INFO' 'Task action' ("{0} {1}" -f $action.Execute, $action.Arguments)

        if ($action.Execute -match 'powershell(\.exe)?$' -or $action.Execute -match 'pwsh(\.exe)?$') {
            Add-Check 'PASS' 'Task executes PowerShell' $action.Execute
        } else {
            Add-Check 'WARN' 'Task executable is not powershell.exe/pwsh.exe' ([string]$action.Execute)
        }

        $fileFromArgs = $null
        if ([string]$action.Arguments -match '-File\s+"([^"]+)"') { $fileFromArgs = $Matches[1] }
        elseif ([string]$action.Arguments -match '-File\s+(\S+)') { $fileFromArgs = $Matches[1] }
        if ($fileFromArgs -and (Test-Path -LiteralPath $fileFromArgs)) {
            $sameAsInstalled = $false
            try {
                $sameAsInstalled = ([System.IO.Path]::GetFullPath($fileFromArgs)).Equals([System.IO.Path]::GetFullPath($installedScript), [System.StringComparison]::OrdinalIgnoreCase)
            } catch { }
            if ($sameAsInstalled) { Add-Check 'PASS' 'Task launches the installed script' $fileFromArgs }
            else { Add-Check 'WARN' 'Task launches a different script path than expected' ("Task={0}; expected={1}" -f $fileFromArgs, $installedScript) }
        } else {
            Add-Check 'FAIL' 'Task does not point to an existing script file' ([string]$fileFromArgs)
        }

        $argsText = [string]$action.Arguments
        $hasRun = $argsText -match '-Run(\s|$)'
        $hasIdle = $argsText -match '-IdleSeconds\s+90(\s|$)'
        $hasNudge = $argsText -match '-NudgeIntervalSeconds\s+5(\s|$)'
        if ($hasRun -and $hasIdle -and $hasNudge) {
            Add-Check 'PASS' 'Task arguments match the default configuration' 'IdleSeconds=90, NudgeIntervalSeconds=5, -Run'
        } else {
            Add-Check 'WARN' 'Task arguments differ from defaults or are incomplete' ("-Run={0}; -IdleSeconds 90={1}; -NudgeIntervalSeconds 5={2}" -f $hasRun, $hasIdle, $hasNudge)
        }
    }

    $settings = $task.Settings
    $limit = [string]$settings.ExecutionTimeLimit
    $multi = [string]$settings.MultipleInstances
    if ($limit -eq 'PT0S') { Add-Check 'PASS' 'Task has no execution time limit' 'ExecutionTimeLimit=PT0S' }
    else { Add-Check 'WARN' 'Task has a finite execution time limit' ("ExecutionTimeLimit=$limit") }
    if ($multi -eq 'IgnoreNew') { Add-Check 'PASS' 'Task ignores duplicate starts' 'MultipleInstances=IgnoreNew' }
    else { Add-Check 'WARN' 'Task duplicate-start policy is not IgnoreNew' ("MultipleInstances=$multi") }
    Add-Check 'INFO' 'Task reliability settings' ("RestartCount={0}; RestartInterval={1}; StartWhenAvailable={2}; DisallowStartIfOnBatteries={3}; StopIfGoingOnBatteries={4}" -f $settings.RestartCount, $settings.RestartInterval, $settings.StartWhenAvailable, $settings.DisallowStartIfOnBatteries, $settings.StopIfGoingOnBatteries)
    if (($settings.DisallowStartIfOnBatteries -eq $false) -and ($settings.StopIfGoingOnBatteries -eq $false)) {
        Add-Check 'PASS' 'Task is allowed to run on battery power and will not stop when unplugged'
    } else {
        Add-Check 'WARN' 'Task may be blocked or stopped when switching to battery power' ''
    }

    try {
        $info = Get-ScheduledTaskInfo -TaskName $taskName -ErrorAction Stop
        $lastRun = 'never'
        if ($info.LastRunTime -and $info.LastRunTime.Year -gt 2000) { $lastRun = $info.LastRunTime.ToString('yyyy-MM-dd HH:mm:ss') }
        $nextRun = 'not scheduled'
        if ($info.NextRunTime -and $info.NextRunTime.Year -gt 2000) { $nextRun = $info.NextRunTime.ToString('yyyy-MM-dd HH:mm:ss') }
        $resultCode = [int64]$info.LastTaskResult
        $resultHex = '0x{0:X8}' -f $resultCode
        Add-Check 'INFO' 'Task history' ("LastRun=$lastRun; LastTaskResult=$resultCode ($resultHex); NextRun=$nextRun; MissedRuns=$($info.NumberOfMissedRuns)")

        if ($resultCode -eq 0) {
            Add-Check 'PASS' 'Last task result is success (0)' 'The task may have been stopped manually if State is not Running.'
        } elseif ($resultCode -eq 267009) {
            if ($stateText -eq 'Running') { Add-Check 'PASS' 'Task is running (LastTaskResult 267009 / 0x41301)' }
            else { Add-Check 'WARN' 'LastTaskResult is 267009 (task running) but State is not Running' ("State=$stateText") }
        } elseif ($resultCode -eq 267011) {
            Add-Check 'WARN' 'Task has not run yet (267011 / 0x41303)' 'It should start at the next logon, or run: Start-ScheduledTask -TaskName TeamsIdler'
        } elseif ($resultCode -eq 267014) {
            Add-Check 'WARN' 'Last task run was terminated by the user (267014 / 0x41306)' 'Use Start-ScheduledTask to start it again.'
        } else {
            Add-Check 'FAIL' "Task last result is not successful ($resultCode / $resultHex)" 'Check Task Scheduler history and the Teams Idler log.'
        }
    } catch {
        Add-Check 'WARN' 'Could not read Scheduled Task history' $_.Exception.Message
    }
}

# ---------------------------------------------------------------------------
# 3. Runtime process and Teams window
# ---------------------------------------------------------------------------
Add-Section '3. Runtime process and Teams'

$runtimeProcs = @()
$cimOk = $false
try {
    $allPowerShell = @(Get-CimInstance -ClassName Win32_Process -Filter "Name = 'powershell.exe' OR Name = 'pwsh.exe'" -ErrorAction Stop)
    $cimOk = $true
    $runtimeProcs = @($allPowerShell | Where-Object {
        $_.CommandLine -and ($_.CommandLine -like '*TeamsIdler.ps1*') -and ($_.CommandLine -match '\s-Run(\s|$)')
    })
} catch {
    Add-Check 'WARN' 'Could not enumerate PowerShell processes' $_.Exception.Message
}
if ($cimOk) {
    if ($runtimeProcs.Count -gt 0) {
        $procList = @()
        foreach ($proc in $runtimeProcs) { $procList += ("PID {0}" -f $proc.ProcessId) }
        Add-Check 'PASS' 'Teams Idler runtime process is running' (($procList -join ', '))
    } else {
        Add-Check 'FAIL' 'No Teams Idler runtime process is running' 'The scheduled task is not enough by itself; the hidden -Run process must be alive.'
    }
}

$teamsWindows = @()
foreach ($name in @('ms-teams', 'Msteams', 'Teams')) {
    try {
        $candidates = @(Get-Process -Name $name -ErrorAction SilentlyContinue)
        foreach ($candidate in $candidates) {
            try {
                $candidate.Refresh()
                if ($candidate.MainWindowHandle -ne [IntPtr]::Zero) {
                    $teamsWindows += [pscustomobject]@{
                        Name = $candidate.ProcessName
                        Id   = $candidate.Id
                        Title = $candidate.MainWindowTitle
                    }
                }
            } catch { }
        }
    } catch { }
}
if ($teamsWindows.Count -gt 0) {
    $descriptions = @()
    foreach ($window in $teamsWindows) { $descriptions += ("{0} (PID {1}, title '{2}')" -f $window.Name, $window.Id, $window.Title) }
    Add-Check 'INFO' 'Teams window detected' (($descriptions -join '; '))
} else {
    Add-Check 'WARN' 'No Teams window detected' 'The runtime can only focus/nudge Teams when a Teams window exists.'
}

# ---------------------------------------------------------------------------
# 4. Power and sign-in settings
# ---------------------------------------------------------------------------
Add-Section '4. Power and sign-in settings'

$powercfg = Get-Command powercfg.exe -ErrorAction SilentlyContinue
if (-not $powercfg) {
    Add-Check 'WARN' 'powercfg.exe not found' 'Skipping power-plan checks.'
} else {
    $powerChecks = @(
        [pscustomobject]@{ Label = 'Screen timeout is Never (AC and DC)'; Sub = 'SUB_VIDEO'; Setting = 'VIDEOIDLE'; Fatal = $true },
        [pscustomobject]@{ Label = 'Sleep timeout is Never (AC and DC)'; Sub = 'SUB_SLEEP'; Setting = 'STANDBYIDLE'; Fatal = $true },
        [pscustomobject]@{ Label = 'Password-on-wake (CONSOLELOCK) disabled (AC and DC)'; Sub = 'SUB_NONE'; Setting = 'CONSOLELOCK'; Fatal = $false }
    )
    foreach ($powerCheck in $powerChecks) {
        $index = Get-PowerIndex -SubAlias $powerCheck.Sub -SettingAlias $powerCheck.Setting
        if ($null -eq $index) {
            if ($powerCheck.Fatal) { Add-Check 'WARN' ("Could not read power setting {0}" -f $powerCheck.Setting) 'powercfg returned no parseable values.' }
            else { Add-Check 'INFO' ("Power setting {0} is not exposed by the current power scheme" -f $powerCheck.Setting) 'Best-effort setting; not applicable or hidden on this system.' }
        } elseif ($index.AC -eq 0 -and $index.DC -eq 0) {
            Add-Check 'PASS' $powerCheck.Label ("AC={0}; DC={1}" -f (Format-PowerValue $index.AC), (Format-PowerValue $index.DC))
        } else {
            $detail = "AC={0}; DC={1}" -f (Format-PowerValue $index.AC), (Format-PowerValue $index.DC)
            if ($powerCheck.Fatal) { Add-Check 'FAIL' $powerCheck.Label $detail }
            else { Add-Check 'WARN' $powerCheck.Label $detail }
        }
    }
}

$inactivityPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$inactivityValue = $null
try {
    $inactivityValue = (Get-ItemProperty -LiteralPath $inactivityPath -Name 'InactivityTimeoutSecs' -ErrorAction Stop).InactivityTimeoutSecs
} catch { }

if ($null -eq $inactivityValue) {
    Add-Check 'WARN' 'InactivityTimeoutSecs is not present' 'The default is effectively "no limit", but the installer normally writes 0. Group Policy may be managing this setting.'
} elseif ([int]$inactivityValue -eq 0) {
    Add-Check 'PASS' 'Automatic sign-in after inactivity is disabled' 'InactivityTimeoutSecs=0 (Never)'
} else {
    Add-Check 'FAIL' 'Automatic sign-in after inactivity is still enabled' ("InactivityTimeoutSecs=$inactivityValue seconds; run the installer again or set it to 0.")
}

$altInactivityPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'
try {
    $altValue = (Get-ItemProperty -LiteralPath $altInactivityPath -Name 'InactivityTimeoutSecs' -ErrorAction Stop).InactivityTimeoutSecs
    if ($null -ne $altValue) {
        if ([int]$altValue -eq 0) { Add-Check 'INFO' 'Alternate InactivityTimeoutSecs policy value present' ("$altInactivityPath = 0") }
        else { Add-Check 'WARN' 'Alternate InactivityTimeoutSecs policy value is nonzero' ("$altInactivityPath = $altValue. This may enforce a lock timeout.") }
    }
} catch { }

Add-Check 'INFO' 'Power/sign-in check scope' 'Checks apply to the current power scheme. Group Policy or OEM tools can override these values after setup.'

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
Add-Section 'Summary'

$passCount = @($script:Checks | Where-Object { $_.Status -eq 'PASS' }).Count
$warnCount = @($script:Checks | Where-Object { $_.Status -eq 'WARN' }).Count
$failCount = @($script:Checks | Where-Object { $_.Status -eq 'FAIL' }).Count

Add-ReportLine ("PASS={0}  WARN={1}  FAIL={2}" -f $passCount, $warnCount, $failCount)

if ($failCount -gt 0) {
    Add-ReportLine ''
    Add-ReportLine 'Failed checks:' 'Red'
    foreach ($check in @($script:Checks | Where-Object { $_.Status -eq 'FAIL' })) {
        Add-ReportLine ("  - {0}: {1}" -f $check.Name, $check.Detail) 'Red'
    }
    Add-ReportLine ''
    Add-ReportLine 'OVERALL: FAIL - Teams Idler is not fully installed/running yet.' 'Red'
    $exitCode = 1
} else {
    Add-ReportLine ''
    if ($warnCount -gt 0) {
        Add-ReportLine 'OVERALL: PASS (with warnings) - core installation checks passed; review warnings above.' 'Yellow'
    } else {
        Add-ReportLine 'OVERALL: PASS - Teams Idler appears to be installed and running correctly.' 'Green'
    }
    $exitCode = 0
}

if ($OutFile) {
    try {
        $fullOut = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)
        Set-Content -LiteralPath $fullOut -Value ($script:ReportLines -join [Environment]::NewLine) -Encoding UTF8 -ErrorAction Stop
        Write-Host ''
        Write-Host "Plain-text report saved to: $fullOut" -ForegroundColor Cyan
    } catch {
        Write-Warning "Could not write report to '$OutFile': $($_.Exception.Message)"
    }
}

exit $exitCode
