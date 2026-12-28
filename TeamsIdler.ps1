#requires -Version 5.1
<#
.SYNOPSIS
    Keeps Microsoft Teams showing Available while you are away from the keyboard.

.DESCRIPTION
    Setup (-Install):
      * Sets monitor and sleep timeouts to Never (AC and battery).
      * Disables the "require sign-in when you've been away" inactivity lock.
      * Copies this script to %LOCALAPPDATA%\TeamsIdler.
      * Registers a per-user Scheduled Task that runs at logon. A Scheduled Task is used
        instead of a Windows service because services run in Session 0 and cannot focus
        apps or move the mouse on the interactive desktop.

    Runtime (-Run):
      * Waits until the session has been idle for -IdleSeconds (default 90).
      * If a Teams window is open, brings it to the foreground and nudges the mouse
        every -NudgeIntervalSeconds (default 5).
      * As soon as real mouse or keyboard input is detected, stops nudging and waits
        for the next idle period.

.PARAMETER Install
    Install (or reinstall/update) the scheduled task and power settings.

.PARAMETER Uninstall
    Stop and remove the scheduled task and delete the install folder.
    Power and sign-in settings are not reverted.

.PARAMETER Run
    Internal runtime loop. This is what the scheduled task starts.

.EXAMPLE
    .\TeamsIdler.ps1 -Install
    Install with the defaults and start the background task immediately.

.EXAMPLE
    .\TeamsIdler.ps1 -Install -IdleSeconds 120 -NudgeIntervalSeconds 10
    Install with a 120 second idle trigger and a 10 second nudge interval.

.EXAMPLE
    .\TeamsIdler.ps1 -Uninstall
    Remove the scheduled task and installed files.
#>
[CmdletBinding()]
param(
    [switch]$Install,
    [switch]$Uninstall,
    [switch]$Run,

    [ValidateRange(10, 86400)]
    [int]$IdleSeconds = 90,

    [ValidateRange(1, 3600)]
    [int]$NudgeIntervalSeconds = 5,

    [ValidateRange(50, 60000)]
    [int]$PollMilliseconds = 200,

    [string]$TargetUser,
    [string]$InstallDir,

    # Internal: when self-elevating, the hidden elevated instance writes its console
    # output here so the original window can print it after the child exits.
    [string]$ElevationOutputFile = ''
)

$ErrorActionPreference = 'Stop'
$script:TaskName = 'TeamsIdler'
$script:AppFolderName = 'TeamsIdler'
$script:LogPath = $null

if ($env:OS -ne 'Windows_NT') {
    throw 'TeamsIdler.ps1 only runs on Windows.'
}

function Test-IsAdministrator {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-CurrentUserName {
    return [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
}

function Write-IdlerLog {
    param([string]$Message)

    if (-not $script:LogPath) { return }
    $line = '{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $Message
    try {
        Add-Content -LiteralPath $script:LogPath -Value $line -Encoding UTF8
    } catch {
        # Logging must never crash the idler.
    }
}

function Get-TeamsWindow {
    # New Teams = ms-teams, built-in Windows 11 Teams = Msteams, classic Teams = Teams.
    foreach ($name in @('ms-teams', 'Msteams', 'Teams')) {
        $processes = @(Get-Process -Name $name -ErrorAction SilentlyContinue)
        foreach ($process in $processes) {
            try {
                $process.Refresh()
                if ($process.MainWindowHandle -ne [IntPtr]::Zero) {
                    return [pscustomobject]@{
                        Handle      = $process.MainWindowHandle
                        ProcessId   = $process.Id
                        ProcessName = $process.ProcessName
                    }
                }
            } catch {
                # Process may have exited while we inspected it.
            }
        }
    }

    # Fallback for store/UWP-hosted Teams windows.
    $hosts = @(Get-Process -Name 'ApplicationFrameHost' -ErrorAction SilentlyContinue)
    foreach ($hostProcess in $hosts) {
        try {
            $hostProcess.Refresh()
            if (($hostProcess.MainWindowHandle -ne [IntPtr]::Zero) -and ($hostProcess.MainWindowTitle -match 'Teams')) {
                return [pscustomobject]@{
                    Handle      = $hostProcess.MainWindowHandle
                    ProcessId   = $hostProcess.Id
                    ProcessName = $hostProcess.ProcessName
                }
            }
        } catch {
            # Ignore windows that closed while inspecting them.
        }
    }
    return $null
}

function Stop-IdlerRuntime {
    $task = Get-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue
    if ($task) {
        try { Stop-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue } catch { }
    }

    # Stop any leftover runtime started manually or not owned by the task.
    try {
        $runtimes = Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe' OR Name = 'pwsh.exe'" -ErrorAction SilentlyContinue |
            Where-Object {
                $_.CommandLine -and
                ($_.CommandLine -like '*TeamsIdler.ps1*') -and
                ($_.CommandLine -match '\s-Run(\s|$)')
            }
        foreach ($runtime in $runtimes) {
            Stop-Process -Id $runtime.ProcessId -Force -ErrorAction SilentlyContinue
        }
    } catch {
        # Best effort only.
    }
}

function Invoke-SelfElevation {
    param(
        [string]$ScriptPath,
        [string]$ArgumentLine,
        [string]$OutputFile
    )

    if (-not $ScriptPath) {
        throw 'Cannot self-elevate because the script path is unknown. Save the script to a file and run it again.'
    }

    $exe = (Get-Process -Id $PID).Path
    try {
        # Hidden elevation: the user sees the UAC prompt, but no second terminal
        # window appears. The elevated child writes its output to OutputFile.
        $process = Start-Process -FilePath $exe -Verb RunAs -ArgumentList $ArgumentLine -WindowStyle Hidden -Wait -PassThru
    } catch {
        if ($OutputFile) { Remove-Item -LiteralPath $OutputFile -Force -ErrorAction SilentlyContinue }
        Write-Host "Elevation was cancelled or failed: $($_.Exception.Message)" -ForegroundColor Red
        exit 1
    }

    if ($OutputFile -and (Test-Path -LiteralPath $OutputFile)) {
        try {
            $captured = Get-Content -LiteralPath $OutputFile -Raw -ErrorAction Stop
            if ($captured) { Write-Host $captured.TrimEnd() }
        } catch {
            Write-Host "Elevated setup finished (exit code $($process.ExitCode)); output could not be read from $OutputFile" -ForegroundColor Yellow
        } finally {
            Remove-Item -LiteralPath $OutputFile -Force -ErrorAction SilentlyContinue
        }
    }
    exit $process.ExitCode
}

function Install-TeamsIdler {
    param(
        [string]$InstallPath,
        [string]$User,
        [int]$Idle,
        [int]$Interval,
        [int]$Poll
    )

    Write-Host "Installing Teams Idler for $User ..."

    # Stop an existing task before updating its files.
    if (Get-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue) {
        Write-Host 'Stopping the existing Teams Idler task ...'
        Stop-IdlerRuntime
        Start-Sleep -Milliseconds 500
    }

    # 1. Power settings: never sleep and never turn off the display.
    Write-Host 'Setting sleep and screen timeouts to Never (AC and battery) ...'
    $powerCommands = @(
        @('/change', 'monitor-timeout-ac', '0'),
        @('/change', 'monitor-timeout-dc', '0'),
        @('/change', 'standby-timeout-ac', '0'),
        @('/change', 'standby-timeout-dc', '0')
    )
    foreach ($powerCommand in $powerCommands) {
        & powercfg.exe @powerCommand | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Warning ("powercfg {0} failed with exit code {1}." -f ($powerCommand -join ' '), $LASTEXITCODE)
        }
    }

    # 2. Disable automatic sign-in requirement after being away.
    #    InactivityTimeoutSecs = 0 disables "Interactive logon: Machine inactivity limit".
    Write-Host 'Disabling automatic sign-in after inactivity ...'
    $policyKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    if (-not (Test-Path -LiteralPath $policyKey)) {
        New-Item -Path $policyKey -Force | Out-Null
    }
    New-ItemProperty -Path $policyKey -Name 'InactivityTimeoutSecs' -PropertyType DWord -Value 0 -Force | Out-Null

    # Best-effort: do not require a password on wakeup (CONSOLELOCK). Some managed
    # machines block this via group policy, so failures are non-fatal.
    & powercfg.exe /SETACVALUEINDEX SCHEME_CURRENT SUB_NONE CONSOLELOCK 0 2>$null | Out-Null
    & powercfg.exe /SETDCVALUEINDEX SCHEME_CURRENT SUB_NONE CONSOLELOCK 0 2>$null | Out-Null

    # 3. Copy the script into the per-user install folder.
    if (-not (Test-Path -LiteralPath $InstallPath)) {
        New-Item -ItemType Directory -Path $InstallPath -Force | Out-Null
    }
    if (-not $PSCommandPath) {
        throw 'Cannot install because the script path is unknown.'
    }

    $destination = Join-Path $InstallPath 'TeamsIdler.ps1'
    $sourceFull = [System.IO.Path]::GetFullPath($PSCommandPath)
    $destinationFull = [System.IO.Path]::GetFullPath($destination)
    if (-not $sourceFull.Equals($destinationFull, [System.StringComparison]::OrdinalIgnoreCase)) {
        Copy-Item -LiteralPath $sourceFull -Destination $destinationFull -Force
    }
    if (-not (Test-Path -LiteralPath $destinationFull)) {
        throw "Install failed: $destinationFull was not created."
    }

    # 4. Register the logon Scheduled Task. This is the user-session equivalent of a
    #    service: it starts automatically at logon, runs hidden, and can touch the desktop.
    Write-Host 'Registering the TeamsIdler scheduled task ...'
    $powershellExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $powershellExe)) {
        $powershellExe = 'powershell.exe'
    }

    $taskArguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -Run -IdleSeconds {1} -NudgeIntervalSeconds {2} -PollMilliseconds {3}' -f $destinationFull, $Idle, $Interval, $Poll

    $action = New-ScheduledTaskAction -Execute $powershellExe -Argument $taskArguments
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $User
    $principal = New-ScheduledTaskPrincipal -UserId $User -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -StartWhenAvailable `
        -ExecutionTimeLimit ([TimeSpan]::Zero) `
        -RestartCount 999 `
        -RestartInterval (New-TimeSpan -Minutes 1) `
        -MultipleInstances IgnoreNew

    Register-ScheduledTask `
        -TaskName $script:TaskName `
        -Action $action `
        -Trigger $trigger `
        -Principal $principal `
        -Settings $settings `
        -Description 'Keeps Microsoft Teams Available by focusing Teams and nudging the mouse after an idle period.' `
        -Force | Out-Null

    # 5. Start it now so no reboot/logoff is needed.
    try {
        Start-ScheduledTask -TaskName $script:TaskName
        Start-Sleep -Milliseconds 600
        $task = Get-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue
        if ($task) {
            Write-Host ("Scheduled task '{0}' is registered (state: {1})." -f $script:TaskName, $task.State)
        }
    } catch {
        Write-Warning "Task was registered but could not be started now: $($_.Exception.Message)"
    }

    Write-Host ''
    Write-Host 'Teams Idler installed.' -ForegroundColor Green
    Write-Host "  Script : $destinationFull"
    Write-Host "  Task   : $($script:TaskName) (runs at logon for $User)"
    Write-Host "  Loop   : after $Idle s idle, focus Teams and nudge every $Interval s until mouse/keyboard input"
    Write-Host "  Log    : $(Join-Path (Split-Path -Parent $destinationFull) 'teams-idler.log')"
    Write-Host ''
    Write-Host 'Uninstall with:'
    Write-Host ('  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "{0}" -Uninstall' -f $destinationFull)
    Write-Host 'Note: a sign-out or restart may be needed for the sign-in change to take effect.'
    Write-Host 'Note: uninstalling does not revert sleep/screen timeouts or sign-in settings.'
}

function Uninstall-TeamsIdler {
    param(
        [string]$InstallPath
    )

    Write-Host 'Removing Teams Idler ...'

    $task = Get-ScheduledTask -TaskName $script:TaskName -ErrorAction SilentlyContinue
    if ($task) {
        Stop-IdlerRuntime
        Unregister-ScheduledTask -TaskName $script:TaskName -Confirm:$false
        Write-Host "Scheduled task '$($script:TaskName)' removed."
    } else {
        Stop-IdlerRuntime
        Write-Host "Scheduled task '$($script:TaskName)' was not found."
    }

    Start-Sleep -Milliseconds 500

    if ($InstallPath -and (Test-Path -LiteralPath $InstallPath)) {
        try {
            Remove-Item -LiteralPath $InstallPath -Recurse -Force
            Write-Host "Removed $InstallPath."
        } catch {
            Write-Warning "Could not remove '$InstallPath': $($_.Exception.Message). Delete it manually after this command exits."
        }
    }

    Write-Host 'Uninstall complete. Sleep/screen timeouts and sign-in settings were left unchanged.' -ForegroundColor Green
}

function Invoke-TeamsIdlerRuntime {
    param(
        [int]$Idle,
        [int]$Interval,
        [int]$Poll
    )

    $logDir = $PSScriptRoot
    if (-not $logDir) {
        $logDir = Join-Path $env:LOCALAPPDATA $script:AppFolderName
    }
    if (-not (Test-Path -LiteralPath $logDir)) {
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
    }
    $script:LogPath = Join-Path $logDir 'teams-idler.log'

    # Keep the log small.
    try {
        if ((Test-Path -LiteralPath $script:LogPath) -and ((Get-Item -LiteralPath $script:LogPath).Length -gt 1MB)) {
            $oldLog = $script:LogPath + '.old'
            if (Test-Path -LiteralPath $oldLog) { Remove-Item -LiteralPath $oldLog -Force -ErrorAction SilentlyContinue }
            Move-Item -LiteralPath $script:LogPath -Destination $oldLog -Force
        }
    } catch { }

    # Only one runtime instance per logon session.
    $createdNew = $false
    $mutex = [System.Threading.Mutex]::new($true, 'Local\TeamsIdler', [ref]$createdNew)
    if (-not $createdNew) {
        $mutex.Dispose()
        return
    }

    try {
        if (-not ('TeamsIdlerNative' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class TeamsIdlerNative
{
    [StructLayout(LayoutKind.Sequential)]
    private struct LASTINPUTINFO
    {
        public uint cbSize;
        public uint dwTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct POINT
    {
        public int X;
        public int Y;
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool GetLastInputInfo(ref LASTINPUTINFO plii);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool GetCursorPos(out POINT lpPoint);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SetCursorPos(int X, int Y);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern void mouse_event(uint dwFlags, int dx, int dy, uint dwData, UIntPtr dwExtraInfo);

    [DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int nIndex);

    [DllImport("user32.dll")]
    private static extern bool IsIconic(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern bool BringWindowToTop(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [DllImport("user32.dll")]
    private static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);

    [DllImport("user32.dll")]
    private static extern void keybd_event(byte bVk, byte bScan, uint dwFlags, UIntPtr dwExtraInfo);

    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();

    public static uint GetLastInputTick()
    {
        LASTINPUTINFO lii = new LASTINPUTINFO();
        lii.cbSize = (uint)Marshal.SizeOf(typeof(LASTINPUTINFO));
        if (!GetLastInputInfo(ref lii)) return 0;
        return lii.dwTime;
    }

    public static uint GetIdleMilliseconds()
    {
        LASTINPUTINFO lii = new LASTINPUTINFO();
        lii.cbSize = (uint)Marshal.SizeOf(typeof(LASTINPUTINFO));
        if (!GetLastInputInfo(ref lii)) return 0;
        return unchecked((uint)Environment.TickCount - lii.dwTime);
    }

    public static int[] GetCursorPosition()
    {
        POINT p;
        if (!GetCursorPos(out p)) return new int[] { -1, -1 };
        return new int[] { p.X, p.Y };
    }

    public static bool Nudge()
    {
        POINT p;
        if (!GetCursorPos(out p)) return false;

        int screenWidth = GetSystemMetrics(0);
        int direction = (p.X >= screenWidth - 2) ? -1 : 1;

        // Move 1 mickey and immediately move back. SetCursorPos guarantees the
        // pointer ends exactly where it started.
        mouse_event(0x0001, direction, 0, 0, UIntPtr.Zero);
        System.Threading.Thread.Sleep(15);
        mouse_event(0x0001, -direction, 0, 0, UIntPtr.Zero);
        System.Threading.Thread.Sleep(15);
        SetCursorPos(p.X, p.Y);
        return true;
    }

    public static bool IsForeground(IntPtr hWnd)
    {
        return GetForegroundWindow() == hWnd;
    }

    public static bool FocusWindow(IntPtr hWnd)
    {
        if (hWnd == IntPtr.Zero) return false;

        if (IsIconic(hWnd)) ShowWindow(hWnd, 9);  // SW_RESTORE
        else ShowWindow(hWnd, 5);                 // SW_SHOW

        IntPtr foreground = GetForegroundWindow();
        uint foregroundPid;
        uint foregroundThread = (foreground == IntPtr.Zero) ? 0 : GetWindowThreadProcessId(foreground, out foregroundPid);
        uint targetPid;
        uint targetThread = GetWindowThreadProcessId(hWnd, out targetPid);
        uint currentThread = GetCurrentThreadId();

        bool attachedForeground = false;
        bool attachedTarget = false;
        try
        {
            if (foregroundThread != 0 && foregroundThread != currentThread)
                attachedForeground = AttachThreadInput(currentThread, foregroundThread, true);
            if (targetThread != 0 && targetThread != currentThread)
                attachedTarget = AttachThreadInput(currentThread, targetThread, true);

            BringWindowToTop(hWnd);
            SetForegroundWindow(hWnd);
        }
        finally
        {
            if (attachedTarget) AttachThreadInput(currentThread, targetThread, false);
            if (attachedForeground) AttachThreadInput(currentThread, foregroundThread, false);
        }

        if (GetForegroundWindow() != hWnd)
        {
            // Foreground-lock fallback: a harmless Alt tap lets a background
            // process hand focus to the target window.
            keybd_event(0x12, 0, 0, UIntPtr.Zero);
            keybd_event(0x12, 0, 2, UIntPtr.Zero);
            BringWindowToTop(hWnd);
            SetForegroundWindow(hWnd);
        }

        return GetForegroundWindow() == hWnd;
    }
}
'@
        }

        $idleThresholdMs = [uint32]($Idle * 1000)
        $nudgeIntervalMs = $Interval * 1000
        $pollMs = [Math]::Max(50, $Poll)

        $mode = 'Waiting'
        $armed = $true
        $expectedX = -99999
        $expectedY = -99999
        $ownInputTick = [uint32]0
        $nextNudgeAt = [DateTime]::MinValue

        Write-IdlerLog ("Runtime started (IdleSeconds={0}, NudgeIntervalSeconds={1}, PollMilliseconds={2})." -f $Idle, $Interval, $Poll)

        while ($true) {
            if ($mode -eq 'Waiting') {
                $idleMs = [TeamsIdlerNative]::GetIdleMilliseconds()

                if ($armed) {
                    if ($idleMs -ge $idleThresholdMs) {
                        $teams = Get-TeamsWindow
                        if ($null -ne $teams) {
                            $focused = [TeamsIdlerNative]::FocusWindow($teams.Handle)
                            Write-IdlerLog ("Idle {0:N0}s reached; Teams window found (pid {1}, focus={2}). Starting nudges." -f ($idleMs / 1000.0), $teams.ProcessId, $focused)
                            $mode = 'Nudging'
                            $armed = $true
                            $expectedX = -99999
                            $expectedY = -99999
                            $nextNudgeAt = [DateTime]::UtcNow
                        } else {
                            Write-IdlerLog ("Idle {0:N0}s reached; no Teams window found. Waiting for the next idle period." -f ($idleMs / 1000.0))
                            $armed = $false
                        }
                    }
                } elseif ($idleMs -lt $idleThresholdMs) {
                    $armed = $true
                }

                Start-Sleep -Milliseconds $pollMs
                continue
            }

            # Nudging mode: Teams must still have a window.
            $teams = Get-TeamsWindow
            if ($null -eq $teams) {
                Write-IdlerLog 'Teams window disappeared. Stopping nudges.'
                $mode = 'Waiting'
                $armed = $true
                $expectedX = -99999
                $expectedY = -99999
                Start-Sleep -Milliseconds $pollMs
                continue
            }

            # Detect real user input. Our own nudge changes both the cursor and the
            # last-input tick, so those two values are fingerprinted after every nudge.
            if ($expectedX -gt -99999) {
                $position = [TeamsIdlerNative]::GetCursorPosition()
                $tick = [TeamsIdlerNative]::GetLastInputTick()
                $cursorChanged = ($position[0] -ne $expectedX) -or ($position[1] -ne $expectedY)
                $tickChanged = ($tick -ne $ownInputTick)

                if ($cursorChanged -or $tickChanged) {
                    Write-IdlerLog ("User input detected (cursor={0},{1} expected={2},{3}; tick={4} own={5}). Stopping nudges." -f $position[0], $position[1], $expectedX, $expectedY, $tick, $ownInputTick)
                    $mode = 'Waiting'
                    $armed = $false
                    $expectedX = -99999
                    $expectedY = -99999
                    Start-Sleep -Milliseconds $pollMs
                    continue
                }
            }

            if ([DateTime]::UtcNow -ge $nextNudgeAt) {
                # Keep Teams in front while we are idling.
                if (-not [TeamsIdlerNative]::IsForeground($teams.Handle)) {
                    [void][TeamsIdlerNative]::FocusWindow($teams.Handle)
                }

                $beforeTick = [TeamsIdlerNative]::GetLastInputTick()
                $nudged = [TeamsIdlerNative]::Nudge()
                if (-not $nudged) {
                    Write-IdlerLog 'Mouse nudge failed. Stopping nudges.'
                    $mode = 'Waiting'
                    $armed = $true
                    $expectedX = -99999
                    $expectedY = -99999
                    Start-Sleep -Milliseconds $pollMs
                    continue
                }

                # Wait briefly for the injected input to register in GetLastInputInfo.
                $settleDeadline = [DateTime]::UtcNow.AddMilliseconds(500)
                $tickNow = [TeamsIdlerNative]::GetLastInputTick()
                while (($tickNow -eq $beforeTick) -and ([DateTime]::UtcNow -lt $settleDeadline)) {
                    Start-Sleep -Milliseconds 20
                    $tickNow = [TeamsIdlerNative]::GetLastInputTick()
                }

                $ownInputTick = [uint32]$tickNow
                $position = [TeamsIdlerNative]::GetCursorPosition()
                $expectedX = $position[0]
                $expectedY = $position[1]
                $nextNudgeAt = [DateTime]::UtcNow.AddMilliseconds($nudgeIntervalMs)
            }

            Start-Sleep -Milliseconds $pollMs
        }
    } finally {
        try { $mutex.ReleaseMutex() } catch { }
        $mutex.Dispose()
    }
}

# ---------------------------------------------------------------------------
# Main dispatch
# ---------------------------------------------------------------------------

if ($Install -or $Uninstall) {
    if (-not $TargetUser) { $TargetUser = Get-CurrentUserName }
    if (-not $InstallDir) { $InstallDir = Join-Path $env:LOCALAPPDATA $script:AppFolderName }
}

if (-not (Test-IsAdministrator) -and ($Install -or $Uninstall)) {
    $modeArguments = @()
    if ($Install) {
        $modeArguments = @(
            '-Install',
            '-IdleSeconds', "$IdleSeconds",
            '-NudgeIntervalSeconds', "$NudgeIntervalSeconds",
            '-PollMilliseconds', "$PollMilliseconds",
            '-TargetUser', $TargetUser,
            '-InstallDir', $InstallDir
        )
    } else {
        $modeArguments = @(
            '-Uninstall',
            '-TargetUser', $TargetUser,
            '-InstallDir', $InstallDir
        )
    }

    $outputFile = Join-Path ([System.IO.Path]::GetTempPath()) ('TeamsIdler-elevated-' + [guid]::NewGuid().ToString('N') + '.txt')
    $modeArguments += @('-ElevationOutputFile', $outputFile)

    $quotedArguments = foreach ($argument in $modeArguments) {
        if ($argument -match '\s') { '"' + $argument + '"' } else { $argument }
    }
    $argumentLine = '-NoProfile -ExecutionPolicy Bypass -File "' + $PSCommandPath + '" ' + ($quotedArguments -join ' ')
    Invoke-SelfElevation -ScriptPath $PSCommandPath -ArgumentLine $argumentLine -OutputFile $outputFile
}

if ($Run) {
    Invoke-TeamsIdlerRuntime -Idle $IdleSeconds -Interval $NudgeIntervalSeconds -Poll $PollMilliseconds
    exit 0
}

if ($Install) {
    if ($ElevationOutputFile) {
        $code = 0
        try {
            Install-TeamsIdler -InstallPath $InstallDir -User $TargetUser -Idle $IdleSeconds -Interval $NudgeIntervalSeconds -Poll $PollMilliseconds *>> $ElevationOutputFile
        } catch {
            try { ('ERROR: ' + $_.Exception.Message) | Out-File -LiteralPath $ElevationOutputFile -Append -Encoding Unicode -ErrorAction SilentlyContinue } catch { }
            $code = 1
        }
        exit $code
    }
    Install-TeamsIdler -InstallPath $InstallDir -User $TargetUser -Idle $IdleSeconds -Interval $NudgeIntervalSeconds -Poll $PollMilliseconds
    exit 0
}

if ($Uninstall) {
    if ($ElevationOutputFile) {
        $code = 0
        try {
            Uninstall-TeamsIdler -InstallPath $InstallDir *>> $ElevationOutputFile
        } catch {
            try { ('ERROR: ' + $_.Exception.Message) | Out-File -LiteralPath $ElevationOutputFile -Append -Encoding Unicode -ErrorAction SilentlyContinue } catch { }
            $code = 1
        }
        exit $code
    }
    Uninstall-TeamsIdler -InstallPath $InstallDir
    exit 0
}

Write-Host 'Teams Idler'
Write-Host ''
Write-Host '  -Install     Install/update and start the background task'
Write-Host '  -Uninstall   Remove the background task and installed files'
Write-Host '  -Run         Run the idler loop in the foreground (used by the task)'
Write-Host ''
Write-Host 'Options for -Install: -IdleSeconds <n>  -NudgeIntervalSeconds <n>  -PollMilliseconds <n>'
Write-Host 'Defaults: 90 second idle trigger, 5 second nudge interval.'
