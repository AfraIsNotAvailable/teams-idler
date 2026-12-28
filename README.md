# Teams Idler

A PowerShell tool for Windows that keeps Microsoft Teams showing **Available** while you are away from the keyboard, plus read-only scripts to verify the install and inventory how a PC is managed.

It works by waiting for real system idle, then bringing Teams to the foreground and nudging the mouse a pixel back and forth every few seconds. As soon as you touch the mouse or keyboard, it stops and waits for the next idle period.

> **Heads-up:** This is an unofficial presence workaround, not a Teams feature. Check that it does not conflict with your employer's or school's policies before using it. It will also pull focus to Teams after 90 seconds idle during videos, presentations, or automated runs, so stop the task when you need the desktop left alone (`Stop-ScheduledTask -TaskName TeamsIdler`; the logon task comes back after your next sign-in, or run `Start-ScheduledTask -TaskName TeamsIdler` to start it early).

## Install (one command)

Open **Windows PowerShell** (or Windows Terminal) and run:

```powershell
iwr -UseBasicParsing 'https://raw.githubusercontent.com/AfraIsNotAvailable/teams-idler/main/TeamsIdler.ps1' -OutFile "$env:TEMP\TeamsIdler.ps1"; powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\TeamsIdler.ps1" -Install
```

Approve the UAC prompt. The script installs itself, applies the settings below, registers the background task, and starts it immediately.

Requires Windows 10 or 11 with Windows PowerShell 5.1+.

### UAC and extra PowerShell windows

- **Already-elevated PowerShell:** there is no UAC prompt and **no second terminal**. Setup runs in the current window; the runtime loop runs hidden under Task Scheduler.
- **Normal (non-elevated) PowerShell:** the script self-elevates. Windows shows one UAC prompt; the elevated setup runs in a **hidden** PowerShell window, its output is printed back in your original window, and the hidden setup exits immediately. No second terminal window opens or stays behind.
- The background loop is a hidden `powershell.exe -WindowStyle Hidden` process with a hidden console host, not an interactive terminal.
- If you want to remove the extra terminal window that was left by an older version, close it once or reboot; reinstalling with the current `TeamsIdler.ps1` no longer creates it.

## What setup does

- Sets **sleep** and **screen off** timeouts to **Never** on both AC and battery (`powercfg /change ... 0`).
- Disables the automatic sign-in requirement after being away:
  - Sets `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\InactivityTimeoutSecs` to `0` ("If you've been away, when should Windows require you to sign in again?" -> **Never**). A sign-out or restart may be needed for this to take effect.
  - Best-effort: disables the password-on-wake setting (`CONSOLELOCK`) for AC and battery.
- Copies `TeamsIdler.ps1` to `%LOCALAPPDATA%\TeamsIdler\TeamsIdler.ps1`.
- Registers a per-user Scheduled Task named `TeamsIdler` that starts at logon.

### Why a Scheduled Task and not a Windows service?

A real Windows service runs in **Session 0**, which has no access to your logged-in desktop. It cannot focus Teams or move your mouse. A per-user Scheduled Task with an interactive logon token is the correct "starts automatically" equivalent for something that must interact with your desktop. It starts when you log in, runs hidden, and restarts after a minute if it crashes.

## Runtime behavior

1. Waits for the session to be idle for **90 seconds** (based on `GetLastInputInfo`).
2. If a Teams window is open (`ms-teams` for new Teams, `Msteams` for the built-in Windows 11 Teams app, or `Teams` for classic Teams), brings it to the foreground.
3. Nudges the mouse every **5 seconds**: moves it one step and immediately back to the exact same position.
4. Detects real user input by fingerprinting the cursor position and last-input timestamp after each nudge. If you move the mouse or use the keyboard, nudging stops and the idler waits for the next 90-second idle period.
5. If Teams is not open when the idle threshold is reached, nothing happens until the next idle period.

Only one copy runs per logon session.

## Files and logs

| Item | Path |
| --- | --- |
| Installed script | `%LOCALAPPDATA%\TeamsIdler\TeamsIdler.ps1` |
| Log | `%LOCALAPPDATA%\TeamsIdler\teams-idler.log` |
| Scheduled task | `TeamsIdler` |

Useful checks:

```powershell
Get-ScheduledTask -TaskName TeamsIdler | Get-ScheduledTaskInfo
Get-Content "$env:LOCALAPPDATA\TeamsIdler\teams-idler.log" -Tail 20
```

Or run the full read-only verifier below.

## Verify an installation (read-only)

`Verify-TeamsIdler.ps1` checks the installed files, the log, the `TeamsIdler` Scheduled Task (trigger, principal, action, arguments, settings, last result), the running runtime process, Teams windows, power timeouts, and `InactivityTimeoutSecs`. It needs no administrator rights, changes nothing, and opens no extra terminal.

```powershell
iwr -UseBasicParsing 'https://raw.githubusercontent.com/AfraIsNotAvailable/teams-idler/main/Verify-TeamsIdler.ps1' -OutFile "$env:TEMP\Verify-TeamsIdler.ps1"; powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\Verify-TeamsIdler.ps1"
```

Save a plain-text copy too (handy for pasting into a chat):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\Verify-TeamsIdler.ps1" -OutFile "$env:USERPROFILE\Desktop\teams-idler-verify.txt"
```

Output uses `[PASS]`, `[WARN]`, `[FAIL]`, and `[INFO]` lines, then an overall `PASS`/`FAIL`. Exit code is `0` when there are no failures, `1` otherwise.

A warning for "No Teams window detected" is normal when Teams is closed; the runtime can only nudge Teams once a Teams window is open.

## Inspect how the PC is managed (read-only)

`Get-ManagementInventory.ps1` gathers management and security posture information using ordinary built-in Windows tools and read-only cmdlets:

- Domain join, Microsoft Entra ID join, tenant details, and `dsregcmd /status` fields
- MDM enrollment registry entries (filtering out unrelated provisioning keys), `EnterpriseMgmt` tasks, Intune Management Extension, Company Portal, and PolicyManager CSP values
- Configuration Manager (SCCM/MECM) service / registry / `root/ccm` indicators
- `gpresult /r` output and explicitly configured registry policies (`SOFTWARE\Policies`, legacy `CurrentVersion\Policies`, browser policies, Windows Update policy)
- Microsoft Defender status/preferences/ASR, third-party antivirus products registered with Windows Security Center, Device Guard/VBS, AppLocker, active CodeIntegrity policy files, BitLocker, firewall profiles
- WinHTTP/WinINET proxy, network profiles, DNS suffix settings, NRPT rules, VPN profiles
- Local Administrators, enabled local users, UAC, PowerShell execution/logging policy, RDP/Remote Assistance, LAPS indicators
- Services and installed software matching common management/security/remote-support products, plus non-Microsoft scheduled tasks

Run it:

```powershell
iwr -UseBasicParsing 'https://raw.githubusercontent.com/AfraIsNotAvailable/teams-idler/main/Get-ManagementInventory.ps1' -OutFile "$env:TEMP\Get-ManagementInventory.ps1"; powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\Get-ManagementInventory.ps1" -OutFile "$env:USERPROFILE\Desktop\management-inventory.txt"
```

Run it from an **elevated** PowerShell if you also want the computer-scope `gpresult` section and BitLocker details; as a normal user those show as access denied/unavailable, which is expected.

Read-only note: the script does not change settings, install software, start/stop services, or call external hosts. It also does not attempt to evade or bypass monitoring. Any PowerShell execution can still appear in Script Block Logging, transcription, EDR, or similar controls; no script can guarantee zero logging. Some management controls are not visible from a standard user account, and missing indicators do not prove a device is unmanaged.

## Repo contents

| File | Purpose |
| --- | --- |
| `TeamsIdler.ps1` | Installer, uninstaller, and hidden runtime (`-Install`, `-Uninstall`, `-Run`) |
| `Verify-TeamsIdler.ps1` | Read-only install verification |
| `Get-ManagementInventory.ps1` | Read-only management/security posture inventory |
| `README.md` | This file |

## Custom timing

Re-run the installed script with different values. It updates the task in place:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\TeamsIdler\TeamsIdler.ps1" -Install -IdleSeconds 120 -NudgeIntervalSeconds 10
```

- `-IdleSeconds` default `90`, allowed `10`-`86400`
- `-NudgeIntervalSeconds` default `5`, allowed `1`-`3600`
- `-PollMilliseconds` default `200`, allowed `50`-`60000`

## Uninstall

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\TeamsIdler\TeamsIdler.ps1" -Uninstall
```

This stops and unregisters the task and removes `%LOCALAPPDATA%\TeamsIdler`. It does **not** revert sleep/screen timeouts or sign-in settings. Restore those in **Settings > System > Power & battery** (or **Power & sleep**) and **Settings > Accounts > Sign-in options** if desired.

## Tested on

- Windows 11 Pro 24H2 (build 26100.1742), Windows PowerShell 5.1, in a QEMU/KVM VM with UEFI and an emulated TPM 2.0.
- Install, scheduled task logon start, restart persistence, log output, `Verify-TeamsIdler.ps1`, and `Get-ManagementInventory.ps1` were exercised in that VM.

## Limitations

- Teams must be running with a window (minimized is fine). If it is fully closed or has no window, the idler does nothing.
- Teams can still override your status for meetings, calls, screen sharing, calendar events, or Out of Office.
- Locking Windows (`Win+L`) or group policies that enforce lock/sleep settings will still make you Away or Offline. Managed devices may reapply those policies after setup.
- A screen saver set to require sign-in after less than 90 seconds can lock the PC before the idler triggers.
- The script does not bypass Teams admin policies or presence controls.
- If your PC is managed by an organization, the sign-in registry change may be blocked or reverted by policy.

## License

MIT
