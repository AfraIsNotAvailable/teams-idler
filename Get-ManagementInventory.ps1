#requires -Version 5.1
<#
.SYNOPSIS
    Read-only inventory of how this Windows PC is managed (IT/MDM/domain/GPO/security agents).

.DESCRIPTION
    Collects management and security posture information using built-in Windows
    tools and standard read-only cmdlets:
      * OS / hardware identity
      * Active Directory domain join, Microsoft Entra ID join, dsregcmd details
      * MDM enrollment, Intune Management Extension, PolicyManager CSP settings
      * Configuration Manager (SCCM/MECM) client indicators
      * gpresult output and explicitly configured registry policies
      * Microsoft Defender, ASR, Device Guard/VBS, AppLocker, WDAC, BitLocker, firewall
      * Proxy, WinHTTP, DNS/NRPT, VPN profiles
      * Local administrators, UAC, PowerShell execution/logging policy, RDP
      * Security/management agent services, filtered installed software, non-Microsoft scheduled tasks

    READ-ONLY: this script does not change settings, install software, start/stop
    services, or send data anywhere. It uses ordinary, documented Windows commands.
    Any PowerShell execution can still be recorded by Script Block Logging,
    transcription, EDR, or similar controls; this script does not attempt to evade
    or bypass monitoring. Some details require administrator rights and are marked
    unavailable if access is denied.

.PARAMETER OutFile
    Optional path. When supplied, the complete plain-text report is also saved there.

.EXAMPLE
    .\Get-ManagementInventory.ps1

.EXAMPLE
    .\Get-ManagementInventory.ps1 -OutFile "$env:USERPROFILE\Desktop\management-inventory.txt"
#>
[CmdletBinding()]
param(
    [string]$OutFile
)

$ErrorActionPreference = 'Continue'
$script:ReportLines = New-Object System.Collections.ArrayList
$script:Summary = New-Object System.Collections.ArrayList
$script:SoftwarePattern = 'Intune|Configuration Manager|CrowdStrike|SentinelOne|Tanium|Qualys|Nessus|Zscaler|GlobalProtect|AnyConnect|Netskope|Umbrella|Splunk|Sysmon|Elastic|Carbon Black|Cortex|Cylance|Trellix|McAfee|Symantec|Forcepoint|VMware Horizon|Workspace ONE|AirWatch|MobileIron|BlackBerry|TeamViewer|AnyDesk|ScreenConnect|ConnectWise|NinjaOne|Atera|Kaseya|Splashtop|LogMeIn|GoTo|VNC|SolarWinds|Dameware|Lansweeper|PDQ|ManageEngine|Company Portal|LAPS|ESET|Kaspersky|Bitdefender|Norton|Avast|AVG|Malwarebytes|Sophos|Trend Micro|Webroot|F-Secure|Emsisoft|VIPRE|G Data'
$script:AgentPattern = 'intune|ccmexec|defender|windefend|sense|mssec|csagent|csfalcon|crowdstrike|sentinel|tanium|qualys|nessus|osquery|splunk|sysmon|elastic|endgame|cylance|cortex|zscaler|netskope|umbrella|globalprotect|anyconnect|pangp|velocloud|forcepoint|mcafee|trellix|carbonblack|vmware|airwatch|workspaceone|mobileiron|blackberry|laps|teamviewer|anydesk|screenconnect|connectwise|ninja|atera|kaseya|splashtop|logmein|goto|tightvnc|tvnserver|winvnc|realvnc|vncserver|veeam|druva|solarwinds|dameware|lansweeper|pdq|manageengine|jamf|kandji|addigy|filewave|eset|kaspersky|bitdefender|norton|avast|avg|malwarebytes|sophos|trendmicro|webroot|f-secure|emsisoft|vipre|gdata'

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

function Add-Item {
    param(
        [string]$Label,
        [string]$Value
    )
    if ($null -eq $Value -or "$Value" -eq '') { $Value = '(none)' }
    Add-ReportLine ("  {0}: {1}" -f $Label, $Value)
}

function Add-RawLines {
    param(
        [string[]]$Lines,
        [string]$Indent = '    '
    )
    if ($null -eq $Lines -or $Lines.Count -eq 0) {
        Add-ReportLine ($Indent + '(no output)')
        return
    }
    foreach ($line in $Lines) { Add-ReportLine ($Indent + [string]$line) }
}

function Add-Summary {
    param([string]$Text)
    [void]$script:Summary.Add($Text)
}

function Test-Command {
    param([string]$Name)
    return [bool](Get-Command $Name -ErrorAction SilentlyContinue)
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

function Format-Value {
    param($Value)
    if ($null -eq $Value) { return '(null)' }
    if ($Value -is [byte[]]) {
        return (($Value | ForEach-Object { $_.ToString('x2') }) -join ' ')
    }
    if ($Value -is [array]) {
        return (($Value | ForEach-Object { [string]$_ }) -join '; ')
    }
    return [string]$Value
}

function Get-DisplayRegistryPath {
    param([string]$Path)
    return $Path.Replace('HKLM:\', 'HKLM\').Replace('HKCU:\', 'HKCU\')
}

function Get-RegValue {
    param(
        [string]$Path,
        [string]$Name
    )
    try {
        return (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name
    } catch {
        return $null
    }
}

function Get-RegValues {
    param([string]$Path)
    $result = New-Object System.Collections.ArrayList
    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    try {
        $key = Get-Item -LiteralPath $Path -ErrorAction Stop
        foreach ($name in @($key.GetValueNames())) {
            $value = $null
            try { $value = $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } catch { }
            $displayName = $name
            if (-not $displayName) { $displayName = '(default)' }
            [void]$result.Add([pscustomobject]@{
                Name  = $displayName
                Value = (Format-Value $value)
            })
        }
    } catch { }
    return @($result)
}

function Get-PolicyEntries {
    param([string]$Path)
    $entries = New-Object System.Collections.ArrayList
    if (-not (Test-Path -LiteralPath $Path)) { return @() }

    $keys = New-Object System.Collections.ArrayList
    try { [void]$keys.Add((Get-Item -LiteralPath $Path -ErrorAction Stop)) } catch { }
    try {
        foreach ($child in @(Get-ChildItem -LiteralPath $Path -Recurse -ErrorAction SilentlyContinue)) {
            [void]$keys.Add($child)
        }
    } catch { }

    foreach ($key in $keys) {
        $displayKey = $key.Name.Replace('HKEY_LOCAL_MACHINE', 'HKLM').Replace('HKEY_CURRENT_USER', 'HKCU')
        $names = @()
        try { $names = @($key.GetValueNames()) } catch { }
        foreach ($name in $names) {
            $value = $null
            try { $value = $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } catch { }
            $displayName = $name
            if (-not $displayName) { $displayName = '(default)' }
            [void]$entries.Add([pscustomobject]@{
                Path  = $displayKey
                Name  = $displayName
                Value = (Format-Value $value)
            })
        }
    }
    return @($entries | Sort-Object Path, Name)
}

function Invoke-NativeLines {
    param(
        [string]$FilePath,
        [string[]]$Arguments = @()
    )
    try {
        $output = @(& $FilePath @Arguments 2>&1 | ForEach-Object { [string]$_ })
        return $output
    } catch {
        return @("(failed: $($_.Exception.Message))")
    }
}

$now = Get-Date
$currentUser = "$env:USERDOMAIN\$env:USERNAME"
try { $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name } catch { }

Add-ReportLine 'Management Inventory (Read-Only)' 'Cyan'
Add-ReportLine ("Generated  : {0:yyyy-MM-dd HH:mm:ss}" -f $now)
Add-ReportLine ("Computer   : {0}" -f $env:COMPUTERNAME)
Add-ReportLine ("User       : {0} (admin={1})" -f $currentUser, (Test-IsAdministrator))
Add-ReportLine 'Mode       : strictly read-only; no settings changed, no software installed, no external network calls'
Add-ReportLine 'Note       : any PowerShell run may be logged by Script Block Logging/EDR. This script uses no evasion.'

# ---------------------------------------------------------------------------
# 1. System identity
# ---------------------------------------------------------------------------
Add-Section '1. System identity'

$os = $null
$cs = $null
$bios = $null
try { $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop } catch { Add-ReportLine ("  Win32_OperatingSystem unavailable: " + $_.Exception.Message) }
try { $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop } catch { Add-ReportLine ("  Win32_ComputerSystem unavailable: " + $_.Exception.Message) }
try { $bios = Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop } catch { }

if ($os) {
    Add-Item 'OS' ("{0} | Version {1} | Build {2}" -f $os.Caption, $os.Version, $os.BuildNumber)
    try { Add-Item 'OS install date' $os.InstallDate.ToString('yyyy-MM-dd HH:mm:ss') } catch { }
    try { Add-Item 'Last boot' $os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm:ss') } catch { }
    Add-Item 'Architecture' $os.OSArchitecture
}
$cvPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$displayVersion = Get-RegValue $cvPath 'DisplayVersion'
$ubr = Get-RegValue $cvPath 'UBR'
$editionId = Get-RegValue $cvPath 'EditionID'
Add-Item 'Windows registry identity' ("EditionID={0}; DisplayVersion={1}; UBR={2}" -f $editionId, $displayVersion, $ubr)

if ($cs) {
    Add-Item 'Manufacturer / model' ("{0} / {1}" -f $cs.Manufacturer, $cs.Model)
    if ($cs.PartOfDomain) { Add-Item 'Domain' ("{0} (PartOfDomain=True)" -f $cs.Domain) }
    else { Add-Item 'Workgroup' ("{0} (PartOfDomain=False)" -f $cs.Domain) }
}
if ($bios) {
    Add-Item 'BIOS' ("{0} {1}" -f $bios.Manufacturer, $bios.SMBIOSBIOSVersion)
}

# ---------------------------------------------------------------------------
# 2. Domain / Entra ID join
# ---------------------------------------------------------------------------
Add-Section '2. Domain, Microsoft Entra ID, and workplace join'

$dsregFound = @{}
$dsregKeys = @('AzureAdJoined', 'EnterpriseJoined', 'DomainJoined', 'WorkplaceJoined', 'TenantName', 'TenantId', 'Idp', 'MdmUrl', 'MdmComplianceUrl', 'SettingsUrl', 'AzureAdPrt', 'TpmProtected', 'NgcSet')
if (Test-Command 'dsregcmd.exe') {
    $dsregOutput = @(Invoke-NativeLines 'dsregcmd.exe' @('/status'))
    foreach ($line in $dsregOutput) {
        if ("$line" -match '^\s*([A-Za-z0-9]+)\s*:\s*(.*?)\s*$') {
            $key = $Matches[1]
            $value = $Matches[2]
            if ($dsregKeys -contains $key) { $dsregFound[$key] = $value }
        }
    }
    if ($dsregFound.Count -eq 0) {
        Add-ReportLine '  dsregcmd /status returned no recognized fields. Raw output:'
        Add-RawLines $dsregOutput
    } else {
        foreach ($key in $dsregKeys) {
            if ($dsregFound.ContainsKey($key)) { Add-Item $key $dsregFound[$key] }
        }
    }
} else {
    Add-ReportLine '  dsregcmd.exe is not available.'
}

$domJoined = $dsregFound['DomainJoined']
$aadJoined = $dsregFound['AzureAdJoined']
if ($aadJoined -eq 'YES' -and $domJoined -eq 'YES') { Add-Summary 'Join: Hybrid Microsoft Entra ID joined (AD domain + Entra ID)' }
elseif ($aadJoined -eq 'YES') { Add-Summary 'Join: Microsoft Entra ID joined' }
elseif ($domJoined -eq 'YES') { Add-Summary 'Join: Active Directory domain joined' }
elseif ($dsregFound.ContainsKey('DomainJoined') -or $dsregFound.ContainsKey('AzureAdJoined')) { Add-Summary 'Join: neither AD domain-joined nor Entra ID-joined' }
if ($dsregFound['TenantName']) { Add-Summary ("Entra tenant: {0} ({1})" -f $dsregFound['TenantName'], $dsregFound['TenantId']) }
if ($dsregFound['MdmUrl']) { Add-Summary ("MDM URL advertised by dsregcmd: {0}" -f $dsregFound['MdmUrl']) }

# ---------------------------------------------------------------------------
# 3. MDM, Intune, PolicyManager
# ---------------------------------------------------------------------------
Add-Section '3. MDM / Intune enrollment'

$enrollmentRoot = 'HKLM:\SOFTWARE\Microsoft\Enrollments'
$mdmEnrollmentCount = 0
$ignoredEnrollmentCount = 0
if (Test-Path -LiteralPath $enrollmentRoot) {
    $enrollmentKeys = @(Get-ChildItem -LiteralPath $enrollmentRoot -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' })
    foreach ($enrollmentKey in $enrollmentKeys) {
        $enrollmentPath = Join-Path $enrollmentRoot $enrollmentKey.PSChildName
        $providerId = Get-RegValue $enrollmentPath 'ProviderID'
        $enrollmentType = Get-RegValue $enrollmentPath 'EnrollmentType'
        $discoveryUrl = Get-RegValue $enrollmentPath 'DiscoveryServiceFullURL'
        $upnValue = Get-RegValue $enrollmentPath 'UPN'

        # Real MDM/Intune enrollment uses ProviderID "MS DM Server" / EnrollmentType 6.
        # A fresh Windows install also contains many unrelated provisioning/authority keys.
        $isMdmEnrollment = ($providerId -eq 'MS DM Server') -or ("$enrollmentType" -eq '6') -or ($discoveryUrl) -or ($upnValue)
        if (-not $isMdmEnrollment) {
            $ignoredEnrollmentCount++
            continue
        }

        Add-ReportLine ("  MDM enrollment key: " + $enrollmentKey.PSChildName)
        foreach ($name in @('ProviderID', 'EnrollmentType', 'EnrollmentState', 'UPN', 'TenantId', 'DiscoveryServiceFullURL', 'IsMdm', 'EnrollmentTypeVersion', 'AADResourceID')) {
            $value = Get-RegValue $enrollmentPath $name
            if ($null -ne $value) {
                Add-ReportLine ("    {0} = {1}" -f $name, (Format-Value $value))
            }
        }
        $mdmEnrollmentCount++
    }
}
if ($ignoredEnrollmentCount -gt 0) {
    Add-ReportLine ("  (ignored {0} non-MDM provisioning/authority enrollment key(s) under HKLM\SOFTWARE\Microsoft\Enrollments)" -f $ignoredEnrollmentCount)
}
if ($mdmEnrollmentCount -eq 0) {
    Add-ReportLine '  No active MDM enrollment key found (ProviderID "MS DM Server", EnrollmentType 6, or discovery URL/UPN).'
} else {
    Add-Summary ("MDM enrollment registry entries: {0}" -f $mdmEnrollmentCount)
}

$mdmTaskCount = 0
try {
    $allScheduledTasks = @(Get-ScheduledTask -ErrorAction Stop)
    $mdmTasks = @($allScheduledTasks | Where-Object { $_.TaskPath -like '\Microsoft\Windows\EnterpriseMgmt\*' })
    $mdmTaskCount = $mdmTasks.Count
    if ($mdmTaskCount -gt 0) {
        $taskTexts = @()
        foreach ($task in $mdmTasks) { $taskTexts += ("{0}{1} [{2}]" -f $task.TaskPath, $task.TaskName, $task.State) }
        Add-Item 'MDM scheduled tasks' (($taskTexts -join '; '))
        Add-Summary ("MDM policy tasks present: {0}" -f $mdmTaskCount)
    } else {
        Add-ReportLine '  MDM scheduled tasks: none under \Microsoft\Windows\EnterpriseMgmt\*'
    }
} catch {
    Add-ReportLine ("  MDM scheduled tasks: unavailable (" + $_.Exception.Message + ")")
}

$intuneService = $null
try { $intuneService = Get-Service -Name 'IntuneManagementExtension' -ErrorAction SilentlyContinue } catch { }
if ($intuneService) {
    Add-Item 'Intune Management Extension service' ("Status={0}; StartType={1}; DisplayName={2}" -f $intuneService.Status, $intuneService.StartType, $intuneService.DisplayName)
    Add-Summary ("Intune Management Extension service: {0}" -f $intuneService.Status)
} else {
    Add-ReportLine '  Intune Management Extension service: not found'
}

$intunePaths = @()
if ($env:ProgramFiles) { $intunePaths += (Join-Path $env:ProgramFiles 'Microsoft Intune Management Extension') }
if (${env:ProgramFiles(x86)}) { $intunePaths += (Join-Path ${env:ProgramFiles(x86)} 'Microsoft Intune Management Extension') }
$intunePathFound = @()
foreach ($candidate in $intunePaths) { if (Test-Path -LiteralPath $candidate) { $intunePathFound += $candidate } }
if ($intunePathFound.Count -gt 0) {
    Add-Item 'Intune Management Extension folder' (($intunePathFound -join '; '))
    Add-Summary 'Intune Management Extension files present on disk'
} else {
    Add-ReportLine '  Intune Management Extension folder: not found'
}

try {
    $companyPortal = @(Get-AppxPackage -Name '*CompanyPortal*' -ErrorAction SilentlyContinue)
    if ($companyPortal.Count -gt 0) {
        foreach ($pkg in $companyPortal) { Add-Item 'Company Portal app' ("{0} {1} ({2})" -f $pkg.Name, $pkg.Version, $pkg.Architecture) }
        Add-Summary 'Company Portal app installed'
    } else {
        Add-ReportLine '  Company Portal app: not found for this user'
    }
} catch { }

$pmValueCount = 0
foreach ($pmPath in @('HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device', 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\user')) {
    if (-not (Test-Path -LiteralPath $pmPath)) { continue }
    $areas = @(Get-ChildItem -LiteralPath $pmPath -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -ine 'knobs' })
    if ($areas.Count -eq 0) { continue }
    $printedHeader = $false
    foreach ($area in ($areas | Sort-Object PSChildName)) {
        $areaPath = Join-Path $pmPath $area.PSChildName
        foreach ($value in @(Get-RegValues $areaPath)) {
            if ($value.Name -match '_ProviderSet$|_WinningProvider$') { continue }
            if (-not $printedHeader) {
                Add-ReportLine ("  PolicyManager CSP area values ({0}):" -f (Get-DisplayRegistryPath $pmPath))
                $printedHeader = $true
            }
            Add-ReportLine ("    {0}\{1} = {2}" -f $area.PSChildName, $value.Name, $value.Value)
            $pmValueCount++
        }
    }
}
if ($pmValueCount -gt 0) {
    Add-Item 'PolicyManager CSP values total' $pmValueCount
    Add-Summary ("PolicyManager (MDM/Intune) configured values: {0}" -f $pmValueCount)
} else {
    Add-ReportLine '  PolicyManager current/device and current/user: no configured values found (internal "knobs" defaults ignored)'
}

# ---------------------------------------------------------------------------
# 4. Configuration Manager (SCCM/MECM)
# ---------------------------------------------------------------------------
Add-Section '4. Configuration Manager (SCCM/MECM)'

$ccmFound = $false
$ccmService = $null
try { $ccmService = Get-Service -Name 'CcmExec' -ErrorAction SilentlyContinue } catch { }
if ($ccmService) {
    Add-Item 'CcmExec service' ("Status={0}; StartType={1}; DisplayName={2}" -f $ccmService.Status, $ccmService.StartType, $ccmService.DisplayName)
    $ccmFound = $true
} else {
    Add-ReportLine '  CcmExec service: not found'
}

$ccmPropsPath = 'HKLM:\SOFTWARE\Microsoft\SMS\Client\Configuration\Client Properties'
if (Test-Path -LiteralPath $ccmPropsPath) {
    Add-ReportLine '  Client Properties registry values:'
    foreach ($value in @(Get-RegValues $ccmPropsPath)) {
        Add-ReportLine ("    {0} = {1}" -f $value.Name, $value.Value)
    }
    $ccmFound = $true
} else {
    Add-ReportLine '  SMS Client Properties registry key: not found'
}

try {
    $smsClient = Get-CimInstance -Namespace 'root/ccm' -ClassName 'SMS_Client' -ErrorAction Stop | Select-Object -First 1
    if ($smsClient) {
        Add-Item 'root/ccm SMS_Client' 'present'
        foreach ($prop in $smsClient.PSObject.Properties) {
            if ($prop.Name -notmatch '^Cim' -and $prop.Name -notin @('PSComputerName', 'CimClass', 'CimInstanceProperties', 'CimSystemProperties')) {
                Add-ReportLine ("    {0} = {1}" -f $prop.Name, (Format-Value $prop.Value))
            }
        }
        $ccmFound = $true
    }
} catch {
    if ($ccmFound) { Add-ReportLine ("  root/ccm namespace: unavailable (" + $_.Exception.Message + ")") }
}
if ($ccmFound) { Add-Summary 'Configuration Manager (SCCM/MECM) client indicators found' }

# ---------------------------------------------------------------------------
# 5. Group Policy and registry policies
# ---------------------------------------------------------------------------
Add-Section '5. Group Policy and registry policies'

if (Test-Command 'gpresult.exe') {
    Add-ReportLine '  --- gpresult /scope computer /r (computer scope needs elevation; Access Denied is expected otherwise) ---' 'Gray'
    Add-RawLines (Invoke-NativeLines 'gpresult.exe' @('/scope', 'computer', '/r'))
    Add-ReportLine '  --- gpresult /scope user /r ---' 'Gray'
    Add-RawLines (Invoke-NativeLines 'gpresult.exe' @('/scope', 'user', '/r'))
} else {
    Add-ReportLine '  gpresult.exe is not available.'
}

$policyRoots = @(
    'HKLM:\SOFTWARE\Policies',
    'HKCU:\SOFTWARE\Policies',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies'
)
$softwarePolicyValues = 0
$legacyPolicyValues = 0
foreach ($root in $policyRoots) {
    $entries = @(Get-PolicyEntries $root)
    if ($root -like '*\SOFTWARE\Policies') { $softwarePolicyValues += $entries.Count }
    else { $legacyPolicyValues += $entries.Count }
    Add-ReportLine ("  --- {0} ({1} configured value(s)) ---" -f (Get-DisplayRegistryPath $root), $entries.Count) 'Gray'
    if ($entries.Count -eq 0) {
        Add-ReportLine '    (no explicit values)'
    } else {
        foreach ($entry in $entries) {
            Add-ReportLine ("    {0}\{1} = {2}" -f $entry.Path, $entry.Name, $entry.Value)
        }
    }
}
if (($softwarePolicyValues + $legacyPolicyValues) -gt 0) {
    Add-Summary ("Policy values enumerated: SOFTWARE\Policies={0}, legacy CurrentVersion\Policies={1} (includes Windows default policy keys; review the list)" -f $softwarePolicyValues, $legacyPolicyValues)
}

$wuPolicyFound = $false
Add-ReportLine '  --- Windows Update policy keys ---' 'Gray'
foreach ($wuPath in @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU')) {
    if (-not (Test-Path -LiteralPath $wuPath)) { continue }
    foreach ($value in @(Get-RegValues $wuPath)) {
        Add-ReportLine ("    {0}\{1} = {2}" -f (Get-DisplayRegistryPath $wuPath), $value.Name, $value.Value)
        $wuPolicyFound = $true
    }
}
if (-not $wuPolicyFound) { Add-ReportLine '    (none configured)' }
else { Add-Summary 'Windows Update for Business / WSUS policy configured' }

# ---------------------------------------------------------------------------
# 6. Defender, Device Guard, AppLocker, WDAC, BitLocker, firewall
# ---------------------------------------------------------------------------
Add-Section '6. Security and application control'

Add-ReportLine '  --- Antivirus products registered with Windows Security Center ---' 'Gray'
try {
    $avProducts = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName 'AntiVirusProduct' -ErrorAction Stop)
    if ($avProducts.Count -eq 0) {
        Add-ReportLine '    (none registered)'
    } else {
        $avNames = @()
        foreach ($av in $avProducts) {
            $stateHex = 'unknown'
            try { $stateHex = '0x{0:X8}' -f [uint32]$av.productState } catch { }
            Add-ReportLine ("    {0} | productState={1} | exe={2}" -f $av.displayName, $stateHex, $av.pathToSignedProductExe)
            $avNames += [string]$av.displayName
        }
        Add-Summary ("Antivirus products registered with Security Center: {0}" -f ($avNames -join ', '))
    }
} catch {
    Add-ReportLine ("    unavailable: " + $_.Exception.Message)
}

if (Test-Command 'Get-MpComputerStatus') {
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        $tamperText = 'unknown'
        if ($mp.PSObject.Properties['IsTamperProtected'] -and $null -ne $mp.IsTamperProtected) { $tamperText = [string]$mp.IsTamperProtected }
        elseif ($mp.PSObject.Properties['TamperProtected'] -and $null -ne $mp.TamperProtected) { $tamperText = [string]$mp.TamperProtected }
        Add-Item 'Defender status' ("AMServiceEnabled={0}; AntivirusEnabled={1}; RealTimeProtectionEnabled={2}; BehaviorMonitorEnabled={3}; IoavProtectionEnabled={4}; IsTamperProtected={5}" -f $mp.AMServiceEnabled, $mp.AntivirusEnabled, $mp.RealTimeProtectionEnabled, $mp.BehaviorMonitorEnabled, $mp.IoavProtectionEnabled, $tamperText)
        Add-Item 'Defender signatures' ("{0} (updated {1}); Engine {2}" -f $mp.AntivirusSignatureVersion, $mp.AntivirusSignatureLastUpdated, $mp.AMEngineVersion)
    } catch {
        Add-ReportLine ("  Defender status unavailable: " + $_.Exception.Message)
    }
} else {
    Add-ReportLine '  Get-MpComputerStatus is not available on this system.'
}

if (Test-Command 'Get-MpPreference') {
    try {
        $pref = Get-MpPreference -ErrorAction Stop
        $prefNames = @('DisableRealtimeMonitoring', 'MAPSReporting', 'SubmitSamplesConsent', 'PUAProtection', 'EnableControlledFolderAccess', 'CloudBlockLevel', 'EnableNetworkProtection')
        $parts = @()
        foreach ($name in $prefNames) {
            if ($pref.PSObject.Properties[$name]) { $parts += ("{0}={1}" -f $name, (Format-Value $pref.$name)) }
        }
        Add-Item 'Defender preferences' (($parts -join '; '))
        $asrIds = @()
        $asrActions = @()
        if ($pref.PSObject.Properties['AttackSurfaceReductionRules_Ids'] -and $null -ne $pref.AttackSurfaceReductionRules_Ids) { $asrIds = @($pref.AttackSurfaceReductionRules_Ids) }
        if ($pref.PSObject.Properties['AttackSurfaceReductionRules_Actions'] -and $null -ne $pref.AttackSurfaceReductionRules_Actions) { $asrActions = @($pref.AttackSurfaceReductionRules_Actions) }
        Add-Item 'ASR rules configured' ([string]$asrIds.Count)
        if ($asrIds.Count -gt 0) {
            Add-Summary ("Defender ASR rules configured: {0}" -f $asrIds.Count)
            for ($i = 0; $i -lt $asrIds.Count; $i++) {
                $actionText = 'unknown'
                if ($i -lt $asrActions.Count) { $actionText = [string]$asrActions[$i] }
                Add-ReportLine ("    ASR {0} -> action {1}" -f $asrIds[$i], $actionText)
            }
        }
    } catch {
        Add-ReportLine ("  Defender preferences unavailable: " + $_.Exception.Message)
    }
} else {
    Add-ReportLine '  Get-MpPreference is not available on this system.'
}

try {
    $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName 'Win32_DeviceGuard' -ErrorAction Stop
    Add-Item 'Device Guard / VBS' ("VBSStatus={0}; SecurityServicesConfigured=[{1}]; SecurityServicesRunning=[{2}]; CodeIntegrityEnforcement={3}; UsermodeCodeIntegrityEnforcement={4}" -f $dg.VirtualizationBasedSecurityStatus, (Format-Value $dg.SecurityServicesConfigured), (Format-Value $dg.SecurityServicesRunning), $dg.CodeIntegrityPolicyEnforcementStatus, $dg.UsermodeCodeIntegrityPolicyEnforcementStatus)
} catch {
    Add-ReportLine ("  Device Guard/VBS WMI: unavailable (" + $_.Exception.Message + ")")
}

if (Test-Command 'Get-AppLockerPolicy') {
    try {
        $appLockerXmlText = Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop
        $appLockerXml = [xml]$appLockerXmlText
        $collections = @($appLockerXml.AppLockerPolicy.RuleCollection)
        if ($collections.Count -eq 0 -or $null -eq $appLockerXml.AppLockerPolicy.RuleCollection) {
            Add-Item 'AppLocker' 'no effective rule collections'
        } else {
            foreach ($collection in $collections) {
                $ruleCount = 0
                if ($collection.Rule) { $ruleCount = @($collection.Rule).Count }
                Add-ReportLine ("    AppLocker collection Type={0}; EnforcementMode={1}; Rules={2}" -f $collection.Type, $collection.EnforcementMode, $ruleCount)
            }
        }
    } catch {
        Add-ReportLine ("  AppLocker policy: unavailable (" + $_.Exception.Message + ")")
    }
} else {
    Add-ReportLine '  AppLocker cmdlets are not available on this edition (or module not loaded).'
}
$srpPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SrpV2'
if (Test-Path -LiteralPath $srpPath) {
    $srpCount = @(Get-PolicyEntries $srpPath).Count
    Add-Item 'AppLocker/SRP policy registry' ("SrpV2 present ({0} value(s))" -f $srpCount)
} else {
    Add-ReportLine '  AppLocker/SRP policy registry key: not present'
}

$wdacDir = $null
if ($env:SystemRoot) { $wdacDir = Join-Path $env:SystemRoot 'System32\CodeIntegrity\CiPolicies\Active' }
if ($wdacDir -and (Test-Path -LiteralPath $wdacDir)) {
    $wdacFiles = @(Get-ChildItem -LiteralPath $wdacDir -File -ErrorAction SilentlyContinue)
    if ($wdacFiles.Count -eq 0) { Add-ReportLine '  WDAC active policy files: none' }
    else {
        Add-Item 'WDAC active policy files' ("{0} file(s): {1}" -f $wdacFiles.Count, (($wdacFiles | ForEach-Object { $_.Name }) -join ', '))
        Add-ReportLine '    (Windows ships inbox CodeIntegrity policies; files here are not necessarily deployed by IT)'
    }
} else {
    Add-ReportLine '  WDAC active policy directory: not present'
}
if (Test-Command 'CiTool.exe') {
    # CiTool.exe -lp can block waiting for elevation or input on some systems, so it is
    # intentionally not invoked. Active WDAC policy files are listed above instead.
    Add-ReportLine '  (CiTool.exe was not run to keep this script strictly non-blocking; see WDAC active policy files above)'
}

if (Test-Command 'Get-BitLockerVolume') {
    try {
        $systemDrive = $env:SystemDrive
        $bl = Get-BitLockerVolume -MountPoint $systemDrive -ErrorAction Stop
        Add-Item 'BitLocker system volume' ("MountPoint={0}; VolumeStatus={1}; ProtectionStatus={2}; EncryptionMethod={3}; EncryptionPercentage={4}" -f $bl.MountPoint, $bl.VolumeStatus, $bl.ProtectionStatus, $bl.EncryptionMethod, $bl.EncryptionPercentage)
    } catch {
        Add-ReportLine ("  BitLocker volume info unavailable (often needs elevation): " + $_.Exception.Message)
    }
} else {
    Add-ReportLine '  Get-BitLockerVolume is not available on this system.'
}

if (Test-Command 'Get-NetFirewallProfile') {
    try {
        foreach ($profile in @(Get-NetFirewallProfile -ErrorAction Stop)) {
            Add-ReportLine ("    Firewall {0}: Enabled={1}; DefaultInbound={2}; DefaultOutbound={3}" -f $profile.Name, $profile.Enabled, $profile.DefaultInboundAction, $profile.DefaultOutboundAction)
        }
    } catch {
        Add-ReportLine ("  Firewall profiles unavailable: " + $_.Exception.Message)
    }
}

# ---------------------------------------------------------------------------
# 7. Network, proxy, DNS, VPN
# ---------------------------------------------------------------------------
Add-Section '7. Network, proxy, DNS, and VPN'

Add-ReportLine '  --- netsh winhttp show proxy ---' 'Gray'
Add-RawLines (Invoke-NativeLines 'netsh.exe' @('winhttp', 'show', 'proxy'))

$inetPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$proxyEnable = Get-RegValue $inetPath 'ProxyEnable'
$proxyServer = Get-RegValue $inetPath 'ProxyServer'
$autoConfigUrl = Get-RegValue $inetPath 'AutoConfigURL'
Add-Item 'User proxy (WinINET)' ("ProxyEnable={0}; ProxyServer={1}; AutoConfigURL={2}" -f $proxyEnable, $proxyServer, $autoConfigUrl)
if (($proxyEnable -eq 1) -or ($proxyServer) -or ($autoConfigUrl)) { Add-Summary 'User/browser proxy configured' }

if (Test-Command 'Get-NetConnectionProfile') {
    try {
        foreach ($np in @(Get-NetConnectionProfile -ErrorAction Stop)) {
            Add-ReportLine ("    Network {0} ({1}): Category={2}; IPv4={3}" -f $np.Name, $np.InterfaceAlias, $np.NetworkCategory, $np.IPv4Connectivity)
        }
    } catch { Add-ReportLine ("  Network profiles unavailable: " + $_.Exception.Message) }
}

if (Test-Command 'Get-DnsClientGlobalSetting') {
    try {
        $dns = Get-DnsClientGlobalSetting -ErrorAction Stop
        Add-Item 'DNS suffix search list' (Format-Value $dns.SuffixSearchList)
        Add-Item 'DNS devolution' ("UseDevolution={0}" -f $dns.UseDevolution)
    } catch { Add-ReportLine ("  DNS global settings unavailable: " + $_.Exception.Message) }
}

$nrptRules = @()
if (Test-Command 'Get-DnsClientNrptPolicy') {
    try { $nrptRules = @(Get-DnsClientNrptPolicy -ErrorAction SilentlyContinue) } catch { }
}
if ($nrptRules.Count -gt 0) {
    Add-Item 'DNS NRPT rules' ("{0} rule(s)" -f $nrptRules.Count)
    foreach ($rule in $nrptRules) {
        Add-ReportLine ("    Namespace={0}; NameServers={1}; DnsSecValidationRequired={2}" -f $rule.Namespace, (Format-Value $rule.NameServers), $rule.DnsSecValidationRequired)
    }
    Add-Summary ("DNS NRPT policy rules: {0}" -f $nrptRules.Count)
} else {
    Add-ReportLine '  DNS NRPT rules: none'
}

$vpnProfiles = @()
if (Test-Command 'Get-VpnConnection') {
    try { $vpnProfiles += @(Get-VpnConnection -ErrorAction SilentlyContinue) } catch { }
    try { $vpnProfiles += @(Get-VpnConnection -AllUserConnection -ErrorAction SilentlyContinue) } catch { }
}
$vpnProfiles = @($vpnProfiles | Sort-Object Name -Unique)
if ($vpnProfiles.Count -gt 0) {
    foreach ($vpn in $vpnProfiles) {
        Add-ReportLine ("    VPN {0}: Server={1}; TunnelType={2}; SplitTunneling={3}; Status={4}" -f $vpn.Name, $vpn.ServerAddress, $vpn.TunnelType, $vpn.SplitTunneling, $vpn.ConnectionStatus)
    }
    Add-Summary ("VPN profiles: {0}" -f $vpnProfiles.Count)
} else {
    Add-ReportLine '  VPN profiles: none'
}

# ---------------------------------------------------------------------------
# 8. Accounts, UAC, PowerShell policy, remote access
# ---------------------------------------------------------------------------
Add-Section '8. Accounts, UAC, PowerShell policy, and remote access'

Add-ReportLine '  --- Local Administrators group ---' 'Gray'
try {
    $adminGroup = Get-LocalGroup -SID ([System.Security.Principal.SecurityIdentifier]'S-1-5-32-544') -ErrorAction Stop
    $adminMembers = @(Get-LocalGroupMember -Group $adminGroup.Name -ErrorAction Stop)
    foreach ($member in $adminMembers) {
        Add-ReportLine ("    {0} (class={1}, source={2})" -f $member.Name, $member.ObjectClass, $member.PrincipalSource)
    }
} catch {
    Add-ReportLine ("    unavailable: " + $_.Exception.Message)
}

try {
    $enabledUsers = @(Get-LocalUser -ErrorAction Stop | Where-Object { $_.Enabled } | Sort-Object Name)
    $userNames = @()
    foreach ($u in $enabledUsers) { $userNames += ("{0} (lastlogon={1})" -f $u.Name, $u.LastLogon) }
    Add-Item 'Enabled local users' (($userNames -join '; '))
} catch {
    Add-ReportLine ("  Local users unavailable: " + $_.Exception.Message)
}

$uacPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
Add-Item 'UAC settings' ("EnableLUA={0}; ConsentPromptBehaviorAdmin={1}; PromptOnSecureDesktop={2}; FilterAdministratorToken={3}; LocalAccountTokenFilterPolicy={4}" -f (Get-RegValue $uacPath 'EnableLUA'), (Get-RegValue $uacPath 'ConsentPromptBehaviorAdmin'), (Get-RegValue $uacPath 'PromptOnSecureDesktop'), (Get-RegValue $uacPath 'FilterAdministratorToken'), (Get-RegValue $uacPath 'LocalAccountTokenFilterPolicy'))

Add-ReportLine '  --- PowerShell execution policy ---' 'Gray'
try {
    foreach ($ep in @(Get-ExecutionPolicy -List)) {
        Add-ReportLine ("    {0}: {1}" -f $ep.Scope, $ep.ExecutionPolicy)
    }
} catch {
    Add-ReportLine ("    unavailable: " + $_.Exception.Message)
}

$psPolicyChecks = @(
    [pscustomobject]@{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; Name = 'EnableScriptBlockLogging'; Label = 'Machine ScriptBlockLogging' },
    [pscustomobject]@{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'; Name = 'EnableModuleLogging'; Label = 'Machine ModuleLogging' },
    [pscustomobject]@{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'; Name = 'EnableTranscripting'; Label = 'Machine Transcription' },
    [pscustomobject]@{ Path = 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; Name = 'EnableScriptBlockLogging'; Label = 'User ScriptBlockLogging' },
    [pscustomobject]@{ Path = 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'; Name = 'EnableTranscripting'; Label = 'User Transcription' }
)
$psLoggingOn = @()
foreach ($check in $psPolicyChecks) {
    $value = Get-RegValue $check.Path $check.Name
    if ($null -ne $value) {
        Add-Item ("PowerShell policy: {0}" -f $check.Label) ([string]$value)
        if ([string]$value -eq '1') { $psLoggingOn += $check.Label }
    }
}
if ($psLoggingOn.Count -gt 0) { Add-Summary ("PowerShell logging policy enabled: {0}" -f ($psLoggingOn -join ', ')) }

$rdpDeny = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
if ($null -eq $rdpDeny) { Add-Item 'Remote Desktop (fDenyTSConnections)' 'not set' }
elseif ([int]$rdpDeny -eq 0) {
    Add-Item 'Remote Desktop (fDenyTSConnections)' '0 = enabled'
    Add-Summary 'Remote Desktop enabled'
} else {
    Add-Item 'Remote Desktop (fDenyTSConnections)' ("{0} = disabled" -f $rdpDeny)
}
$raPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance'
Add-Item 'Remote Assistance' ("fAllowToGetHelp={0}; fAllowFullControl={1}" -f (Get-RegValue $raPath 'fAllowToGetHelp'), (Get-RegValue $raPath 'fAllowFullControl'))

$lapsPath = 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS'
if (Test-Path -LiteralPath $lapsPath) {
    Add-ReportLine '  --- Windows LAPS policy ---' 'Gray'
    foreach ($value in @(Get-RegValues $lapsPath)) { Add-ReportLine ("    {0} = {1}" -f $value.Name, $value.Value) }
    Add-Summary 'Windows LAPS policy present'
} else {
    Add-ReportLine '  Windows LAPS policy: not present'
}
$legacyLaps = $null
if ($env:ProgramFiles) { $legacyLaps = Join-Path $env:ProgramFiles 'LAPS\CSE\AdmPwd.dll' }
if ($legacyLaps -and (Test-Path -LiteralPath $legacyLaps)) {
    Add-Item 'Legacy LAPS CSE' 'present'
    Add-Summary 'Legacy LAPS client-side extension present'
}

# ---------------------------------------------------------------------------
# 9. Agents, software, scheduled tasks
# ---------------------------------------------------------------------------
Add-Section '9. Management/security agents, software, and scheduled tasks'

Add-ReportLine '  --- Services matching management/security/remote-support names (includes built-in Defender) ---' 'Gray'
$agentServiceCount = 0
try {
    $allServices = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)
    $agentServices = @($allServices | Where-Object { ($_.Name -match $script:AgentPattern) -or ($_.DisplayName -match $script:AgentPattern) } | Sort-Object Name)
    foreach ($svc in $agentServices) {
        Add-ReportLine ("    {0} | {1} | State={2} | StartMode={3}" -f $svc.Name, $svc.DisplayName, $svc.State, $svc.StartMode)
        $agentServiceCount++
    }
    if ($agentServiceCount -eq 0) { Add-ReportLine '    (none matched)' }
    else { Add-Summary ("Matched security/management services: {0} (includes built-in Defender services)" -f $agentServiceCount) }
} catch {
    Add-ReportLine ("    Service enumeration unavailable: " + $_.Exception.Message)
}

Add-ReportLine '  --- Installed software matching management/security/remote-support names ---' 'Gray'
$softwareSeen = @{}
$softwareCount = 0
try {
    $uninstallRoots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
    )
    foreach ($uRoot in $uninstallRoots) {
        if (-not (Test-Path -LiteralPath $uRoot)) { continue }
        foreach ($sub in @(Get-ChildItem -LiteralPath $uRoot -ErrorAction SilentlyContinue)) {
            $subPath = Join-Path $uRoot $sub.PSChildName
            $displayName = Get-RegValue $subPath 'DisplayName'
            if (-not $displayName) { continue }
            if ($displayName -notmatch $script:SoftwarePattern) { continue }
            $key = $displayName.ToLowerInvariant()
            if ($softwareSeen.ContainsKey($key)) { continue }
            $softwareSeen[$key] = $true
            $publisher = Get-RegValue $subPath 'Publisher'
            $version = Get-RegValue $subPath 'DisplayVersion'
            Add-ReportLine ("    {0} | Version={1} | Publisher={2}" -f $displayName, $version, $publisher)
            $softwareCount++
        }
    }
} catch {
    Add-ReportLine ("    Software enumeration unavailable: " + $_.Exception.Message)
}
if ($softwareCount -eq 0) { Add-ReportLine '    (none matched)' }
else { Add-Summary ("Matched installed software: {0}" -f $softwareCount) }

Add-ReportLine '  --- Non-Microsoft scheduled tasks ---' 'Gray'
$customTaskCount = 0
try {
    $customTasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -and ($_.TaskPath -notlike '\Microsoft\*') } | Sort-Object TaskPath, TaskName)
    foreach ($t in $customTasks) {
        Add-ReportLine ("    {0}{1} | State={2}" -f $t.TaskPath, $t.TaskName, $t.State)
        $customTaskCount++
    }
    if ($customTaskCount -eq 0) { Add-ReportLine '    (none)' }
} catch {
    Add-ReportLine ("    Scheduled task enumeration unavailable: " + $_.Exception.Message)
}

# ---------------------------------------------------------------------------
# 10. Summary
# ---------------------------------------------------------------------------
Add-Section '10. Management indicators at a glance'

if ($script:Summary.Count -eq 0) {
    Add-ReportLine '  (no management indicators detected from the sources checked)'
} else {
    foreach ($item in $script:Summary) { Add-ReportLine ("  - " + $item) }
}
Add-ReportLine ''
Add-ReportLine 'Note: this is a best-effort client-side inventory. Some management controls are not visible without administrator rights,'
Add-ReportLine '      and missing indicators do not prove that a device is unmanaged. Nothing was modified by this script.'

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
