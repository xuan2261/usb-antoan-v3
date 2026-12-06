#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Offline Air-Gapped Endpoint Security Baseline Deployment Script for USB An Toan v3.3.5.

.DESCRIPTION
    Closes STR-T2 (execution of malware, scripts, and Office macros from USB DATA_* folders) by
    configuring Windows native endpoint defenses with zero internet dependency:
      1. AppLocker policy (AppLocker_BlockRemovableExec.xml) + AppIDSvc startup.
      2. WDAC / App Control for Business policy (WDAC_BlockRemovableExec_Supplemental.xml).
      3. Microsoft Defender Attack Surface Reduction (ASR) rules targeting USB & Office macros:
           - b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4 : Block untrusted and unsigned processes from USB
           - d4f940ab-401b-4efc-aadc-ad5f3c50688a : Block all Office apps from creating child processes
           - 92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b : Block Win32 API calls from Office macros
      4. Windows Event Log source registration: USBAnToan (Application log).
      5. Automatic pre-change state backup and full -Mode Rollback restoration.

    Enterprise Auto-Guard Note:
      When AppLocker Script Enforcement or WDAC UMCI is active (-Mode Enforce), unsigned user-scope
      %APPDATA%\...\Startup\USBAnToan_AutoGuard.cmd scripts are intentionally blocked. Deploy the
      signed MSI with ENABLEAUTOSTART=1 (`msiexec /i USBAnToan_v3.msi ENABLEAUTOSTART=1 /qn`) so
      Auto-Guard launches from admin-protected %ProgramFiles%\USBAnToan\USBAnToan_v3.exe --watch-bg.

.PARAMETER Mode
    Audit    : Deploy policies in AuditOnly/AuditMode to collect SIEM telemetry without blocking (default).
    Enforce  : Enforce blocking across AppLocker, WDAC, and Defender ASR rules.
    Rollback : Cleanly revert deployed USBAnToan AppLocker/WDAC/ASR policies using saved backup or neutral state.

.PARAMETER PolicyEngine
    Selects which application control engines to configure: Both (default), AppLocker, WDAC, or ASR-Only.

.PARAMETER PolicyDir
    Directory containing AppLocker_BlockRemovableExec.xml and WDAC_BlockRemovableExec_Supplemental.xml.
    Defaults to the script directory ($PSScriptRoot).

.PARAMETER CertPath
    Optional path to an offline .cer file (Internal PKI Code Signing CA or leaf certificate).
    When provided in WDAC mode, strips the template placeholder signer ID_SIGNER_USBANTOAN_INTERNAL_PKI
    and injects the real signer via Add-SignerRule before compiling the .cip policy.

.PARAMETER SignerSubject
    Subject DN / Publisher placeholder for Internal PKI code-signing allow rules in AppLocker and WDAC.
    Default: "CN=USBAnToan Code Signing" (neutral internal PKI placeholder — replace with your organization's CA/signer DN).

.PARAMETER SkipAppLockerDll
    Sets AppLocker Dll RuleCollection EnforcementMode to NotConfigured to avoid per-DLL overhead on
    low-spec workstations while keeping Exe, Script, Msi, and Appx rules enforced.

.PARAMETER BackupDir
    Directory storing pre-deployment backups for clean rollback.
    Default: %ProgramData%\USBAnToan\PolicyBackup

.PARAMETER RemoveEventSourceOnRollback
    If set during -Mode Rollback, also unregisters the USBAnToan Event Log source.
    By default the event source is preserved so historical audit records remain readable.

.EXAMPLE
    .\Apply-USBAnToan-Baseline.ps1 -Mode Audit -WhatIf
    Dry-run preview of Audit baseline deployment without modifying system state.

.EXAMPLE
    .\Apply-USBAnToan-Baseline.ps1 -Mode Enforce -PolicyEngine AppLocker -SignerSubject "CN=USBAnToan Code Signing"
    Enforces AppLocker removable-media blocking, Defender ASR USB/macro rules, and Event Log registration.

.EXAMPLE
    .\Apply-USBAnToan-Baseline.ps1 -Mode Enforce -PolicyEngine Both -CertPath C:\PKI\USBAnToan-CodeSigning.cer
    Enforces AppLocker + WDAC (with Internal PKI signer) + Defender ASR rules offline.

.EXAMPLE
    .\Apply-USBAnToan-Baseline.ps1 -Mode Rollback
    Cleanly rolls back all USBAnToan baseline policies to pre-deployment state.
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet('Audit', 'Enforce', 'Rollback')]
    [string]$Mode = 'Audit',

    [Parameter(Mandatory = $false)]
    [ValidateSet('Both', 'AppLocker', 'WDAC', 'ASR-Only')]
    [string]$PolicyEngine = 'Both',

    [Parameter(Mandatory = $false)]
    [string]$PolicyDir = $PSScriptRoot,

    [Parameter(Mandatory = $false)]
    [string]$CertPath = '',

    [Parameter(Mandatory = $false)]
    [string]$SignerSubject = 'CN=USBAnToan Code Signing',

    [Parameter(Mandatory = $false)]
    [switch]$SkipAppLockerDll,

    [Parameter(Mandatory = $false)]
    [string]$BackupDir = (Join-Path $env:ProgramData 'USBAnToan\PolicyBackup'),

    [Parameter(Mandatory = $false)]
    [switch]$RemoveEventSourceOnRollback
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ==============================================================================
# Constants (Single Source of Truth — v3.3.5)
# ==============================================================================
$Script:BaselineVersion = '3.3.5'
$Script:EventSourceName = 'USBAnToan'
$Script:EventLogName    = 'Application'
$Script:WdacPolicyGuid  = '{AAF2919F-E65F-4D20-92CA-D154ECACC65C}'
$Script:WdacActiveDir   = Join-Path $env:SystemRoot 'System32\CodeIntegrity\CiPolicies\Active'
$Script:WdacCipPath     = Join-Path $Script:WdacActiveDir "$($Script:WdacPolicyGuid).cip"

# Microsoft Defender Attack Surface Reduction (ASR) rules targeting USB & Office Macro threats
$Script:AsrRules = [ordered]@{
    'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4' = 'Block untrusted and unsigned processes that run from USB'
    'd4f940ab-401b-4efc-aadc-ad5f3c50688a' = 'Block all Office applications from creating child processes'
    '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b' = 'Block Win32 API calls from Office macros'
}

$Script:Summary = New-Object System.Collections.Generic.List[PSCustomObject]

function Add-StepResult {
    param(
        [string]$Component,
        [string]$Status,
        [string]$Detail
    )
    $Script:Summary.Add([PSCustomObject]@{
        Component = $Component
        Status    = $Status
        Detail    = $Detail
    })
    Write-Host ("[{0,-10}] {1,-22} : {2}" -f $Status, $Component, $Detail)
}

function Assert-SupportedOs {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $build = [int]$os.BuildNumber
    if (-not [Environment]::Is64BitOperatingSystem) {
        throw "Unsupported architecture: USB An Toan v$($Script:BaselineVersion) requires 64-bit Windows 10 (1809+) or Windows 11."
    }
    if ($build -lt 17763) {
        throw "Unsupported Windows build ($build): Minimum required build is 17763 (Windows 10 LTSC 1809 / Windows 11 x64)."
    }
    Add-StepResult -Component 'OS Pre-Flight' -Status 'OK' -Detail "$($os.Caption) (Build $build, x64)"
}

function Save-PreChangeBackup {
    if (-not $PSCmdlet.ShouldProcess($BackupDir, 'Create pre-deployment policy backup')) {
        Add-StepResult -Component 'Backup' -Status 'WHATIF' -Detail "Would save backup under $BackupDir"
        return
    }

    New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
    $timestamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')

    # Backup current local AppLocker policy (if cmdlet available)
    if (Get-Command Get-AppLockerPolicy -ErrorAction SilentlyContinue) {
        try {
            $appLockerXml = Get-AppLockerPolicy -Local -Xml
            $alBackup = Join-Path $BackupDir 'applocker_backup_latest.xml'
            $alStamped = Join-Path $BackupDir "applocker_backup_$timestamp.xml"
            if (-not (Test-Path $alBackup)) {
                # Preserve the original pre-USBAnToan baseline as latest rollback target
                Set-Content -Path $alBackup -Value $appLockerXml -Encoding UTF8
            }
            Set-Content -Path $alStamped -Value $appLockerXml -Encoding UTF8
        } catch {
            Write-Warning "Could not export existing local AppLocker policy: $($_.Exception.Message)"
        }
    }

    # Backup current Defender ASR rule state
    if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) {
        try {
            $mp = Get-MpPreference
            $asrState = @{}
            $ids = @($mp.AttackSurfaceReductionRules_Ids)
            $actions = @($mp.AttackSurfaceReductionRules_Actions)
            for ($i = 0; $i -lt $ids.Count; $i++) {
                if ($ids[$i]) {
                    $asrState[$ids[$i].ToLowerInvariant()] = if ($i -lt $actions.Count) { [int]$actions[$i] } else { 0 }
                }
            }
            $asrBackup = Join-Path $BackupDir 'asr_backup_latest.json'
            $asrStamped = Join-Path $BackupDir "asr_backup_$timestamp.json"
            $json = $asrState | ConvertTo-Json -Depth 4
            if (-not (Test-Path $asrBackup)) {
                Set-Content -Path $asrBackup -Value $json -Encoding UTF8
            }
            Set-Content -Path $asrStamped -Value $json -Encoding UTF8
        } catch {
            Write-Warning "Could not export existing Defender ASR preferences: $($_.Exception.Message)"
        }
    }

    Add-StepResult -Component 'Backup' -Status 'OK' -Detail "Saved rollback snapshot in $BackupDir"
}

# ==============================================================================
# 1. Event Log Source Registration (USBAnToan)
# ==============================================================================
function Set-UsbatEventLogSource {
    param([string]$ActionMode)

    if ($ActionMode -eq 'Rollback') {
        if (-not $RemoveEventSourceOnRollback) {
            Add-StepResult -Component 'EventLog Source' -Status 'KEPT' -Detail "Preserved '$($Script:EventSourceName)' so forensic logs remain readable (pass -RemoveEventSourceOnRollback to remove)."
            return
        }
        if ([System.Diagnostics.EventLog]::SourceExists($Script:EventSourceName)) {
            if ($PSCmdlet.ShouldProcess($Script:EventSourceName, 'Unregister Windows Event Log source')) {
                [System.Diagnostics.EventLog]::DeleteEventSource($Script:EventSourceName)
                Add-StepResult -Component 'EventLog Source' -Status 'REMOVED' -Detail "Unregistered '$($Script:EventSourceName)'."
            }
        } else {
            Add-StepResult -Component 'EventLog Source' -Status 'OK' -Detail "'$($Script:EventSourceName)' not registered."
        }
        return
    }

    $exists = $false
    try {
        $exists = [System.Diagnostics.EventLog]::SourceExists($Script:EventSourceName)
    } catch {
        $exists = $false
    }

    if ($exists) {
        Add-StepResult -Component 'EventLog Source' -Status 'OK' -Detail "Already registered: $($Script:EventLogName)\$($Script:EventSourceName)"
        return
    }

    if ($PSCmdlet.ShouldProcess("$($Script:EventLogName)\$($Script:EventSourceName)", 'Register Windows Event Log source')) {
        New-EventLog -LogName $Script:EventLogName -Source $Script:EventSourceName
        Write-EventLog -LogName $Script:EventLogName -Source $Script:EventSourceName `
            -EntryType Information -EventId 3000 `
            -Message "USB An Toan v$($Script:BaselineVersion) endpoint baseline registered Event Log source (Mode=$ActionMode)."
        Add-StepResult -Component 'EventLog Source' -Status 'OK' -Detail "Registered $($Script:EventLogName)\$($Script:EventSourceName)"
    } else {
        Add-StepResult -Component 'EventLog Source' -Status 'WHATIF' -Detail "Would register $($Script:EventLogName)\$($Script:EventSourceName)"
    }
}

# ==============================================================================
# 2. AppLocker Deployment & Rollback
# ==============================================================================
function Set-UsbatAppLocker {
    param([string]$ActionMode)

    if (-not (Get-Command Set-AppLockerPolicy -ErrorAction SilentlyContinue)) {
        Add-StepResult -Component 'AppLocker' -Status 'SKIPPED' -Detail 'AppLocker PowerShell module unavailable on this Windows edition.'
        return
    }

    if ($ActionMode -eq 'Rollback') {
        $backupXml = Join-Path $BackupDir 'applocker_backup_latest.xml'
        if ($PSCmdlet.ShouldProcess('Local AppLocker Policy', 'Restore pre-deployment AppLocker policy')) {
            if (Test-Path $backupXml) {
                Set-AppLockerPolicy -XmlPolicy $backupXml
                Add-StepResult -Component 'AppLocker' -Status 'ROLLED_BACK' -Detail "Restored previous local policy from $backupXml"
            } else {
                $neutralXml = Join-Path $env:TEMP "usbat_applocker_clear_$PID.xml"
                @"
<AppLockerPolicy Version="1">
  <RuleCollection Type="Appx" EnforcementMode="NotConfigured" />
  <RuleCollection Type="Dll" EnforcementMode="NotConfigured" />
  <RuleCollection Type="Exe" EnforcementMode="NotConfigured" />
  <RuleCollection Type="Msi" EnforcementMode="NotConfigured" />
  <RuleCollection Type="Script" EnforcementMode="NotConfigured" />
</AppLockerPolicy>
"@ | Set-Content -Path $neutralXml -Encoding UTF8
                try {
                    Set-AppLockerPolicy -XmlPolicy $neutralXml
                } finally {
                    Remove-Item -Path $neutralXml -Force -ErrorAction SilentlyContinue
                }
                Add-StepResult -Component 'AppLocker' -Status 'ROLLED_BACK' -Detail 'Reset all AppLocker collections to NotConfigured (no prior backup found).'
            }
        } else {
            Add-StepResult -Component 'AppLocker' -Status 'WHATIF' -Detail 'Would restore or clear local AppLocker policy.'
        }
        return
    }

    $sourceXml = Join-Path $PolicyDir 'AppLocker_BlockRemovableExec.xml'
    if (-not (Test-Path $sourceXml)) {
        throw "Required AppLocker policy XML not found: $sourceXml"
    }

    $targetEnforcement = if ($ActionMode -eq 'Enforce') { 'Enabled' } else { 'AuditOnly' }

    # Ensure Application Identity service (AppIDSvc) is running — required for AppLocker enforcement
    if ($PSCmdlet.ShouldProcess('AppIDSvc', 'Configure Automatic startup and start Application Identity service')) {
        & sc.exe config AppIDSvc start= auto | Out-Null
        $svc = Get-Service -Name AppIDSvc -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne 'Running') {
            Start-Service -Name AppIDSvc -ErrorAction SilentlyContinue
        }
    }

    # Build working copy with Mode-adjusted EnforcementMode & SignerSubject without altering repo template
    [xml]$doc = Get-Content -Path $sourceXml -Raw -Encoding UTF8
    foreach ($rc in $doc.AppLockerPolicy.RuleCollection) {
        if ($SkipAppLockerDll -and $rc.Type -eq 'Dll') {
            $rc.EnforcementMode = 'NotConfigured'
        } else {
            $rc.EnforcementMode = $targetEnforcement
        }
        if (-not [string]::IsNullOrWhiteSpace($SignerSubject) -and $rc.FilePublisherRule) {
            foreach ($pubRule in @($rc.FilePublisherRule)) {
                if ($pubRule.Name -like '[USBAT-ALLOW]*' -and $pubRule.Conditions -and $pubRule.Conditions.FilePublisherCondition) {
                    $pubRule.Conditions.FilePublisherCondition.PublisherName = $SignerSubject
                }
            }
        }
    }

    $tempXml = Join-Path $env:TEMP "usbat_applocker_${ActionMode}_$PID.xml"
    if ($PSCmdlet.ShouldProcess("Local AppLocker Policy ($targetEnforcement)", "Apply $sourceXml")) {
        $doc.Save($tempXml)
        try {
            Set-AppLockerPolicy -XmlPolicy $tempXml
            $dllNote = if ($SkipAppLockerDll) { ' (Dll=NotConfigured)' } else { ' (Exe/Dll/Script/Msi/Appx)' }
            Add-StepResult -Component 'AppLocker' -Status 'APPLIED' -Detail "EnforcementMode=$targetEnforcement$dllNote, Signer='$SignerSubject'"
        } finally {
            Remove-Item -Path $tempXml -Force -ErrorAction SilentlyContinue
        }
    } else {
        Add-StepResult -Component 'AppLocker' -Status 'WHATIF' -Detail "Would apply $sourceXml with EnforcementMode=$targetEnforcement, Signer='$SignerSubject'"
    }
}

# ==============================================================================
# 3. WDAC / App Control for Business Deployment & Rollback
# ==============================================================================
function Invoke-CiPolicyRefresh {
    $ciTool = Join-Path $env:SystemRoot 'System32\CiTool.exe'
    if (Test-Path $ciTool) {
        & $ciTool --refresh --json | Out-Null
        return 'CiTool --refresh'
    }
    try {
        Invoke-CimMethod -Namespace 'root\Microsoft\Windows\CI' `
            -ClassName 'PS_UpdateAndCompareCIPolicy' `
            -MethodName 'Update' `
            -Arguments @{ FilePath = $Script:WdacCipPath } -ErrorAction Stop | Out-Null
        return 'CIM PS_UpdateAndCompareCIPolicy'
    } catch {
        return 'Reboot required to activate CI policy'
    }
}

function Set-UsbatWdac {
    param([string]$ActionMode)

    if ($ActionMode -eq 'Rollback') {
        if (Test-Path $Script:WdacCipPath) {
            if ($PSCmdlet.ShouldProcess($Script:WdacCipPath, 'Remove USBAnToan WDAC binary policy')) {
                Remove-Item -Path $Script:WdacCipPath -Force
                $ciTool = Join-Path $env:SystemRoot 'System32\CiTool.exe'
                if (Test-Path $ciTool) {
                    & $ciTool --remove-policy $Script:WdacPolicyGuid --json 2>$null | Out-Null
                    & $ciTool --refresh --json 2>$null | Out-Null
                }
                Add-StepResult -Component 'WDAC / CI Policy' -Status 'ROLLED_BACK' -Detail "Removed $($Script:WdacCipPath)"
            } else {
                Add-StepResult -Component 'WDAC / CI Policy' -Status 'WHATIF' -Detail "Would remove $($Script:WdacCipPath)"
            }
        } else {
            Add-StepResult -Component 'WDAC / CI Policy' -Status 'OK' -Detail 'No active USBAnToan WDAC .cip policy found.'
        }
        return
    }

    if (-not (Get-Command ConvertFrom-CIPolicy -ErrorAction SilentlyContinue)) {
        Add-StepResult -Component 'WDAC / CI Policy' -Status 'SKIPPED' -Detail 'ConfigCI module (ConvertFrom-CIPolicy) unavailable on this Windows edition.'
        return
    }

    $sourceXml = Join-Path $PolicyDir 'WDAC_BlockRemovableExec_Supplemental.xml'
    if (-not (Test-Path $sourceXml)) {
        throw "Required WDAC policy XML not found: $sourceXml"
    }

    $workXml = Join-Path $env:TEMP "usbat_wdac_${ActionMode}_$PID.xml"
    if (-not $PSCmdlet.ShouldProcess($Script:WdacCipPath, "Compile and activate WDAC policy ($ActionMode)")) {
        Add-StepResult -Component 'WDAC / CI Policy' -Status 'WHATIF' -Detail "Would compile $sourceXml to $($Script:WdacCipPath) in $ActionMode mode"
        return
    }

    Copy-Item -Path $sourceXml -Destination $workXml -Force
    try {
        # Update placeholder publisher name if custom -SignerSubject was provided
        if (-not [string]::IsNullOrWhiteSpace($SignerSubject)) {
            [xml]$wdacDoc = Get-Content -Path $workXml -Raw -Encoding UTF8
            $nsMgr = New-Object System.Xml.XmlNamespaceManager($wdacDoc.NameTable)
            $nsMgr.AddNamespace('si', 'urn:schemas-microsoft-com:sipolicy')
            $pubNode = $wdacDoc.SelectSingleNode("//si:Signer[@ID='ID_SIGNER_USBANTOAN_INTERNAL_PKI']/si:CertPublisher", $nsMgr)
            if ($pubNode) {
                $cleanCn = ($SignerSubject -replace '^CN=', '').Split(',')[0].Trim()
                if (-not [string]::IsNullOrWhiteSpace($cleanCn)) {
                    $pubNode.SetAttribute('Value', $cleanCn)
                    $wdacDoc.Save($workXml)
                }
            }
        }

        # Optional offline Internal PKI signer injection
        if (-not [string]::IsNullOrWhiteSpace($CertPath)) {
            if (-not (Test-Path $CertPath)) {
                throw "Specified -CertPath does not exist: $CertPath"
            }
            # Strip the template all-zero placeholder signer and its AllowedSigner reference before adding real PKI signer
            [xml]$wdacDoc = Get-Content -Path $workXml -Raw -Encoding UTF8
            $nsMgr = New-Object System.Xml.XmlNamespaceManager($wdacDoc.NameTable)
            $nsMgr.AddNamespace('si', 'urn:schemas-microsoft-com:sipolicy')
            $placeholderNodes = @($wdacDoc.SelectNodes("//*[@ID='ID_SIGNER_USBANTOAN_INTERNAL_PKI' or @SignerId='ID_SIGNER_USBANTOAN_INTERNAL_PKI']", $nsMgr))
            foreach ($node in $placeholderNodes) {
                if ($node.ParentNode) {
                    [void]$node.ParentNode.RemoveChild($node)
                }
            }
            $wdacDoc.Save($workXml)

            Add-SignerRule -FilePath $workXml -CertificatePath $CertPath -User | Out-Null
            Add-StepResult -Component 'WDAC Signer' -Status 'OK' -Detail "Stripped placeholder ID_SIGNER_USBANTOAN_INTERNAL_PKI and injected signer from $CertPath"
        } else {
            $rawWdacXml = Get-Content -Path $workXml -Raw -Encoding UTF8
            if ($rawWdacXml -match '0000000000000000000000000000000000000000000000000000000000000000') {
                Write-Warning "WDAC XML still contains the placeholder all-zero TBS hash for ID_SIGNER_USBANTOAN_INTERNAL_PKI. Pass -CertPath <InternalPKI.cer> or replace the TBS hash before production ConvertFrom-CIPolicy."
            }
        }

        if ($ActionMode -eq 'Enforce') {
            # Remove Option 3 (Enabled:Audit Mode)
            Set-RuleOption -FilePath $workXml -Option 3 -Delete | Out-Null
        } else {
            # Ensure Option 3 (Enabled:Audit Mode) is present
            Set-RuleOption -FilePath $workXml -Option 3 | Out-Null
        }

        if (-not (Test-Path $Script:WdacActiveDir)) {
            New-Item -ItemType Directory -Path $Script:WdacActiveDir -Force | Out-Null
        }

        ConvertFrom-CIPolicy -XmlFilePath $workXml -BinaryFilePath $Script:WdacCipPath | Out-Null
        $refreshMethod = Invoke-CiPolicyRefresh
        Add-StepResult -Component 'WDAC / CI Policy' -Status 'APPLIED' -Detail "Mode=$ActionMode -> $($Script:WdacCipPath) ($refreshMethod)"
    } finally {
        Remove-Item -Path $workXml -Force -ErrorAction SilentlyContinue
    }
}

# ==============================================================================
# 4. Microsoft Defender Attack Surface Reduction (ASR) Rules
# ==============================================================================
function Set-UsbatDefenderAsr {
    param([string]$ActionMode)

    if (-not (Get-Command Set-MpPreference -ErrorAction SilentlyContinue)) {
        Add-StepResult -Component 'Defender ASR' -Status 'SKIPPED' -Detail 'Defender cmdlets unavailable (check if third-party EDR replaces Defender).'
        return
    }

    # Check if Defender service is reachable
    try {
        $null = Get-MpPreference -ErrorAction Stop
    } catch {
        Add-StepResult -Component 'Defender ASR' -Status 'WARN' -Detail "Defender not active/accessible ($($_.Exception.Message)); ASR rules not modified."
        return
    }

    if ($ActionMode -eq 'Rollback') {
        $asrBackup = Join-Path $BackupDir 'asr_backup_latest.json'
        $priorMap = @{}
        if (Test-Path $asrBackup) {
            $parsed = Get-Content -Path $asrBackup -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($parsed) {
                foreach ($prop in $parsed.PSObject.Properties) {
                    $priorMap[$prop.Name.ToLowerInvariant()] = [int]$prop.Value
                }
            }
        }

        foreach ($guid in $Script:AsrRules.Keys) {
            $desc = $Script:AsrRules[$guid]
            if ($priorMap.ContainsKey($guid.ToLowerInvariant())) {
                $prevAction = $priorMap[$guid.ToLowerInvariant()]
                if ($PSCmdlet.ShouldProcess("ASR $guid ($desc)", "Restore prior action=$prevAction")) {
                    Add-MpPreference -AttackSurfaceReductionRules_Ids $guid -AttackSurfaceReductionRules_Actions $prevAction
                }
            } else {
                if ($PSCmdlet.ShouldProcess("ASR $guid ($desc)", 'Disable ASR rule')) {
                    Add-MpPreference -AttackSurfaceReductionRules_Ids $guid -AttackSurfaceReductionRules_Actions Disabled
                }
            }
        }
        $status = if ($WhatIfPreference) { 'WHATIF' } else { 'ROLLED_BACK' }
        Add-StepResult -Component 'Defender ASR' -Status $status -Detail "Reverted $($Script:AsrRules.Count) USB/Office ASR rules."
        return
    }

    $asrAction = if ($ActionMode -eq 'Enforce') { 'Enabled' } else { 'AuditMode' }
    foreach ($guid in $Script:AsrRules.Keys) {
        $desc = $Script:AsrRules[$guid]
        if ($PSCmdlet.ShouldProcess("ASR $guid ($desc)", "Set action=$asrAction")) {
            Add-MpPreference -AttackSurfaceReductionRules_Ids $guid -AttackSurfaceReductionRules_Actions $asrAction
            Add-StepResult -Component "ASR $($guid.Substring(0,8))" -Status 'APPLIED' -Detail "$asrAction — $desc"
        } else {
            Add-StepResult -Component "ASR $($guid.Substring(0,8))" -Status 'WHATIF' -Detail "Would set $asrAction — $desc"
        }
    }
}

# ==============================================================================
# Main Execution Flow
# ==============================================================================
Write-Host "=============================================================================="
Write-Host " USB An Toan v$($Script:BaselineVersion) — Endpoint Policy Baseline ($Mode / $PolicyEngine)"
Write-Host "=============================================================================="

Assert-SupportedOs

if ($Mode -ne 'Rollback') {
    Save-PreChangeBackup
}

Set-UsbatEventLogSource -ActionMode $Mode

if ($PolicyEngine -in @('Both', 'AppLocker')) {
    Set-UsbatAppLocker -ActionMode $Mode
}

if ($PolicyEngine -in @('Both', 'WDAC')) {
    Set-UsbatWdac -ActionMode $Mode
}

Set-UsbatDefenderAsr -ActionMode $Mode

# Emit summary audit event on live (non-WhatIf) runs when Event Source exists
if (-not $WhatIfPreference) {
    try {
        if ([System.Diagnostics.EventLog]::SourceExists($Script:EventSourceName)) {
            $summaryText = ($Script:Summary | ForEach-Object { "$($_.Component)=$($_.Status)" }) -join '; '
            Write-EventLog -LogName $Script:EventLogName -Source $Script:EventSourceName `
                -EntryType Information -EventId 3001 `
                -Message "USBAnToan USB Baseline completed (Version=$($Script:BaselineVersion), Mode=$Mode, Engine=$PolicyEngine): $summaryText"
        }
    } catch {
        Write-Warning "Failed to write completion event to Event Log: $($_.Exception.Message)"
    }
}

Write-Host ""
Write-Host "Deployment Summary:"
$Script:Summary | Format-Table -AutoSize
