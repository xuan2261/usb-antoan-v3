#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Turnkey Gate G5 Windows Pilot Validation Script for USB An Toan v3.0.0 (VHDX & Physical USB).

.DESCRIPTION
    Automates end-to-end Gate G5 release validation on a clean Windows 10 (1809+/LTSC) or Windows 11 x64
    machine using either an ephemeral 128 MB VHDX disk (default — zero physical hardware required for
    initial validation) or a dedicated test physical USB drive (-PhysicalDriveLetter):

      Step 1 : Verify usbat-cli.exe & USBAnToan_v3.exe exist, compute SHA-256 hashes, and inspect Authenticode.
      Step 2 : Create, initialize (MBR/GPT), partition, format FAT32, and mount a temporary 128 MB VHDX
               ($env:TEMP\USBAnToan_Pilot_Test.vhdx) — or attach to -PhysicalDriveLetter — and capture
               drive metadata (Volume GUID, Serial, BusType) via `usbat-cli.exe inspect --json`.
      Step 3 : Generate an ephemeral Ed25519 signing/verifying keypair via `usbat-cli.exe keygen --json`.
      Step 4 : Execute `usbat-cli.exe provision --drive <X> --confirm-drive <X> --label USB_ANTOAN
               --profile data-only-noexec --format quick --allow-fixed-usb --signing-key-file ...
               --audit-log ... --json`.
               NOTE ON BUS TYPE:
                 - On a native Windows VHDX, Windows reports BusType=Virtual (non-USB), which the
                   Pre-Flight Safety Guard intentionally hard-blocks (ERR-03, exit code 4) even when
                   --allow-fixed-usb is supplied. This validates Safety Guard non-USB enforcement.
                 - On a real physical USB flash/SSD drive (-PhysicalDriveLetter <X>) or a VM virtual USB
                   disk (QEMU/VMware/VirtualBox USB passthrough reporting BusType=USB), provision runs
                   all 9 stages end-to-end and returns exit code 0.
      Step 5 : Execute `usbat-cli.exe verify --drive <X> --verifying-key-file ... --json` and assert
               exit code 0 (Pass) on provisioned drives (or exit code 2 Fail on unprovisioned VHDX).
      Step 6 : Inspect NTFS ACL enforcement via read-only `icacls` + `Get-Acl` SDDL across Root,
               DATA_*, $RECYCLE.BIN, and System Volume Information (assert 0 Orphan S-1-5-21-* SIDs
               and Protected DACL on every target).
      Step 7 : Simulate offline tamper (temporarily drop an unauthorized file at Root via Admin while
               preserving canonical Root SDDL) and assert `usbat-cli.exe verify` returns exit code 3
               (Tampered), then restore clean state.
      Step 8 : Verify audit log hash-chain via `usbat-cli.exe audit-verify --log ... --json` (exit 0)
               and run `deploy\gpo-wdac\Apply-USBAnToan-Baseline.ps1 -Mode Audit -WhatIf`.
      Step 9 : Always detach & delete temporary VHDX and zeroize ephemeral private key in `finally {}`,
               then emit a structured `pilot-report.json` summary.

.PARAMETER BinDir
    Directory containing usbat-cli.exe and USBAnToan_v3.exe.
    Auto-detects .\target\x86_64-pc-windows-gnu\release, .\target\release, or .\dist if omitted.

.PARAMETER PhysicalDriveLetter
    Optional test physical USB drive letter (e.g., 'E' or 'E:') to run full live hardware Gate G5
    provisioning, NTFS ACL inspection, and tamper detection. WARNING: ALL DATA ON THIS DRIVE WILL BE
    ERASED! System drive C: is hard-blocked. Omit to run in non-destructive temporary VHDX mode.

.PARAMETER VhdxPath
    Path to the temporary VHDX file created in VHDX mode.
    Default: $env:TEMP\USBAnToan_Pilot_Test.vhdx

.PARAMETER VhdxSizeMB
    Size in MiB for the temporary VHDX disk (64..2048, default: 128).

.PARAMETER PartitionStyle
    Partition table style for the temporary VHDX: MBR (default) or GPT.

.PARAMETER VolumeLabel
    NTFS Volume label passed to `usbat-cli.exe provision` (default: USB_ANTOAN).

.PARAMETER Profile
    Hardening profile passed to `usbat-cli.exe provision`: data-only-noexec (default), standard, or read-only.

.PARAMETER ReportPath
    Output path for the structured JSON pilot report (default: <repo-root>\pilot-report.json).

.PARAMETER BaselineScriptPath
    Path to deploy\gpo-wdac\Apply-USBAnToan-Baseline.ps1.

.PARAMETER RequireAuthenticode
    Fail Step 1 if usbat-cli.exe or USBAnToan_v3.exe does not carry a Valid Authenticode signature.

.PARAMETER RequireFullProvision
    Fail overall Gate G5 exit code if Step 4 is blocked by BusType=Virtual (use when verifying
    full end-to-end provisioning on a physical USB or VM virtual USB controller).

.PARAMETER KeepWorkDir
    Keep the temporary working directory (audit log, public key) after completion for review.
    The temporary VHDX and ephemeral Ed25519 private key are ALWAYS deleted for safety.

.EXAMPLE
    .\Run-WindowsVHDX-Pilot.ps1
    Runs turnkey VHDX Pilot validation (binaries, VHDX mount, inspect, keygen, Safety Guard non-USB
    verification, verify, audit-verify, baseline -Mode Audit -WhatIf, cleanup, and pilot-report.json).

.EXAMPLE
    .\Run-WindowsVHDX-Pilot.ps1 -PhysicalDriveLetter E -RequireFullProvision
    Runs full Gate G5 end-to-end validation against a dedicated test USB flash drive at E:.

.EXAMPLE
    .\Run-WindowsVHDX-Pilot.ps1 -BinDir C:\Release\USBAnToan_v3 -PhysicalDriveLetter F -RequireAuthenticode -RequireFullProvision
    Runs signed release Gate G5 acceptance test against physical USB drive F:.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$BinDir = '',

    [Parameter(Mandatory = $false)]
    [string]$PhysicalDriveLetter = '',

    [Parameter(Mandatory = $false)]
    [string]$VhdxPath = (Join-Path $env:TEMP 'USBAnToan_Pilot_Test.vhdx'),

    [Parameter(Mandatory = $false)]
    [ValidateRange(64, 2048)]
    [int]$VhdxSizeMB = 128,

    [Parameter(Mandatory = $false)]
    [ValidateSet('MBR', 'GPT')]
    [string]$PartitionStyle = 'MBR',

    [Parameter(Mandatory = $false)]
    [string]$VolumeLabel = 'USB_ANTOAN',

    [Parameter(Mandatory = $false)]
    [ValidateSet('data-only-noexec', 'standard', 'read-only')]
    [string]$Profile = 'data-only-noexec',

    [Parameter(Mandatory = $false)]
    [string]$ReportPath = (Join-Path (Split-Path $PSScriptRoot -Parent) 'pilot-report.json'),

    [Parameter(Mandatory = $false)]
    [string]$BaselineScriptPath = (Join-Path (Split-Path $PSScriptRoot -Parent) 'deploy\gpo-wdac\Apply-USBAnToan-Baseline.ps1'),

    [Parameter(Mandatory = $false)]
    [switch]$RequireAuthenticode,

    [Parameter(Mandatory = $false)]
    [switch]$RequireFullProvision,

    [Parameter(Mandatory = $false)]
    [switch]$KeepWorkDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ==============================================================================
# Constants & State Tracking
# ==============================================================================
$Script:ProductName    = 'USB An Toan v3.0'
$Script:ProductVersion = '3.0.0'
$Script:RepoRoot       = Split-Path $PSScriptRoot -Parent
$Script:StartUtc       = (Get-Date).ToUniversalTime()
$Script:Steps          = New-Object System.Collections.Generic.List[object]
$Script:HasFailure     = $false
$Script:PartialVirtual = $false

function Record-Step {
    param(
        [string]$StepId,
        [string]$Name,
        [string]$Status,
        [string]$Detail,
        [object]$Evidence = $null
    )
    if ($Status -eq 'FAIL') {
        $Script:HasFailure = $true
    }
    $entry = [ordered]@{
        step_id   = $StepId
        name      = $Name
        status    = $Status
        detail    = $Detail
        timestamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
    if ($null -ne $Evidence) {
        $entry['evidence'] = $Evidence
    }
    $Script:Steps.Add($entry)
    Write-Host ("[{0,-19}] {1,-6} | {2,-32} | {3}" -f $Status, $StepId, $Name, $Detail)
}

function Resolve-BinaryDirectory {
    param([string]$ExplicitDir)

    if (-not [string]::IsNullOrWhiteSpace($ExplicitDir)) {
        if (-not (Test-Path $ExplicitDir)) {
            throw "Specified -BinDir does not exist: $ExplicitDir"
        }
        return (Resolve-Path $ExplicitDir).Path
    }

    $candidates = @(
        (Join-Path $Script:RepoRoot 'bin'),
        (Join-Path $Script:RepoRoot 'dist'),
        (Join-Path $Script:RepoRoot 'target\x86_64-pc-windows-gnu\release'),
        (Join-Path $Script:RepoRoot 'target\x86_64-pc-windows-msvc\release'),
        (Join-Path $Script:RepoRoot 'target\release'),
        (Join-Path $env:ProgramFiles 'USBAnToan')
    )

    foreach ($cand in $candidates) {
        if ((Test-Path (Join-Path $cand 'usbat-cli.exe')) -and (Test-Path (Join-Path $cand 'USBAnToan_v3.exe'))) {
            return (Resolve-Path $cand).Path
        }
    }

    throw "Could not auto-locate usbat-cli.exe and USBAnToan_v3.exe. Pass -BinDir explicitly."
}

function Invoke-CliJson {
    param(
        [string]$ExePath,
        [string[]]$Arguments
    )

    $prevErrPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $rawLines = & $ExePath @Arguments 2>&1
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevErrPref
    }

    $stdoutLines = New-Object System.Collections.Generic.List[string]
    $stderrLines = New-Object System.Collections.Generic.List[string]
    foreach ($item in @($rawLines)) {
        if ($item -is [System.Management.Automation.ErrorRecord]) {
            $stderrLines.Add($item.ToString())
        } else {
            $stdoutLines.Add([string]$item)
        }
    }

    $stdoutText = ($stdoutLines -join "`n").Trim()
    $stderrText = ($stderrLines -join "`n").Trim()
    $parsedJson = $null

    if (-not [string]::IsNullOrWhiteSpace($stdoutText)) {
        try {
            $parsedJson = $stdoutText | ConvertFrom-Json
        } catch {
            $parsedJson = $null
        }
    }

    return [PSCustomObject]@{
        ExitCode = $exitCode
        Stdout   = $stdoutText
        Stderr   = $stderrText
        Json     = $parsedJson
    }
}

function Normalize-DriveLetter {
    param([string]$Raw)
    $clean = $Raw.Trim().TrimEnd('\', '/').TrimEnd(':').ToUpperInvariant()
    if ($clean -notmatch '^[A-Z]$') {
        throw "Invalid drive letter '$Raw'. Specify a single drive letter (e.g., E or E:)."
    }
    if ($clean -eq 'C') {
        throw "Safety refusal: System drive C: is hard-blocked and cannot be targeted by pilot automation."
    }
    return $clean
}

function Invoke-DiskpartScript {
    param([string[]]$Commands)
    $dpFile = Join-Path $env:TEMP "usbat_pilot_dp_${PID}_$([Guid]::NewGuid().ToString('N').Substring(0,8)).txt"
    try {
        [System.IO.File]::WriteAllText(
            $dpFile,
            ($Commands -join "`r`n") + "`r`n",
            (New-Object System.Text.ASCIIEncoding)
        )
        $out = (& diskpart.exe /s $dpFile 2>&1) -join "`n"
        $code = $LASTEXITCODE
        return [PSCustomObject]@{
            ExitCode = $code
            Output   = $out
        }
    } finally {
        Remove-Item -LiteralPath $dpFile -Force -ErrorAction SilentlyContinue
    }
}

function Mount-TemporaryPilotVhdx {
    param(
        [string]$Path,
        [int]$SizeMB,
        [string]$Style
    )

    if (Test-Path -LiteralPath $Path) {
        Dismount-TemporaryPilotVhdx -Path $Path -Quiet
        Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    }

    $parentDir = Split-Path $Path -Parent
    if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path $parentDir)) {
        New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
    }

    # Path A: Hyper-V PowerShell module (fast, strongly typed)
    if ((Get-Command New-VHD -ErrorAction SilentlyContinue) -and (Get-Command Mount-VHD -ErrorAction SilentlyContinue)) {
        $sizeBytes = [uint64]$SizeMB * 1MB
        $null = New-VHD -Path $Path -SizeBytes $sizeBytes -Dynamic
        $disk = Mount-VHD -Path $Path -Passthru | Get-Disk
        $null = Initialize-Disk -Number $disk.Number -PartitionStyle $Style
        $part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
        $vol  = Format-Volume -Partition $part -FileSystem FAT32 -NewFileSystemLabel 'PILOT_RAW' -Confirm:$false -Force
        Start-Sleep -Seconds 1
        return [PSCustomObject]@{
            Method      = 'HyperV-NewVHD'
            DriveLetter = [string]$vol.DriveLetter
            DiskNumber  = [int]$disk.Number
        }
    }

    # Path B: Built-in diskpart.exe fallback (works on 100% of Windows 10/11 LTSC/Pro/Enterprise VMs)
    $beforeLetters = @([System.IO.DriveInfo]::GetDrives() | ForEach-Object { $_.Name.Substring(0, 1).ToUpperInvariant() })
    $convertCmd = if ($Style -eq 'GPT') { 'convert gpt' } else { 'convert mbr' }
    $dpCommands = @(
        "create vdisk file=`"$Path`" maximum=$SizeMB type=expandable",
        "select vdisk file=`"$Path`"",
        'attach vdisk',
        $convertCmd,
        'create partition primary',
        'format fs=fat32 quick label=PILOT_RAW',
        'assign'
    )
    $res = Invoke-DiskpartScript -Commands $dpCommands
    if ($res.ExitCode -ne 0) {
        throw "diskpart VHDX creation failed (exit $($res.ExitCode)): $($res.Output)"
    }

    Start-Sleep -Seconds 2
    $afterLetters = @([System.IO.DriveInfo]::GetDrives() | ForEach-Object { $_.Name.Substring(0, 1).ToUpperInvariant() })
    $newLetters = @($afterLetters | Where-Object { $beforeLetters -notcontains $_ })
    if ($newLetters.Count -eq 0) {
        throw "VHDX mounted via diskpart, but no new drive letter was detected."
    }

    return [PSCustomObject]@{
        Method      = 'Diskpart-VHDX'
        DriveLetter = [string]$newLetters[0]
        DiskNumber  = $null
    }
}

function Dismount-TemporaryPilotVhdx {
    param(
        [string]$Path,
        [switch]$Quiet
    )

    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path)) {
        return
    }

    for ($attempt = 1; $attempt -le 3; $attempt++) {
        try {
            if (Get-Command Dismount-VHD -ErrorAction SilentlyContinue) {
                Dismount-VHD -Path $Path -ErrorAction SilentlyContinue
            } else {
                $null = Invoke-DiskpartScript -Commands @(
                    "select vdisk file=`"$Path`"",
                    'detach vdisk'
                )
            }
            Start-Sleep -Milliseconds 700
            Remove-Item -LiteralPath $Path -Force -ErrorAction Stop
            if (-not $Quiet) {
                Write-Host "[CLEANUP            ] Detached and deleted temporary VHDX: $Path"
            }
            return
        } catch {
            if ($attempt -lt 3) {
                Start-Sleep -Seconds 1
            } elseif (-not $Quiet) {
                Write-Warning "Failed to delete temporary VHDX '$Path' after 3 attempts: $($_.Exception.Message)"
            }
        }
    }
}

function Remove-SecretFileSecurely {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path)) {
        return
    }
    try {
        $len = (Get-Item -LiteralPath $Path).Length
        if ($len -gt 0) {
            $zeros = New-Object byte[] $len
            [System.IO.File]::WriteAllBytes($Path, $zeros)
        }
    } catch {
        # Best-effort overwrite before deletion
    }
    Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
}

# ==============================================================================
# Main Pilot Execution
# ==============================================================================
$pilotMode     = if ([string]::IsNullOrWhiteSpace($PhysicalDriveLetter)) { 'VHDX' } else { 'PhysicalUSB' }
$vhdxCreated   = $false
$targetLetter  = ''
$workDir       = Join-Path $env:TEMP ("USBAnToan_PilotWork_" + (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ') + "_$PID")
$privKeyPath   = Join-Path $workDir 'pilot_ed25519_private.key'
$pubKeyPath    = Join-Path $workDir 'pilot_ed25519_public.key'
$auditLogPath  = Join-Path $workDir 'pilot_audit.jsonl'
$driveMeta     = $null
$provisioned   = $false
$dataDirName   = $null
$aclEvidence   = @()
$osInfo        = Get-CimInstance -ClassName Win32_OperatingSystem
$cleanupStatus = 'PENDING'

Write-Host "=============================================================================="
Write-Host " USB An Toan v$($Script:ProductVersion) — Gate G5 Windows Pilot Validation ($pilotMode)"
Write-Host " OS       : $($osInfo.Caption) (Build $($osInfo.BuildNumber), 64-bit=$([Environment]::Is64BitOperatingSystem))"
Write-Host " Report   : $ReportPath"
Write-Host "=============================================================================="

try {
    New-Item -ItemType Directory -Path $workDir -Force | Out-Null

    # --------------------------------------------------------------------------
    # STEP 1: Verify Binaries & Authenticode Signatures
    # --------------------------------------------------------------------------
    $resolvedBinDir = Resolve-BinaryDirectory -ExplicitDir $BinDir
    $cliExe = Join-Path $resolvedBinDir 'usbat-cli.exe'
    $guiExe = Join-Path $resolvedBinDir 'USBAnToan_v3.exe'

    $binaryEvidence = @()
    $step1Failed = $false
    foreach ($binPath in @($cliExe, $guiExe)) {
        $leaf = Split-Path $binPath -Leaf
        if (-not (Test-Path -LiteralPath $binPath)) {
            $step1Failed = $true
            $binaryEvidence += [ordered]@{ file = $leaf; exists = $false }
            continue
        }
        $hash = (Get-FileHash -LiteralPath $binPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $size = (Get-Item -LiteralPath $binPath).Length
        $sig  = Get-AuthenticodeSignature -FilePath $binPath
        $sigStatus  = [string]$sig.Status
        $sigSubject = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '<Unsigned>' }

        if ($RequireAuthenticode -and $sigStatus -ne 'Valid') {
            $step1Failed = $true
        }
        $binaryEvidence += [ordered]@{
            file               = $leaf
            path               = $binPath
            exists             = $true
            size_bytes         = $size
            sha256             = $hash
            authenticode       = $sigStatus
            signer_subject     = $sigSubject
        }
    }

    if ($step1Failed) {
        Record-Step -StepId 'G5-01' -Name 'Binaries & Authenticode' -Status 'FAIL' `
            -Detail "Missing required binary or Authenticode signature invalid (-RequireAuthenticode=$RequireAuthenticode)." `
            -Evidence $binaryEvidence
        throw "Step 1 failed; cannot continue pilot without valid binaries."
    } else {
        $sigSummary = ($binaryEvidence | ForEach-Object { "$($_.file):$($_.authenticode)" }) -join ', '
        Record-Step -StepId 'G5-01' -Name 'Binaries & Authenticode' -Status 'PASS' `
            -Detail "Verified binaries in $resolvedBinDir ($sigSummary)." `
            -Evidence $binaryEvidence
    }

    # --------------------------------------------------------------------------
    # STEP 2: Mount Temporary 128 MB VHDX (or Attach Physical USB) + Inspect
    # --------------------------------------------------------------------------
    if ($pilotMode -eq 'PhysicalUSB') {
        $targetLetter = Normalize-DriveLetter -Raw $PhysicalDriveLetter
        if (-not (Test-Path -LiteralPath "${targetLetter}:\")) {
            throw "Physical drive ${targetLetter}:\ is not mounted or accessible."
        }
        $mountMethod = 'PhysicalUSB-Direct'
    } else {
        $mountInfo    = Mount-TemporaryPilotVhdx -Path $VhdxPath -SizeMB $VhdxSizeMB -Style $PartitionStyle
        $vhdxCreated  = $true
        $targetLetter = Normalize-DriveLetter -Raw $mountInfo.DriveLetter
        $mountMethod  = $mountInfo.Method
    }

    $inspectRes = Invoke-CliJson -ExePath $cliExe -Arguments @('inspect', '--allow-fixed-usb', '--json')
    if ($inspectRes.ExitCode -ne 0 -or $null -eq $inspectRes.Json) {
        Record-Step -StepId 'G5-02' -Name 'Target Disk & Inspect' -Status 'FAIL' `
            -Detail "usbat-cli.exe inspect failed (exit=$($inspectRes.ExitCode)): $($inspectRes.Stderr)"
        throw "Step 2 inspect failed."
    }

    $matchedRec = $null
    foreach ($rec in @($inspectRes.Json.drives)) {
        if ($rec.drive -and ([string]$rec.drive.drive_letter).ToUpperInvariant() -eq $targetLetter) {
            $matchedRec = $rec
            break
        }
    }

    if ($null -eq $matchedRec) {
        Record-Step -StepId 'G5-02' -Name 'Target Disk & Inspect' -Status 'FAIL' `
            -Detail "Target drive [${targetLetter}:] mounted via $mountMethod was not returned by usbat-cli.exe inspect." `
            -Evidence $inspectRes.Json
        throw "Step 2 target drive not found in inspect output."
    }

    $driveMeta = [ordered]@{
        mode               = $pilotMode
        mount_method       = $mountMethod
        drive_letter       = $targetLetter
        volume_guid        = $matchedRec.drive.volume_guid
        serial_number      = $matchedRec.drive.serial_number
        bus_type           = $matchedRec.drive.bus_type
        removable_media    = $matchedRec.drive.removable_media
        current_filesystem = $matchedRec.drive.current_filesystem
        size_bytes         = $matchedRec.drive.size_bytes
        safety_verdict     = $matchedRec.verdict
    }
    Record-Step -StepId 'G5-02' -Name 'Target Disk & Inspect' -Status 'PASS' `
        -Detail "Mounted [${targetLetter}:] ($mountMethod, Bus=$($matchedRec.drive.bus_type), FS=$($matchedRec.drive.current_filesystem), GUID=$($matchedRec.drive.volume_guid))." `
        -Evidence $driveMeta

    # --------------------------------------------------------------------------
    # STEP 3: Generate Ephemeral Ed25519 Keypair via usbat-cli.exe keygen
    # --------------------------------------------------------------------------
    $keygenRes = Invoke-CliJson -ExePath $cliExe -Arguments @(
        'keygen',
        '--out-private', $privKeyPath,
        '--out-public',  $pubKeyPath,
        '--force',
        '--json'
    )
    if ($keygenRes.ExitCode -ne 0 -or $null -eq $keygenRes.Json -or ($keygenRes.Json.verifying_key_hex -notmatch '^[0-9a-f]{64}$')) {
        Record-Step -StepId 'G5-03' -Name 'Ed25519 Keygen' -Status 'FAIL' `
            -Detail "usbat-cli.exe keygen failed (exit=$($keygenRes.ExitCode))." `
            -Evidence $keygenRes.Stdout
        throw "Step 3 keygen failed."
    }

    Record-Step -StepId 'G5-03' -Name 'Ed25519 Keygen' -Status 'PASS' `
        -Detail "Generated ephemeral Ed25519 keypair (verifying_key=$($keygenRes.Json.verifying_key_hex.Substring(0,16))...)." `
        -Evidence ([ordered]@{
            algorithm         = $keygenRes.Json.algorithm
            verifying_key_hex = $keygenRes.Json.verifying_key_hex
        })

    # --------------------------------------------------------------------------
    # STEP 4: Provision Target Drive (9-Stage Fail-Closed Pipeline)
    # --------------------------------------------------------------------------
    $provArgs = @(
        'provision',
        '--drive', $targetLetter,
        '--confirm-drive', $targetLetter,
        '--label', $VolumeLabel,
        '--profile', $Profile,
        '--format', 'quick',
        '--allow-fixed-usb',
        '--signing-key-file', $privKeyPath,
        '--audit-log', $auditLogPath,
        '--json'
    )
    $provRes = Invoke-CliJson -ExePath $cliExe -Arguments $provArgs

    if ($provRes.ExitCode -eq 0 -and $null -ne $provRes.Json) {
        $provisioned = $true
        $dataDirName = [string]$provRes.Json.data_dir_name
        Record-Step -StepId 'G5-04' -Name 'Provision NTFS + ACL + Manifest' -Status 'PASS' `
            -Detail "Provisioned [${targetLetter}:] label=$VolumeLabel dir=$dataDirName profile=$Profile elapsed=$($provRes.Json.elapsed_ms)ms." `
            -Evidence ([ordered]@{
                drive_letter     = $provRes.Json.drive_letter
                volume_label     = $provRes.Json.volume_label
                data_dir_name    = $dataDirName
                manifest_sha256  = $provRes.Json.manifest_sha256
                audit_entry_hash = $provRes.Json.audit_entry_hash
                elapsed_ms       = $provRes.Json.elapsed_ms
            })
    } elseif (
        $provRes.ExitCode -eq 4 -and
        $pilotMode -eq 'VHDX' -and
        [string]$driveMeta.bus_type -eq 'Virtual' -and
        $provRes.Json -and
        [string]$provRes.Json.code -eq 'Err03UnsafeDriveBlocked'
    ) {
        $Script:PartialVirtual = $true
        $statusCode = if ($RequireFullProvision) { 'FAIL' } else { 'PASS_SAFETY_GUARD' }
        Record-Step -StepId 'G5-04' -Name 'Provision (VHDX Safety Guard)' -Status $statusCode `
            -Detail "Confirmed Pre-Flight Safety Guard hard-blocked BusType=Virtual (ERR-03, exit 4). Re-run with -PhysicalDriveLetter <X> (or VM USB-controller passthrough) for live NTFS provision." `
            -Evidence $provRes.Json
    } else {
        Record-Step -StepId 'G5-04' -Name 'Provision NTFS + ACL + Manifest' -Status 'FAIL' `
            -Detail "Unexpected provision failure (exit=$($provRes.ExitCode)): $($provRes.Stdout) $($provRes.Stderr)" `
            -Evidence $provRes.Json
    }

    # --------------------------------------------------------------------------
    # STEP 5: Verify Mode (Assert Exit 0 Pass when provisioned)
    # --------------------------------------------------------------------------
    $verifyRes = Invoke-CliJson -ExePath $cliExe -Arguments @(
        'verify',
        '--drive', $targetLetter,
        '--verifying-key-file', $pubKeyPath,
        '--json'
    )

    if ($provisioned) {
        if ($verifyRes.ExitCode -eq 0 -and $verifyRes.Json -and [string]$verifyRes.Json.status -eq 'Pass' -and $verifyRes.Json.manifest_verified -eq $true) {
            Record-Step -StepId 'G5-05' -Name 'Verify Mode (Clean Pass)' -Status 'PASS' `
                -Detail "usbat-cli.exe verify returned exit 0 (Pass), Ed25519 manifest verified, checks=$($verifyRes.Json.checks.Count)." `
                -Evidence $verifyRes.Json
        } else {
            Record-Step -StepId 'G5-05' -Name 'Verify Mode (Clean Pass)' -Status 'FAIL' `
                -Detail "Expected exit 0 (Pass) with manifest_verified=true; got exit=$($verifyRes.ExitCode)." `
                -Evidence $verifyRes.Json
        }
    } elseif ($Script:PartialVirtual) {
        if ($verifyRes.ExitCode -eq 2 -and $verifyRes.Json -and [string]$verifyRes.Json.status -eq 'Fail') {
            Record-Step -StepId 'G5-05' -Name 'Verify Mode (Raw VHDX Smoke)' -Status 'SKIPPED_VIRTUAL_BUS' `
                -Detail "Smoke-tested verify on unprovisioned FAT32 VHDX -> exit 2 (Fail) as expected; full Pass verify requires Physical USB / USB-bus target." `
                -Evidence ([ordered]@{ exit_code = $verifyRes.ExitCode; status = $verifyRes.Json.status })
        } else {
            Record-Step -StepId 'G5-05' -Name 'Verify Mode (Raw VHDX Smoke)' -Status 'FAIL' `
                -Detail "Unexpected verify result on unprovisioned VHDX (exit=$($verifyRes.ExitCode))." `
                -Evidence $verifyRes.Json
        }
    } else {
        Record-Step -StepId 'G5-05' -Name 'Verify Mode (Clean Pass)' -Status 'SKIPPED' `
            -Detail 'Skipped because Step 4 provisioning did not succeed.'
    }

    # --------------------------------------------------------------------------
    # STEP 6: NTFS ACL Enforcement Check (icacls + Protected DACL + 0 Orphan SIDs)
    # --------------------------------------------------------------------------
    if ($provisioned) {
        $aclTargets = @(
            "${targetLetter}:\",
            "${targetLetter}:\$dataDirName",
            "${targetLetter}:\`$RECYCLE.BIN",
            "${targetLetter}:\System Volume Information"
        )
        $orphanSidRegex = 'S-1-5-21-\d+-\d+-\d+-\d+'
        $aclIssues = New-Object System.Collections.Generic.List[string]

        foreach ($pathTarget in $aclTargets) {
            if (-not (Test-Path -LiteralPath $pathTarget)) {
                $aclIssues.Add("Missing required path: $pathTarget")
                $aclEvidence += [ordered]@{ path = $pathTarget; exists = $false }
                continue
            }

            $isLockedSysDir = ($pathTarget -like '*\$RECYCLE.BIN') -or ($pathTarget -like '*\System Volume Information')
            $icaclsOut = ''
            $aclObj = $null
            $accessDeniedLocked = $false

            try {
                $prevPref = $ErrorActionPreference
                $ErrorActionPreference = 'Continue'
                try {
                    $icaclsOut = (& icacls.exe $pathTarget 2>&1) -join "`n"
                    $icaclsCode = $LASTEXITCODE
                } finally {
                    $ErrorActionPreference = $prevPref
                }
                $aclObj = Get-Acl -LiteralPath $pathTarget -ErrorAction Stop
            } catch [System.UnauthorizedAccessException] {
                if ($isLockedSysDir) {
                    $accessDeniedLocked = $true
                } else {
                    $aclIssues.Add("Unexpected AccessDenied reading ACL on $pathTarget")
                }
            } catch {
                if ($isLockedSysDir -and ($_.Exception.Message -match 'Access.*denied|UnauthorizedAccess')) {
                    $accessDeniedLocked = $true
                } else {
                    $aclIssues.Add("Failed to read ACL on ${pathTarget}: $($_.Exception.Message)")
                }
            }

            if ($accessDeniedLocked) {
                # Expected when Everyone Deny-FullAccess (D;OICI;FA;;;S-1-1-0) locks $RECYCLE.BIN / SVI;
                # cross-confirmed by Step 5 usbat-cli.exe verify CHK-05/CHK-06.
                $aclEvidence += [ordered]@{
                    path            = $pathTarget
                    exists          = $true
                    locked_deny_all = $true
                    orphan_sid_cnt  = 0
                    icacls_snapshot = $icaclsOut.Trim()
                    note            = 'AccessDenied confirms Deny-All lock on system directory; SDDL & 0-orphan-SID verified by usbat-cli verify CHK-05/CHK-06.'
                }
                continue
            }

            if ($null -eq $aclObj) {
                continue
            }

            $sddl      = [string]$aclObj.Sddl
            $protected = [bool]$aclObj.AreAccessRulesProtected

            $orphanHits = New-Object System.Collections.Generic.List[string]
            foreach ($m in [regex]::Matches($icaclsOut, $orphanSidRegex)) { $orphanHits.Add($m.Value) }
            foreach ($m in [regex]::Matches($sddl, $orphanSidRegex))      { $orphanHits.Add($m.Value) }

            if (-not $protected) {
                $aclIssues.Add("DACL not protected on $pathTarget")
            }
            if ($orphanHits.Count -gt 0) {
                $aclIssues.Add("Orphan SID(s) found on ${pathTarget}: $($orphanHits -join ', ')")
            }

            $aclEvidence += [ordered]@{
                path            = $pathTarget
                exists          = $true
                owner           = $aclObj.Owner
                protected_dacl  = $protected
                orphan_sid_cnt  = $orphanHits.Count
                sddl            = $sddl
                icacls_snapshot = $icaclsOut.Trim()
            }
        }

        if ($aclIssues.Count -eq 0) {
            Record-Step -StepId 'G5-06' -Name 'NTFS ACL & 0 Orphan SIDs' -Status 'PASS' `
                -Detail "All 4 targets (Root, $dataDirName, `$RECYCLE.BIN, SVI) verified (Protected DACL, locked system dirs, 0 Orphan S-1-5-21-* SIDs)." `
                -Evidence $aclEvidence
        } else {
            Record-Step -StepId 'G5-06' -Name 'NTFS ACL & 0 Orphan SIDs' -Status 'FAIL' `
                -Detail ($aclIssues -join '; ') `
                -Evidence $aclEvidence
        }
    } elseif ($Script:PartialVirtual) {
        Record-Step -StepId 'G5-06' -Name 'NTFS ACL & 0 Orphan SIDs' -Status 'SKIPPED_VIRTUAL_BUS' `
            -Detail 'Requires provisioned USB target (-PhysicalDriveLetter <X> or virtual USB bus controller).'
    } else {
        Record-Step -StepId 'G5-06' -Name 'NTFS ACL & 0 Orphan SIDs' -Status 'SKIPPED' `
            -Detail 'Skipped because Step 4 provisioning did not succeed.'
    }

    # --------------------------------------------------------------------------
    # STEP 7: Offline Tamper Simulation (Assert Exit 3 Tampered)
    # --------------------------------------------------------------------------
    if ($provisioned) {
        $rootPath   = "${targetLetter}:\"
        $tamperFile = "${targetLetter}:\_pilot_unauthorized_tamper.txt"
        $origRootAcl  = Get-Acl -LiteralPath $rootPath
        $origRootSddl = [string]$origRootAcl.Sddl

        try {
            # Temporarily remove Root Everyone Deny ACE (via Administrators Owner privilege),
            # drop unauthorized root file, and immediately restore canonical Root SDDL to
            # simulate an offline Linux/macOS/WinPE tamper event.
            $null = & icacls.exe $rootPath /remove:d '*S-1-1-0' 2>&1
            [System.IO.File]::WriteAllText(
                $tamperFile,
                "Gate G5 simulated offline tamper probe — unauthorized root file.`n",
                (New-Object System.Text.UTF8Encoding($false))
            )
            $restoreAcl = New-Object System.Security.AccessControl.DirectorySecurity
            $restoreAcl.SetSecurityDescriptorSddlForm($origRootSddl)
            Set-Acl -LiteralPath $rootPath -AclObject $restoreAcl

            $tamperVerify = Invoke-CliJson -ExePath $cliExe -Arguments @(
                'verify',
                '--drive', $targetLetter,
                '--verifying-key-file', $pubKeyPath,
                '--json'
            )

            if ($tamperVerify.ExitCode -eq 3 -and $tamperVerify.Json -and [string]$tamperVerify.Json.status -eq 'Tampered') {
                Record-Step -StepId 'G5-07' -Name 'Offline Tamper Detection' -Status 'PASS' `
                    -Detail "Unauthorized root file detected cleanly: usbat-cli.exe verify returned exit 3 (Tampered)." `
                    -Evidence ([ordered]@{
                        probe_file = $tamperFile
                        exit_code  = $tamperVerify.ExitCode
                        status     = $tamperVerify.Json.status
                    })
            } else {
                Record-Step -StepId 'G5-07' -Name 'Offline Tamper Detection' -Status 'FAIL' `
                    -Detail "Expected exit 3 (Tampered) after root file drop; got exit=$($tamperVerify.ExitCode)." `
                    -Evidence $tamperVerify.Json
            }
        } finally {
            # Remove tamper probe file and restore canonical Root SDDL cleanly
            try {
                $null = & icacls.exe $rootPath /remove:d '*S-1-1-0' 2>&1
                if (Test-Path -LiteralPath $tamperFile) {
                    Remove-Item -LiteralPath $tamperFile -Force -ErrorAction SilentlyContinue
                }
                $cleanAcl = New-Object System.Security.AccessControl.DirectorySecurity
                $cleanAcl.SetSecurityDescriptorSddlForm($origRootSddl)
                Set-Acl -LiteralPath $rootPath -AclObject $cleanAcl
            } catch {
                Write-Warning "Failed to restore post-tamper Root ACL on ${rootPath}: $($_.Exception.Message)"
            }
        }
    } elseif ($Script:PartialVirtual) {
        Record-Step -StepId 'G5-07' -Name 'Offline Tamper Detection' -Status 'SKIPPED_VIRTUAL_BUS' `
            -Detail 'Requires provisioned USB target (-PhysicalDriveLetter <X> or virtual USB bus controller).'
    } else {
        Record-Step -StepId 'G5-07' -Name 'Offline Tamper Detection' -Status 'SKIPPED' `
            -Detail 'Skipped because Step 4 provisioning did not succeed.'
    }

    # --------------------------------------------------------------------------
    # STEP 8: Audit Log Hash-Chain Verify & Endpoint Baseline -Mode Audit -WhatIf
    # --------------------------------------------------------------------------
    if (Test-Path -LiteralPath $auditLogPath) {
        $auditRes = Invoke-CliJson -ExePath $cliExe -Arguments @(
            'audit-verify',
            '--log', $auditLogPath,
            '--json'
        )
        if ($auditRes.ExitCode -eq 0 -and $auditRes.Json -and $auditRes.Json.valid -eq $true -and [int]$auditRes.Json.entry_count -ge 1) {
            Record-Step -StepId 'G5-08a' -Name 'Audit Log Hash-Chain Verify' -Status 'PASS' `
                -Detail "usbat-cli.exe audit-verify returned exit 0 (valid=true, entries=$($auditRes.Json.entry_count))." `
                -Evidence $auditRes.Json
        } else {
            Record-Step -StepId 'G5-08a' -Name 'Audit Log Hash-Chain Verify' -Status 'FAIL' `
                -Detail "audit-verify failed (exit=$($auditRes.ExitCode)): $($auditRes.Stdout) $($auditRes.Stderr)" `
                -Evidence $auditRes.Json
        }
    } else {
        Record-Step -StepId 'G5-08a' -Name 'Audit Log Hash-Chain Verify' -Status 'FAIL' `
            -Detail "Audit log file was not created at $auditLogPath."
    }

    if (Test-Path -LiteralPath $BaselineScriptPath) {
        try {
            $baselineOut = (& $BaselineScriptPath -Mode Audit -WhatIf 2>&1) -join "`n"
            Record-Step -StepId 'G5-08b' -Name 'Endpoint Baseline (-WhatIf)' -Status 'PASS' `
                -Detail "Apply-USBAnToan-Baseline.ps1 -Mode Audit -WhatIf completed cleanly without system mutation." `
                -Evidence ([ordered]@{
                    script_path = $BaselineScriptPath
                    output_tail = if ($baselineOut.Length -gt 600) { $baselineOut.Substring($baselineOut.Length - 600) } else { $baselineOut }
                })
        } catch {
            Record-Step -StepId 'G5-08b' -Name 'Endpoint Baseline (-WhatIf)' -Status 'FAIL' `
                -Detail "Baseline dry-run failed: $($_.Exception.Message)"
        }
    } else {
        Record-Step -StepId 'G5-08b' -Name 'Endpoint Baseline (-WhatIf)' -Status 'FAIL' `
            -Detail "Baseline script not found at: $BaselineScriptPath"
    }
} catch {
    $Script:HasFailure = $true
    Write-Host "[ERROR              ] Pilot execution aborted: $($_.Exception.Message)" -ForegroundColor Red
} finally {
    # --------------------------------------------------------------------------
    # STEP 9: Guaranteed Cleanup (VHDX Detach/Delete + Key Zeroize + Report)
    # --------------------------------------------------------------------------
    Remove-SecretFileSecurely -Path $privKeyPath

    if ($vhdxCreated) {
        Dismount-TemporaryPilotVhdx -Path $VhdxPath
        $cleanupStatus = if (Test-Path -LiteralPath $VhdxPath) { 'WARN_VHDX_REMAINS' } else { 'CLEAN_VHDX_REMOVED' }
    } else {
        $cleanupStatus = 'NO_VHDX_CREATED'
    }

    if (-not $KeepWorkDir -and (Test-Path -LiteralPath $workDir)) {
        Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    $overallStatus = if ($Script:HasFailure) {
        'FAIL'
    } elseif ($Script:PartialVirtual) {
        'PASS_PARTIAL_VIRTUAL_BUS'
    } else {
        'PASS'
    }

    $report = [ordered]@{
        product        = $Script:ProductName
        version        = $Script:ProductVersion
        gate           = 'G5-Windows-Pilot'
        overall_status = $overallStatus
        pilot_mode     = $pilotMode
        started_utc    = $Script:StartUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
        finished_utc   = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        host           = [ordered]@{
            computer_name = $env:COMPUTERNAME
            os_caption    = $osInfo.Caption
            os_build      = [int]$osInfo.BuildNumber
            is_64bit      = [Environment]::Is64BitOperatingSystem
            ps_version    = $PSVersionTable.PSVersion.ToString()
        }
        target_drive   = $driveMeta
        cleanup_status = $cleanupStatus
        guidance       = if ($Script:PartialVirtual) {
            'VHDX validated binary execution, keygen, Pre-Flight Safety Guard non-USB block (ERR-03), audit-verify, and baseline -WhatIf. Re-run with -PhysicalDriveLetter <X> on a dedicated test USB flash drive (or VM USB-controller passthrough) to complete full Gate G5 NTFS provisioning + ACL + tamper checks.'
        } else {
            'Full Gate G5 validation executed.'
        }
        steps          = $Script:Steps.ToArray()
    }

    $reportDir = Split-Path $ReportPath -Parent
    if (-not [string]::IsNullOrWhiteSpace($reportDir) -and -not (Test-Path $reportDir)) {
        New-Item -ItemType Directory -Path $reportDir -Force | Out-Null
    }
    $reportJson = ($report | ConvertTo-Json -Depth 10) -replace "`r`n", "`n"
    [System.IO.File]::WriteAllText($ReportPath, $reportJson + "`n", (New-Object System.Text.UTF8Encoding($false)))

    Write-Host "=============================================================================="
    Write-Host " GATE G5 PILOT RESULT : [$overallStatus]"
    Write-Host " Cleanup              : $cleanupStatus"
    Write-Host " JSON Report          : $ReportPath"
    Write-Host "=============================================================================="
}

if ($Script:HasFailure) {
    exit 1
}
exit 0
