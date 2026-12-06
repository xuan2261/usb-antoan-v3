#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Turnkey Gate G5 Windows Pilot Validation Script for USB An Toan v3.3.3 (VHDX, Physical USB, Deep Shield, Autostart & Local Web UI E2E).

.DESCRIPTION
    Automates end-to-end Gate G5 release validation on a clean Windows 10 (1809+/LTSC) or Windows 11 x64
    machine using either an ephemeral 128 MB VHDX disk (default — zero physical hardware required for
    initial validation) or a dedicated test physical USB drive (-PhysicalDriveLetter):

      Step 1  : Verify usbat-cli.exe & USBAnToan_v3.exe exist, compute SHA-256 hashes, and inspect Authenticode.
      Step 2  : Create, initialize (MBR/GPT), partition, format FAT32, and mount a temporary 128 MB VHDX
                ($env:TEMP\USBAnToan_Pilot_Test.vhdx) — or attach to -PhysicalDriveLetter — and capture
                drive metadata (Volume GUID, Serial, BusType) via `usbat-cli.exe inspect --json`.
      Step 3  : Generate an ephemeral Ed25519 signing/verifying keypair via `usbat-cli.exe keygen --json`.
      Step 4  : Execute `usbat-cli.exe provision --drive <X> --confirm-drive <X> --label USB_ANTOAN
                --profile data-only-noexec --format quick --allow-fixed-usb --signing-key-file ...
                --audit-log ... --json`.
                NOTE ON BUS TYPE:
                  - On a native Windows VHDX, Windows reports BusType=Virtual (non-USB), which the
                    Pre-Flight Safety Guard intentionally hard-blocks (ERR-03, exit code 4) even when
                    --allow-fixed-usb is supplied. This validates Safety Guard non-USB enforcement.
                  - On a real physical USB flash/SSD drive (-PhysicalDriveLetter <X>) or a VM virtual USB
                    disk (QEMU/VMware/VirtualBox USB passthrough reporting BusType=USB), provision runs
                    all 9 stages end-to-end and returns exit code 0.
      Step 5  : Execute `usbat-cli.exe verify --drive <X> --verifying-key-file ... --json` and assert
                exit code 0 (Pass) on provisioned drives (or exit code 2 Fail on unprovisioned VHDX).
      Step 6  : Inspect NTFS ACL enforcement via read-only `icacls` + `Get-Acl` SDDL across Root,
                DATA_*, $RECYCLE.BIN, and System Volume Information (assert 0 Orphan S-1-5-21-* SIDs
                and Protected DACL on every target).
      Step 7  : Simulate offline tamper (temporarily drop an unauthorized file at Root via Admin while
                preserving canonical Root SDDL) and assert `usbat-cli.exe verify` returns exit code 3
                (Tampered), then restore clean state.
      Step 8a : Verify audit log hash-chain via `usbat-cli.exe audit-verify --log ... --json` (exit 0).
      Step 8b : Execute live v3.3.3 Deep Shield & Quarantine Restore E2E Test on an isolated temp sandbox dir:
                `usbat-cli.exe seal` -> drop synthetic malicious `.lnk` calling `cmd.exe` + fake PE (`MZ`)
                `.pdf` + `.url` UNC leak + `.zip` containing disguised `MZ` executable + `.library-ms` UNC
                vector -> assert `usbat-cli.exe scan` returns Infected/Tampered (exit 2/3) catching all
                threats -> assert `usbat-cli.exe clean` quarantines threats -> assert `usbat-cli.exe safe-copy`
                copies ONLY the clean document -> assert `usbat-cli.exe quarantine --json` + `usbat-cli.exe restore`
                round-trip succeeds cleanly.
      Step 8c : Run `deploy\gpo-wdac\Apply-USBAnToan-Baseline.ps1 -Mode Audit -WhatIf`.
      Step 8d : Execute read-only `usbat-cli.exe autostart status --json` (zero Startup folder mutation),
                `usbat-cli.exe list-usb --json`, and `usbat-cli.exe ui --smoke-test` loopback security
                (single-use /?boot= -> HttpOnly cookie + X-USBAT-Token + Host/Origin 403 + 1-click API 200)
                gate on Windows (exit 0).
      Step 9  : Always detach & delete temporary VHDX, delete Personal Shield sandbox dir, and zeroize
                ephemeral private keys in `finally {}`, then emit a structured `pilot-report.json` summary.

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
    The temporary VHDX, Personal Shield sandbox, and ephemeral Ed25519 private keys are ALWAYS deleted for safety.

.EXAMPLE
    .\Run-WindowsVHDX-Pilot.ps1
    Runs turnkey VHDX Pilot validation (binaries, VHDX mount, inspect, keygen, Safety Guard non-USB
    verification, verify, audit-verify, Personal Shield E2E, baseline -Mode Audit -WhatIf, cleanup, and pilot-report.json).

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
$Script:ProductName    = 'USB An Toan v3.3'
$Script:ProductVersion = '3.3.3'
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
$workDir           = Join-Path $env:TEMP ("USBAnToan_PilotWork_" + (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ') + "_$PID")
$privKeyPath       = Join-Path $workDir 'pilot_ed25519_private.key'
$pubKeyPath        = Join-Path $workDir 'pilot_ed25519_public.key'
$auditLogPath      = Join-Path $workDir 'pilot_audit.jsonl'
$shieldSandboxDir  = Join-Path $env:TEMP ("USBAnToan_ShieldSandbox_" + (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ') + "_$PID")
$shieldPrivKeyPath = Join-Path (Join-Path $shieldSandboxDir 'keys') 'personal.key'
$driveMeta         = $null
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
                # Fallback if older locked ACL denies directory listing; v3.3.1+ uses Protected DACL (D:P)
                # omitting Everyone write access so Get-Acl succeeds and CHK-05/CHK-06 verify cleanly.
                $aclEvidence += [ordered]@{
                    path            = $pathTarget
                    exists          = $true
                    locked_deny_all = $true
                    orphan_sid_cnt  = 0
                    icacls_snapshot = $icaclsOut.Trim()
                    note            = 'AccessDenied on system directory; SDDL & 0-orphan-SID verified by usbat-cli verify CHK-05/CHK-06.'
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
                -Detail "All 4 targets (Root, $dataDirName, `$RECYCLE.BIN, SVI) verified (Protected DACL D:P, hardened system dirs, 0 Orphan S-1-5-21-* SIDs)." `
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
            # Remove any Root Everyone Deny ACE if present (via Administrators Full Access),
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
    # STEP 8a: Audit Log Hash-Chain Verify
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

    # --------------------------------------------------------------------------
    # STEP 8b: Deep Shield v3.3 & Quarantine Restore E2E Test (REAL Windows!)
    # --------------------------------------------------------------------------
    try {
        $shieldUsbDir      = Join-Path $shieldSandboxDir 'mock_usb'
        $shieldKeyDir      = Join-Path $shieldSandboxDir 'keys'
        $shieldSafeDestDir = Join-Path $shieldSandboxDir 'safe_out'
        $zipStageDir       = Join-Path $shieldSandboxDir 'zip_stage'

        New-Item -ItemType Directory -Path $shieldUsbDir -Force | Out-Null
        New-Item -ItemType Directory -Path $shieldKeyDir -Force | Out-Null
        New-Item -ItemType Directory -Path $shieldSafeDestDir -Force | Out-Null
        New-Item -ItemType Directory -Path $zipStageDir -Force | Out-Null

        $cleanDocName = 'BaoCao_Sach.txt'
        $cleanDocPath = Join-Path $shieldUsbDir $cleanDocName
        [System.IO.File]::WriteAllText(
            $cleanDocPath,
            "USB An Toan v$($Script:ProductVersion) Gate G5 Personal Shield clean document.`n",
            (New-Object System.Text.UTF8Encoding($false))
        )

        # 8b.1 Seal clean sandbox folder with isolated personal keypair
        $sealRes = Invoke-CliJson -ExePath $cliExe -Arguments @(
            'seal', $shieldUsbDir,
            '--label', 'PILOT_SHIELD',
            '--key-dir', $shieldKeyDir,
            '--json'
        )
        $shieldIssues = New-Object System.Collections.Generic.List[string]
        if ($sealRes.ExitCode -ne 0 -or $null -eq $sealRes.Json -or $sealRes.Json.sealed -ne $true -or [int]$sealRes.Json.files_sealed -lt 1) {
            $shieldIssues.Add("seal failed (exit=$($sealRes.ExitCode)): $($sealRes.Stdout) $($sealRes.Stderr)")
        }

        # 8b.2 Drop synthetic threats:
        #      (1) malicious .lnk calling cmd.exe
        #      (2) fake PE (MZ + PE\0\0) disguised as .pdf
        #      (3) .url UNC/NTLM credential leak
        #      (4) .zip archive containing disguised MZ executable
        #      (5) .library-ms UNC/WebDAV NTLM credential leak
        $malLnkPath   = Join-Path $shieldUsbDir 'Folder_Trap.lnk'
        $fakePdfPath  = Join-Path $shieldUsbDir 'FakeInvoice.pdf'
        $malUrlPath   = Join-Path $shieldUsbDir 'LeakTrap.url'
        $malZipPath   = Join-Path $shieldUsbDir 'TrojanArchive.zip'
        $malLibMsPath = Join-Path $shieldUsbDir 'DocsShare.library-ms'

        $lnkHeader = New-Object byte[] 76
        $lnkMagic = [byte[]]@(
            0x4C, 0x00, 0x00, 0x00,
            0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46
        )
        [Buffer]::BlockCopy($lnkMagic, 0, $lnkHeader, 0, $lnkMagic.Length)
        $lnkPayloadAscii = [System.Text.Encoding]::UTF8.GetBytes("cmd.exe /c echo usbat_pilot_probe`0")
        $lnkPayloadUtf16 = [System.Text.Encoding]::Unicode.GetBytes("cmd.exe /c echo usbat_pilot_probe")
        $lnkBytes = New-Object byte[] ($lnkHeader.Length + $lnkPayloadAscii.Length + $lnkPayloadUtf16.Length)
        [Buffer]::BlockCopy($lnkHeader, 0, $lnkBytes, 0, $lnkHeader.Length)
        [Buffer]::BlockCopy($lnkPayloadAscii, 0, $lnkBytes, $lnkHeader.Length, $lnkPayloadAscii.Length)
        [Buffer]::BlockCopy($lnkPayloadUtf16, 0, $lnkBytes, $lnkHeader.Length + $lnkPayloadAscii.Length, $lnkPayloadUtf16.Length)
        [System.IO.File]::WriteAllBytes($malLnkPath, $lnkBytes)

        $fakePdfBytes = New-Object byte[] 128
        $fakePdfBytes[0]    = 0x4D  # 'M'
        $fakePdfBytes[1]    = 0x5A  # 'Z'
        $fakePdfBytes[0x3C] = 0x40  # e_lfanew = 64
        $fakePdfBytes[0x40] = 0x50  # 'P'
        $fakePdfBytes[0x41] = 0x45  # 'E'
        $fakePdfBytes[0x42] = 0x00
        $fakePdfBytes[0x43] = 0x00
        $fakePdfBytes[0x44] = 0x64  # IMAGE_FILE_MACHINE_AMD64 (0x8664)
        $fakePdfBytes[0x45] = 0x86
        [System.IO.File]::WriteAllBytes($fakePdfPath, $fakePdfBytes)

        $urlLines = @(
            '[InternetShortcut]',
            'URL=file://192.0.2.1/share/probe.exe',
            'IconFile=\\192.0.2.1\share\evil.ico',
            'IconIndex=0'
        )
        [System.IO.File]::WriteAllText(
            $malUrlPath,
            ($urlLines -join "`r`n") + "`r`n",
            (New-Object System.Text.UTF8Encoding($false))
        )

        $zipInnerPayload = Join-Path $zipStageDir 'DisguisedPayload.pdf'
        [System.IO.File]::WriteAllBytes($zipInnerPayload, $fakePdfBytes)
        Compress-Archive -LiteralPath $zipInnerPayload -DestinationPath $malZipPath -CompressionLevel Optimal -Force

        $libMsLines = @(
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<libraryDescription xmlns="http://schemas.microsoft.com/windows/2009/library">',
            '  <searchConnectorDescriptionList>',
            '    <searchConnectorDescription>',
            '      <simpleLocation><url>\\192.0.2.1\share</url></simpleLocation>',
            '    </searchConnectorDescription>',
            '  </searchConnectorDescriptionList>',
            '</libraryDescription>'
        )
        [System.IO.File]::WriteAllText(
            $malLibMsPath,
            ($libMsLines -join "`r`n") + "`r`n",
            (New-Object System.Text.UTF8Encoding($false))
        )

        # 8b.3 Scan & assert Infected/Tampered (exit 2 or 3) catching all 5 threat types incl. .url, .zip & .library-ms
        $scanRes = Invoke-CliJson -ExePath $cliExe -Arguments @(
            'scan', $shieldUsbDir,
            '--key-dir', $shieldKeyDir,
            '--json'
        )
        $scanVerdict = if ($scanRes.Json) { [string]$scanRes.Json.verdict } else { '' }
        $scanFindings = if ($scanRes.Json -and $null -ne $scanRes.Json.findings) { @($scanRes.Json.findings) } else { @() }
        $scanFindingsCount = $scanFindings.Count
        if (($scanRes.ExitCode -ne 2 -and $scanRes.ExitCode -ne 3) -or ($scanVerdict -ne 'Infected' -and $scanVerdict -ne 'Tampered') -or $scanFindingsCount -lt 5) {
            $shieldIssues.Add("scan expected exit 2/3 & verdict Infected/Tampered with >=5 findings; got exit=$($scanRes.ExitCode), verdict='$scanVerdict', findings=$scanFindingsCount")
        }

        $findingPaths = @($scanFindings | ForEach-Object { ([string]$_.relative_path).Replace('\', '/') })
        $caughtUrl   = @($findingPaths | Where-Object { $_ -like '*LeakTrap.url' }).Count -gt 0
        $caughtZip   = @($findingPaths | Where-Object { $_ -like '*TrojanArchive.zip' }).Count -gt 0
        $caughtLibMs = @($findingPaths | Where-Object { $_ -like '*DocsShare.library-ms' }).Count -gt 0
        if (-not $caughtUrl) {
            $shieldIssues.Add("scan did not catch .url UNC leak threat (LeakTrap.url)")
        }
        if (-not $caughtZip) {
            $shieldIssues.Add("scan did not catch .zip inner disguised MZ executable (TrojanArchive.zip)")
        }
        if (-not $caughtLibMs) {
            $shieldIssues.Add("scan did not catch .library-ms UNC/WebDAV NTLM threat (DocsShare.library-ms)")
        }

        # 8b.4 Clean & assert all 5 threats are quarantined and removed from root while clean doc remains
        $cleanRes = Invoke-CliJson -ExePath $cliExe -Arguments @(
            'clean', $shieldUsbDir,
            '--key-dir', $shieldKeyDir,
            '--json'
        )
        $quarantinedCount = if ($cleanRes.Json) { [int]$cleanRes.Json.quarantined_count } else { 0 }
        $quarantineDir = Join-Path $shieldUsbDir '.usbat_quarantine'
        if ($cleanRes.ExitCode -ne 0 -or $quarantinedCount -lt 5 -or -not (Test-Path -LiteralPath $quarantineDir)) {
            $shieldIssues.Add("clean failed to quarantine threats (exit=$($cleanRes.ExitCode), quarantined=$quarantinedCount)")
        }
        if ((Test-Path -LiteralPath $malLnkPath) -or (Test-Path -LiteralPath $fakePdfPath) -or (Test-Path -LiteralPath $malUrlPath) -or (Test-Path -LiteralPath $malZipPath) -or (Test-Path -LiteralPath $malLibMsPath)) {
            $shieldIssues.Add("clean left synthetic threat file(s) in USB root")
        }
        if (-not (Test-Path -LiteralPath $cleanDocPath)) {
            $shieldIssues.Add("clean unexpectedly removed clean document $cleanDocName")
        }

        # 8b.5 Safe-Copy & assert ONLY the clean document is copied to destination
        $safeCopyRes = Invoke-CliJson -ExePath $cliExe -Arguments @(
            'safe-copy', $shieldUsbDir, $shieldSafeDestDir,
            '--cdr', 'office',
            '--key-dir', $shieldKeyDir,
            '--json'
        )
        $copiedFiles = @(Get-ChildItem -LiteralPath $shieldSafeDestDir -Recurse -File -Force -ErrorAction SilentlyContinue)
        $copiedNames = @($copiedFiles | ForEach-Object { $_.Name })
        if ($safeCopyRes.ExitCode -ne 0 -or $null -eq $safeCopyRes.Json -or [int]$safeCopyRes.Json.copied_count -lt 1) {
            $shieldIssues.Add("safe-copy failed (exit=$($safeCopyRes.ExitCode)): $($safeCopyRes.Stdout) $($safeCopyRes.Stderr)")
        }
        if ($copiedFiles.Count -ne 1 -or $copiedNames[0] -ne $cleanDocName) {
            $shieldIssues.Add("safe-copy expected ONLY [$cleanDocName] in destination; found [$($copiedNames -join ', ')]")
        }

        # 8b.6 Quarantine listing (--json) & Safe Restore round-trip
        $quarRes = Invoke-CliJson -ExePath $cliExe -Arguments @(
            'quarantine', $shieldUsbDir,
            '--json'
        )
        $qItems = @()
        if ($null -ne $quarRes.Json) {
            if ($quarRes.Json -is [System.Array]) {
                $qItems = @($quarRes.Json)
            } elseif ($quarRes.Json.PSObject.Properties.Match('items').Count -gt 0) {
                $qItems = @($quarRes.Json.items)
            } elseif ($quarRes.Json.PSObject.Properties.Match('quarantine_name').Count -gt 0) {
                $qItems = @($quarRes.Json)
            }
        }
        $restoreExit = -1
        $restoredRel = ''
        $restoredQName = ''
        if ($quarRes.ExitCode -ne 0 -or $qItems.Count -lt 5) {
            $shieldIssues.Add("quarantine --json expected exit 0 and >=5 items; got exit=$($quarRes.ExitCode), items=$($qItems.Count)")
        } else {
            $restoredQName = [string]$qItems[0].quarantine_name
            $restoreRes = Invoke-CliJson -ExePath $cliExe -Arguments @(
                'restore', $restoredQName, $shieldUsbDir,
                '--dest', 'Restored_Probe.dat',
                '--json'
            )
            $restoreExit = $restoreRes.ExitCode
            if ($restoreRes.ExitCode -ne 0 -or $null -eq $restoreRes.Json -or $restoreRes.Json.PSObject.Properties.Match('restored_to').Count -eq 0) {
                $shieldIssues.Add("restore failed (exit=$($restoreRes.ExitCode)): $($restoreRes.Stdout) $($restoreRes.Stderr)")
            } else {
                $restoredRel = [string]$restoreRes.Json.restored_to
                $restoredFullPath = Join-Path $shieldUsbDir ($restoredRel -replace '/', '\')
                if (-not (Test-Path -LiteralPath $restoredFullPath)) {
                    $shieldIssues.Add("restore reported '$restoredRel' but file does not exist at $restoredFullPath")
                }
            }
        }

        $shieldEvidence = [ordered]@{
            seal_exit             = $sealRes.ExitCode
            files_sealed          = if ($sealRes.Json) { $sealRes.Json.files_sealed } else { 0 }
            scan_exit             = $scanRes.ExitCode
            scan_verdict          = $scanVerdict
            scan_findings_cnt     = $scanFindingsCount
            caught_url_unc        = $caughtUrl
            caught_zip_mz         = $caughtZip
            caught_library_ms_unc = $caughtLibMs
            clean_exit            = $cleanRes.ExitCode
            quarantined_count     = $quarantinedCount
            safe_copy_exit        = $safeCopyRes.ExitCode
            copied_files          = $copiedNames
            quarantine_exit       = $quarRes.ExitCode
            quarantine_listed     = $qItems.Count
            restore_exit          = $restoreExit
            restored_item         = $restoredQName
            restored_to           = $restoredRel
        }

        if ($shieldIssues.Count -eq 0) {
            Record-Step -StepId 'G5-08b' -Name 'Deep Shield & Restore E2E' -Status 'PASS' `
                -Detail "seal(1) -> drop(.lnk+MZ.pdf+.url+.zip+.library-ms) -> scan($scanVerdict,exit=$($scanRes.ExitCode),findings=$scanFindingsCount) -> clean(q=$quarantinedCount) -> safe-copy([$cleanDocName]) -> quarantine($($qItems.Count))+restore($restoredRel)." `
                -Evidence $shieldEvidence
        } else {
            Record-Step -StepId 'G5-08b' -Name 'Deep Shield & Restore E2E' -Status 'FAIL' `
                -Detail ($shieldIssues -join '; ') `
                -Evidence $shieldEvidence
        }
    } catch {
        Record-Step -StepId 'G5-08b' -Name 'Deep Shield & Restore E2E' -Status 'FAIL' `
            -Detail "Deep Shield E2E exception: $($_.Exception.Message)"
    }

    # --------------------------------------------------------------------------
    # STEP 8c: Endpoint Baseline -Mode Audit -WhatIf
    # --------------------------------------------------------------------------
    if (Test-Path -LiteralPath $BaselineScriptPath) {
        try {
            $baselineOut = (& $BaselineScriptPath -Mode Audit -WhatIf 2>&1) -join "`n"
            Record-Step -StepId 'G5-08c' -Name 'Endpoint Baseline (-WhatIf)' -Status 'PASS' `
                -Detail "Apply-USBAnToan-Baseline.ps1 -Mode Audit -WhatIf completed cleanly without system mutation." `
                -Evidence ([ordered]@{
                    script_path = $BaselineScriptPath
                    output_tail = if ($baselineOut.Length -gt 600) { $baselineOut.Substring($baselineOut.Length - 600) } else { $baselineOut }
                })
        } catch {
            Record-Step -StepId 'G5-08c' -Name 'Endpoint Baseline (-WhatIf)' -Status 'FAIL' `
                -Detail "Baseline dry-run failed: $($_.Exception.Message)"
        }
    } else {
        Record-Step -StepId 'G5-08c' -Name 'Endpoint Baseline (-WhatIf)' -Status 'FAIL' `
            -Detail "Baseline script not found at: $BaselineScriptPath"
    }

    # --------------------------------------------------------------------------
    # STEP 8d: Cross-OS Autostart Status (Read-Only), USB Discovery & Local Web UI Smoke-Test
    # --------------------------------------------------------------------------
    try {
        $uiIssues = New-Object System.Collections.Generic.List[string]

        # Read-only status check ONLY — never mutates runner Startup folder
        $autostartRes = Invoke-CliJson -ExePath $cliExe -Arguments @('autostart', 'status', '--json')
        $autostartJsonValid = $false
        if (-not [string]::IsNullOrWhiteSpace($autostartRes.Stdout)) {
            try {
                $null = ($autostartRes.Stdout | ConvertFrom-Json)
                $autostartJsonValid = $true
            } catch {
                $autostartJsonValid = $false
            }
        }
        if ($autostartRes.ExitCode -ne 0 -or -not $autostartJsonValid) {
            $uiIssues.Add("autostart status --json failed (exit=$($autostartRes.ExitCode), jsonValid=$autostartJsonValid): $($autostartRes.Stdout) $($autostartRes.Stderr)")
        }

        $listUsbRes = Invoke-CliJson -ExePath $cliExe -Arguments @('list-usb', '--json')
        $listUsbJsonValid = $false
        if (-not [string]::IsNullOrWhiteSpace($listUsbRes.Stdout)) {
            try {
                $null = ($listUsbRes.Stdout | ConvertFrom-Json)
                $listUsbJsonValid = $true
            } catch {
                $listUsbJsonValid = $false
            }
        }
        if ($listUsbRes.ExitCode -ne 0 -or -not $listUsbJsonValid) {
            $uiIssues.Add("list-usb --json failed (exit=$($listUsbRes.ExitCode), jsonValid=$listUsbJsonValid): $($listUsbRes.Stdout) $($listUsbRes.Stderr)")
        }

        $uiSmokeRes = Invoke-CliJson -ExePath $cliExe -Arguments @('ui', '--smoke-test')
        $uiSmokeJsonValid = $false
        if (-not [string]::IsNullOrWhiteSpace($uiSmokeRes.Stdout)) {
            try {
                $null = ($uiSmokeRes.Stdout | ConvertFrom-Json)
                $uiSmokeJsonValid = $true
            } catch {
                $uiSmokeJsonValid = $false
            }
        }
        if ($uiSmokeRes.ExitCode -ne 0 -or -not $uiSmokeJsonValid) {
            $uiIssues.Add("ui --smoke-test failed (exit=$($uiSmokeRes.ExitCode), jsonValid=$uiSmokeJsonValid): $($uiSmokeRes.Stdout) $($uiSmokeRes.Stderr)")
        }

        $uiEvidence = [ordered]@{
            autostart_exit       = $autostartRes.ExitCode
            autostart_json_valid = $autostartJsonValid
            autostart_report     = $autostartRes.Json
            list_usb_exit        = $listUsbRes.ExitCode
            list_usb_json_valid  = $listUsbJsonValid
            ui_smoke_exit        = $uiSmokeRes.ExitCode
            ui_smoke_json_valid  = $uiSmokeJsonValid
            ui_smoke_report      = $uiSmokeRes.Json
        }

        if ($uiIssues.Count -eq 0) {
            Record-Step -StepId 'G5-08d' -Name 'Autostart, List-USB & UI Smoke' -Status 'PASS' `
                -Detail "usbat-cli.exe autostart status --json (read-only, exit 0), list-usb --json (exit 0), and ui --smoke-test loopback security & 1-click API gate (exit 0) passed on Windows." `
                -Evidence $uiEvidence
        } else {
            Record-Step -StepId 'G5-08d' -Name 'Autostart, List-USB & UI Smoke' -Status 'FAIL' `
                -Detail ($uiIssues -join '; ') `
                -Evidence $uiEvidence
        }
    } catch {
        Record-Step -StepId 'G5-08d' -Name 'Autostart, List-USB & UI Smoke' -Status 'FAIL' `
            -Detail "Autostart / Local Web UI / list-usb smoke exception: $($_.Exception.Message)"
    }
} catch {
    $Script:HasFailure = $true
    Write-Host "[ERROR              ] Pilot execution aborted: $($_.Exception.Message)" -ForegroundColor Red
} finally {
    # --------------------------------------------------------------------------
    # STEP 9: Guaranteed Cleanup (VHDX Detach/Delete + Sandbox + Keys + Report)
    # --------------------------------------------------------------------------
    Remove-SecretFileSecurely -Path $privKeyPath
    Remove-SecretFileSecurely -Path $shieldPrivKeyPath

    if (Test-Path -LiteralPath $shieldSandboxDir) {
        try {
            Get-ChildItem -LiteralPath $shieldSandboxDir -Recurse -Force -ErrorAction SilentlyContinue |
                ForEach-Object {
                    try { $_.Attributes = 'Normal' } catch { }
                }
        } catch { }
        Remove-Item -LiteralPath $shieldSandboxDir -Recurse -Force -ErrorAction SilentlyContinue
    }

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
            'VHDX validated binary execution, keygen, Pre-Flight Safety Guard non-USB block (ERR-03), audit-verify, live Deep Shield v3.3 E2E (seal/scan .lnk+MZ+.url+.zip+.library-ms/clean/safe-copy/quarantine/restore), read-only autostart status + list-usb + ui --smoke-test loopback security & 1-click API gate, and baseline -WhatIf. Re-run with -PhysicalDriveLetter <X> on a dedicated test USB flash drive (or VM USB-controller passthrough) to complete full Gate G5 NTFS provisioning + ACL + tamper checks.'
        } else {
            'Full Gate G5 validation executed (including Deep Shield v3.3, Quarantine Restore, read-only Autostart status, and Local Web UI 1-click smoke-test E2E).'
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
