<#
.SYNOPSIS
    SiliconForge Architecture- & Workload-Aware Windows Optimization Engine.

.DESCRIPTION
    Idempotent, fail-closed Windows 10/11 optimizer compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Modes:
      - DryRun (Default): 100% read-only reconnaissance and structured diff plan with technical rationale.
      - Apply: Creates a System Restore Point, writes a complete pre-change JSON state manifest
        (state_backup_<timestamp>.json), auto-generates an AST-verified Rollback-SiliconForge.ps1,
        and applies profile-gated optimizations.
      - Rollback: Restores exact prior registry, service, MMAgent, power plan, fsutil, netsh,
        Defender, and WMI USB power states from a state_backup_<timestamp>.json manifest.
      - GenerateModeSwitcher: Emits a zero-reboot Switch-PcMode.ps1 (Work <-> Gaming toggle)
        preserving VBS/HVCI when Riot Vanguard is installed.

.PARAMETER Mode
    DryRun (default, read-only), Apply, Rollback, or GenerateModeSwitcher.

.PARAMETER Profile
    CompetitiveGaming, HybridDevGaming, ContentAI, or QuietWorkstation.
    Auto-selects from live hardware/workload recon if omitted.

.PARAMETER BackupPath
    Path to state_backup_<timestamp>.json (or backup directory) for -Mode Rollback.

.PARAMETER OutputDir
    Target directory for backups, Rollback-SiliconForge.ps1, or Switch-PcMode.ps1.

.PARAMETER Json
    Emit structured JSON output in -Mode DryRun.
#>
[CmdletBinding()]
param(
    [ValidateSet('DryRun', 'Apply', 'Rollback', 'GenerateModeSwitcher')]
    [string]$Mode = 'DryRun',

    [ValidateSet('CompetitiveGaming', 'HybridDevGaming', 'ContentAI', 'QuietWorkstation')]
    [string]$Profile = 'HybridDevGaming',

    [string]$BackupPath = '',

    [string]$OutputDir = '',

    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

# ==============================================================================
# 1. HARDCODED PROTECTED INVARIANTS & FORBIDDEN SNAKE-OIL GUARDS
# ==============================================================================
$script:ProtectedServices = @(
    'W32Time',
    'UsoSvc',
    'PcaSvc',
    'DPS',
    'WinDefend',
    'MDCoreSvc',
    'SecurityHealthService',
    'XboxGipSvc',
    'GamingServices',
    'GamingServicesNet',
    'NVDisplay.ContainerLocalSystem',
    'vgk',
    'vgc',
    'BEService',
    'EasyAntiCheat_EOS',
    'EAAntiCheatService',
    'Audiosrv',
    'AudioEndpointBuilder',
    'bthserv',
    'BFE',
    'mpssvc',
    'Dhcp',
    'Dnscache',
    'WslService',
    'vmcompute',
    'vmms',
    'hns'
)

$script:ProtectedTaskPatterns = @(
    'ScheduledDefrag',
    'Time Synchronization',
    'MSIAfterburner'
)

$script:ForbiddenRegPathPatterns = @(
    'Control\\DeviceGuard',
    'Control\\PriorityControl',
    'Session Manager\\Memory Management\\PagingFiles',
    'Session Manager\\Memory Management\\FeatureSettingsOverride',
    'CapabilityAccessManager\\ConsentStore\\(radios|bluetooth|usb|humanInterfaceDevice|microphone)',
    'LocationAndSensors',
    'Policies\\Microsoft\\Windows\\AppPrivacy'
)

$script:BalancedGuid     = '381b4222-f694-41f0-9685-ff5bb260df2e'
$script:HighPerfGuid     = '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'
$script:UltimatePerfGuid = 'e9a42b02-d5df-448d-aa00-03f14749eb61'
$script:BestPerfOverlay  = 'ded574b5-45a0-4f42-8737-46345c09c238'

$script:SubProcessor     = '54533251-82be-4824-96c1-47b60b740d00'
$script:GuidCpMinCores0  = '0cc5b647-c1df-4637-891a-dec35c318583'
$script:GuidCpMinCores1  = '0cc5b647-c1df-4637-891a-dec35c318584'
$script:GuidShortSched   = 'bae08b81-2d5e-4688-ad6a-13243356654b'
$script:GuidIdleDisable  = '5d76a2ca-e8c0-402f-a133-2158492d58ad'

$script:SubPciExpress    = '501a4d13-42af-4429-9fd1-a8218c268e20'
$script:GuidAspm         = 'ee12f906-d277-404b-b6da-e5fa1a576df5'

$script:SubUsb           = '2a737441-1930-4402-8d77-b2bebba308a3'
$script:GuidUsbSuspend   = '48e6b7a6-50f5-4782-a5d4-53bb8f07e226'
$script:GuidUsb3Lpm      = 'd4e98f31-5ffe-4ce1-be31-1b38b384c009'
$script:GuidHubTimeout   = '0853a681-27c8-4100-a2fd-82013e970683'

# ==============================================================================
# 2. HELPER UTILITIES
# ==============================================================================
function Test-IsAdmin {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Test-ForbiddenRegistryTarget {
    param([string]$Path, [string]$Name, $ProposedValue, [string]$CpuClass)
    foreach ($pat in $script:ForbiddenRegPathPatterns) {
        if ($Path -match $pat) { return $true }
    }
    if ($Name -in @('Win32PrioritySeparation', 'FeatureSettingsOverride', 'FeatureSettingsOverrideMask', 'PagingFiles', 'DisableSensors', 'PowerThrottlingOff')) {
        return $true
    }
    if ($CpuClass -eq 'dual_ccd_x3d' -and $Name -in @('GameDVR_Enabled', 'AllowGameDVR') -and "$ProposedValue" -eq '0') {
        return $true
    }
    return $false
}

function Test-ProtectedService {
    param([string]$ServiceName, [string]$CpuClass, [bool]$RapidActive)
    if ($script:ProtectedServices -contains $ServiceName) { return $true }
    if ($CpuClass -eq 'dual_ccd_x3d' -and $ServiceName -in @('amd3dvcacheSvc', 'AmdAppCompatSvc', 'AmdPpkgSvc')) {
        return $true
    }
    if ($RapidActive -and $ServiceName -in @('SamsungRapidSvc', 'SamsungMagicianSVC')) {
        return $true
    }
    return $false
}

function Get-RegValueSafe {
    param([string]$Path, [string]$Name)
    if (-not (Test-Path -LiteralPath $Path)) {
        return [pscustomobject]@{ Exists = $false; Value = $null; Kind = $null }
    }
    try {
        $item = Get-Item -LiteralPath $Path -ErrorAction Stop
        if ($item.GetValueNames() -contains $Name) {
            $val  = $item.GetValue($Name, $null, 'DoNotExpandEnvironmentNames')
            $kind = $item.GetValueKind($Name).ToString()
            return [pscustomobject]@{ Exists = $true; Value = $val; Kind = $kind }
        }
    } catch {}
    return [pscustomobject]@{ Exists = $false; Value = $null; Kind = $null }
}

function Get-PowerSettingIndices {
    param([string]$SubGroupGuid, [string]$SettingGuid)
    $raw = (& powercfg.exe /qh SCHEME_CURRENT $SubGroupGuid $SettingGuid 2>$null) -join "`n"
    $ac = $null
    $dc = $null
    if ($raw -match 'Current AC Power Setting Index:\s*0x([0-9a-fA-F]+)') {
        $ac = [Convert]::ToInt32($Matches[1], 16)
    }
    if ($raw -match 'Current DC Power Setting Index:\s*0x([0-9a-fA-F]+)') {
        $dc = [Convert]::ToInt32($Matches[1], 16)
    }
    return [pscustomobject]@{ AC = $ac; DC = $dc }
}

function Get-NetshDynamicPortRange {
    param([string]$ProtoFamily, [string]$Transport)
    $raw = (& netsh.exe int $ProtoFamily show dynamicport $Transport 2>$null) -join "`n"
    $start = $null
    $num   = $null
    if ($raw -match ':\s*(\d+)[\r\n]+[^:]+:\s*(\d+)') {
        $start = [int]$Matches[1]
        $num   = [int]$Matches[2]
    }
    return [pscustomobject]@{ Start = $start; Num = $num }
}

function Test-PowerShellAstClean {
    param([string]$ScriptFile)
    $tokens = $null
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($ScriptFile, [ref]$tokens, [ref]$errors)
    return @($errors)
}

# ==============================================================================
# 3. READ-ONLY HARDWARE & WORKLOAD RECONNAISSANCE
# ==============================================================================
function Get-LiveSystemContext {
    $cpu = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
    $os  = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    $cs  = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
    $bat = @(Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue)

    $cpuName  = if ($cpu) { "$($cpu.Name)".Trim() } else { '' }
    $cpuMfg   = if ($cpu) { "$($cpu.Manufacturer)".Trim() } else { '' }
    $cores    = if ($cpu) { [int]$cpu.NumberOfCores } else { 0 }
    $logical  = if ($cpu) { [int]$cpu.NumberOfLogicalProcessors } else { 0 }
    $l3Kb     = if ($cpu -and $cpu.L3CacheSize) { [int]$cpu.L3CacheSize } else { 0 }

    $isAmd   = ($cpuMfg -match 'AMD') -or ($cpuName -match 'Ryzen|EPYC|Threadripper')
    $isIntel = (-not $isAmd) -and (($cpuMfg -match 'Intel') -or ($cpuName -match 'Intel|Core|Xeon'))
    $isX3d   = $isAmd -and ($cpuName -match 'X3D')

    $effClasses = @()
    if ($isIntel) {
        try {
            $ev55 = @(Get-WinEvent -FilterHashtable @{
                LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Processor-Power'; Id = 55
            } -MaxEvents 64 -ErrorAction SilentlyContinue)
            $set = New-Object 'System.Collections.Generic.HashSet[int]'
            foreach ($e in $ev55) {
                $xml = [xml]$e.ToXml()
                foreach ($n in $xml.Event.EventData.Data) {
                    if ($n.Name -in @('EfficiencyClass', 'PerformanceEfficiencyClass')) {
                        [void]$set.Add([int]$n.'#text')
                    }
                }
            }
            $effClasses = @($set)
        } catch {}
    }

    $cpuClass = 'unknown'
    if ($isAmd) {
        if ($isX3d) {
            if ($cpuName -match '(7900|7950|9900|9950)X3D' -or $cores -ge 12 -or $l3Kb -ge 114688) {
                $cpuClass = 'dual_ccd_x3d'
            } else {
                $cpuClass = 'single_ccd_x3d'
            }
        } else {
            $cpuClass = 'symmetric_ryzen'
        }
    } elseif ($isIntel) {
        if ($effClasses.Count -gt 1 -or $cpuName -match 'i[3579]-1[234]\d{2,3}|Core(?:\(TM\))?\s+Ultra\s+[579]\s+2\d{2}') {
            $cpuClass = 'intel_hybrid'
        } else {
            $cpuClass = 'intel_monolithic'
        }
    }

    $ramGB = if ($os) { [math]::Round(($os.TotalVisibleMemorySize * 1KB) / 1GB, 1) } else { 16.0 }
    $isDesktop = ($bat.Count -eq 0)

    $wslSvc    = Get-Service -Name 'WslService' -ErrorAction SilentlyContinue
    $wslCfg    = Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.wslconfig')
    $dockerSvc = Get-Service -Name 'com.docker.service' -ErrorAction SilentlyContinue
    $hasWslDev = $wslCfg -or ($wslSvc -and $wslSvc.Status -eq 'Running') -or ($null -ne $dockerSvc)

    $vgkDrv    = Get-CimInstance Win32_SystemDriver -Filter "Name='vgk'" -ErrorAction SilentlyContinue
    $hvciLock  = ($null -ne $vgkDrv)

    $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue
    $hvciRun = $false
    if ($dg -and $dg.SecurityServicesRunning) {
        $hvciRun = (@($dg.SecurityServicesRunning) -contains 2)
    }

    $rapidDrv = @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'SamsungRapid' -and $_.State -eq 'Running' })
    $rapidActive = ($rapidDrv.Count -gt 0)

    $wirelessUsb = @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object {
        $_.InstanceId -match '^USB\\|^HID\\|^BTH' -and $_.FriendlyName -match '8K|4K|Wireless|Dongle|Headset|Maxwell|Receiver|Xbox Wireless'
    })

    $bootIsHdd = $false
    try {
        $bootPart = Get-Partition -ErrorAction SilentlyContinue | Where-Object { $_.IsBoot -eq $true } | Select-Object -First 1
        if ($bootPart) {
            $pd = Get-PhysicalDisk -ErrorAction SilentlyContinue | Where-Object { "$($_.DeviceId)" -eq "$($bootPart.DiskNumber)" } | Select-Object -First 1
            if ($pd -and "$($pd.MediaType)" -eq 'HDD') { $bootIsHdd = $true }
        }
    } catch {}

    $pwrOut = (& powercfg.exe /getactivescheme 2>$null) -join ' '
    $activeScheme = ''
    $activeSchemeName = ''
    if ($pwrOut -match '([0-9a-fA-F-]{36})\s*\(([^)]+)\)') {
        $activeScheme = $Matches[1].ToLowerInvariant()
        $activeSchemeName = $Matches[2].Trim()
    }
    $overlayReg = Get-RegValueSafe -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes' -Name 'ActiveOverlayAcPowerScheme'
    $overlayGuid = if ($overlayReg.Exists -and $overlayReg.Value) { "$($overlayReg.Value)".ToLowerInvariant() } else { '' }

    return [pscustomobject]@{
        IsAdmin           = (Test-IsAdmin)
        CpuName           = $cpuName
        CpuClass          = $cpuClass
        Cores             = $cores
        Logical           = $logical
        SmtIntact         = ($cores -gt 0 -and ($logical -eq (2 * $cores) -or $cpuClass -eq 'intel_hybrid'))
        RamGB             = $ramGB
        IsDesktop         = $isDesktop
        BootIsHdd         = $bootIsHdd
        HasWslOrDocker    = $hasWslDev
        VanguardPresent   = $hvciLock
        HvciLocked        = $hvciLock
        HvciRunning       = $hvciRun
        SamsungRapid      = $rapidActive
        WirelessCount     = $wirelessUsb.Count
        ActiveSchemeGuid  = $activeScheme
        ActiveSchemeName  = $activeSchemeName
        ActiveOverlayGuid = $overlayGuid
    }
}

function Select-AutoProfile {
    param([pscustomobject]$Ctx)
    if ($Ctx.HasWslOrDocker) { return 'HybridDevGaming' }
    if ($Ctx.VanguardPresent -or $Ctx.WirelessCount -gt 0) { return 'CompetitiveGaming' }
    return 'QuietWorkstation'
}

function Get-TrustedDefenderExclusionPaths {
    $candidates = New-Object 'System.Collections.Generic.List[string]'

    # Shader & compiler hotpaths
    foreach ($p in @(
        (Join-Path $env:LOCALAPPDATA 'NVIDIA\DXCache'),
        (Join-Path $env:LOCALAPPDATA 'NVIDIA\GLCache'),
        (Join-Path $env:LOCALAPPDATA 'D3DSCache'),
        (Join-Path $env:USERPROFILE '.cargo'),
        (Join-Path $env:USERPROFILE '.rustup'),
        (Join-Path $env:LOCALAPPDATA 'Docker\wsl\disk')
    )) {
        if ($p -and (Test-Path -LiteralPath $p)) { $candidates.Add($p) }
    }

    # Common game folders & Steam libraryfolders.vdf across mounted fixed drives
    $mountedDrives = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" -ErrorAction SilentlyContinue | ForEach-Object { "$($_.DeviceID)\" })
    foreach ($drvRoot in $mountedDrives) {
        foreach ($sub in @('Games', 'XboxGames', 'SteamLibrary\steamapps\common', 'Program Files (x86)\Steam\steamapps\common', 'Riot Games')) {
            $gp = [System.IO.Path]::Combine($drvRoot, $sub)
            if (Test-Path -LiteralPath $gp) { $candidates.Add($gp) }
        }
    }
    $vdf = 'C:\Program Files (x86)\Steam\steamapps\libraryfolders.vdf'
    if (Test-Path -LiteralPath $vdf) {
        try {
            $rawVdf = Get-Content -LiteralPath $vdf -Raw -Encoding UTF8
            foreach ($m in [regex]::Matches($rawVdf, '"path"\s+"([^"]+)"')) {
                $sp = ($m.Groups[1].Value -replace '\\\\', '\')
                $common = Join-Path $sp 'steamapps\common'
                if (Test-Path -LiteralPath $common) { $candidates.Add($common) }
            }
        } catch {}
    }

    # WSL2 Lxss BasePath directories
    $lxss = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss'
    if (Test-Path -LiteralPath $lxss) {
        foreach ($distro in @(Get-ChildItem -LiteralPath $lxss -ErrorAction SilentlyContinue)) {
            $bp = (Get-ItemProperty -LiteralPath $distro.PSPath -Name 'BasePath' -ErrorAction SilentlyContinue).BasePath
            if ($bp) {
                $cleanBp = $bp -replace '^\\\\\?\\', ''
                if (Test-Path -LiteralPath $cleanBp) { $candidates.Add($cleanBp) }
            }
        }
    }

    $unique = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $final = @()
    foreach ($c in $candidates) {
        if ($unique.Add($c)) { $final += $c }
    }
    return $final
}

function Get-LegacyMsiPciTargets {
    # Scan ONLY PCI Display (GPU) and PCI High Definition Audio controllers with MSISupported == 0
    $targets = @()
    $pciRoot = 'HKLM:\SYSTEM\CurrentControlSet\Enum\PCI'
    if (-not (Test-Path -LiteralPath $pciRoot)) { return $targets }

    foreach ($devKey in @(Get-ChildItem -LiteralPath $pciRoot -ErrorAction SilentlyContinue)) {
        $hwId = $devKey.PSChildName
        if ($hwId -notmatch '^VEN_(10DE|1002|8086|1022)') { continue }
        foreach ($instKey in @(Get-ChildItem -LiteralPath $devKey.PSPath -ErrorAction SilentlyContinue)) {
            $props = Get-ItemProperty -LiteralPath $instKey.PSPath -ErrorAction SilentlyContinue
            if (-not $props) { continue }
            $cls  = if ($props.PSObject.Properties['Class']) { "$($props.Class)" } else { '' }
            $desc = if ($props.PSObject.Properties['DeviceDesc']) { "$($props.DeviceDesc)" } else { '' }
            $isGpuOrHda = ($cls -eq 'Display') -or ($desc -match 'High Definition Audio Controller')
            if (-not $isGpuOrHda) { continue }

            $msiKey = Join-Path $instKey.PSPath 'Device Parameters\Interrupt Management\MessageSignaledInterruptProperties'
            if (Test-Path -LiteralPath $msiKey) {
                $cur = Get-RegValueSafe -Path $msiKey -Name 'MSISupported'
                if ($cur.Exists -and [int]$cur.Value -eq 0) {
                    $cleanDesc = if ($desc -match ';(.+)$') { $Matches[1] } else { $desc }
                    $targets += [pscustomobject]@{
                        InstanceId = "PCI\$hwId\$($instKey.PSChildName)"
                        Name       = $cleanDesc
                        MsiRegPath = ($msiKey -replace '^Microsoft\.PowerShell\.Core\\Registry::HKEY_LOCAL_MACHINE\\', 'HKLM:\')
                        CurrentMsi = 0
                    }
                }
            }
        }
    }
    return $targets
}

function Get-UsbHidPowerAuditCounts {
    $flaggedNodes = 0
    $totalNodes   = 0
    foreach ($root in @('HKLM:\SYSTEM\CurrentControlSet\Enum\USB', 'HKLM:\SYSTEM\CurrentControlSet\Enum\HID', 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR')) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($dev in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
            foreach ($inst in @(Get-ChildItem -LiteralPath $dev.PSPath -ErrorAction SilentlyContinue)) {
                $dp = Join-Path $inst.PSPath 'Device Parameters'
                if (-not (Test-Path -LiteralPath $dp)) { continue }
                $totalNodes++
                $it = Get-Item -LiteralPath $dp -ErrorAction SilentlyContinue
                if (-not $it) { continue }
                $names = @($it.GetValueNames())
                $hasOn = $false
                foreach ($fn in @('EnhancedPowerManagementEnabled', 'AllowIdleIrpInD3', 'DeviceSelectiveSuspended', 'SelectiveSuspendOn')) {
                    if ($names -contains $fn) {
                        $v = $it.GetValue($fn)
                        if ($null -ne $v -and "$v" -ne '0') { $hasOn = $true; break }
                    }
                }
                if ($hasOn) { $flaggedNodes++ }
            }
        }
    }
    $wmiEnabled = @(Get-CimInstance -Namespace root\wmi -ClassName MSPower_DeviceEnable -ErrorAction SilentlyContinue | Where-Object {
        $_.Enable -eq $true -and $_.InstanceName -match '^USB\\|^HID\\|^USBSTOR\\|ROOT_HUB'
    }).Count
    return [pscustomobject]@{
        TotalInspectedNodes = $totalNodes
        NodesWithIdleD3On   = $flaggedNodes
        WmiPowerSaveOnCount = $wmiEnabled
    }
}

# ==============================================================================
# 4. BUILD ARCHITECTURE- & PROFILE-AWARE OPTIMIZATION PLAN (READ-ONLY)
# ==============================================================================
function Build-OptimizationPlan {
    param([pscustomobject]$Ctx, [string]$SelectedProfile)

    $proposed  = New-Object 'System.Collections.Generic.List[object]'
    $skipped   = New-Object 'System.Collections.Generic.List[object]'
    $protected = New-Object 'System.Collections.Generic.List[object]'

    $AddPlan = {
        param([string]$Category, [string]$Id, [string]$Target, [string]$Current, [string]$TargetVal, [bool]$NeedsChange, [string]$Reason)
        $proposed.Add([pscustomobject]@{
            Category      = $Category
            RuleId        = $Id
            Target        = $Target
            CurrentValue  = $Current
            ProposedValue = $TargetVal
            Status        = if ($NeedsChange) { 'PROPOSED_CHANGE' } else { 'ALREADY_OPTIMAL' }
            Reason        = $Reason
        })
    }

    # --- A. CPU Topology, Power Scheme & Game Bar KGL Rules ---
    $needsBalanced = ($Ctx.CpuClass -in @('dual_ccd_x3d', 'intel_hybrid')) -or ($SelectedProfile -in @('CompetitiveGaming', 'HybridDevGaming', 'QuietWorkstation'))
    if ($SelectedProfile -eq 'ContentAI' -and $Ctx.CpuClass -in @('symmetric_ryzen', 'intel_monolithic')) {
        $targetScheme = $script:HighPerfGuid
        $targetName   = 'High Performance (8c5e7fda-...)'
        $schemeReason = 'Symmetric multi-core compute benefits from unparked High Performance scheme under ContentAI profile.'
    } else {
        $targetScheme = $script:BalancedGuid
        $targetName   = 'Balanced (381b4222-...)'
        $schemeReason = if ($Ctx.CpuClass -eq 'dual_ccd_x3d') {
            'Mandatory on Dual-CCD X3D so amd3dvcacheSvc can park frequency CCD1 onto 3D V-Cache CCD0.'
        } elseif ($Ctx.CpuClass -eq 'intel_hybrid') {
            'Mandatory on Intel Hybrid P+E for Windows 11 Thread Director & Intel APO scheduling.'
        } else {
            'Preserves ACPI LPI C-states and maximum single-core PBO/Turbo boost.'
        }
    }
    & $AddPlan 'CPU & Power' 'power_scheme' 'Active Power Scheme' "$($Ctx.ActiveSchemeName) ($($Ctx.ActiveSchemeGuid))" $targetName ($Ctx.ActiveSchemeGuid -ne $targetScheme) $schemeReason

    if ($Ctx.CpuClass -in @('dual_ccd_x3d', 'intel_hybrid')) {
        $overlayBlocked = ($Ctx.ActiveOverlayGuid -eq $script:BestPerfOverlay)
        & $AddPlan 'CPU & Power' 'clear_best_perf_overlay' 'HKLM\...\PowerSchemes\ActiveOverlayAcPowerScheme' $(if ($Ctx.ActiveOverlayGuid) { $Ctx.ActiveOverlayGuid } else { '(Default / None)' }) '(Cleared / Default Balanced Overlay)' $overlayBlocked 'Best Performance overlay (ded574b5-...) overrides CPMINCORES1 and blocks X3D CCD1 / E-core parking.'

        $cp0   = Get-PowerSettingIndices -SubGroupGuid $script:SubProcessor -SettingGuid $script:GuidCpMinCores0
        $cp1   = Get-PowerSettingIndices -SubGroupGuid $script:SubProcessor -SettingGuid $script:GuidCpMinCores1
        $short = Get-PowerSettingIndices -SubGroupGuid $script:SubProcessor -SettingGuid $script:GuidShortSched
        $idle  = Get-PowerSettingIndices -SubGroupGuid $script:SubProcessor -SettingGuid $script:GuidIdleDisable

        $targetCp0 = if ($SelectedProfile -eq 'QuietWorkstation') { 5 } else { 100 }
        & $AddPlan 'CPU & Power' 'cpmincores0' 'SUB_PROCESSOR\CPMINCORES (AC)' "$($cp0.AC)%" "$targetCp0%" ($cp0.AC -ne $targetCp0) 'Keeps preferred Class 0 cores unparked for instant frame scheduling on AC.'

        if ($Ctx.CpuClass -eq 'dual_ccd_x3d') {
            & $AddPlan 'CPU & Power' 'cpmincores1_x3d' 'SUB_PROCESSOR\CPMINCORES1 (AC/DC)' "AC=$($cp1.AC)% / DC=$($cp1.DC)%" 'AC=0% / DC=0%' ($cp1.AC -ne 0 -or $cp1.DC -ne 0) 'Allows non-V-Cache frequency CCD1 (Class 1) to park 100% during foreground games.'
        }

        & $AddPlan 'CPU & Power' 'shortschedpolicy' 'SUB_PROCESSOR\SHORTSCHEDPOLICY (AC)' "$($short.AC)" '2 (Prefer Performant)' ($short.AC -ne 2) 'Routes short background bursts onto high-clock cores, keeping cache/P-cores uncluttered.'
        & $AddPlan 'CPU & Power' 'idledisable_guard' 'SUB_PROCESSOR\IDLEDISABLE (AC)' "$($idle.AC)" '0 (Idle Enabled)' ($idle.AC -ne 0) 'Ensures C-states remain active (IDLEDISABLE=1 destroys single-core boost and thermals).'
    }

    # Game Bar KGL Decoupling (mandatory on Dual-CCD X3D, standard on gaming profiles)
    if ($Ctx.CpuClass -eq 'dual_ccd_x3d' -or $SelectedProfile -in @('CompetitiveGaming', 'HybridDevGaming')) {
        $gDvr   = Get-RegValueSafe -Path 'HKCU:\System\GameConfigStore' -Name 'GameDVR_Enabled'
        $gPol   = Get-RegValueSafe -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR' -Name 'AllowGameDVR'
        $gMode  = Get-RegValueSafe -Path 'HKCU:\Software\Microsoft\GameBar' -Name 'AutoGameModeEnabled'
        $appCap = Get-RegValueSafe -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR' -Name 'AppCaptureEnabled'
        $hisCap = Get-RegValueSafe -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR' -Name 'HistoricalCaptureEnabled'

        $kglChange = (-not $gDvr.Exists -or [int]$gDvr.Value -ne 1) -or ($gPol.Exists -and [int]$gPol.Value -eq 0) -or (-not $gMode.Exists -or [int]$gMode.Value -ne 1) -or ($appCap.Exists -and [int]$appCap.Value -ne 0) -or (-not $appCap.Exists) -or ($hisCap.Exists -and [int]$hisCap.Value -ne 0)
        $curKglStr = "GameDVR=$($gDvr.Value), AutoGameMode=$($gMode.Value), AppCapture=$($appCap.Value), HistCapture=$($hisCap.Value)"
        & $AddPlan 'Game Bar KGL' 'gamebar_kgl_decouple' 'Game Bar KGL Detection ON + DVR Capture OFF' $curKglStr 'GameDVR=1, AutoGameMode=1, AppCapture=0, HistCapture=0' $kglChange 'Preserves Xbox Game Bar KGL game focus detection (required for X3D parking) with zero background video recording.'
    }

    # Stale amd3dvcache cleanup on migrated Single-CCD / Symmetric Ryzen OS installs
    $vcacheSvc = Get-Service -Name 'amd3dvcacheSvc' -ErrorAction SilentlyContinue
    if ($Ctx.CpuClass -in @('single_ccd_x3d', 'symmetric_ryzen') -and $vcacheSvc -and ($vcacheSvc.Status -eq 'Running' -or "$($vcacheSvc.StartType)" -eq 'Automatic')) {
        & $AddPlan 'CPU & Power' 'clean_stale_amd3dvcache' 'Service: amd3dvcacheSvc (Migrated OS)' "$($vcacheSvc.Status) ($($vcacheSvc.StartType))" 'Stopped (Manual)' $true 'Single-CCD X3D / Symmetric Ryzen migrated from Dual-CCD CPU must disable stale amd3dvcacheSvc to prevent erroneous half-CPU parking.'
    }

    # --- B. Memory, Storage, Search & Defender ---
    if (-not $Ctx.BootIsHdd) {
        $sysMain = Get-Service -Name 'SysMain' -ErrorAction SilentlyContinue
        $memProc = Get-Process -Name 'Memory Compression' -ErrorAction SilentlyContinue
        $mmState = 'SysMain=' + $(if ($sysMain) { "$($sysMain.Status)/$($sysMain.StartType)" } else { 'Missing' }) + ", MemCompProc=$([bool]$memProc)"
        $mmNeeds = (-not $sysMain) -or ($sysMain.Status -ne 'Running') -or ("$($sysMain.StartType)" -ne 'Automatic') -or (-not $memProc)
        try {
            $mm = Get-MMAgent -ErrorAction Stop
            $mmState += ", Prefetch=$($mm.ApplicationLaunchPrefetching), PreLaunch=$($mm.ApplicationPreLaunch)"
            if ($mm.ApplicationLaunchPrefetching -or $mm.ApplicationPreLaunch -or (-not $mm.MemoryCompression)) { $mmNeeds = $true }
        } catch {}
        & $AddPlan 'Memory & Storage' 'sysmain_decouple' 'SysMain + MMAgent (Compression ON, Prefetch OFF)' $mmState 'SysMain=Automatic, MemoryCompression=True, LaunchPrefetch=False' $mmNeeds 'Retains kernel LZ4/Xpress RAM page compression while eliminating background SSD launch-prefetch I/O churn.'
    } else {
        $skipped.Add([pscustomobject]@{ Item = 'Disable-MMAgent ApplicationLaunchPrefetching'; Reason = 'Mechanical HDD boot drive detected; sequential launch prefetching hides HDD seek latency.' })
    }

    $ntfsLa = Get-RegValueSafe -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name 'NtfsDisableLastAccessUpdate'
    $laVal  = if ($ntfsLa.Exists -and $null -ne $ntfsLa.Value) { ([int64]$ntfsLa.Value) -band 0xFFFFFFFFL } else { [int64]0 }
    # 0x80000001 (2147483649) or 1 means User Managed, Last Access Disabled
    $laOk   = ($laVal -eq 2147483649L -or $laVal -eq 1L)
    & $AddPlan 'Memory & Storage' 'ntfs_last_access' 'fsutil behavior DisableLastAccess' ('0x' + $laVal.ToString('X8')) '1 (0x80000001 User-Managed Disabled)' (-not $laOk) 'Eliminates redundant NTFS last-access timestamp writes during heavy game asset & compiler reads.'

    $sbhkcu = Get-RegValueSafe -Path 'HKCU:\Software\Policies\Microsoft\Windows\Explorer' -Name 'DisableSearchBoxSuggestions'
    & $AddPlan 'Memory & Storage' 'search_webview_bloat' 'HKCU\...\Policies\Explorer\DisableSearchBoxSuggestions' "$($sbhkcu.Value)" '1' (-not $sbhkcu.Exists -or [int]$sbhkcu.Value -ne 1) 'Stops SearchHost.exe from spawning 6 persistent msedgewebview2.exe cloud-suggestion processes (~500 MB RAM) while keeping local Explorer file indexing intact.'

    $exclTargets = @(Get-TrustedDefenderExclusionPaths)
    $curCpuFactor = $null
    $existingExcl = @()
    try {
        $mp = Get-MpPreference -ErrorAction Stop
        $curCpuFactor = $mp.ScanAvgCPULoadFactor
        if ($mp.ExclusionPath) { $existingExcl = @($mp.ExclusionPath) }
    } catch {}
    $missingExcl = @($exclTargets | Where-Object { $existingExcl -notcontains $_ })
    $defNeeds = ($null -eq $curCpuFactor -or [int]$curCpuFactor -ne 25 -or $missingExcl.Count -gt 0)
    & $AddPlan 'Defender Tuning' 'defender_scoped' 'Defender RTP=ON, ScanAvgCPULoadFactor=25 + Scoped Exclusions' "ScanCPU=$curCpuFactor, MissingExclusions=$($missingExcl.Count)/$($exclTargets.Count)" "ScanCPU=25, TrustedPaths=$($exclTargets.Count)" $defNeeds 'Keeps Windows Defender Real-Time Protection strictly ON while capping background scan CPU and excluding verified game/shader/cargo/WSL2 VHDX I/O hotpaths.'

    # --- C. IRQ (PCI MSI), Network, MMCSS, ASPM & 4-Layer USB Power Lockdown ---
    $msiTargets = @(Get-LegacyMsiPciTargets)
    & $AddPlan 'IRQ & PCIe' 'pci_msi_gpu_hda' 'PCI GPU & HDA Audio MSISupported=1 (Zero Manual Core Pinning)' "Legacy MSI=0 devices: $($msiTargets.Count)" '0 legacy line-IRQ GPU/HDA devices (MSISupported=1)' ($msiTargets.Count -gt 0) 'Eliminates shared line-based IRQ contention on GPU/HDA root complexes without dangerous manual CPU core affinity pinning.'

    $v4Tcp = Get-NetshDynamicPortRange -ProtoFamily 'ipv4' -Transport 'tcp'
    $v4Udp = Get-NetshDynamicPortRange -ProtoFamily 'ipv4' -Transport 'udp'
    $maxUp = Get-RegValueSafe -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -Name 'MaxUserPort'
    $portsOk = ($v4Tcp.Start -eq 32768 -and $v4Tcp.Num -eq 32768 -and $v4Udp.Start -eq 32768 -and $v4Udp.Num -eq 32768 -and (-not $maxUp.Exists -or [int]$maxUp.Value -ge 65534))
    & $AddPlan 'Network & MMCSS' 'ephemeral_ports' 'TCP/UDP Dynamic Ports 32768-65535' "TCP=$($v4Tcp.Start)+$($v4Tcp.Num), UDP=$($v4Udp.Start)+$($v4Udp.Num), MaxUserPort=$($maxUp.Value)" 'start=32768 num=32768 (MaxUserPort unrestricted)' (-not $portsOk) 'Doubles ephemeral socket capacity while keeping 1024-32767 collision-free for local dev proxies, Steam (27000-27050), and Hyper-V/HNS reservations.'

    $netThrot = Get-RegValueSafe -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile' -Name 'NetworkThrottlingIndex'
    $sysResp  = Get-RegValueSafe -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile' -Name 'SystemResponsiveness'
    $gamePrio = Get-RegValueSafe -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games' -Name 'Priority'
    $gameCat  = Get-RegValueSafe -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games' -Name 'Scheduling Category'
    $targetResp = if ($SelectedProfile -eq 'QuietWorkstation') { 20 } else { 10 }
    $throtHex = if ($netThrot.Exists -and $null -ne $netThrot.Value) { '0x' + (([int64]$netThrot.Value) -band 0xFFFFFFFFL).ToString('X8') } else { '(Default 10)' }
    $mmcssOk  = ($throtHex -eq '0xFFFFFFFF') -and ($sysResp.Exists -and [int]$sysResp.Value -eq $targetResp) -and ($gamePrio.Exists -and [int]$gamePrio.Value -eq 6) -and ($gameCat.Exists -and "$($gameCat.Value)" -eq 'High')
    & $AddPlan 'Network & MMCSS' 'mmcss_games' 'MMCSS NetworkThrottlingIndex & Tasks\Games Priority' "Throttling=$throtHex, Resp=$($sysResp.Value), GamesPrio=$($gamePrio.Value)/$($gameCat.Value)" "Throttling=0xFFFFFFFF, Resp=$targetResp, GamesPrio=6/High" (-not $mmcssOk) 'Removes artificial 10-pkt/ms NDIS multimedia throttling and prioritizes foreground DX11/DX12 game threads.'

    if ($Ctx.IsDesktop -and $SelectedProfile -ne 'QuietWorkstation') {
        $aspm = Get-PowerSettingIndices -SubGroupGuid $script:SubPciExpress -SettingGuid $script:GuidAspm
        & $AddPlan 'IRQ & PCIe' 'pcie_aspm_off' 'SUB_PCIEXPRESS\ASPM (Desktop AC)' "AC=$($aspm.AC)" 'AC=0 (Off)' ($aspm.AC -ne 0) 'Prevents PCIe L0s/L1 link-wake micro-stutters on desktop GPU and NVMe lanes.'

        $usbS = Get-PowerSettingIndices -SubGroupGuid $script:SubUsb -SettingGuid $script:GuidUsbSuspend
        $usbL = Get-PowerSettingIndices -SubGroupGuid $script:SubUsb -SettingGuid $script:GuidUsb3Lpm
        $usbAudit = Get-UsbHidPowerAuditCounts
        $usbNeeds = ($usbS.AC -ne 0) -or ($usbL.AC -ne 0) -or ($usbAudit.NodesWithIdleD3On -gt 0) -or ($usbAudit.WmiPowerSaveOnCount -gt 0)
        & $AddPlan 'USB & 8K HID' 'usb_4layer_lockdown' '4-Layer USB/HID Selective-Suspend & LPM Lockdown' "PlanSuspend=$($usbS.AC), USB3LPM=$($usbL.AC), IdleD3Nodes=$($usbAudit.NodesWithIdleD3On), WMIOn=$($usbAudit.WmiPowerSaveOnCount)" 'PlanSuspend=0, USB3LPM=0, PerDeviceIdleD3=0, WMIPowerSave=Off' $usbNeeds 'Prevents hidden per-MI_xx HID EnhancedPowerManagementEnabled/AllowIdleIrpInD3 drops on 4K/8K mice, wireless audio dongles, and UASP USB SSDs.'
    } else {
        $skipped.Add([pscustomobject]@{ Item = 'PCIe ASPM Off & 4-Layer USB Power Lockdown'; Reason = "Skipped for mobile battery chassis or QuietWorkstation power-efficiency profile (IsDesktop=$($Ctx.IsDesktop), Profile=$SelectedProfile)." })
    }

    # --- D. Workload-Specific Skips & Mode Switcher Recommendation ---
    if ($Ctx.HasWslOrDocker) {
        $skipped.Add([pscustomobject]@{
            Item   = 'Static Hyper-V / WSL2 Shutdown'
            Reason = 'Active WSL2/Docker development stack detected. WSLService, vmcompute, vmms, and hns remain untouched; use -Mode GenerateModeSwitcher (Switch-PcMode.ps1) for zero-reboot Work <-> Gaming toggling.'
        })
    }
    if ($Ctx.HvciLocked) {
        $skipped.Add([pscustomobject]@{
            Item   = 'VBS / HVCI (Memory Integrity) Modification'
            Reason = 'Riot Vanguard (vgk.sys) detected -> hvci_locked=true. Disabling VBS/HVCI causes VAN: RESTRICTION blocks on Windows 11.'
        })
    }

    # --- E. Protected Invariants & Forbidden Snake-Oil List ---
    $protected.Add([pscustomobject]@{ Guard = 'Protected Services'; Detail = ($script:ProtectedServices -join ', ') })
    $protected.Add([pscustomobject]@{ Guard = 'Protected Tasks'; Detail = '\Microsoft\Windows\Defrag\ScheduledDefrag (preserves periodic SSD TRIM), Time Synchronization, MSIAfterburner' })
    $protected.Add([pscustomobject]@{ Guard = 'Forbidden: bcdedit Timers'; Detail = 'Never sets useplatformclock, disabledynamictick, or tscsyncpolicy (preserves fast invariant TSC).' })
    $protected.Add([pscustomobject]@{ Guard = 'Forbidden: Pagefile & PrioritySeparation'; Detail = 'Never disables pagefile.sys or alters Win32PrioritySeparation (0x02) / PowerThrottlingOff (EcoQoS).' })
    $protected.Add([pscustomobject]@{ Guard = 'Forbidden: CPU Mitigations & Radio Consent'; Detail = 'Never weakens Spectre/Meltdown mitigations or denies ConsentStore radios/bluetooth/HID/microphone/sensors.' })

    return [pscustomobject]@{
        Profile           = $SelectedProfile
        Context           = $Ctx
        ProposedTweaks    = $proposed
        SkippedItems      = $skipped
        ProtectedGuards   = $protected
        LegacyMsiTargets  = $msiTargets
        DefenderPaths     = $exclTargets
    }
}

# ==============================================================================
# 5. MODE: GENERATE ZERO-REBOOT WORK <-> GAMING MODE SWITCHER
# ==============================================================================
function Write-ModeSwitcherScript {
    param([string]$TargetDirectory, [pscustomobject]$Ctx)
    if (-not $TargetDirectory) { $TargetDirectory = (Get-Location).Path }
    New-Item -ItemType Directory -Path $TargetDirectory -Force | Out-Null
    $outPath = Join-Path $TargetDirectory 'Switch-PcMode.ps1'

    $switcherSource = @'
<#
.SYNOPSIS
    SiliconForge Zero-Reboot PC Mode Switcher (Work <-> Gaming).
    Preserves VBS/HVCI (Riot Vanguard safe), Windows Defender RTP, and SSD TRIM.
#>
[CmdletBinding()]
param(
    [ValidateSet('Status', 'Work', 'Gaming', 'Toggle')]
    [string]$Action = 'Status'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

$BalancedGuid = '381b4222-f694-41f0-9685-ff5bb260df2e'
$HighPerfGuid = '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'
$UltimateGuid = 'e9a42b02-d5df-448d-aa00-03f14749eb61'
$BestPerfOv   = 'ded574b5-45a0-4f42-8737-46345c09c238'

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $pr = New-Object Security.Principal.WindowsPrincipal($id)
    return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-ModeStatus {
    $vmmem  = @(Get-Process -Name 'vmmem*' -ErrorAction SilentlyContinue)
    $wslSvc = Get-Service -Name 'WslService' -ErrorAction SilentlyContinue
    $pwr    = (& powercfg.exe /getactivescheme 2>$null) -join ' '
    $mode   = if ($vmmem.Count -gt 0 -or ($pwr -notmatch $BalancedGuid)) { 'Work' } else { 'Gaming' }
    return [pscustomobject]@{
        InferredMode = $mode
        VmmemRunning = ($vmmem.Count -gt 0)
        WslService   = if ($wslSvc) { "$($wslSvc.Status) ($($wslSvc.StartType))" } else { 'NotInstalled' }
        PowerScheme  = $pwr.Trim()
    }
}

$cur = Get-ModeStatus
if ($Action -eq 'Status') {
    $cur | Format-List
    exit 0
}

if (-not (Test-IsAdmin)) {
    Write-Error 'Administrator privileges are required to switch services and power schemes.'
    exit 1
}

$target = if ($Action -eq 'Toggle') {
    if ($cur.InferredMode -eq 'Work') { 'Gaming' } else { 'Work' }
} else {
    $Action
}

if ($target -eq 'Work') {
    Write-Host '[SiliconForge] Entering WORK Mode (Unparked Compute + WSL2 Ready)...' -ForegroundColor Cyan
    foreach ($svcName in @('vmcompute', 'WslService')) {
        $s = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if ($s) {
            Set-Service -Name $svcName -StartupType Manual -ErrorAction SilentlyContinue
            if ($s.Status -ne 'Running') { Start-Service -Name $svcName -ErrorAction SilentlyContinue }
        }
    }
    $schemes = (& powercfg.exe /list 2>$null) -join "`n"
    $workGuid = if ($schemes -match $UltimateGuid) { $UltimateGuid } else { $HighPerfGuid }
    & powercfg.exe /setactive $workGuid | Out-Null
} else {
    Write-Host '[SiliconForge] Entering GAMING Mode (WSL2 Reclaimed + Balanced Core Parking + HVCI Intact)...' -ForegroundColor Green
    if (Get-Command wsl.exe -ErrorAction SilentlyContinue) {
        & wsl.exe --shutdown 2>$null | Out-Null
    }
    for ($i = 0; $i -lt 20; $i++) {
        if (@(Get-Process -Name 'vmmem*' -ErrorAction SilentlyContinue).Count -eq 0) { break }
        Start-Sleep -Milliseconds 300
    }
    foreach ($svcName in @('com.docker.service', 'WslService', 'vmcompute', 'vmms')) {
        $s = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if ($s) {
            if ($s.Status -eq 'Running') { Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue }
            Set-Service -Name $svcName -StartupType Manual -ErrorAction SilentlyContinue
        }
    }
    & powercfg.exe /setactive $BalancedGuid | Out-Null
    $ovPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes'
    if (Test-Path -LiteralPath $ovPath) {
        $ov = (Get-ItemProperty -LiteralPath $ovPath -Name 'ActiveOverlayAcPowerScheme' -ErrorAction SilentlyContinue).ActiveOverlayAcPowerScheme
        if ("$ov" -eq $BestPerfOv) {
            Remove-ItemProperty -LiteralPath $ovPath -Name 'ActiveOverlayAcPowerScheme' -ErrorAction SilentlyContinue
        }
    }
    $vc = Get-Service -Name 'amd3dvcacheSvc' -ErrorAction SilentlyContinue
    if ($vc -and $vc.Status -ne 'Running') {
        Start-Service -Name 'amd3dvcacheSvc' -ErrorAction SilentlyContinue
    }
}

Get-ModeStatus | Format-List
'@

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($outPath, $switcherSource, $utf8NoBom)
    $astErrors = @(Test-PowerShellAstClean -ScriptFile $outPath)
    if ($astErrors.Count -gt 0) {
        throw "AST validation failed on generated Switch-PcMode.ps1: $($astErrors[0].Message)"
    }
    return $outPath
}

# ==============================================================================
# 6. MODE: APPLY (SYSTEM RESTORE POINT + JSON BACKUP + ROLLBACK SCRIPT)
# ==============================================================================
function Invoke-ApplyOptimization {
    param([pscustomobject]$Plan, [string]$TargetDir)

    if (-not (Test-IsAdmin)) {
        Write-Error 'Apply mode requires an elevated (Administrator) PowerShell session. Run -Mode DryRun for non-elevated recon.'
        exit 1
    }

    $ts = Get-Date -Format 'yyyyMMdd_HHmmss'
    if (-not $TargetDir) {
        $TargetDir = Join-Path (Get-Location).Path 'siliconforge_backups'
    }
    New-Item -ItemType Directory -Path $TargetDir -Force | Out-Null
    $manifestFile = Join-Path $TargetDir "state_backup_$ts.json"
    $rollbackFile = Join-Path $TargetDir 'Rollback-SiliconForge.ps1'

    Write-Host "=== SiliconForge Apply Mode ($($Plan.Profile)) ===" -ForegroundColor Cyan
    Write-Host "  Backup Manifest : $manifestFile"

    # 1. Create Windows System Restore Point
    $restorePointCreated = $false
    try {
        Checkpoint-Computer -Description "SiliconForge Pre-Apply ($($Plan.Profile) $ts)" -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop | Out-Null
        $restorePointCreated = $true
        Write-Host '  Restore Point   : Created successfully.' -ForegroundColor Green
    } catch {
        Write-Host "  Restore Point   : Warning ($($_.Exception.Message)) - continuing with full JSON state manifest." -ForegroundColor Yellow
    }

    $ctx = $Plan.Context
    $manifest = [ordered]@{
        SchemaVersion        = '1.0.0'
        Timestamp            = $ts
        Profile              = $Plan.Profile
        CpuClass             = $ctx.CpuClass
        RestorePointCreated  = $restorePointCreated
        PriorActiveScheme    = $ctx.ActiveSchemeGuid
        PowerSettings        = @()
        RegistryValues       = @()
        Services             = @()
        MmAgent              = $null
        NtfsLastAccessRaw    = $null
        NetshDynamicPorts    = @()
        DefenderScanCpu      = $null
        AddedDefenderPaths   = @()
        WmiPowerEnabled      = @()
    }

    $backedUpRegs = @{}
    $SaveManifest = {
        $utf8 = New-Object System.Text.UTF8Encoding($false)
        $jsonText = $manifest | ConvertTo-Json -Depth 10
        [System.IO.File]::WriteAllText($manifestFile, $jsonText, $utf8)
    }

    $SetRegTracked = {
        param([string]$Path, [string]$Name, $Value, [string]$Type)
        if (Test-ForbiddenRegistryTarget -Path $Path -Name $Name -ProposedValue $Value -CpuClass $ctx.CpuClass) {
            Write-Host "  [GUARD BLOCKED] Refusing forbidden registry write: $Path\$Name" -ForegroundColor Red
            return
        }
        $dk = "$($Path.ToLowerInvariant())|$($Name.ToLowerInvariant())"
        if (-not $backedUpRegs.ContainsKey($dk)) {
            $backedUpRegs[$dk] = $true
            $cur = Get-RegValueSafe -Path $Path -Name $Name
            $b64 = if ($cur.Exists -and $cur.Kind -eq 'Binary') { [Convert]::ToBase64String([byte[]]$cur.Value) } else { $null }
            $valStore = if ($cur.Exists -and $cur.Kind -eq 'Binary') { $null } else { $cur.Value }
            $manifest.RegistryValues += [ordered]@{
                Path        = $Path
                Name        = $Name
                HadValue    = $cur.Exists
                Kind        = $cur.Kind
                Value       = $valStore
                ValueBase64 = $b64
            }
        }
        if (-not (Test-Path -LiteralPath $Path)) {
            New-Item -Path $Path -Force -ErrorAction SilentlyContinue | Out-Null
        }
        New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Type -Force -ErrorAction SilentlyContinue | Out-Null
    }

    $RemoveRegTracked = {
        param([string]$Path, [string]$Name)
        if (Test-ForbiddenRegistryTarget -Path $Path -Name $Name -ProposedValue $null -CpuClass $ctx.CpuClass) {
            return
        }
        $cur = Get-RegValueSafe -Path $Path -Name $Name
        if (-not $cur.Exists) { return }
        $dk = "$($Path.ToLowerInvariant())|$($Name.ToLowerInvariant())"
        if (-not $backedUpRegs.ContainsKey($dk)) {
            $backedUpRegs[$dk] = $true
            $manifest.RegistryValues += [ordered]@{
                Path        = $Path
                Name        = $Name
                HadValue    = $true
                Kind        = $cur.Kind
                Value       = $cur.Value
                ValueBase64 = $null
            }
        }
        Remove-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue
    }

    $SetPowerTracked = {
        param([string]$SubGroup, [string]$Setting, [int]$AcVal, [object]$DcVal)
        $cur = Get-PowerSettingIndices -SubGroupGuid $SubGroup -SettingGuid $Setting
        $manifest.PowerSettings += [ordered]@{
            SchemeGuid   = 'SCHEME_CURRENT'
            SubGroupGuid = $SubGroup
            SettingGuid  = $Setting
            PriorAC      = $cur.AC
            PriorDC      = $cur.DC
        }
        & powercfg.exe /setacvalueindex SCHEME_CURRENT $SubGroup $Setting $AcVal 2>$null | Out-Null
        if ($null -ne $DcVal) {
            & powercfg.exe /setdcvalueindex SCHEME_CURRENT $SubGroup $Setting ([int]$DcVal) 2>$null | Out-Null
        }
    }

    & $SaveManifest

    # A. Power Scheme, Overlay, Processor Hetero / Core Parking
    $targetScheme = if ($Plan.Profile -eq 'ContentAI' -and $ctx.CpuClass -in @('symmetric_ryzen', 'intel_monolithic')) {
        $script:HighPerfGuid
    } else {
        $script:BalancedGuid
    }
    if ($ctx.ActiveSchemeGuid -and $ctx.ActiveSchemeGuid -ne $targetScheme) {
        & powercfg.exe /setactive $targetScheme 2>$null | Out-Null
    }

    if ($ctx.CpuClass -in @('dual_ccd_x3d', 'intel_hybrid')) {
        if ($ctx.ActiveOverlayGuid -eq $script:BestPerfOverlay) {
            & $RemoveRegTracked 'HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes' 'ActiveOverlayAcPowerScheme'
        }
        $targetCp0 = if ($Plan.Profile -eq 'QuietWorkstation') { 5 } else { 100 }
        & $SetPowerTracked $script:SubProcessor $script:GuidCpMinCores0 $targetCp0 $null
        if ($ctx.CpuClass -eq 'dual_ccd_x3d') {
            & $SetPowerTracked $script:SubProcessor $script:GuidCpMinCores1 0 0
        }
        & $SetPowerTracked $script:SubProcessor $script:GuidShortSched 2 $null
        & $SetPowerTracked $script:SubProcessor $script:GuidIdleDisable 0 0
    }

    # Game Bar KGL decoupling
    if ($ctx.CpuClass -eq 'dual_ccd_x3d' -or $Plan.Profile -in @('CompetitiveGaming', 'HybridDevGaming')) {
        & $SetRegTracked 'HKCU:\Software\Microsoft\GameBar' 'AutoGameModeEnabled' 1 'DWord'
        & $SetRegTracked 'HKCU:\Software\Microsoft\GameBar' 'AllowAutoGameMode' 1 'DWord'
        & $SetRegTracked 'HKCU:\System\GameConfigStore' 'GameDVR_Enabled' 1 'DWord'
        $pol = Get-RegValueSafe -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR' -Name 'AllowGameDVR'
        if ($pol.Exists -and [int]$pol.Value -eq 0) {
            & $RemoveRegTracked 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR' 'AllowGameDVR'
        }
        & $SetRegTracked 'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR' 'AppCaptureEnabled' 0 'DWord'
        & $SetRegTracked 'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR' 'HistoricalCaptureEnabled' 0 'DWord'
    }

    # Stale amd3dvcache cleanup ONLY on migrated Single-CCD / Symmetric Ryzen
    $vcSvc = Get-Service -Name 'amd3dvcacheSvc' -ErrorAction SilentlyContinue
    if ($ctx.CpuClass -in @('single_ccd_x3d', 'symmetric_ryzen') -and $vcSvc -and -not (Test-ProtectedService -ServiceName 'amd3dvcacheSvc' -CpuClass $ctx.CpuClass -RapidActive $ctx.SamsungRapid)) {
        if ($vcSvc.Status -eq 'Running' -or "$($vcSvc.StartType)" -eq 'Automatic') {
            $manifest.Services += [ordered]@{
                Name       = 'amd3dvcacheSvc'
                StartType  = "$($vcSvc.StartType)"
                WasRunning = ($vcSvc.Status -eq 'Running')
            }
            Stop-Service -Name 'amd3dvcacheSvc' -Force -ErrorAction SilentlyContinue
            Set-Service -Name 'amd3dvcacheSvc' -StartupType Manual -ErrorAction SilentlyContinue
        }
    }

    # B. SysMain + MMAgent Decoupling, NTFS LastAccess, Search WebView2, Defender
    if (-not $ctx.BootIsHdd) {
        $sm = Get-Service -Name 'SysMain' -ErrorAction SilentlyContinue
        if ($sm) {
            $manifest.Services += [ordered]@{
                Name       = 'SysMain'
                StartType  = "$($sm.StartType)"
                WasRunning = ($sm.Status -eq 'Running')
            }
            Set-Service -Name 'SysMain' -StartupType Automatic -ErrorAction SilentlyContinue
            if ($sm.Status -ne 'Running') { Start-Service -Name 'SysMain' -ErrorAction SilentlyContinue }
        }
        try {
            $mmPrior = Get-MMAgent -ErrorAction Stop
            $manifest.MmAgent = [ordered]@{
                MemoryCompression            = [bool]$mmPrior.MemoryCompression
                ApplicationLaunchPrefetching = [bool]$mmPrior.ApplicationLaunchPrefetching
                ApplicationPreLaunch         = [bool]$mmPrior.ApplicationPreLaunch
            }
            Enable-MMAgent -MemoryCompression -ErrorAction SilentlyContinue | Out-Null
            Disable-MMAgent -ApplicationLaunchPrefetching -ApplicationPreLaunch -ErrorAction SilentlyContinue | Out-Null
        } catch {}
    }

    $laPrior = Get-RegValueSafe -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name 'NtfsDisableLastAccessUpdate'
    if ($laPrior.Exists) { $manifest.NtfsLastAccessRaw = [int64]$laPrior.Value }
    & fsutil.exe behavior set DisableLastAccess 1 2>$null | Out-Null

    & $SetRegTracked 'HKCU:\Software\Policies\Microsoft\Windows\Explorer' 'DisableSearchBoxSuggestions' 1 'DWord'

    try {
        $mp = Get-MpPreference -ErrorAction Stop
        $manifest.DefenderScanCpu = [int]$mp.ScanAvgCPULoadFactor
        Set-MpPreference -ScanAvgCPULoadFactor 25 -ErrorAction SilentlyContinue
        $curExcl = if ($mp.ExclusionPath) { @($mp.ExclusionPath) } else { @() }
        foreach ($ep in $Plan.DefenderPaths) {
            if ($curExcl -notcontains $ep) {
                Add-MpPreference -ExclusionPath $ep -ErrorAction SilentlyContinue
                $manifest.AddedDefenderPaths += $ep
            }
        }
    } catch {}

    # C. PCI MSI (GPU/HDA only, zero affinity pinning), Dynamic Ports, MMCSS, ASPM & 4-Layer USB
    foreach ($t in $Plan.LegacyMsiTargets) {
        & $SetRegTracked $t.MsiRegPath 'MSISupported' 1 'DWord'
    }

    foreach ($fam in @('ipv4', 'ipv6')) {
        foreach ($tr in @('tcp', 'udp')) {
            $pr = Get-NetshDynamicPortRange -ProtoFamily $fam -Transport $tr
            if ($null -ne $pr.Start -and $null -ne $pr.Num) {
                $manifest.NetshDynamicPorts += [ordered]@{ Family = $fam; Transport = $tr; Start = $pr.Start; Num = $pr.Num }
            }
            & netsh.exe int $fam set dynamicport $tr start=32768 num=32768 2>$null | Out-Null
        }
    }
    $mup = Get-RegValueSafe -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -Name 'MaxUserPort'
    if ($mup.Exists -and [int]$mup.Value -lt 32768) {
        & $RemoveRegTracked 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'MaxUserPort'
    }

    $targetResp = if ($Plan.Profile -eq 'QuietWorkstation') { 20 } else { 10 }
    # -1 writes 0xFFFFFFFF in 32-bit REG_DWORD cleanly across PowerShell 5.1 and 7
    & $SetRegTracked 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile' 'NetworkThrottlingIndex' (-1) 'DWord'
    & $SetRegTracked 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile' 'SystemResponsiveness' $targetResp 'DWord'
    & $SetRegTracked 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games' 'GPU Priority' 8 'DWord'
    & $SetRegTracked 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games' 'Priority' 6 'DWord'
    & $SetRegTracked 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games' 'Scheduling Category' 'High' 'String'
    & $SetRegTracked 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games' 'SFIO Priority' 'High' 'String'

    if ($ctx.IsDesktop -and $Plan.Profile -ne 'QuietWorkstation') {
        & $SetPowerTracked $script:SubPciExpress $script:GuidAspm 0 $null
        & $SetPowerTracked $script:SubUsb $script:GuidUsbSuspend 0 0
        & $SetPowerTracked $script:SubUsb $script:GuidUsb3Lpm 0 0
        & $SetPowerTracked $script:SubUsb $script:GuidHubTimeout 0 0

        & $SetRegTracked 'HKLM:\SYSTEM\CurrentControlSet\Services\USB' 'DisableSelectiveSuspend' 1 'DWord'
        & $SetRegTracked 'HKLM:\SYSTEM\CurrentControlSet\Services\USBHUB3\Parameters' 'DisableSelectiveSuspend' 1 'DWord'

        foreach ($root in @('HKLM:\SYSTEM\CurrentControlSet\Enum\USB', 'HKLM:\SYSTEM\CurrentControlSet\Enum\HID', 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR')) {
            if (-not (Test-Path -LiteralPath $root)) { continue }
            $always = ($root -match '\\USB$|\\USBSTOR$')
            foreach ($dev in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
                foreach ($inst in @(Get-ChildItem -LiteralPath $dev.PSPath -ErrorAction SilentlyContinue)) {
                    $dpRaw = Join-Path $inst.PSPath 'Device Parameters'
                    if (-not (Test-Path -LiteralPath $dpRaw)) { continue }
                    $dp = $dpRaw -replace '^Microsoft\.PowerShell\.Core\\Registry::HKEY_LOCAL_MACHINE\\', 'HKLM:\'
                    $it = Get-Item -LiteralPath $dp -ErrorAction SilentlyContinue
                    if (-not $it) { continue }
                    $vNames = @($it.GetValueNames())
                    foreach ($vn in @('EnhancedPowerManagementEnabled', 'AllowIdleIrpInD3', 'DeviceSelectiveSuspended', 'SelectiveSuspendOn')) {
                        $ex = ($vNames -contains $vn)
                        if ($always -or $ex) {
                            $cv = if ($ex) { $it.GetValue($vn) } else { $null }
                            if ($cv -ne 0) {
                                & $SetRegTracked $dp $vn 0 'DWord'
                            }
                        }
                    }
                }
            }
        }

        foreach ($wmiObj in @(Get-CimInstance -Namespace root\wmi -ClassName MSPower_DeviceEnable -ErrorAction SilentlyContinue)) {
            if ($wmiObj.Enable -eq $true -and $wmiObj.InstanceName -match '^USB\\|^HID\\|^USBSTOR\\|ROOT_HUB') {
                try {
                    Set-CimInstance -InputObject $wmiObj -Property @{ Enable = $false } -ErrorAction Stop
                    $manifest.WmiPowerEnabled += "$($wmiObj.InstanceName)"
                } catch {}
            }
        }
    }

    & powercfg.exe /setactive SCHEME_CURRENT 2>$null | Out-Null
    & $SaveManifest

    # Auto-generate 1-click Rollback-SiliconForge.ps1 beside state_backup_<ts>.json
    $selfPath = $PSCommandPath
    $rbContent = @(
        '#Requires -RunAsAdministrator'
        '<# Auto-generated SiliconForge 1-Click Rollback Wrapper #>'
        'param([string]$ManifestPath = "")'
        'if (-not $ManifestPath) {'
        "    `$ManifestPath = '$manifestFile'"
        '}'
        "& powershell.exe -NoProfile -ExecutionPolicy Bypass -File '$selfPath' -Mode Rollback -BackupPath `$ManifestPath"
    ) -join "`r`n"
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($rollbackFile, $rbContent + "`r`n", $utf8NoBom)
    $rbErrors = @(Test-PowerShellAstClean -ScriptFile $rollbackFile)
    if ($rbErrors.Count -gt 0) {
        throw "AST validation failed on Rollback-SiliconForge.ps1: $($rbErrors[0].Message)"
    }

    Write-Host "  Rollback Script : $rollbackFile (AST-verified)" -ForegroundColor Green
    Write-Host 'Apply complete. Reboot once if PCI MSI flags or USB controller parameters changed.' -ForegroundColor Green
}

# ==============================================================================
# 7. MODE: ROLLBACK (RESTORE EXACT PRIOR STATES FROM JSON MANIFEST)
# ==============================================================================
function Invoke-RollbackOptimization {
    param([string]$InputBackupPath)

    if (-not (Test-IsAdmin)) {
        Write-Error 'Rollback mode requires an elevated (Administrator) PowerShell session.'
        exit 1
    }

    $resolvedFile = $InputBackupPath
    if (-not $resolvedFile) {
        $defDir = Join-Path (Get-Location).Path 'siliconforge_backups'
        $resolvedFile = $defDir
    }
    if (Test-Path -LiteralPath $resolvedFile -PathType Container) {
        $latest = Get-ChildItem -LiteralPath $resolvedFile -Filter 'state_backup_*.json' -File -ErrorAction SilentlyContinue |
            Sort-Object Name -Descending | Select-Object -First 1
        if ($latest) { $resolvedFile = $latest.FullName }
    }
    if (-not (Test-Path -LiteralPath $resolvedFile -PathType Leaf)) {
        Write-Error "State backup JSON not found: $resolvedFile"
        exit 1
    }

    Write-Host "=== SiliconForge Rollback Mode ===" -ForegroundColor Cyan
    Write-Host "  Restoring from: $resolvedFile"
    $state = Get-Content -LiteralPath $resolvedFile -Raw -Encoding UTF8 | ConvertFrom-Json

    # 1. Restore Registry Values in reverse order
    $regList = @($state.RegistryValues)
    for ($i = $regList.Count - 1; $i -ge 0; $i--) {
        $rv = $regList[$i]
        if ($rv.HadValue) {
            if (-not (Test-Path -LiteralPath $rv.Path)) {
                New-Item -Path $rv.Path -Force -ErrorAction SilentlyContinue | Out-Null
            }
            $valToWrite = if ($rv.Kind -eq 'Binary' -and $rv.ValueBase64) {
                [Convert]::FromBase64String("$($rv.ValueBase64)")
            } else {
                $rv.Value
            }
            New-ItemProperty -LiteralPath $rv.Path -Name $rv.Name -Value $valToWrite -PropertyType $rv.Kind -Force -ErrorAction SilentlyContinue | Out-Null
        } else {
            Remove-ItemProperty -LiteralPath $rv.Path -Name $rv.Name -ErrorAction SilentlyContinue
        }
    }

    # 2. Restore Services
    foreach ($sv in @($state.Services)) {
        Set-Service -Name $sv.Name -StartupType $sv.StartType -ErrorAction SilentlyContinue
        if ($sv.WasRunning) {
            Start-Service -Name $sv.Name -ErrorAction SilentlyContinue
        } else {
            Stop-Service -Name $sv.Name -Force -ErrorAction SilentlyContinue
        }
    }

    # 3. Restore MMAgent
    if ($null -ne $state.MmAgent) {
        if ($state.MmAgent.MemoryCompression) { Enable-MMAgent -MemoryCompression -ErrorAction SilentlyContinue | Out-Null }
        else { Disable-MMAgent -MemoryCompression -ErrorAction SilentlyContinue | Out-Null }

        if ($state.MmAgent.ApplicationLaunchPrefetching) { Enable-MMAgent -ApplicationLaunchPrefetching -ErrorAction SilentlyContinue | Out-Null }
        else { Disable-MMAgent -ApplicationLaunchPrefetching -ErrorAction SilentlyContinue | Out-Null }

        if ($state.MmAgent.ApplicationPreLaunch) { Enable-MMAgent -ApplicationPreLaunch -ErrorAction SilentlyContinue | Out-Null }
        else { Disable-MMAgent -ApplicationPreLaunch -ErrorAction SilentlyContinue | Out-Null }
    }

    # 4. Restore Power Scheme & Subgroup Indices
    if ($state.PriorActiveScheme) {
        & powercfg.exe /setactive "$($state.PriorActiveScheme)" 2>$null | Out-Null
    }
    foreach ($ps in @($state.PowerSettings)) {
        if ($null -ne $ps.PriorAC) {
            & powercfg.exe /setacvalueindex SCHEME_CURRENT $ps.SubGroupGuid $ps.SettingGuid ([int]$ps.PriorAC) 2>$null | Out-Null
        }
        if ($null -ne $ps.PriorDC) {
            & powercfg.exe /setdcvalueindex SCHEME_CURRENT $ps.SubGroupGuid $ps.SettingGuid ([int]$ps.PriorDC) 2>$null | Out-Null
        }
    }
    & powercfg.exe /setactive SCHEME_CURRENT 2>$null | Out-Null

    # 5. Restore NTFS DisableLastAccess
    if ($null -ne $state.NtfsLastAccessRaw) {
        $rawMode = ([int64]$state.NtfsLastAccessRaw) -band 0x7
        & fsutil.exe behavior set DisableLastAccess $rawMode 2>$null | Out-Null
    }

    # 6. Restore Dynamic Ports
    foreach ($np in @($state.NetshDynamicPorts)) {
        if ([int]$np.Start -ge 1025 -and [int]$np.Num -ge 255) {
            & netsh.exe int $np.Family set dynamicport $np.Transport start=$($np.Start) num=$($np.Num) 2>$null | Out-Null
        }
    }

    # 7. Restore Defender settings
    if ($null -ne $state.DefenderScanCpu) {
        Set-MpPreference -ScanAvgCPULoadFactor ([int]$state.DefenderScanCpu) -ErrorAction SilentlyContinue
    }
    foreach ($ep in @($state.AddedDefenderPaths)) {
        Remove-MpPreference -ExclusionPath $ep -ErrorAction SilentlyContinue
    }

    # 8. Restore WMI USB PowerSave flags
    $wmiSet = @($state.WmiPowerEnabled)
    if ($wmiSet.Count -gt 0) {
        foreach ($w in @(Get-CimInstance -Namespace root\wmi -ClassName MSPower_DeviceEnable -ErrorAction SilentlyContinue)) {
            if ($wmiSet -contains "$($w.InstanceName)") {
                Set-CimInstance -InputObject $w -Property @{ Enable = $true } -ErrorAction SilentlyContinue
            }
        }
    }

    Write-Host 'Rollback complete. Prior OS states have been restored.' -ForegroundColor Green
}

# ==============================================================================
# 8. ENTRYPOINT ROUTER
# ==============================================================================
$liveCtx = Get-LiveSystemContext
$effectiveProfile = if ($PSBoundParameters.ContainsKey('Profile')) { $Profile } else { Select-AutoProfile -Ctx $liveCtx }

if ($Mode -eq 'Rollback') {
    Invoke-RollbackOptimization -InputBackupPath $BackupPath
    exit 0
}

if ($Mode -eq 'GenerateModeSwitcher') {
    $switcherPath = Write-ModeSwitcherScript -TargetDirectory $OutputDir -Ctx $liveCtx
    if ($Json) {
        [pscustomobject]@{
            mode          = 'GenerateModeSwitcher'
            switcher_path = $switcherPath
            hvci_locked   = $liveCtx.HvciLocked
            cpu_class     = $liveCtx.CpuClass
        } | ConvertTo-Json -Depth 5
    } else {
        Write-Host "Generated zero-reboot mode switcher: $switcherPath" -ForegroundColor Green
        Write-Host "  Usage: powershell -ExecutionPolicy Bypass -File `"$switcherPath`" -Action Status|Work|Gaming|Toggle"
    }
    exit 0
}

$planObj = Build-OptimizationPlan -Ctx $liveCtx -SelectedProfile $effectiveProfile

if ($Mode -eq 'DryRun') {
    if ($Json) {
        $planObj | ConvertTo-Json -Depth 8
        exit 0
    }

    Write-Host '================================================================================' -ForegroundColor Cyan
    Write-Host '  SILICONFORGE WINDOWS OPTIMIZER - READ-ONLY DRY RUN (ZERO SYSTEM MUTATIONS)' -ForegroundColor Cyan
    Write-Host '================================================================================' -ForegroundColor Cyan
    Write-Host ("  CPU Architecture : {0} [{1}] ({2}C/{3}T, SMT Intact={4})" -f $liveCtx.CpuName, $liveCtx.CpuClass, $liveCtx.Cores, $liveCtx.Logical, $liveCtx.SmtIntact)
    Write-Host ("  Memory & Chassis : {0} GB RAM | Desktop AC={1} | Boot HDD={2}" -f $liveCtx.RamGB, $liveCtx.IsDesktop, $liveCtx.BootIsHdd)
    Write-Host ("  Active Workloads : WSL2/Docker={0} | Riot Vanguard={1} (hvci_locked={2}) | Wireless/8K HID={3}" -f $liveCtx.HasWslOrDocker, $liveCtx.VanguardPresent, $liveCtx.HvciLocked, $liveCtx.WirelessCount)
    Write-Host ("  Selected Profile : {0} (Elevated={1})" -f $planObj.Profile, $liveCtx.IsAdmin)
    Write-Host '--------------------------------------------------------------------------------' -ForegroundColor DarkGray

    Write-Host "`n[1] PROPOSED OPTIMIZATION PLAN:" -ForegroundColor Yellow
    foreach ($item in $planObj.ProposedTweaks) {
        $tagColor = if ($item.Status -eq 'PROPOSED_CHANGE') { 'Yellow' } else { 'Green' }
        Write-Host ("  [{0}] ({1}) {2}" -f $item.Status, $item.Category, $item.Target) -ForegroundColor $tagColor
        Write-Host ("      Current  : {0}" -f $item.CurrentValue)
        Write-Host ("      Proposed : {0}" -f $item.ProposedValue)
        Write-Host ("      Why      : {0}" -f $item.Reason) -ForegroundColor DarkGray
    }

    if ($planObj.SkippedItems.Count -gt 0) {
        Write-Host "`n[2] WORKLOAD-ADAPTED / SKIPPED ITEMS:" -ForegroundColor Cyan
        foreach ($sk in $planObj.SkippedItems) {
            Write-Host ("  [SKIP] {0} -> {1}" -f $sk.Item, $sk.Reason)
        }
    }

    Write-Host "`n[3] PROTECTED INVARIANTS & FORBIDDEN SNAKE-OIL GUARDS:" -ForegroundColor Magenta
    foreach ($pg in $planObj.ProtectedGuards) {
        Write-Host ("  [GUARD] {0}: {1}" -f $pg.Guard, $pg.Detail)
    }

    $changeCount = @($planObj.ProposedTweaks | Where-Object { $_.Status -eq 'PROPOSED_CHANGE' }).Count
    Write-Host "`nSummary: $changeCount item(s) require updates; $(($planObj.ProposedTweaks.Count - $changeCount)) item(s) already optimal." -ForegroundColor Cyan
    exit 0
}

if ($Mode -eq 'Apply') {
    Invoke-ApplyOptimization -Plan $planObj -TargetDir $OutputDir
    exit 0
}
