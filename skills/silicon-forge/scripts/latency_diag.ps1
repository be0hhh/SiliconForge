<#
.SYNOPSIS
    SiliconForge Mouse, USB/xHCI Topology, DPC/ISR, Network HoL-Blocking & Anti-Pattern Diagnostic Engine (v1.0.1).

.DESCRIPTION
    PowerShell 5.1 and 7+ compatible input- and network-latency diagnostic suite.
    Default mode (-AuditOnly) is 100% read-only:
      1. Maps full PCI-to-USB DEVPKEY_Device_Parent hop tree (1-hop CPU-direct SoC xHCI
         DEV_15B6/15B7/15B8 vs 2-hop daisy-chained chipset xHCI DEV_43F7, flagging 8K mice
         and wireless audio dongles sharing hubs with USB 3.x storage).
      2. Clusters Kernel-PnP 1010/1011 surprise removals and USBXHCI 50 resets in +-30s windows.
      3. Audits per-MI_xx HID & USB EnhancedPowerManagementEnabled / AllowIdleIrpInD3 flags.
      4. Samples locale-independent idle % DPC Time, % Interrupt Time, and per-core Interrupts/sec
         (catching CPU0 IRQ saturation) + PCI MSISupported=0 legacy IRQ devices.
      5. Audits resident WH_MOUSE_LL / SetWinEventHook / hardware-polling injectors
         (PowerToys FindMyMouse/MouseHighlighter, TranslucentTB dynamic watchers,
         MSI Afterburner active sensor count, and high-handle processes).
      6. Audits zero-DNS-hang TCP IPv4/IPv6 Retransmission % (Head-of-Line blocking), active VPN
         InterfaceMetric / OutboundPacketErrors / MTU blackholes, and non-elevated NIC RSC / WDF
         IdleInWorkingState / InterruptModeration / L2 binding low-latency posture.
      7. Audits Fault Tolerant Heap (FTH\Enabled + FTH\State shimmed apps), unused dGPU PCI HDA
         controllers (0 child AudioEndpoints), and harmful anti-example booster damage.
    Flight-Recorder mode (-StartFlightRecorder / -StopFlightRecorder):
      Compiles and launches anti-cheat-safe passive RawInput assets\MouseDiagCollector.cs
      plus Windows Performance Recorder (wpr.exe -start assets\UsbMouseDpc.wprp -filemode).
#>
[CmdletBinding()]
param(
    [switch]$AuditOnly,
    [switch]$Json,
    [switch]$StartFlightRecorder,
    [switch]$StopFlightRecorder,
    [int]$DurationSeconds = 0,
    [string]$OutputDir = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

$script:SkillRoot  = Split-Path -Parent $PSScriptRoot
$script:AssetsDir  = Join-Path $script:SkillRoot 'assets'
$script:CsSource   = Join-Path $script:AssetsDir 'MouseDiagCollector.cs'
$script:WprProfile = Join-Path $script:AssetsDir 'UsbMouseDpc.wprp'

function Test-IsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Get-RegValueOrNull {
    param([string]$Path, [string]$Name)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    try {
        $item = Get-Item -LiteralPath $Path -ErrorAction Stop
        if ($item.GetValueNames() -contains $Name) {
            return $item.GetValue($Name, $null, 'DoNotExpandEnvironmentNames')
        }
    } catch {}
    return $null
}

# ==============================================================================
# 1. PCI-TO-USB XHCI HOP-COUNT & SIBLING CONTENTION TOPOLOGY MAPPER
# ==============================================================================
function Get-UsbTopologyAudit {
    $allUsbPnp = @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object {
        ($_.Class -eq 'USB' -and $_.InstanceId -match '^PCI\\|^ROOT\\USB') -or
        ($_.InstanceId -match '^USB\\' -and $_.InstanceId -notmatch '&MI_')
    })

    $nodesById = @{}
    $childrenByParent = @{}

    foreach ($d in $allUsbPnp) {
        $id = "$($d.InstanceId)".ToUpperInvariant()
        $parentId = ''
        $busDesc  = ''
        $locInfo  = ''
        $locPaths = @()

        $props = @(Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName @(
            'DEVPKEY_Device_Parent',
            'DEVPKEY_Device_BusReportedDeviceDesc',
            'DEVPKEY_Device_LocationInfo',
            'DEVPKEY_Device_LocationPaths'
        ) -ErrorAction SilentlyContinue)

        foreach ($pObj in $props) {
            if (-not $pObj -or -not $pObj.PSObject.Properties['KeyName'] -or -not $pObj.PSObject.Properties['Data']) { continue }
            $pData = $pObj.Data
            if ($null -eq $pData) { continue }
            switch ("$($pObj.KeyName)") {
                'DEVPKEY_Device_Parent'                { $parentId = "$pData".ToUpperInvariant() }
                'DEVPKEY_Device_BusReportedDeviceDesc' { $busDesc  = "$pData".Trim() }
                'DEVPKEY_Device_LocationInfo'          { $locInfo  = "$pData".Trim() }
                'DEVPKEY_Device_LocationPaths'         { $locPaths = @($pData) }
            }
        }
        $firstPath = if ($locPaths.Count -gt 0) { "$($locPaths[0])" } else { '' }
        $pciHops  = ([regex]::Matches($firstPath, '#PCI\(')).Count

        $node = [pscustomobject]@{
            InstanceId  = $d.InstanceId
            UpperId     = $id
            ParentId    = $parentId
            Name        = "$($d.FriendlyName)".Trim()
            BusDesc     = $busDesc
            Location    = $locInfo
            PciSegments = $pciHops
            Status      = "$($d.Status)"
        }
        $nodesById[$id] = $node
        if (-not $childrenByParent.ContainsKey($parentId)) {
            $childrenByParent[$parentId] = New-Object 'System.Collections.Generic.List[object]'
        }
        $childrenByParent[$parentId].Add($node)
    }

    $controllers = @($nodesById.Values | Where-Object { $_.UpperId -match '^PCI\\|^ROOT\\USB' } | Sort-Object UpperId)
    $controllerReports = @()
    $warnings = New-Object 'System.Collections.Generic.List[string]'
    $hasEmptyOrAvailableCpuDirect = $false

    foreach ($ctrl in $controllers) {
        $cid = $ctrl.UpperId
        $tier = 'STANDARD_XHCI'
        if ($cid -match '^ROOT\\USB') {
            $tier = 'VIRTUAL_USB'
        } elseif ($cid -match 'VEN_1022&DEV_(15B6|15B7|15B8)' -or ($ctrl.PciSegments -gt 0 -and $ctrl.PciSegments -le 2 -and $cid -notmatch 'DEV_43F7')) {
            $tier = 'CPU_DIRECT_1HOP'
        } elseif ($cid -match 'VEN_1022&DEV_43F7' -or $ctrl.PciSegments -ge 3) {
            $tier = 'CHIPSET_DAISY_2HOP'
        }

        # BFS walk attached non-hub peripheral endpoints
        $queue = New-Object 'System.Collections.Generic.Queue[string]'
        $queue.Enqueue($cid)
        $attachedDevices = @()
        while ($queue.Count -gt 0) {
            $cur = $queue.Dequeue()
            if ($childrenByParent.ContainsKey($cur)) {
                foreach ($ch in $childrenByParent[$cur]) {
                    $queue.Enqueue($ch.UpperId)
                    if ($ch.Name -notmatch 'Root Hub|Generic .* Hub|USB Composite Device' -or $ch.BusDesc) {
                        $label = if ($ch.BusDesc -and $ch.BusDesc -ne $ch.Name) { "$($ch.Name) [$($ch.BusDesc)]" } else { $ch.Name }
                        if ($label -notmatch '^USB Root Hub|^Generic USB Hub|^Generic SuperSpeed USB Hub') {
                            $role = 'other'
                            $probeStr = "$label $($ch.InstanceId)"
                            if ($probeStr -match '8K|4K|Mouse|Dongle|Razer|Logitech|Pulsar|Lamzu|VXE|MAD|Finalmouse|Wooting|Keyboard|IO Type') {
                                $role = 'high_rate_hid_or_dongle'
                            } elseif ($probeStr -match 'Maxwell|Audeze|Headset|Audio|DAC|Mic|Samson|Klipsch|FiiO|Wireless Adapter|VID_045E&PID_02FE') {
                                $role = 'wireless_or_usb_audio'
                            } elseif ($probeStr -match 'SSD|Portable|T5|T7|T9|Mass Storage|DataTraveler|Flash|NVMe') {
                                $role = 'usb_bulk_storage'
                            }
                            $attachedDevices += [pscustomobject]@{
                                Name       = $label
                                InstanceId = $ch.InstanceId
                                Location   = $ch.Location
                                Role       = $role
                            }
                        }
                    }
                }
            }
        }

        if ($tier -eq 'CPU_DIRECT_1HOP' -and $attachedDevices.Count -le 2) {
            $hasEmptyOrAvailableCpuDirect = $true
        }

        $controllerReports += [ordered]@{
            instance_id      = $ctrl.InstanceId
            name             = $ctrl.Name
            tier             = $tier
            pci_bridge_hops  = $ctrl.PciSegments
            device_count     = $attachedDevices.Count
            attached_devices = $attachedDevices
        }
    }

    foreach ($cr in $controllerReports) {
        $hidList = @($cr.attached_devices | Where-Object { $_.Role -eq 'high_rate_hid_or_dongle' })
        $audList = @($cr.attached_devices | Where-Object { $_.Role -eq 'wireless_or_usb_audio' })
        $stoList = @($cr.attached_devices | Where-Object { $_.Role -eq 'usb_bulk_storage' })

        if ($cr.tier -eq 'CHIPSET_DAISY_2HOP' -and ($hidList.Count -gt 0 -or $audList.Count -gt 0)) {
            $names = @(($hidList + $audList) | ForEach-Object { $_.Name }) -join ', '
            $msg = "Latency-sensitive peripheral(s) [$names] are plugged into 2-hop chipset xHCI ($($cr.instance_id), $($cr.pci_bridge_hops) PCI segments)."
            if ($hasEmptyOrAvailableCpuDirect) {
                $msg += ' Move 4K/8K mice and 2.4 GHz audio dongles onto a 1-hop CPU-direct SoC xHCI port (DEV_15B6/15B7/15B8).'
            }
            $warnings.Add($msg)
        }
        if ($stoList.Count -gt 0 -and ($hidList.Count -gt 0 -or $audList.Count -gt 0)) {
            $stoNames = ($stoList | ForEach-Object { $_.Name }) -join ', '
            $latNames = @(($hidList + $audList) | ForEach-Object { $_.Name }) -join ', '
            $warnings.Add("USB 3.x bulk storage [$stoNames] shares xHCI controller $($cr.instance_id) with [$latNames] -> causes bulk URB contention and 2.4 GHz RF noise. Separate controllers and use a shielded USB 2.0 desk extension for 2.4 GHz dongles.")
        }
    }

    return [ordered]@{
        controllers = $controllerReports
        warnings    = @($warnings)
    }
}

# ==============================================================================
# 2. +-30s TEMPORAL CLUSTERING OF KERNEL-PNP 1010/1011 & USBXHCI 50 RESETS
# ==============================================================================
function Get-PnpAndXhciClusterAudit {
    $since = (Get-Date).AddDays(-14)
    $rawEvents = New-Object 'System.Collections.Generic.List[object]'

    foreach ($query in @(
        @{ LogName = 'Microsoft-Windows-Kernel-PnP/Device Management'; Id = @(1010, 1011); Source = 'Kernel-PnP' },
        @{ LogName = 'Microsoft-Windows-USB-USBXHCI-Operational';      Id = @(50);         Source = 'USBXHCI' }
    )) {
        try {
            $evs = @(Get-WinEvent -FilterHashtable @{
                LogName   = $query.LogName
                Id        = $query.Id
                StartTime = $since
            } -MaxEvents 250 -ErrorAction SilentlyContinue)
            foreach ($e in $evs) {
                $cleanMsg = ("$($e.Message)" -replace '\s+', ' ').Trim()
                if ($query.Source -eq 'Kernel-PnP' -and $cleanMsg -match 'SWD\\(DAFUPnPProvider|WireGuard|MMDEVAPI|PRINTENUM)') {
                    continue
                }
                $rawEvents.Add([pscustomobject]@{
                    Time    = $e.TimeCreated
                    Source  = $query.Source
                    EventId = [int]$e.Id
                    Message = $cleanMsg
                })
            }
        } catch {}
    }

    $sorted = @($rawEvents | Sort-Object Time)
    $clusters = @()
    $curCluster = $null

    foreach ($ev in $sorted) {
        if ($null -eq $curCluster) {
            $curCluster = [ordered]@{
                start_time  = $ev.Time
                end_time    = $ev.Time
                event_count = 1
                event_ids   = @("$($ev.Source):$($ev.EventId)")
                sample_msg  = if ($ev.Message.Length -gt 160) { $ev.Message.Substring(0, 160) } else { $ev.Message }
            }
        } else {
            $deltaSec = ($ev.Time - $curCluster.end_time).TotalSeconds
            if ($deltaSec -le 30.0) {
                $curCluster.end_time = $ev.Time
                $curCluster.event_count++
                $tag = "$($ev.Source):$($ev.EventId)"
                if ($curCluster.event_ids -notcontains $tag) {
                    $curCluster.event_ids += $tag
                }
            } else {
                $clusters += [ordered]@{
                    start_time  = $curCluster.start_time.ToString('o')
                    end_time    = $curCluster.end_time.ToString('o')
                    event_count = $curCluster.event_count
                    event_types = $curCluster.event_ids
                    sample_msg  = $curCluster.sample_msg
                }
                $curCluster = [ordered]@{
                    start_time  = $ev.Time
                    end_time    = $ev.Time
                    event_count = 1
                    event_ids   = @("$($ev.Source):$($ev.EventId)")
                    sample_msg  = if ($ev.Message.Length -gt 160) { $ev.Message.Substring(0, 160) } else { $ev.Message }
                }
            }
        }
    }
    if ($null -ne $curCluster) {
        $clusters += [ordered]@{
            start_time  = $curCluster.start_time.ToString('o')
            end_time    = $curCluster.end_time.ToString('o')
            event_count = $curCluster.event_count
            event_types = $curCluster.event_ids
            sample_msg  = $curCluster.sample_msg
        }
    }

    return [ordered]@{
        lookback_days        = 14
        total_events         = $sorted.Count
        cluster_window_sec   = 30
        cluster_count        = $clusters.Count
        recent_clusters_top10 = @($clusters | Select-Object -Last 10)
    }
}

# ==============================================================================
# 3. PER-MI_xx HID & USB IDLE D3 POWER-SAVE AUDIT
# ==============================================================================
function Get-HidPowerFlagAudit {
    $presentIds = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($p in @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -match '^USB\\|^HID\\' })) {
        [void]$presentIds.Add("$($p.InstanceId)")
    }

    $flagged = @()
    $inspectedPresent = 0
    foreach ($prefix in @('USB', 'HID')) {
        $root = "HKLM:\SYSTEM\CurrentControlSet\Enum\$prefix"
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($dev in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
            foreach ($inst in @(Get-ChildItem -LiteralPath $dev.PSPath -ErrorAction SilentlyContinue)) {
                $fullId = "$prefix\$($dev.PSChildName)\$($inst.PSChildName)"
                if (-not $presentIds.Contains($fullId)) { continue }
                $dp = Join-Path $inst.PSPath 'Device Parameters'
                if (-not (Test-Path -LiteralPath $dp)) { continue }
                $inspectedPresent++
                $it = Get-Item -LiteralPath $dp -ErrorAction SilentlyContinue
                if (-not $it) { continue }
                $vNames = @($it.GetValueNames())
                $epm = if ($vNames -contains 'EnhancedPowerManagementEnabled') { $it.GetValue('EnhancedPowerManagementEnabled') } else { $null }
                $d3  = if ($vNames -contains 'AllowIdleIrpInD3') { $it.GetValue('AllowIdleIrpInD3') } else { $null }
                $dss = if ($vNames -contains 'DeviceSelectiveSuspended') { $it.GetValue('DeviceSelectiveSuspended') } else { $null }

                if (($null -ne $epm -and "$epm" -ne '0') -or ($null -ne $d3 -and "$d3" -ne '0') -or ($null -ne $dss -and "$dss" -ne '0')) {
                    $flagged += [ordered]@{
                        instance_id                        = $fullId
                        is_composite_mi                    = ($fullId -match '&MI_')
                        enhanced_power_management_enabled  = $epm
                        allow_idle_irp_in_d3               = $d3
                        device_selective_suspended         = $dss
                    }
                }
            }
        }
    }

    $wmiOn = @(Get-CimInstance -Namespace root\wmi -ClassName MSPower_DeviceEnable -ErrorAction SilentlyContinue | Where-Object {
        $_.Enable -eq $true -and $_.InstanceName -match '^USB\\|^HID\\|^USBSTOR\\|ROOT_HUB'
    } | ForEach-Object { "$($_.InstanceName)" })

    return [ordered]@{
        present_nodes_inspected = $inspectedPresent
        idle_d3_flagged_count   = $flagged.Count
        wmi_powersave_on_count  = $wmiOn.Count
        flagged_samples         = @($flagged | Select-Object -First 20)
    }
}

# ==============================================================================
# 4. IDLE DPC / ISR / PER-CORE CPU0 SATURATION & PCI MSI AUDIT
# ==============================================================================
function Get-DpcIsrAndMsiAudit {
    # Locale-independent WMI formatted processor counters (2 samples @ 400ms apart)
    $samplesDpc = @()
    $samplesIsr = @()
    $samplesIrq = @()
    $coreIrqMap = @{}

    for ($s = 0; $s -lt 2; $s++) {
        $rows = @(Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -ErrorAction SilentlyContinue)
        foreach ($r in $rows) {
            if ($r.Name -eq '_Total') {
                $samplesDpc += [double]$r.PercentDPCTime
                $samplesIsr += [double]$r.PercentInterruptTime
                $samplesIrq += [double]$r.InterruptsPerSec
            } else {
                $cn = "$($r.Name)"
                if (-not $coreIrqMap.ContainsKey($cn)) { $coreIrqMap[$cn] = 0.0 }
                $coreIrqMap[$cn] += ([double]$r.InterruptsPerSec / 2.0)
            }
        }
        if ($s -eq 0) { Start-Sleep -Milliseconds 400 }
    }

    $avgDpc = if ($samplesDpc.Count -gt 0) { [math]::Round((($samplesDpc | Measure-Object -Average).Average), 2) } else { 0.0 }
    $avgIsr = if ($samplesIsr.Count -gt 0) { [math]::Round((($samplesIsr | Measure-Object -Average).Average), 2) } else { 0.0 }
    $avgIrq = if ($samplesIrq.Count -gt 0) { [math]::Round((($samplesIrq | Measure-Object -Average).Average), 1) } else { 0.0 }

    $topCore = ''
    $topCoreIrq = 0.0
    $cpu0Irq = if ($coreIrqMap.ContainsKey('0')) { [math]::Round($coreIrqMap['0'], 1) } else { 0.0 }
    foreach ($k in $coreIrqMap.Keys) {
        if ($coreIrqMap[$k] -gt $topCoreIrq) {
            $topCoreIrq = [math]::Round($coreIrqMap[$k], 1)
            $topCore = $k
        }
    }
    $meanCoreIrq = if ($coreIrqMap.Count -gt 0) { $avgIrq / [double]$coreIrqMap.Count } else { 1.0 }
    $cpu0Skew = if ($meanCoreIrq -gt 1.0) { [math]::Round($cpu0Irq / $meanCoreIrq, 2) } else { 1.0 }
    $cpu0Saturated = ($cpu0Skew -ge 6.0 -and $cpu0Irq -ge 3000.0)

    # Scan PCI devices for legacy MSISupported == 0 or manual AssignmentSetOverride pinning
    $legacyMsi = @()
    $pinnedAffinity = @()
    $pciRoot = 'HKLM:\SYSTEM\CurrentControlSet\Enum\PCI'
    if (Test-Path -LiteralPath $pciRoot) {
        foreach ($dev in @(Get-ChildItem -LiteralPath $pciRoot -ErrorAction SilentlyContinue)) {
            foreach ($inst in @(Get-ChildItem -LiteralPath $dev.PSPath -ErrorAction SilentlyContinue)) {
                $im = Join-Path $inst.PSPath 'Device Parameters\Interrupt Management'
                if (-not (Test-Path -LiteralPath $im)) { continue }
                $props = Get-ItemProperty -LiteralPath $inst.PSPath -ErrorAction SilentlyContinue
                $desc  = if ($props -and $props.PSObject.Properties['DeviceDesc']) { "$($props.DeviceDesc)" } else { $dev.PSChildName }
                $clean = if ($desc -match ';(.+)$') { $Matches[1] } else { $desc }

                $msiKey = Join-Path $im 'MessageSignaledInterruptProperties'
                if (Test-Path -LiteralPath $msiKey) {
                    $mv = Get-RegValueOrNull -Path $msiKey -Name 'MSISupported'
                    if ($null -ne $mv -and [int]$mv -eq 0) {
                        $legacyMsi += [ordered]@{ instance_id = "PCI\$($dev.PSChildName)\$($inst.PSChildName)"; name = $clean }
                    }
                }
                $affKey = Join-Path $im 'Affinity Policy'
                if (Test-Path -LiteralPath $affKey) {
                    $itAff = Get-Item -LiteralPath $affKey -ErrorAction SilentlyContinue
                    if ($itAff -and ($itAff.GetValueNames() -contains 'AssignmentSetOverride')) {
                        $pinnedAffinity += [ordered]@{ instance_id = "PCI\$($dev.PSChildName)\$($inst.PSChildName)"; name = $clean }
                    }
                }
            }
        }
    }

    return [ordered]@{
        idle_percent_dpc_time       = $avgDpc
        idle_percent_interrupt_time = $avgIsr
        total_interrupts_per_sec    = $avgIrq
        hottest_irq_core            = $topCore
        hottest_core_irq_per_sec    = $topCoreIrq
        cpu0_irq_per_sec            = $cpu0Irq
        cpu0_skew_ratio             = $cpu0Skew
        cpu0_saturation_warning     = $cpu0Saturated
        legacy_msi0_pci_devices     = $legacyMsi
        manual_irq_pinned_devices   = $pinnedAffinity
    }
}

# ==============================================================================
# 5. RESIDENT WH_MOUSE_LL / WIN-EVENT HOOKS & POLLING SOFTWARE AUDIT
# ==============================================================================
function Get-ResidentHookAndPollingAudit {
    $findings = New-Object 'System.Collections.Generic.List[string]'

    # 1. PowerToys FindMyMouse / MouseHighlighter (WH_MOUSE_LL)
    $ptRunning = @(Get-Process -Name 'PowerToys*' -ErrorAction SilentlyContinue).Count -gt 0
    $ptFindMyMouse = $false
    $ptHighlighter = $false
    $ptSettings = Join-Path $env:LOCALAPPDATA 'Microsoft\PowerToys\settings.json'
    if (Test-Path -LiteralPath $ptSettings) {
        try {
            $ptObj = Get-Content -LiteralPath $ptSettings -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($ptObj -and $ptObj.PSObject.Properties['enabled']) {
                if ($ptObj.enabled.PSObject.Properties['FindMyMouse']) { $ptFindMyMouse = [bool]$ptObj.enabled.FindMyMouse }
                if ($ptObj.enabled.PSObject.Properties['MouseHighlighter']) { $ptHighlighter = [bool]$ptObj.enabled.MouseHighlighter }
            }
        } catch {}
    }
    if ($ptRunning -and ($ptFindMyMouse -or $ptHighlighter)) {
        $findings.Add("PowerToys is running with global WH_MOUSE_LL hook module(s) enabled (FindMyMouse=$ptFindMyMouse, MouseHighlighter=$ptHighlighter).")
    }

    # 2. TranslucentTB dynamic SetWinEventHook watchers
    $ttbRunning = @(Get-Process -Name 'TranslucentTB' -ErrorAction SilentlyContinue).Count -gt 0
    $ttbDynamic = $false
    $ttbFiles = @(Get-ChildItem -Path (Join-Path $env:LOCALAPPDATA 'Packages') -Filter 'settings.json' -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match 'TranslucentTB' })
    foreach ($tf in $ttbFiles) {
        try {
            $rawTtb = Get-Content -LiteralPath $tf.FullName -Raw -Encoding UTF8
            if ($rawTtb -match '"enabled"\s*:\s*true') { $ttbDynamic = $true }
        } catch {}
    }
    if ($ttbRunning -and $ttbDynamic) {
        $findings.Add('TranslucentTB is running with dynamic window-state SetWinEventHook watchers enabled; switch states to static clear to drop background hook CPU to zero.')
    }

    # 3. MSI Afterburner resident MMIO sensor polling & RTSS hooks
    $abRunning   = @(Get-Process -Name 'MSIAfterburner' -ErrorAction SilentlyContinue).Count -gt 0
    $rtssRunning = @(Get-Process -Name 'RTSS' -ErrorAction SilentlyContinue).Count -gt 0
    $abActiveSensors = 0
    $abPollMs = $null
    $abProfCfg = 'C:\Program Files (x86)\MSI Afterburner\Profiles\MSIAfterburner.cfg'
    if (Test-Path -LiteralPath $abProfCfg) {
        try {
            foreach ($line in [System.IO.File]::ReadAllLines($abProfCfg)) {
                if ($line.StartsWith('Sources=')) {
                    foreach ($part in ($line.Substring(8) -split ',')) {
                        if ($part.StartsWith('+')) { $abActiveSensors++ }
                    }
                } elseif ($line -match '^HwPollPeriod=(\d+)$') {
                    $abPollMs = [int]$Matches[1]
                }
            }
        } catch {}
    }
    if ($abRunning -and $abActiveSensors -gt 4) {
        $findings.Add("MSI Afterburner is resident and polling $abActiveSensors active hardware sensors every $abPollMs ms -> causes periodic PCIe/MMIO DPC spikes. Use apply-and-exit (-ProfileN -q) or strip unused '+' sensors in /s fan-curve mode.")
    }

    # 4. Handle leak scan (> 5000 handles)
    $highHandleProcs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.HandleCount -ge 5000 } |
        Sort-Object HandleCount -Descending | Select-Object -First 8 | ForEach-Object {
            [ordered]@{ name = $_.ProcessName; pid = $_.Id; handles = $_.HandleCount }
        })
    if ($highHandleProcs.Count -gt 0) {
        $topH = $highHandleProcs[0]
        $findings.Add("High-handle process detected: $($topH.name) (PID $($topH.pid)) holds $($topH.handles) handles (check for svchost CDPSvc or vendor monitor bloat).")
    }

    return [ordered]@{
        powertoys_running             = $ptRunning
        powertoys_find_my_mouse       = $ptFindMyMouse
        powertoys_mouse_highlighter   = $ptHighlighter
        translucenttb_running         = $ttbRunning
        translucenttb_dynamic_hooks   = $ttbDynamic
        afterburner_running           = $abRunning
        afterburner_active_sensors    = $abActiveSensors
        afterburner_poll_period_ms    = $abPollMs
        rtss_running                  = $rtssRunning
        high_handle_processes         = $highHandleProcs
        warnings                      = @($findings)
    }
}

# ==============================================================================
# 5B. NETWORK TRANSPORT, VPN HoL-BLOCKING & NIC LOW-LATENCY STACK AUDIT
# ==============================================================================
function Get-NetworkLatencyAudit {
    $netWarnings = New-Object 'System.Collections.Generic.List[string]'

    # 1. Zero-DNS-hang TCP IPv4/IPv6 Retransmission Statistics (never run netstat without -n!)
    $v4Sent = [int64]0; $v4Resent = [int64]0
    $v6Sent = [int64]0; $v6Resent = [int64]0
    try {
        if (Get-Command Get-NetTCPStatistics -ErrorAction SilentlyContinue) {
            $s4 = Get-NetTCPStatistics -AddressFamily IPv4 -ErrorAction SilentlyContinue
            $s6 = Get-NetTCPStatistics -AddressFamily IPv6 -ErrorAction SilentlyContinue
            if ($s4) {
                $v4Sent = [int64]$s4.SegmentsSent
                $v4Resent = if ($s4.PSObject.Properties['SegmentsRetransmitted'] -and $null -ne $s4.SegmentsRetransmitted) { [int64]$s4.SegmentsRetransmitted } else { [int64]$s4.SegmentsResent }
            }
            if ($s6) {
                $v6Sent = [int64]$s6.SegmentsSent
                $v6Resent = if ($s6.PSObject.Properties['SegmentsRetransmitted'] -and $null -ne $s6.SegmentsRetransmitted) { [int64]$s6.SegmentsRetransmitted } else { [int64]$s6.SegmentsResent }
            }
        } else {
            $ipg = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
            $s4 = $ipg.GetTcpIPv4Statistics()
            $s6 = $ipg.GetTcpIPv6Statistics()
            if ($s4) { $v4Sent = [int64]$s4.SegmentsSent; $v4Resent = [int64]$s4.SegmentsResent }
            if ($s6) { $v6Sent = [int64]$s6.SegmentsSent; $v6Resent = [int64]$s6.SegmentsResent }
        }
    } catch {}

    $v4Pct = if ($v4Sent -gt 0) { [math]::Round(($v4Resent * 100.0) / [double]$v4Sent, 3) } else { 0.0 }
    $v6Pct = if ($v6Sent -gt 0) { [math]::Round(($v6Resent * 100.0) / [double]$v6Sent, 3) } else { 0.0 }
    $v4Hol = ($v4Sent -ge 500 -and $v4Pct -gt 0.5)
    $v6Hol = ($v6Sent -ge 500 -and $v6Pct -gt 0.5)

    if ($v4Hol) {
        $netWarnings.Add("CRITICAL TCP HoL-BLOCKING: IPv4 TCP Retransmissions = $v4Pct% ($v4Resent / $v4Sent segments, threshold >0.5%) -> freezes TCP/TLS WebSocket order-book feeds for +40-300 ms per dropped segment.")
    } elseif ($v4Sent -ge 500 -and $v4Pct -ge 0.1) {
        $netWarnings.Add("Elevated IPv4 TCP Retransmissions = $v4Pct% ($v4Resent / $v4Sent segments, healthy wired <0.1%). Inspect VPN/ISP/Wi-Fi path.")
    }
    if ($v6Hol) {
        $netWarnings.Add("CRITICAL TCPv6 HoL-BLOCKING: IPv6 TCP Retransmissions = $v6Pct% ($v6Resent / $v6Sent segments, threshold >0.5%).")
    }

    # 2. Global TCP/NDIS Offload & Coalescing Posture
    $offload  = Get-NetOffloadGlobalSetting -ErrorAction SilentlyContinue
    $tcpInet  = Get-NetTCPSetting -SettingName Internet -ErrorAction SilentlyContinue
    $rscGlob  = if ($offload -and $null -ne $offload.ReceiveSegmentCoalescing) { "$($offload.ReceiveSegmentCoalescing)" } else { 'Unknown' }
    $rssGlob  = if ($offload -and $null -ne $offload.ReceiveSideScaling) { "$($offload.ReceiveSideScaling)" } else { 'Unknown' }
    $pcfGlob  = if ($offload -and $null -ne $offload.PacketCoalescingFilter) { "$($offload.PacketCoalescingFilter)" } else { 'Unknown' }
    $autoTune = if ($tcpInet -and $null -ne $tcpInet.AutoTuningLevelLocal) { "$($tcpInet.AutoTuningLevelLocal)" } else { 'Unknown' }

    if ($rscGlob -eq 'Enabled') {
        $netWarnings.Add('Global ReceiveSegmentCoalescing (RSC) is Enabled -> adds 50-250 us TCP/WebSocket micro-batching jitter and virtual-switch stalls.')
    }
    if ($pcfGlob -eq 'Enabled') {
        $netWarnings.Add('Global PacketCoalescingFilter is Enabled -> introduces power-saving NDIS packet coalescing delays.')
    }

    # 3. Non-Elevated NIC Class, WDF D0 Power, VPN Metric/MTU & Wi-Fi Scan Audit
    $ndisClassRoot = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}'
    $ndisByGuid = @{}
    if (Test-Path -LiteralPath $ndisClassRoot) {
        foreach ($sub in @(Get-ChildItem -LiteralPath $ndisClassRoot -ErrorAction SilentlyContinue)) {
            if ($sub.PSChildName -notmatch '^\d{4}$') { continue }
            $p = Get-ItemProperty -LiteralPath $sub.PSPath -ErrorAction SilentlyContinue
            if ($p -and $p.PSObject.Properties['NetCfgInstanceId'] -and $p.NetCfgInstanceId) {
                $ndisByGuid["$($p.NetCfgInstanceId)".ToUpperInvariant()] = $p
            }
        }
    }

    $ipIfByIndex = @{}
    foreach ($ipf in @(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
        $ipIfByIndex[[int]$ipf.InterfaceIndex] = $ipf
    }
    $statByName = @{}
    foreach ($st in @(Get-NetAdapterStatistics -ErrorAction SilentlyContinue)) {
        $statByName["$($st.Name)"] = $st
    }

    $physEthList = @()
    $vpnList     = @()
    $wifiEnabled = @()

    foreach ($nic in @(Get-NetAdapter -IncludeHidden:$false -ErrorAction SilentlyContinue)) {
        $nName = "$($nic.Name)"
        $nDesc = "$($nic.InterfaceDescription)"
        $nGuid = "$($nic.InterfaceGuid)".ToUpperInvariant()
        $nPnp  = "$($nic.PnPDeviceID)"
        $nMed  = "$($nic.PhysicalMediaType)"
        $nVirt = [bool]$nic.Virtual
        $ifIdx = [int]$nic.ifIndex

        $ipf = if ($ipIfByIndex.ContainsKey($ifIdx)) { $ipIfByIndex[$ifIdx] } else { $null }
        $st  = if ($statByName.ContainsKey($nName)) { $statByName[$nName] } else { $null }
        $metric = if ($ipf -and $null -ne $ipf.InterfaceMetric) { [int]$ipf.InterfaceMetric } else { $null }
        $mtu    = if ($ipf -and $null -ne $ipf.NlMtu) { [int64]$ipf.NlMtu } else { $null }
        $conn   = if ($ipf) { ("$($ipf.ConnectionState)" -eq 'Connected' -or [int]$ipf.ConnectionState -eq 1) } else { $false }

        $isVpn  = ($nDesc -match 'WireGuard|Wintun|TAP-Windows|OpenVPN|Tun|NordLynx') -or ($nPnp -match 'WireGuard|WINTUN|tap0901')
        $isWifi = (-not $isVpn) -and (($nMed -match '802\.11|Wireless|Native 802\.11') -or ($nDesc -match 'Wi-Fi|Wireless LAN|802\.11'))
        $isPhysEth = (-not $isVpn) -and (-not $isWifi) -and (-not $nVirt) -and (
            ($nMed -eq '802.3') -or ($nPnp -match '^PCI\\' -and $nDesc -notmatch 'Xbox Wireless|Bluetooth')
        )

        if ($isVpn) {
            $vpnList += [ordered]@{
                name                       = $nName
                description                = $nDesc
                status                     = "$($nic.Status)"
                ipv4_connected             = $conn
                interface_metric           = $metric
                nl_mtu                     = $mtu
                outbound_packet_errors     = if ($st) { [int64]$st.OutboundPacketErrors } else { 0 }
                received_discarded_packets = if ($st) { [int64]$st.ReceivedDiscardedPackets } else { 0 }
            }
        } elseif ($isWifi) {
            if ("$($nic.Status)" -ne 'Disabled') {
                $wifiEnabled += "$nName ($nDesc)"
            }
        } elseif ($isPhysEth) {
            $prObj = if ($ndisByGuid.ContainsKey($nGuid)) { $ndisByGuid[$nGuid] } else { $null }
            $imVal   = if ($prObj -and $prObj.PSObject.Properties['*InterruptModeration']) { "$($prObj.'*InterruptModeration')" } else { $null }
            $itrVal  = if ($prObj -and $prObj.PSObject.Properties['ITR']) { "$($prObj.ITR)" } else { $null }
            $txdVal  = if ($prObj -and $prObj.PSObject.Properties['TxIntDelay']) { "$($prObj.TxIntDelay)" } else { $null }
            $rxBuf   = if ($prObj -and $prObj.PSObject.Properties['*ReceiveBuffers']) { "$($prObj.'*ReceiveBuffers')" } else { $null }
            $idleRst = if ($prObj -and $prObj.PSObject.Properties['*IdleRestriction']) { "$($prObj.'*IdleRestriction')" } else { $null }
            $pnpCap  = if ($prObj -and $prObj.PSObject.Properties['PnPCapabilities']) { $prObj.PnPCapabilities } else { $null }

            $wdfIdle = $null
            $irqPin  = $false
            if ($nPnp) {
                $wdfK = "HKLM:\SYSTEM\CurrentControlSet\Enum\$nPnp\Device Parameters\WDF"
                $wdfIdle = Get-RegValueOrNull -Path $wdfK -Name 'IdleInWorkingState'
                $affK = "HKLM:\SYSTEM\CurrentControlSet\Enum\$nPnp\Device Parameters\Interrupt Management\Affinity Policy"
                if (Test-Path -LiteralPath $affK) {
                    $itA = Get-Item -LiteralPath $affK -ErrorAction SilentlyContinue
                    if ($itA -and ($itA.GetValueNames() -contains 'AssignmentSetOverride')) { $irqPin = $true }
                }
            }

            $tcpIfK = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$nGuid"
            $tcpIfP = Get-ItemProperty -LiteralPath $tcpIfK -ErrorAction SilentlyContinue
            $ackFreq = if ($tcpIfP -and $tcpIfP.PSObject.Properties['TcpAckFrequency']) { $tcpIfP.TcpAckFrequency } else { $null }
            $noDelay = if ($tcpIfP -and $tcpIfP.PSObject.Properties['TCPNoDelay']) { $tcpIfP.TCPNoDelay } else { $null }

            $bindMap = [ordered]@{}
            foreach ($b in @(Get-NetAdapterBinding -Name $nName -ErrorAction SilentlyContinue)) {
                if ($b.ComponentID -in @('ms_lldp', 'ms_lltdio', 'ms_rspndr', 'ms_pacer')) {
                    $bindMap["$($b.ComponentID)"] = [bool]$b.Enabled
                }
            }

            if ("$($nic.Status)" -eq 'Up') {
                if ($null -ne $wdfIdle -and [int]$wdfIdle -ne 0) {
                    $netWarnings.Add("NIC '$nName' WDF IdleInWorkingState=$wdfIdle (not locked in D0; run windows_optimizer.ps1 to lock IdleInWorkingState=0).")
                }
                if ($imVal -eq '1' -and $itrVal -notin @('0', '32')) {
                    $netWarnings.Add("NIC '$nName' InterruptModeration=Enabled (ITR=$itrVal) -> adds 15-40 us RX IRQ coalescing delay.")
                }
                if ($ackFreq -ne 1 -or $noDelay -ne 1) {
                    $netWarnings.Add("NIC '$nName' lacks per-interface TcpAckFrequency=1 / TCPNoDelay=1 (40 ms Windows Delayed-ACK stall active on interactive TCP/TLS WebSockets).")
                }
                if ($irqPin) {
                    $netWarnings.Add("NIC '$nName' has manual AssignmentSetOverride IRQ affinity pinning; risk of landing on parkable CCD1/E-cores.")
                }
            }

            $physEthList += [ordered]@{
                name                      = $nName
                description               = $nDesc
                status                    = "$($nic.Status)"
                link_speed                = "$($nic.LinkSpeed)"
                interface_metric          = $metric
                nl_mtu                    = $mtu
                wdf_idle_in_working_state = $wdfIdle
                interrupt_moderation      = $imVal
                itr                       = $itrVal
                tx_int_delay              = $txdVal
                receive_buffers           = $rxBuf
                idle_restriction          = $idleRst
                pnp_capabilities          = $pnpCap
                tcp_ack_frequency         = $ackFreq
                tcp_no_delay              = $noDelay
                manual_irq_pinned         = $irqPin
                bindings                  = $bindMap
                outbound_packet_errors    = if ($st) { [int64]$st.OutboundPacketErrors } else { 0 }
                received_packet_errors    = if ($st) { [int64]$st.ReceivedPacketErrors } else { 0 }
            }
        }
    }

    $upEth = @($physEthList | Where-Object { $_.status -eq 'Up' })
    $ethMetric = if ($upEth.Count -gt 0 -and $null -ne $upEth[0].interface_metric) { [int]$upEth[0].interface_metric } else { $null }

    foreach ($v in $vpnList) {
        if ($v.status -ne 'Up' -and (-not $v.ipv4_connected)) { continue }
        if ($null -ne $v.interface_metric -and $null -ne $ethMetric -and $v.interface_metric -lt $ethMetric) {
            $netWarnings.Add("Active VPN '$($v.name)' ($($v.description)) has InterfaceMetric=$($v.interface_metric) < Ethernet metric=$ethMetric (hijacking default routes).")
        }
        if ($v.outbound_packet_errors -gt 0 -or $v.received_discarded_packets -gt 0) {
            $netWarnings.Add("Active VPN '$($v.name)' logged OutboundPacketErrors=$($v.outbound_packet_errors), Discards=$($v.received_discarded_packets) at NlMtu=$($v.nl_mtu) -> outer UDP/PPPoE fragmentation causing TCP HoL stalls (bypass VPN or lower WireGuard MTU to 1380-1400).")
        }
    }

    if ($upEth.Count -gt 0 -and $wifiEnabled.Count -gt 0) {
        $netWarnings.Add("Unused Wi-Fi adapter(s) [$($wifiEnabled -join ', ')] remain enabled while wired Ethernet is Up -> periodic WLAN background scans cause avoidable NDIS DPC spikes.")
    }

    return [ordered]@{
        tcp_ipv4_sent              = $v4Sent
        tcp_ipv4_retransmitted     = $v4Resent
        tcp_ipv4_retransmit_pct    = $v4Pct
        tcp_ipv4_hol_blocking_risk = $v4Hol
        tcp_ipv6_sent              = $v6Sent
        tcp_ipv6_retransmitted     = $v6Resent
        tcp_ipv6_retransmit_pct    = $v6Pct
        global_rsc                 = $rscGlob
        global_rss                 = $rssGlob
        global_packet_coalescing   = $pcfGlob
        global_autotuning          = $autoTune
        physical_ethernet_nics     = $physEthList
        vpn_tunnels                = $vpnList
        enabled_wifi_adapters      = $wifiEnabled
        warnings                   = @($netWarnings)
    }
}

# ==============================================================================
# 5C. FAULT TOLERANT HEAP (FTH), UNUSED dGPU HDA & ANTI-EXAMPLE DAMAGE AUDIT
# ==============================================================================
function Get-FthAndAntiPatternAudit {
    param($NetAudit)
    $antiWarnings = New-Object 'System.Collections.Generic.List[string]'

    $cpu = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
    $cpuName = if ($cpu) { "$($cpu.Name)" } else { '' }
    $cores = if ($cpu) { [int]$cpu.NumberOfCores } else { 0 }
    $isDualX3d = ($cpuName -match 'X3D') -and ($cpuName -match '(7900|7950|9900|9950)X3D' -or $cores -ge 12)

    $fthEnabledVal = Get-RegValueOrNull -Path 'HKLM:\SOFTWARE\Microsoft\FTH' -Name 'Enabled'
    $fthEnabled = ($null -eq $fthEnabledVal) -or ([int]$fthEnabledVal -ne 0)
    $fthApps = @()
    if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\FTH\State') {
        $fk = Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\FTH\State' -ErrorAction SilentlyContinue
        if ($fk) {
            $fthApps = @($fk.GetValueNames() | Where-Object { $_ -and $_ -ne '(Default)' } | Select-Object -First 25)
        }
    }
    if ($fthEnabled -and $fthApps.Count -gt 0) {
        $antiWarnings.Add("FAULT TOLERANT HEAP (FTH) SHIM ACTIVE: AcXtrnal.dll heap-serialization shim attached to $($fthApps.Count) executable(s) [$($fthApps -join ', ')]. Set FTH\Enabled=0 and clear FTH\State.")
    }

    $vulnBlk = Get-RegValueOrNull -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' -Name 'VulnerableDriverBlocklistEnable'
    if ($null -ne $vulnBlk -and [int]$vulnBlk -eq 0) {
        $antiWarnings.Add('ANTI-EXAMPLE DAMAGE: VulnerableDriverBlocklistEnable == 0 (BYOVD kernel exploit vector open; blocks Riot Vanguard / FACEIT / EAC).')
    }

    $rwDrv = Get-CimInstance Win32_SystemDriver -Filter "Name='RwDrv'" -ErrorAction SilentlyContinue
    $rwPresent = ($null -ne $rwDrv) -or (Test-Path -LiteralPath "$env:SystemRoot\System32\drivers\RwDrv.sys") -or (Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\RwDrv')
    if ($rwPresent) {
        $antiWarnings.Add('ANTI-EXAMPLE DAMAGE: RwDrv.sys (RW-Everything / XHCI-IMOD) detected -> BYOVD rootkit surface & anti-cheat ban hazard (obsolete vs Win11 50 us default xHCI IMOD).')
    }

    $pwPath = 'HKLM:\SOFTWARE\Microsoft\WindowsRuntime\ActivatableClassId\Windows.Gaming.GameBar.PresenceServer.Internal.PresenceWriter'
    $pwAct = Get-RegValueOrNull -Path $pwPath -Name 'ActivationType'
    if ($isDualX3d -and $null -ne $pwAct -and [int]$pwAct -eq 0) {
        $antiWarnings.Add('ANTI-EXAMPLE DAMAGE: GameBarPresenceWriter ActivationType == 0 on Dual-CCD X3D -> breaks foreground game detection and amd3dvcache CCD1 core parking.')
    }

    $maintDis = Get-RegValueOrNull -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\Maintenance' -Name 'MaintenanceDisabled'
    if ($null -ne $maintDis -and [int]$maintDis -eq 1) {
        $antiWarnings.Add('ANTI-EXAMPLE DAMAGE: Schedule\Maintenance\MaintenanceDisabled == 1 -> silently kills periodic NVMe/SATA SSD TRIM even when ScheduledDefrag is enabled.')
    }

    if ($NetAudit) {
        if ($NetAudit.global_rss -eq 'Disabled') {
            $antiWarnings.Add('ANTI-EXAMPLE DAMAGE: Receive-Side Scaling (RSS) is Disabled -> funnels 100% of network DPCs onto Logical Processor 0.')
        }
        if ($NetAudit.global_autotuning -in @('Disabled', 'HighlyRestricted', 'Restricted')) {
            $antiWarnings.Add("ANTI-EXAMPLE DAMAGE: TCP AutoTuningLevel is '$($NetAudit.global_autotuning)' -> clamps RWIN to 64 KB and throttles high-BDP WebSocket/CDN streams.")
        }
        foreach ($pn in @($NetAudit.physical_ethernet_nics)) {
            if ($pn.bindings -and $pn.bindings.Contains('ms_pacer') -and ($pn.bindings['ms_pacer'] -eq $false)) {
                $antiWarnings.Add("ANTI-EXAMPLE DAMAGE: ms_pacer (QoS Packet Scheduler) is unbound on '$($pn.name)' (debunked 20% bandwidth myth).")
            }
            if ("$($pn.idle_restriction)" -eq '0' -and "$($pn.description)" -match 'Intel|Killer') {
                $antiWarnings.Add("ANTI-EXAMPLE DAMAGE: Intel NIC '$($pn.name)' has inverted *IdleRestriction='0', allowing RTD3 chip sleep every 5000 ms (must be '1').")
            }
            if ($pn.receive_buffers -and "$($pn.receive_buffers)" -match '^\d+$' -and [int]"$($pn.receive_buffers)" -lt 512) {
                $antiWarnings.Add("ANTI-EXAMPLE DAMAGE: NIC '$($pn.name)' *ReceiveBuffers=$($pn.receive_buffers) (<512) -> causes burst packet drops and +40-300 ms TCP HoL stalls.")
            }
        }
    }

    $bcdPlatClock = $false
    try {
        if (Test-IsAdmin) {
            $bOut = (& bcdedit.exe /enum '{current}' 2>$null) -join "`n"
            if ($bOut -match '(?im)^\s*useplatformclock\s+(Yes|True|1)\b') { $bcdPlatClock = $true }
        } elseif (Test-Path -LiteralPath 'HKLM:\BCD00000000\Objects') {
            foreach ($obj in @(Get-ChildItem -LiteralPath 'HKLM:\BCD00000000\Objects' -ErrorAction SilentlyContinue)) {
                $el = Join-Path $obj.PSPath 'Elements\26000072'
                $ev = Get-RegValueOrNull -Path $el -Name 'Element'
                if ($ev -and $ev.Length -gt 0 -and $ev[0] -ne 0) { $bcdPlatClock = $true; break }
            }
        }
    } catch {}
    if ($bcdPlatClock) {
        $antiWarnings.Add('ANTI-EXAMPLE DAMAGE: bcdedit useplatformclock is enabled -> forces ~1000+ cycle MMIO HPET reads instead of ~20-cycle invariant CPU TSC.')
    }

    $renamedBins = @(Get-ChildItem -Path "$env:SystemRoot\System32\*.exee", "$env:SystemRoot\System32\*.dlll" -ErrorAction SilentlyContinue | Select-Object -First 15 | ForEach-Object { $_.Name })
    if ($renamedBins.Count -gt 0) {
        $antiWarnings.Add("ANTI-EXAMPLE DAMAGE: Renamed System32 binaries (.exee/.dlll from NSudo/service-list-builder) detected: $($renamedBins -join ', ').")
    }

    # Check unused discrete-GPU PCI High Definition Audio controllers (0 active child AudioEndpoints)
    $unusedGpuHda = @()
    $dgpuBuses = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($disp in @(Get-PnpDevice -PresentOnly -Class 'Display' -ErrorAction SilentlyContinue)) {
        if ($disp.InstanceId -notmatch '^PCI\\VEN_(10DE|1002|8086)&') { continue }
        if ("$($disp.FriendlyName)" -match '(?i)Radeon\(TM\)\s+Graphics|UHD\s+Graphics|Iris') { continue }
        $bp = Get-PnpDeviceProperty -InstanceId $disp.InstanceId -KeyName 'DEVPKEY_Device_BusNumber' -ErrorAction SilentlyContinue
        if ($bp -and $bp.PSObject.Properties['Data'] -and $null -ne $bp.Data) { [void]$dgpuBuses.Add([int]$bp.Data) }
    }
    foreach ($hda in @(Get-PnpDevice -PresentOnly -Class 'System' -ErrorAction SilentlyContinue)) {
        if ("$($hda.Status)" -ne 'OK' -or $hda.InstanceId -notmatch '^PCI\\VEN_(10DE|1002|8086)&' -or "$($hda.FriendlyName)" -ne 'High Definition Audio Controller') { continue }
        $bp = Get-PnpDeviceProperty -InstanceId $hda.InstanceId -KeyName 'DEVPKEY_Device_BusNumber' -ErrorAction SilentlyContinue
        $busNum = if ($bp -and $bp.PSObject.Properties['Data'] -and $null -ne $bp.Data) { [int]$bp.Data } else { -1 }
        if (-not ($dgpuBuses.Contains($busNum) -or $hda.InstanceId -match '^PCI\\VEN_10DE&')) { continue }

        $q = New-Object 'System.Collections.Generic.Queue[string]'
        $q.Enqueue("$($hda.InstanceId)")
        $actEp = 0; $vis = 0
        while ($q.Count -gt 0 -and $vis -lt 64) {
            $cid = $q.Dequeue(); $vis++
            $chP = Get-PnpDeviceProperty -InstanceId $cid -KeyName 'DEVPKEY_Device_Children' -ErrorAction SilentlyContinue
            if ($chP -and $chP.PSObject.Properties['Data'] -and $null -ne $chP.Data) {
                foreach ($chId in @($chP.Data)) {
                    $q.Enqueue("$chId")
                    $cd = Get-PnpDevice -InstanceId "$chId" -ErrorAction SilentlyContinue
                    if ($cd -and "$($cd.Status)" -eq 'OK' -and ("$($cd.Class)" -eq 'AudioEndpoint' -or "$chId" -match '^SWD\\MMDEVAPI\\')) { $actEp++ }
                }
            }
        }
        if ($actEp -eq 0) { $unusedGpuHda += "$($hda.InstanceId)" }
    }

    return [ordered]@{
        fth_enabled                             = $fthEnabled
        fth_shimmed_apps                        = $fthApps
        vulnerable_driver_blocklist_enable      = $vulnBlk
        rwdrv_present                           = $rwPresent
        gamebar_presence_writer_activation_type = $pwAct
        maintenance_disabled                    = $maintDis
        bcd_useplatformclock                    = $bcdPlatClock
        renamed_system_binaries                 = $renamedBins
        unused_dgpu_hda_controllers             = $unusedGpuHda
        anti_pattern_warnings                   = @($antiWarnings)
    }
}

# ==============================================================================
# 6. PASSIVE FLIGHT RECORDER CONTROLLER (COMPILE C# + WPR)
# ==============================================================================
function Find-InboxCSharpCompiler {
    $candidates = @(
        "$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
        "$env:SystemRoot\Microsoft.NET\Framework\v4.0.30319\csc.exe"
    )
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c) { return $c }
    }
    return $null
}

function Invoke-StartFlightRecorder {
    param([string]$TargetDir, [int]$DurationSec)

    if (-not $TargetDir) {
        $TargetDir = Join-Path $env:TEMP 'SiliconForge_FlightRecorder'
    }
    New-Item -ItemType Directory -Path $TargetDir -Force | Out-Null

    if (-not (Test-Path -LiteralPath $script:CsSource)) {
        throw "Missing C# collector source: $script:CsSource"
    }

    $exePath   = Join-Path $TargetDir 'MouseDiagCollector.exe'
    $stopFile  = Join-Path $TargetDir 'flight_recorder.stop'
    $jsonOut   = Join-Path $TargetDir 'mouse_diag_summary.json'
    $stateFile = Join-Path $TargetDir 'flight_recorder_session.json'

    if (Test-Path -LiteralPath $stopFile) { Remove-Item -LiteralPath $stopFile -Force -ErrorAction SilentlyContinue }

    $csc = Find-InboxCSharpCompiler
    if ($csc) {
        $compOut = & $csc /nologo /optimize+ /target:exe "/out:$exePath" "$script:CsSource" 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "csc.exe compilation failed: $($compOut -join "`n")"
        }
    } else {
        Add-Type -Path $script:CsSource -OutputAssembly $exePath -OutputType ConsoleApplication -ErrorAction Stop
    }

    $wprStarted = $false
    $wprNote    = 'Skipped (non-elevated session; run as Administrator to include kernel WPR DPC/USBXHCI ETL).'
    if ((Test-IsAdmin) -and (Test-Path -LiteralPath $script:WprProfile)) {
        & wpr.exe -cancel 2>$null | Out-Null
        & wpr.exe -start "$script:WprProfile" -filemode 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) {
            $wprStarted = $true
            $wprNote = "Active (wpr.exe -start $script:WprProfile -filemode)"
        } else {
            $wprNote = "wpr.exe returned exit code $LASTEXITCODE"
        }
    }

    $argList = @('--outdir', "`"$TargetDir`"", '--output', "`"$jsonOut`"", '--stopfile', "`"$stopFile`"")
    if ($DurationSec -gt 0) {
        $argList += @('--duration', "$DurationSec")
    }

    $proc = Start-Process -FilePath $exePath -ArgumentList ($argList -join ' ') -WindowStyle Hidden -PassThru
    $session = [ordered]@{
        started_at      = (Get-Date).ToString('o')
        collector_pid   = $proc.Id
        collector_exe   = $exePath
        stop_file       = $stopFile
        summary_json    = $jsonOut
        wpr_active      = $wprStarted
        wpr_note        = $wprNote
        duration_sec    = $DurationSec
    }
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($stateFile, ($session | ConvertTo-Json -Depth 5), $utf8)

    if ($DurationSec -gt 0) {
        $proc.WaitForExit(($DurationSec + 10) * 1000) | Out-Null
        if ($wprStarted) {
            $etlPath = Join-Path $TargetDir 'usb_mouse_dpc_trace.etl'
            & wpr.exe -stop "$etlPath" -skipPdbGen 2>$null | Out-Null
            $session.etl_trace = $etlPath
        }
    }

    return $session
}

function Invoke-StopFlightRecorder {
    param([string]$TargetDir)
    if (-not $TargetDir) {
        $TargetDir = Join-Path $env:TEMP 'SiliconForge_FlightRecorder'
    }
    $stopFile  = Join-Path $TargetDir 'flight_recorder.stop'
    $jsonOut   = Join-Path $TargetDir 'mouse_diag_summary.json'
    $etlPath   = Join-Path $TargetDir 'usb_mouse_dpc_trace.etl'

    [System.IO.File]::WriteAllText($stopFile, 'STOP', [System.Text.Encoding]::ASCII)
    for ($i = 0; $i -lt 25; $i++) {
        if (@(Get-Process -Name 'MouseDiagCollector' -ErrorAction SilentlyContinue).Count -eq 0) { break }
        Start-Sleep -Milliseconds 200
    }

    $wprStopped = $false
    if (Test-IsAdmin) {
        & wpr.exe -stop "$etlPath" -skipPdbGen 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $etlPath)) {
            $wprStopped = $true
        }
    }

    return [ordered]@{
        stopped_at    = (Get-Date).ToString('o')
        output_dir    = $TargetDir
        summary_json  = if (Test-Path -LiteralPath $jsonOut) { $jsonOut } else { $null }
        etl_trace     = if ($wprStopped) { $etlPath } else { $null }
    }
}

# ==============================================================================
# 7. ENTRYPOINT ROUTER
# ==============================================================================
if ($StartFlightRecorder) {
    $res = Invoke-StartFlightRecorder -TargetDir $OutputDir -DurationSec $DurationSeconds
    if ($Json) { $res | ConvertTo-Json -Depth 6 } else { $res | Format-List }
    exit 0
}

if ($StopFlightRecorder) {
    $res = Invoke-StopFlightRecorder -TargetDir $OutputDir
    if ($Json) { $res | ConvertTo-Json -Depth 6 } else { $res | Format-List }
    exit 0
}

# Default: 100% Read-Only -AuditOnly Pipeline
$usbTopo   = Get-UsbTopologyAudit
$pnpClust  = Get-PnpAndXhciClusterAudit
$hidPower  = Get-HidPowerFlagAudit
$dpcMsi    = Get-DpcIsrAndMsiAudit
$hooksPoll = Get-ResidentHookAndPollingAudit
$netDiag   = Get-NetworkLatencyAudit
$fthAnti   = Get-FthAndAntiPatternAudit -NetAudit $netDiag

$report = [ordered]@{
    schema_version        = '1.0.1'
    read_only_audit       = $true
    is_elevated           = (Test-IsAdmin)
    usb_topology          = $usbTopo
    pnp_xhci_clusters     = $pnpClust
    hid_power_flags       = $hidPower
    dpc_isr_msi           = $dpcMsi
    hooks_and_polling     = $hooksPoll
    network_transport_nic = $netDiag
    fth_and_anti_patterns = $fthAnti
}

if ($Json) {
    $report | ConvertTo-Json -Depth 10
    exit 0
}

Write-Host '================================================================================' -ForegroundColor Cyan
Write-Host '  SILICONFORGE INPUT-LAG, USB/XHCI, DPC/ISR & NETWORK READ-ONLY AUDIT v1.0.1' -ForegroundColor Cyan
Write-Host '================================================================================' -ForegroundColor Cyan

Write-Host "`n[1] PCI-TO-USB XHCI CONTROLLER HOP TOPOLOGY:" -ForegroundColor Yellow
foreach ($c in $usbTopo.controllers) {
    $cColor = if ($c.tier -eq 'CPU_DIRECT_1HOP') { 'Green' } elseif ($c.tier -eq 'CHIPSET_DAISY_2HOP') { 'Yellow' } else { 'Cyan' }
    Write-Host ("  [{0}] ({1} PCI hops) {2} [{3}]" -f $c.tier, $c.pci_bridge_hops, $c.name, $c.instance_id) -ForegroundColor $cColor
    if ($c.attached_devices.Count -eq 0) {
        Write-Host '      (0 non-hub peripheral endpoints attached)' -ForegroundColor DarkGray
    } else {
        foreach ($ad in $c.attached_devices) {
            Write-Host ("      - ({0}) {1} @ {2}" -f $ad.Role, $ad.Name, $ad.Location)
        }
    }
}
foreach ($w in $usbTopo.warnings) {
    Write-Host "  [TOPOLOGY WARNING] $w" -ForegroundColor Red
}

Write-Host "`n[2] KERNEL-PNP 1010/1011 & USBXHCI 50 SURPRISE-REMOVAL CLUSTERS (+-30s, 14d):" -ForegroundColor Yellow
Write-Host ("  Total Events: {0} | Distinct +-30s Incident Clusters: {1}" -f $pnpClust.total_events, $pnpClust.cluster_count)
foreach ($cl in $pnpClust.recent_clusters_top10) {
    Write-Host ("    * {0} ({1} events: {2}) -> {3}" -f $cl.start_time, $cl.event_count, ($cl.event_types -join ','), $cl.sample_msg) -ForegroundColor Gray
}

Write-Host "`n[3] PER-MI_xx HID & USB IDLE D3 POWER-SAVE AUDIT:" -ForegroundColor Yellow
Write-Host ("  Present USB/HID Nodes Inspected: {0} | Nodes with Idle D3 / EPM ON: {1} | WMI PowerSave ON: {2}" -f $hidPower.present_nodes_inspected, $hidPower.idle_d3_flagged_count, $hidPower.wmi_powersave_on_count)

Write-Host "`n[4] IDLE DPC / ISR / PER-CORE CPU0 IRQ & PCI MSI AUDIT:" -ForegroundColor Yellow
Write-Host ("  Idle % DPC Time: {0}% | Idle % Interrupt Time: {1}% | Total Interrupts/sec: {2}" -f $dpcMsi.idle_percent_dpc_time, $dpcMsi.idle_percent_interrupt_time, $dpcMsi.total_interrupts_per_sec)
Write-Host ("  Hottest Logical Core: Core {0} ({1} IRQ/s) | Core 0: {2} IRQ/s (Skew={3}x, Saturated={4})" -f $dpcMsi.hottest_irq_core, $dpcMsi.hottest_core_irq_per_sec, $dpcMsi.cpu0_irq_per_sec, $dpcMsi.cpu0_skew_ratio, $dpcMsi.cpu0_saturation_warning)
Write-Host ("  Legacy Line-IRQ (MSISupported=0) PCI Devices: {0} | Manual Affinity Pinned Devices: {1}" -f $dpcMsi.legacy_msi0_pci_devices.Count, $dpcMsi.manual_irq_pinned_devices.Count)

Write-Host "`n[5] RESIDENT WH_MOUSE_LL / WIN-EVENT HOOKS & SENSOR POLLING:" -ForegroundColor Yellow
Write-Host ("  PowerToys={0} (FindMyMouse={1}, Highlighter={2}) | TranslucentTB={3} (DynamicHooks={4})" -f $hooksPoll.powertoys_running, $hooksPoll.powertoys_find_my_mouse, $hooksPoll.powertoys_mouse_highlighter, $hooksPoll.translucenttb_running, $hooksPoll.translucenttb_dynamic_hooks)
Write-Host ("  MSI Afterburner={0} (Active '+' Sensors={1}, Poll={2}ms) | RTSS={3}" -f $hooksPoll.afterburner_running, $hooksPoll.afterburner_active_sensors, $hooksPoll.afterburner_poll_period_ms, $hooksPoll.rtss_running)
foreach ($hw in $hooksPoll.warnings) {
    Write-Host "  [HOOK/POLL WARNING] $hw" -ForegroundColor Yellow
}

Write-Host "`n[6] NETWORK TRANSPORT, VPN HoL-BLOCKING & NIC LOW-LATENCY STACK AUDIT:" -ForegroundColor Yellow
Write-Host ("  TCPv4 Retransmissions: {0}% ({1}/{2} segments, HoLRisk={3}) | TCPv6: {4}% ({5}/{6})" -f $netDiag.tcp_ipv4_retransmit_pct, $netDiag.tcp_ipv4_retransmitted, $netDiag.tcp_ipv4_sent, $netDiag.tcp_ipv4_hol_blocking_risk, $netDiag.tcp_ipv6_retransmit_pct, $netDiag.tcp_ipv6_retransmitted, $netDiag.tcp_ipv6_sent)
Write-Host ("  Global Stack: RSC={0} | RSS={1} | PacketCoalescing={2} | AutoTuning={3}" -f $netDiag.global_rsc, $netDiag.global_rss, $netDiag.global_packet_coalescing, $netDiag.global_autotuning)
foreach ($en in $netDiag.physical_ethernet_nics) {
    Write-Host ("  NIC [{0}] ({1}, {2}): Metric={3} | WDF_Idle={4} | IntMod={5} (ITR={6}, TxDelay={7}) | RxBuf={8} | IdleRest={9} | PnP={10} | AckFreq={11} | NoDelay={12}" -f $en.name, $en.description, $en.status, $en.interface_metric, $en.wdf_idle_in_working_state, $en.interrupt_moderation, $en.itr, $en.tx_int_delay, $en.receive_buffers, $en.idle_restriction, $en.pnp_capabilities, $en.tcp_ack_frequency, $en.tcp_no_delay)
}
foreach ($nw in $netDiag.warnings) {
    Write-Host "  [NETWORK WARNING] $nw" -ForegroundColor Red
}

Write-Host "`n[7] FAULT TOLERANT HEAP (FTH), UNUSED dGPU HDA & ANTI-EXAMPLE DAMAGE AUDIT:" -ForegroundColor Yellow
Write-Host ("  FTH Enabled={0} (Shimmed Apps={1}) | Unused dGPU PCI HDA Controllers (0 AudioEndpoints)={2}" -f $fthAnti.fth_enabled, $fthAnti.fth_shimmed_apps.Count, $fthAnti.unused_dgpu_hda_controllers.Count)
Write-Host ("  VulnDriverBlocklist={0} | RwDrv={1} | MaintenanceDisabled={2} | bcdedit_useplatformclock={3}" -f $fthAnti.vulnerable_driver_blocklist_enable, $fthAnti.rwdrv_present, $fthAnti.maintenance_disabled, $fthAnti.bcd_useplatformclock)
foreach ($aw in $fthAnti.anti_pattern_warnings) {
    Write-Host "  [ANTI-EXAMPLE DAMAGE] $aw" -ForegroundColor Red
}
exit 0
