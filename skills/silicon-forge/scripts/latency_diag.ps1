<#
.SYNOPSIS
    SiliconForge Mouse, USB/xHCI Topology & DPC/ISR Input-Lag Diagnostic Engine.

.DESCRIPTION
    PowerShell 5.1 and 7+ compatible input-latency diagnostic suite.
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
                    $mv = (Get-ItemProperty -LiteralPath $msiKey -Name 'MSISupported' -ErrorAction SilentlyContinue).MSISupported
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

$report = [ordered]@{
    schema_version    = '1.0.0'
    read_only_audit   = $true
    is_elevated       = (Test-IsAdmin)
    usb_topology      = $usbTopo
    pnp_xhci_clusters = $pnpClust
    hid_power_flags   = $hidPower
    dpc_isr_msi       = $dpcMsi
    hooks_and_polling = $hooksPoll
}

if ($Json) {
    $report | ConvertTo-Json -Depth 10
    exit 0
}

Write-Host '================================================================================' -ForegroundColor Cyan
Write-Host '  SILICONFORGE INPUT-LAG, USB/XHCI HOP & DPC/ISR READ-ONLY DIAGNOSTIC AUDIT' -ForegroundColor Cyan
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
exit 0
