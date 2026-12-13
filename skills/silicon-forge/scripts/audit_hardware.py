#!/usr/bin/env python3
"""
SiliconForge Read-Only Hardware, Topology & Workload Reconnaissance CLI.

Strictly read-only, zero-dependency Python 3 stdlib hardware probe for Windows 10/11.
Collects CPU architecture & 3D V-Cache 4-pillar state, motherboard/BIOS/split-boot
PCIe RefClk lock, RAM/UMA carveout, GPU/PCIe/ReBAR/D3DKMT HAGS/GameBar KGL state,
SSD free-space/TRIM/SysMain/MMAgent/Samsung RAPID status, active workloads (WSL2,
Docker, Hyper-V, VBS/HVCI), kernel anti-cheats (Riot Vanguard hvci_locked, EAC,
BattlEye, FACEIT), wireless/8K HID devices, and installed tuning tools.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

if sys.platform == "win32":
    import winreg
else:
    winreg = None  # type: ignore[assignment]


KMTQAITYPE_WDDM_2_7_CAPS = 70


class _LUID(ctypes.Structure):
    _fields_ = [
        ("LowPart", ctypes.c_uint32),
        ("HighPart", ctypes.c_int32),
    ]


class _D3DKMT_ADAPTERINFO(ctypes.Structure):
    _fields_ = [
        ("hAdapter", ctypes.c_uint32),
        ("AdapterLuid", _LUID),
        ("NumOfSources", ctypes.c_uint32),
        ("bPrecisePresentRegionsPreferred", ctypes.c_int32),
    ]


class _D3DKMT_ENUMADAPTERS2(ctypes.Structure):
    _fields_ = [
        ("NumAdapters", ctypes.c_uint32),
        ("pAdapters", ctypes.POINTER(_D3DKMT_ADAPTERINFO)),
    ]


class _D3DKMT_QUERYADAPTERINFO(ctypes.Structure):
    _fields_ = [
        ("hAdapter", ctypes.c_uint32),
        ("Type", ctypes.c_uint32),
        ("pPrivateDriverData", ctypes.c_void_p),
        ("PrivateDriverDataSize", ctypes.c_uint32),
    ]


class _D3DKMT_CLOSEADAPTER(ctypes.Structure):
    _fields_ = [
        ("hAdapter", ctypes.c_uint32),
    ]


def decode_wddm_2_7_caps(raw_value: int) -> Dict[str, Any]:
    """Decode 32-bit D3DKMT_WDDM_2_7_CAPS bitfield from dxgkrnl.sys."""
    return {
        "raw_value": int(raw_value),
        "raw_hex": f"0x{int(raw_value) & 0xFFFFFFFF:X}",
        "hw_sch_supported": bool(raw_value & 0x1),
        "hw_sch_enabled": bool(raw_value & 0x2),
        "hw_sch_enabled_by_default": bool(raw_value & 0x4),
        "independent_vidpn_vsync": bool(raw_value & 0x8),
    }


def query_d3dkmt_hags() -> Dict[str, Any]:
    """Query live kernel HAGS status via gdi32!D3DKMTQueryAdapterInfo(Type=70)."""
    result: Dict[str, Any] = {
        "queried": False,
        "hw_sch_supported": None,
        "hw_sch_enabled": None,
        "hw_sch_enabled_by_default": None,
        "adapters": [],
        "hw_sch_mode_registry": None,
        "registry_absent_but_active": False,
    }

    if winreg is not None:
        result["hw_sch_mode_registry"] = _read_reg_value(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers",
            "HwSchMode",
        )

    if sys.platform != "win32":
        result["error"] = "non_win32_platform"
        return result

    try:
        gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
        enum_fn = gdi32.D3DKMTEnumAdapters2
        query_fn = gdi32.D3DKMTQueryAdapterInfo
        close_fn = gdi32.D3DKMTCloseAdapter
    except Exception as exc:
        result["error"] = f"gdi32_load_failed: {exc}"
        return result

    enum_struct = _D3DKMT_ENUMADAPTERS2(NumAdapters=0, pAdapters=None)
    status = enum_fn(ctypes.byref(enum_struct))
    if status != 0 or enum_struct.NumAdapters == 0:
        result["error"] = f"enum_count_status_0x{status & 0xFFFFFFFF:08X}"
        return result

    count = min(int(enum_struct.NumAdapters), 16)
    arr_type = _D3DKMT_ADAPTERINFO * count
    adapters = arr_type()
    enum_struct.NumAdapters = count
    enum_struct.pAdapters = ctypes.cast(adapters, ctypes.POINTER(_D3DKMT_ADAPTERINFO))

    status = enum_fn(ctypes.byref(enum_struct))
    if status != 0:
        result["error"] = f"enum_fill_status_0x{status & 0xFFFFFFFF:08X}"
        return result

    any_supported = False
    any_enabled = False
    any_default = False

    for idx in range(int(enum_struct.NumAdapters)):
        handle = adapters[idx].hAdapter
        if not handle:
            continue
        try:
            caps_val = ctypes.c_uint32(0)
            q = _D3DKMT_QUERYADAPTERINFO(
                hAdapter=handle,
                Type=KMTQAITYPE_WDDM_2_7_CAPS,
                pPrivateDriverData=ctypes.cast(ctypes.byref(caps_val), ctypes.c_void_p),
                PrivateDriverDataSize=ctypes.sizeof(caps_val),
            )
            q_status = query_fn(ctypes.byref(q))
            if q_status == 0:
                decoded = decode_wddm_2_7_caps(caps_val.value)
                decoded["luid"] = f"{adapters[idx].AdapterLuid.HighPart}:{adapters[idx].AdapterLuid.LowPart}"
                decoded["num_outputs"] = int(adapters[idx].NumOfSources)
                result["adapters"].append(decoded)
                if decoded["hw_sch_supported"]:
                    any_supported = True
                if decoded["hw_sch_enabled"]:
                    any_enabled = True
                if decoded["hw_sch_enabled_by_default"]:
                    any_default = True
        finally:
            c = _D3DKMT_CLOSEADAPTER(hAdapter=handle)
            close_fn(ctypes.byref(c))

    if result["adapters"]:
        result["queried"] = True
        result["hw_sch_supported"] = any_supported
        result["hw_sch_enabled"] = any_enabled
        result["hw_sch_enabled_by_default"] = any_default
        result["registry_absent_but_active"] = (
            result["hw_sch_mode_registry"] is None and any_enabled
        )
    return result


def _read_reg_value(root: Any, subkey: str, value_name: str) -> Any:
    """Strictly read-only Windows registry helper (KEY_READ)."""
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, value_name)
            return val
    except OSError:
        return None


def classify_cpu_topology(
    name: str,
    manufacturer: str,
    cores: int,
    enabled_cores: int,
    logical: int,
    l3_kb: int,
    distinct_efficiency_classes: List[int],
) -> Dict[str, Any]:
    """
    Deterministic CPU architecture & topology classifier.

    Returns exact class string from:
      - dual_ccd_x3d
      - single_ccd_x3d
      - symmetric_ryzen
      - intel_hybrid
      - intel_monolithic
    """
    norm_name = (name or "").strip()
    upper_name = norm_name.upper()
    upper_mfg = (manufacturer or "").upper()
    is_amd = "AMD" in upper_mfg or "RYZEN" in upper_name or "EPYC" in upper_name or "THREADRIPPER" in upper_name
    is_intel = (not is_amd) and (
        "INTEL" in upper_mfg
        or bool(re.search(r"\bINTEL\b|\bCORE(?:\(TM\))?\s+(?:I[3579]|ULTRA|2)\b|\bXEON\b", upper_name))
    )
    is_x3d = is_amd and ("X3D" in upper_name)

    dual_x3d_model = bool(re.search(r"\b(7900|7950|9900|9950)X3D\b", upper_name))
    single_x3d_model = bool(re.search(r"\b(5600|5700|5800|7500|7600|7800|9800)X3D\b", upper_name))

    if is_amd:
        if is_x3d:
            if dual_x3d_model or cores >= 12 or l3_kb >= 114688:
                cpu_class = "dual_ccd_x3d"
            elif single_x3d_model or cores <= 8:
                cpu_class = "single_ccd_x3d"
            else:
                cpu_class = "dual_ccd_x3d"
        else:
            cpu_class = "symmetric_ryzen"
    elif is_intel:
        intel_hybrid_name = bool(
            re.search(r"\b(I[579]-1[234]\d{3}|I3-1[234]\d{2}[A-Z]*|CORE(?:\(TM\))?\s+ULTRA\s+[579]\s+2\d{2})", upper_name)
        )
        if len(set(distinct_efficiency_classes)) > 1 or (
            not distinct_efficiency_classes and intel_hybrid_name
        ):
            cpu_class = "intel_hybrid"
        else:
            cpu_class = "intel_monolithic"
    else:
        cpu_class = "unknown"

    # SMT sanity check: on AMD Ryzen & monolithic SMT CPUs, Logical == 2 * Cores.
    # On Intel Hybrid (12th-14th Gen P+E or Core Ultra 200S without HT), Logical != 2 * Cores is normal.
    if cpu_class in ("dual_ccd_x3d", "single_ccd_x3d", "symmetric_ryzen"):
        smt_intact = cores > 0 and logical == (2 * cores)
    elif cpu_class == "intel_hybrid":
        # Core Ultra 200S has 1 thread per core across P & E; 12th-14th Gen has Logical > Cores
        is_arrow_lake = bool(re.search(r"CORE(?:\(TM\))?\s+ULTRA\s+[579]\s+2\d{2}", upper_name))
        smt_intact = (logical == cores) if is_arrow_lake else (logical > cores)
    else:
        smt_intact = cores > 0 and (logical == 2 * cores or logical == cores)

    x3d_turbo_mode_trap = False
    warnings: List[str] = []
    if is_amd and cores > 0:
        if logical == cores:
            warnings.append(
                "SMT appears disabled (Logical == Cores). Check BIOS for 'X3D Turbo Mode' / 'Turbo Game Mode' trap."
            )
            if is_x3d:
                x3d_turbo_mode_trap = True
        if enabled_cores > 0 and enabled_cores < cores:
            warnings.append(
                f"Only {enabled_cores} of {cores} physical cores enabled; BIOS may be disabling cores/CCD."
            )
            if is_x3d:
                x3d_turbo_mode_trap = True
        if dual_x3d_model and cores <= 8:
            x3d_turbo_mode_trap = True
            warnings.append(
                "Dual-CCD X3D SKU reports <= 8 physical cores; BIOS 'X3D Turbo Mode' has likely disabled CCD1."
            )

    return {
        "classification": cpu_class,
        "is_amd": is_amd,
        "is_intel": is_intel,
        "is_x3d": is_x3d,
        "asymmetric_topology": cpu_class in ("dual_ccd_x3d", "intel_hybrid"),
        "smt_intact": smt_intact,
        "x3d_turbo_mode_trap": x3d_turbo_mode_trap,
        "requires_balanced_power_plan": cpu_class in ("dual_ccd_x3d", "intel_hybrid"),
        "topology_warnings": warnings,
    }


def evaluate_split_boot_lock(
    esp_disk_number: Optional[int],
    esp_bus_type: Optional[str],
    boot_disk_number: Optional[int],
    boot_bus_type: Optional[str],
) -> Dict[str, Any]:
    """Determine if EFI System Partition (ESP) and Windows Boot Partition live on separate disks/buses."""
    if esp_disk_number is None or boot_disk_number is None:
        return {
            "esp_disk_number": esp_disk_number,
            "esp_bus_type": esp_bus_type,
            "boot_disk_number": boot_disk_number,
            "boot_bus_type": boot_bus_type,
            "split_boot_detected": False,
            "cross_bus_boot": False,
            "pcie_refclk_locked": False,
            "reason": "partition_mapping_unavailable",
        }

    split_disk = int(esp_disk_number) != int(boot_disk_number)
    eb = (esp_bus_type or "").strip().upper()
    bb = (boot_bus_type or "").strip().upper()
    cross_bus = bool(eb and bb and eb != bb)
    locked = split_disk or cross_bus

    if locked:
        reason = (
            f"EFI System Partition is on Disk {esp_disk_number} ({esp_bus_type or 'Unknown'}) "
            f"while Windows OS Boot is on Disk {boot_disk_number} ({boot_bus_type or 'Unknown'}). "
            "Leave eCLK/BCLK/PCIe RefClk & aggressive ASPM untouched to prevent losing boot/ESP storage during POST."
        )
    else:
        reason = f"Unified boot topology on Disk {boot_disk_number} ({boot_bus_type or 'Unknown'})."

    return {
        "esp_disk_number": int(esp_disk_number),
        "esp_bus_type": esp_bus_type,
        "boot_disk_number": int(boot_disk_number),
        "boot_bus_type": boot_bus_type,
        "split_boot_detected": split_disk,
        "cross_bus_boot": cross_bus,
        "pcie_refclk_locked": locked,
        "reason": reason,
    }


def evaluate_memory_carveout(
    installed_gb: float,
    visible_gb: float,
    has_discrete_gpu: bool,
    has_igpu_adapter: bool,
) -> Dict[str, Any]:
    """Detect stolen UMA RAM from an unused integrated GPU on discrete-GPU desktops."""
    carveout_gb = round(max(0.0, installed_gb - visible_gb), 2) if installed_gb > 0 and visible_gb > 0 else 0.0
    uma_suspected = has_discrete_gpu and (carveout_gb >= 0.75 or has_igpu_adapter)
    return {
        "installed_gb": round(installed_gb, 2),
        "visible_gb": round(visible_gb, 2),
        "reserved_carveout_gb": carveout_gb,
        "igpu_uma_carveout_suspected": uma_suspected,
    }


def evaluate_drive_space(size_bytes: int, free_bytes: int) -> Dict[str, Any]:
    """Compute free-space percentage and SLC/bus-reset risk warnings (<20% warning, <10% critical)."""
    if size_bytes <= 0:
        return {"size_gb": 0.0, "free_gb": 0.0, "free_percent": 0.0, "low_space_warning": False, "critical_space_warning": False}
    size_gb = round(size_bytes / (1024 ** 3), 2)
    free_gb = round(free_bytes / (1024 ** 3), 2)
    pct = round((free_bytes * 100.0) / size_bytes, 1)
    return {
        "size_gb": size_gb,
        "free_gb": free_gb,
        "free_percent": pct,
        "low_space_warning": pct < 20.0,
        "critical_space_warning": pct < 10.0,
    }


_POWERSHELL_BATCH_PROBE = r"""
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$out = [ordered]@{}

# 1. OS & Elevation
$isAdmin = $false
try {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $pr = New-Object Security.Principal.WindowsPrincipal($id)
    $isAdmin = $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch {}

$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$out.os = [ordered]@{
    caption            = if ($os) { "$($os.Caption)".Trim() } else { '' }
    version            = if ($os) { "$($os.Version)" } else { '' }
    build              = if ($os) { "$($os.BuildNumber)" } else { '' }
    last_boot          = if ($os -and $os.LastBootUpTime) { $os.LastBootUpTime.ToString('o') } else { '' }
    visible_ram_kb     = if ($os) { [int64]$os.TotalVisibleMemorySize } else { 0 }
    free_ram_kb        = if ($os) { [int64]$os.FreePhysicalMemory } else { 0 }
    hypervisor_present = if ($cs) { [bool]$cs.HypervisorPresent } else { $false }
    is_elevated        = $isAdmin
}

# 2. CPU, AMDI0101, Event 55 CPPC/LPI, amd3dvcache, PPKG Event 10/11/20, Power Plan
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$amdi = Get-PnpDevice -InstanceId 'ACPI\AMDI0101*' -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $amdi) {
    $amdi = Get-CimInstance Win32_PnPEntity -Filter "PNPDeviceID LIKE 'ACPI\\AMDI0101%'" | Select-Object -First 1
}

$ev55Summary = [ordered]@{
    event_count                 = 0
    lpi_states_detected         = $false
    cppc_detected               = $false
    highest_perf_min            = $null
    highest_perf_max            = $null
    first_half_perf_avg         = $null
    second_half_perf_avg        = $null
    distinct_efficiency_classes = @()
}
try {
    $ev55 = @(Get-WinEvent -FilterHashtable @{
        LogName      = 'System'
        ProviderName = 'Microsoft-Windows-Kernel-Processor-Power'
        Id           = 55
    } -MaxEvents 128 -ErrorAction SilentlyContinue)
    if ($ev55.Count -gt 0) {
        $ev55Summary.event_count = $ev55.Count
        $perCorePerf = @{}
        $effSet = New-Object 'System.Collections.Generic.HashSet[int]'
        foreach ($e in $ev55) {
            $msg = "$($e.Message)"
            if ($msg -match 'ACPI Idle \(LPI\)|LPI') { $ev55Summary.lpi_states_detected = $true }
            if ($msg -match 'Collaborative Processor Performance Control|CPPC') { $ev55Summary.cppc_detected = $true }
            $xml = [xml]$e.ToXml()
            $d = @{}
            foreach ($n in $xml.Event.EventData.Data) { $d[$n.Name] = "$($n.'#text')" }
            $grp = if ($d.ContainsKey('Group')) { [int]$d['Group'] } else { 0 }
            $num = if ($d.ContainsKey('Number')) { [int]$d['Number'] } else { -1 }
            $key = "$grp,$num"
            if (-not $perCorePerf.ContainsKey($key)) {
                if ($d.ContainsKey('HighestPerformancePercent')) {
                    $perCorePerf[$key] = [int]$d['HighestPerformancePercent']
                } elseif ($msg -match 'Maximum performance percentage:\s*(\d+)') {
                    $perCorePerf[$key] = [int]$Matches[1]
                }
                if ($d.ContainsKey('EfficiencyClass')) {
                    [void]$effSet.Add([int]$d['EfficiencyClass'])
                } elseif ($d.ContainsKey('PerformanceEfficiencyClass')) {
                    [void]$effSet.Add([int]$d['PerformanceEfficiencyClass'])
                } elseif ($msg -match 'Efficiency class:\s*(\d+)') {
                    [void]$effSet.Add([int]$Matches[1])
                }
            }
        }
        if ($perCorePerf.Count -gt 0) {
            $vals = @($perCorePerf.Values)
            $ev55Summary.highest_perf_min = ($vals | Measure-Object -Minimum).Minimum
            $ev55Summary.highest_perf_max = ($vals | Measure-Object -Maximum).Maximum
            $sortedKeys = @($perCorePerf.Keys | Sort-Object { [int]($_ -split ',')[1] })
            if ($sortedKeys.Count -ge 4) {
                $mid = [int][math]::Floor($sortedKeys.Count / 2)
                $h1 = @($sortedKeys[0..($mid - 1)] | ForEach-Object { $perCorePerf[$_] })
                $h2 = @($sortedKeys[$mid..($sortedKeys.Count - 1)] | ForEach-Object { $perCorePerf[$_] })
                $ev55Summary.first_half_perf_avg = [math]::Round(($h1 | Measure-Object -Average).Average, 1)
                $ev55Summary.second_half_perf_avg = [math]::Round(($h2 | Measure-Object -Average).Average, 1)
            }
        }
        $ev55Summary.distinct_efficiency_classes = @($effSet | Sort-Object)
    }
} catch {}

$vcacheSvc = Get-Service -Name 'amd3dvcacheSvc' -ErrorAction SilentlyContinue
$vcacheDrv = Get-CimInstance Win32_SystemDriver -Filter "Name='amd3dvcache'" -ErrorAction SilentlyContinue
$vcacheUsr = @(Get-Process -Name 'amd3dvcacheUser' -ErrorAction SilentlyContinue)
$ppkgSvc   = Get-Service -Name 'AmdPpkgSvc' -ErrorAction SilentlyContinue

$ppkgEvents = [ordered]@{
    events_found        = 0
    processor_ppkg_ok   = $false
    nvme_ppkg_ok        = $false
    latest_event_id     = $null
}
try {
    $pevs = @(Get-WinEvent -FilterHashtable @{
        LogName = 'Microsoft-Windows-Provisioning-Diagnostics-Provider/Admin'
        Id      = @(10, 11, 20)
    } -MaxEvents 60 -ErrorAction SilentlyContinue)
    $ppkgEvents.events_found = $pevs.Count
    if ($pevs.Count -gt 0) {
        $ppkgEvents.latest_event_id = [int]$pevs[0].Id
        foreach ($pe in $pevs) {
            $m = "$($pe.Message)"
            if ($m -match 'AMD\.Power\.Processor') { $ppkgEvents.processor_ppkg_ok = $true }
            if ($m -match 'AMD\.Power\.NVMe') { $ppkgEvents.nvme_ppkg_ok = $true }
            if ([int]$pe.Id -eq 20 -and $m -match 'PowerSettings|Provisioning succeeded') {
                if (-not $ppkgEvents.processor_ppkg_ok -and $ppkgSvc) { $ppkgEvents.processor_ppkg_ok = $true }
            }
        }
    }
} catch {}

$pwrRaw = (& powercfg.exe /getactivescheme 2>$null) -join ' '
$pwrGuid = ''
$pwrName = ''
if ($pwrRaw -match '([0-9a-fA-F-]{36})\s*\(([^)]+)\)') {
    $pwrGuid = $Matches[1].ToLowerInvariant()
    $pwrName = $Matches[2].Trim()
}
$overlayGuid = ''
try {
    $ov = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes' -Name 'ActiveOverlayAcPowerScheme' -ErrorAction SilentlyContinue).ActiveOverlayAcPowerScheme
    if ($ov) { $overlayGuid = "$ov".ToLowerInvariant() }
} catch {}

$out.cpu = [ordered]@{
    name                          = if ($cpu) { "$($cpu.Name)".Trim() } else { '' }
    manufacturer                  = if ($cpu) { "$($cpu.Manufacturer)".Trim() } else { '' }
    description                   = if ($cpu) { "$($cpu.Description)".Trim() } else { '' }
    cores                         = if ($cpu) { [int]$cpu.NumberOfCores } else { 0 }
    enabled_cores                 = if ($cpu -and $cpu.NumberOfEnabledCore) { [int]$cpu.NumberOfEnabledCore } else { [int]$cpu.NumberOfCores }
    logical_processors            = if ($cpu) { [int]$cpu.NumberOfLogicalProcessors } else { 0 }
    max_clock_mhz                 = if ($cpu) { [int]$cpu.MaxClockSpeed } else { 0 }
    l2_cache_kb                   = if ($cpu -and $cpu.L2CacheSize) { [int]$cpu.L2CacheSize } else { 0 }
    l3_cache_kb                   = if ($cpu -and $cpu.L3CacheSize) { [int]$cpu.L3CacheSize } else { 0 }
    virtualization_firmware       = if ($cpu) { [bool]$cpu.VirtualizationFirmwareEnabled } else { $false }
    amdi0101_present              = ($null -ne $amdi)
    amdi0101_status               = if ($amdi) { "$($amdi.Status)" } else { 'NotPresent' }
    cppc_event55                  = $ev55Summary
    amd3dvcache_service           = if ($vcacheSvc) { "$($vcacheSvc.Status) ($($vcacheSvc.StartType))" } else { 'NotInstalled' }
    amd3dvcache_driver            = if ($vcacheDrv) { "$($vcacheDrv.State) ($($vcacheDrv.StartMode))" } else { 'NotInstalled' }
    amd3dvcache_user_running      = ($vcacheUsr.Count -gt 0)
    amd3dvcache_user_session_ids  = @($vcacheUsr | ForEach-Object { [int]$_.SessionId })
    amd_ppkg_service              = if ($ppkgSvc) { "$($ppkgSvc.Status) ($($ppkgSvc.StartType))" } else { 'NotInstalled' }
    amd_ppkg_events               = $ppkgEvents
    active_power_scheme_guid      = $pwrGuid
    active_power_scheme_name      = $pwrName
    active_overlay_ac_guid        = $overlayGuid
    best_perf_overlay_blocking    = ($overlayGuid -eq 'ded574b5-45a0-4f42-8737-46345c09c238')
}

# 3. Board, BIOS & Split-Boot Partition Topology
$bb = Get-CimInstance Win32_BaseBoard | Select-Object -First 1
$bios = Get-CimInstance Win32_BIOS | Select-Object -First 1

$espDisk = $null; $espBus = $null; $espModel = $null
$bootDisk = $null; $bootBus = $null; $bootModel = $null
try {
    $disksByNum = @{}
    foreach ($dk in @(Get-Disk -ErrorAction SilentlyContinue)) {
        $disksByNum[[int]$dk.Number] = $dk
    }
    $parts = @(Get-Partition -ErrorAction SilentlyContinue)
    $espPart = $parts | Where-Object { $_.IsSystem -eq $true } | Select-Object -First 1
    $bootPart = $parts | Where-Object { $_.IsBoot -eq $true } | Select-Object -First 1
    if ($espPart) {
        $espDisk = [int]$espPart.DiskNumber
        if ($disksByNum.ContainsKey($espDisk)) {
            $espBus = "$($disksByNum[$espDisk].BusType)"
            $espModel = "$($disksByNum[$espDisk].FriendlyName)"
        }
    }
    if ($bootPart) {
        $bootDisk = [int]$bootPart.DiskNumber
        if ($disksByNum.ContainsKey($bootDisk)) {
            $bootBus = "$($disksByNum[$bootDisk].BusType)"
            $bootModel = "$($disksByNum[$bootDisk].FriendlyName)"
        }
    }
} catch {}

$out.board_bios = [ordered]@{
    board_manufacturer = if ($bb) { "$($bb.Manufacturer)".Trim() } else { '' }
    board_product      = if ($bb) { "$($bb.Product)".Trim() } else { '' }
    board_version      = if ($bb) { "$($bb.Version)".Trim() } else { '' }
    bios_vendor        = if ($bios) { "$($bios.Manufacturer)".Trim() } else { '' }
    smbios_bios_ver    = if ($bios) { "$($bios.SMBIOSBIOSVersion)".Trim() } else { '' }
    bios_release_date  = if ($bios -and $bios.ReleaseDate) { $bios.ReleaseDate.ToString('yyyy-MM-dd') } else { '' }
    esp_disk_number    = $espDisk
    esp_bus_type       = $espBus
    esp_disk_model     = $espModel
    boot_disk_number   = $bootDisk
    boot_bus_type      = $bootBus
    boot_disk_model    = $bootModel
}

# 4. Memory
$dimms = @(Get-CimInstance Win32_PhysicalMemory -ErrorAction SilentlyContinue)
$totalBytes = [int64]0
$speeds = @()
$cfgSpeeds = @()
foreach ($dm in $dimms) {
    $totalBytes += [int64]$dm.Capacity
    if ($dm.Speed) { $speeds += [int]$dm.Speed }
    if ($dm.ConfiguredClockSpeed) { $cfgSpeeds += [int]$dm.ConfiguredClockSpeed }
}
$out.memory = [ordered]@{
    installed_bytes         = $totalBytes
    dimm_count              = $dimms.Count
    jedec_speed_mhz         = if ($speeds.Count -gt 0) { ($speeds | Measure-Object -Maximum).Maximum } else { 0 }
    configured_speed_mhz    = if ($cfgSpeeds.Count -gt 0) { ($cfgSpeeds | Measure-Object -Maximum).Maximum } else { 0 }
}

# 5. GPUs & GameBar / DVR
$gpus = @()
foreach ($vc in @(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue)) {
    $pnp = "$($vc.PNPDeviceID)"
    $ven = if ($pnp -match 'VEN_([0-9A-Fa-f]{4})') { "VEN_$($Matches[1].ToUpperInvariant())" } else { 'VIRTUAL_OR_OTHER' }
    $gpus += [ordered]@{
        name           = "$($vc.Name)".Trim()
        vendor_id      = $ven
        pnp_device_id  = $pnp
        driver_version = "$($vc.DriverVersion)"
        status         = "$($vc.Status)"
    }
}
$out.gpus = $gpus

$out.gamebar_dvr = [ordered]@{
    game_dvr_enabled           = (Get-ItemProperty 'HKCU:\System\GameConfigStore' -Name 'GameDVR_Enabled' -ErrorAction SilentlyContinue).GameDVR_Enabled
    allow_game_dvr_policy      = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR' -Name 'AllowGameDVR' -ErrorAction SilentlyContinue).AllowGameDVR
    auto_game_mode_enabled     = (Get-ItemProperty 'HKCU:\Software\Microsoft\GameBar' -Name 'AutoGameModeEnabled' -ErrorAction SilentlyContinue).AutoGameModeEnabled
    app_capture_enabled        = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR' -Name 'AppCaptureEnabled' -ErrorAction SilentlyContinue).AppCaptureEnabled
    historical_capture_enabled = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR' -Name 'HistoricalCaptureEnabled' -ErrorAction SilentlyContinue).HistoricalCaptureEnabled
}

# 6. Storage, TRIM, SysMain/MMAgent, Samsung RAPID
$vols = @()
foreach ($ld in @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" -ErrorAction SilentlyContinue)) {
    $vols += [ordered]@{
        drive      = "$($ld.DeviceID)"
        label      = "$($ld.VolumeName)"
        filesystem = "$($ld.FileSystem)"
        size_bytes = [int64]$ld.Size
        free_bytes = [int64]$ld.FreeSpace
    }
}
$physDisks = @()
foreach ($pd in @(Get-PhysicalDisk -ErrorAction SilentlyContinue)) {
    $physDisks += [ordered]@{
        number           = "$($pd.DeviceId)"
        friendly_name    = "$($pd.FriendlyName)"
        media_type       = "$($pd.MediaType)"
        bus_type         = "$($pd.BusType)"
        health_status    = "$($pd.HealthStatus)"
        firmware_version = "$($pd.FirmwareVersion)"
        size_gb          = [math]::Round([double]$pd.Size / 1GB, 1)
    }
}

$fsKey = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -ErrorAction SilentlyContinue
$sysMainSvc = Get-Service -Name 'SysMain' -ErrorAction SilentlyContinue
$memCompProc = Get-Process -Name 'Memory Compression' -ErrorAction SilentlyContinue
$mmObj = [ordered]@{ queried_elevated = $false; memory_compression = $null; app_launch_prefetching = $null; app_prelaunch = $null }
try {
    $mm = Get-MMAgent -ErrorAction Stop
    if ($mm) {
        $mmObj.queried_elevated = $true
        $mmObj.memory_compression = [bool]$mm.MemoryCompression
        $mmObj.app_launch_prefetching = [bool]$mm.ApplicationLaunchPrefetching
        $mmObj.app_prelaunch = [bool]$mm.ApplicationPreLaunch
    }
} catch {}
if ($null -eq $mmObj.memory_compression) {
    $mmObj.memory_compression = ($null -ne $memCompProc)
}

$rapidDrvs = @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'SamsungRapid' })
$rapidFiles = @(Get-ChildItem "$env:SystemRoot\System32\drivers\SamsungRapid*.sys" -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
$diskClass = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e967-e325-11ce-bfc1-08002be10318}' -ErrorAction SilentlyContinue
$volClass  = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{71a27cdd-812a-11d0-bec7-08002be2092f}' -ErrorAction SilentlyContinue
$diskFilters = @()
if ($diskClass -and $diskClass.UpperFilters) { $diskFilters += @($diskClass.UpperFilters) }
if ($diskClass -and $diskClass.LowerFilters) { $diskFilters += @($diskClass.LowerFilters) }
if ($volClass -and $volClass.UpperFilters)  { $diskFilters += @($volClass.UpperFilters) }
if ($volClass -and $volClass.LowerFilters)  { $diskFilters += @($volClass.LowerFilters) }
$rapidInFilters = @($diskFilters | Where-Object { $_ -match 'SamsungRapid' }).Count -gt 0

$out.storage = [ordered]@{
    volumes                       = $vols
    physical_disks                = $physDisks
    trim_disable_delete_notify    = if ($fsKey -and $null -ne $fsKey.DisableDeleteNotify) { [int]$fsKey.DisableDeleteNotify } else { 0 }
    refs_disable_delete_notify    = if ($fsKey -and $null -ne $fsKey.RefsDisableDeleteNotify) { [int]$fsKey.RefsDisableDeleteNotify } else { 0 }
    ntfs_disable_last_access      = if ($fsKey -and $null -ne $fsKey.NtfsDisableLastAccessUpdate) { [int64]$fsKey.NtfsDisableLastAccessUpdate } else { $null }
    sysmain_status                = if ($sysMainSvc) { "$($sysMainSvc.Status)" } else { 'NotFound' }
    sysmain_start_type            = if ($sysMainSvc) { "$($sysMainSvc.StartType)" } else { 'NotFound' }
    memory_compression_proc_alive = ($null -ne $memCompProc)
    mmagent                       = $mmObj
    samsung_rapid                 = [ordered]@{
        active           = (($rapidDrvs | Where-Object { $_.State -eq 'Running' }).Count -gt 0) -or $rapidInFilters
        driver_files     = $rapidFiles
        loaded_drivers   = @($rapidDrvs | ForEach-Object { "$($_.Name):$($_.State)" })
        in_class_filters = $rapidInFilters
    }
}

# 7. Active Workloads, VBS/HVCI, Anti-Cheats, Wireless/8K Peripherals
$wslSvc = Get-Service -Name 'WslService' -ErrorAction SilentlyContinue
$vmmem  = @(Get-Process -Name 'vmmem*' -ErrorAction SilentlyContinue)
$dockerSvc = Get-Service -Name 'com.docker.service' -ErrorAction SilentlyContinue
$dockerProc = Get-Process -Name 'Docker Desktop' -ErrorAction SilentlyContinue
$vmmsSvc = Get-Service -Name 'vmms' -ErrorAction SilentlyContinue

$dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue
$vbsStatus = if ($dg -and $null -ne $dg.VirtualizationBasedSecurityStatus) { [int]$dg.VirtualizationBasedSecurityStatus } else { 0 }
$secRun = if ($dg -and $dg.SecurityServicesRunning) { @($dg.SecurityServicesRunning | ForEach-Object { [int]$_ }) } else { @() }
$hvciRunning = ($secRun -contains 2)

$allDrv = @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue)
$vgk = $allDrv | Where-Object { $_.Name -eq 'vgk' } | Select-Object -First 1
$eac = $allDrv | Where-Object { $_.Name -match '^EasyAntiCheat' } | Select-Object -First 1
$be  = $allDrv | Where-Object { $_.Name -match '^BEDaisy$|^BEService$' } | Select-Object -First 1
$faceit = $allDrv | Where-Object { $_.Name -match 'FACEIT' } | Select-Object -First 1
if (-not $eac -and (Test-Path "$env:ProgramFiles (x86)\EasyAntiCheat_EOS")) { $eac = [pscustomobject]@{ State = 'Installed' } }
if (-not $be -and (Test-Path "$env:ProgramFiles (x86)\Common Files\BattlEye")) { $be = [pscustomobject]@{ State = 'Installed' } }

$pnpUsb = @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object {
    $_.InstanceId -match '^USB\\|^HID\\|^BTH' -and $_.FriendlyName -match '8K|4K|Dongle|Wireless|Receiver|Headset|Maxwell|Razer|Logitech|Pulsar|Lamzu|VXE|Finalmouse|Wooting|Audeze|Audio|DAC|Microphone'
} | Select-Object -First 25 | ForEach-Object {
    [ordered]@{ name = "$($_.FriendlyName)"; instance_id = "$($_.InstanceId)"; class = "$($_.Class)" }
})

$out.workloads = [ordered]@{
    wsl2_service          = if ($wslSvc) { "$($wslSvc.Status) ($($wslSvc.StartType))" } else { 'NotInstalled' }
    wsl2_vmmem_running    = ($vmmem.Count -gt 0)
    docker_installed      = ($null -ne $dockerSvc) -or ($null -ne $dockerProc)
    docker_running        = (($dockerSvc -and $dockerSvc.Status -eq 'Running') -or ($null -ne $dockerProc))
    hyperv_vmms           = if ($vmmsSvc) { "$($vmmsSvc.Status) ($($vmmsSvc.StartType))" } else { 'NotInstalled' }
    vbs_status            = $vbsStatus
    vbs_running           = ($vbsStatus -eq 2)
    hvci_running          = $hvciRunning
    security_services_run = $secRun
    anti_cheat            = [ordered]@{
        riot_vanguard_present = ($null -ne $vgk)
        riot_vanguard_state   = if ($vgk) { "$($vgk.State) ($($vgk.StartMode))" } else { 'NotInstalled' }
        hvci_locked           = ($null -ne $vgk)
        easy_anti_cheat       = if ($eac) { "$($eac.State)" } else { 'NotDetected' }
        battleye              = if ($be) { "$($be.State)" } else { 'NotDetected' }
        faceit                = if ($faceit) { "$($faceit.State)" } else { 'NotDetected' }
    }
    notable_hid_audio_usb = $pnpUsb
}

$out | ConvertTo-Json -Depth 8 -Compress
"""


def _run_powershell_probe(timeout_sec: int = 25) -> Dict[str, Any]:
    """Execute the single read-only PowerShell batch query with strict timeout and fallback."""
    if sys.platform != "win32":
        return {}
    pwsh = shutil.which("powershell.exe") or shutil.which("pwsh.exe") or "powershell.exe"
    try:
        proc = subprocess.run(
            [pwsh, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", _POWERSHELL_BATCH_PROBE],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )
        stdout = (proc.stdout or "").strip()
        if not stdout:
            return {"probe_error": f"empty_stdout_rc_{proc.returncode}"}
        # Locate first JSON object brace in case profile noise appeared
        idx = stdout.find("{")
        if idx > 0:
            stdout = stdout[idx:]
        return json.loads(stdout)
    except subprocess.TimeoutExpired:
        return {"probe_error": f"powershell_timeout_{timeout_sec}s"}
    except Exception as exc:
        return {"probe_error": f"powershell_exception: {exc}"}


def _query_nvidia_smi(timeout_sec: int = 6) -> Dict[str, Any]:
    """Read-only nvidia-smi query for PCIe Link Gen/Width and BAR1 Resizable BAR status."""
    nvsmi = shutil.which("nvidia-smi")
    if not nvsmi and sys.platform == "win32":
        candidate = Path(r"C:\Windows\System32\nvidia-smi.exe")
        if candidate.exists():
            nvsmi = str(candidate)
    if not nvsmi:
        return {"available": False}

    info: Dict[str, Any] = {"available": True}
    try:
        csv_proc = subprocess.run(
            [
                nvsmi,
                "--query-gpu=name,driver_version,pcie.link.gen.current,pcie.link.gen.max,pcie.link.width.current,pcie.link.width.max,pstate,temperature.gpu,power.draw",
                "--format=csv,noheader,nounits",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )
        line = (csv_proc.stdout or "").strip().splitlines()
        if csv_proc.returncode == 0 and line:
            parts = [p.strip() for p in line[0].split(",")]
            if len(parts) >= 9:
                info.update(
                    {
                        "name": parts[0],
                        "driver_version": parts[1],
                        "pcie_gen_current": parts[2],
                        "pcie_gen_max": parts[3],
                        "pcie_width_current": parts[4],
                        "pcie_width_max": parts[5],
                        "pstate": parts[6],
                        "temp_c": parts[7],
                        "power_w": parts[8],
                    }
                )
    except Exception as exc:
        info["csv_error"] = str(exc)

    try:
        q_proc = subprocess.run(
            [nvsmi, "-q", "-d", "MEMORY"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )
        text = q_proc.stdout or ""
        m = re.search(r"BAR1 Memory Usage\s+Total\s*:\s*(\d+)\s*MiB", text, re.IGNORECASE)
        if m:
            bar1_mib = int(m.group(1))
            info["bar1_total_mib"] = bar1_mib
            info["rebar_enabled"] = bar1_mib > 512
    except Exception as exc:
        info["bar1_error"] = str(exc)

    return info


def _read_wslconfig_summary() -> Dict[str, Any]:
    """Read-only inspection of %USERPROFILE%\\.wslconfig if present."""
    home = Path.home()
    cfg = home / ".wslconfig"
    if not cfg.exists():
        return {"exists": False}
    try:
        raw = cfg.read_text(encoding="utf-8", errors="replace")
        kv: Dict[str, str] = {}
        for line in raw.splitlines():
            s = line.strip()
            if not s or s.startswith("#") or s.startswith(";") or s.startswith("["):
                continue
            if "=" in s:
                k, v = s.split("=", 1)
                kv[k.strip().lower()] = v.strip()
        return {
            "exists": True,
            "path": str(cfg),
            "memory": kv.get("memory"),
            "processors": kv.get("processors"),
            "auto_memory_reclaim": kv.get("automemoryreclaim"),
            "sparse_vhd": kv.get("sparsevhd"),
        }
    except Exception as exc:
        return {"exists": True, "error": str(exc)}


def _discover_tools() -> Dict[str, Dict[str, Any]]:
    """Read-only discovery of external tuning & stress tools aligned with stress_orchestrator.py."""
    tool_exes: Dict[str, List[str]] = {
        "occt": ["OCCT.exe"],
        "y_cruncher": ["y-cruncher.exe"],
        "msi_afterburner": ["MSIAfterburner.exe"],
        "zentimings": ["ZenTimings.exe"],
    }

    roots: List[Path] = []
    for ev in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA", "USERPROFILE"):
        val = os.environ.get(ev)
        if val:
            base_p = Path(val)
            if base_p.exists():
                roots.append(base_p)
            for sub in (
                "MSI Afterburner",
                "OCCT",
                "ZenTimings",
                "Programs",
                "Downloads",
                "Desktop",
                "Tools",
                r"Microsoft\WinGet\Packages",
            ):
                cand = base_p / sub
                if cand.exists():
                    roots.append(cand)

    for code in range(ord("C"), ord("Z") + 1):
        dp = Path(f"{chr(code)}:\\")
        try:
            if not dp.exists():
                continue
        except OSError:
            continue
        for folder in (
            "Tools",
            "Portable",
            "Portable Programs",
            r"For Windows\Portable Programs",
            "Programs",
            "Benchmarks",
            "OC",
        ):
            cp = dp / folder
            try:
                if cp.exists():
                    roots.append(cp)
            except OSError:
                continue

    discovered: Dict[str, Dict[str, Any]] = {}
    for tool_key, exe_names in tool_exes.items():
        found_path: Optional[str] = None
        for exe_name in exe_names:
            w = shutil.which(exe_name)
            if w and os.path.isfile(w):
                found_path = str(Path(w).resolve())
                break
        if not found_path:
            for root in roots:
                for exe_name in exe_names:
                    direct = root / exe_name
                    try:
                        if direct.is_file():
                            found_path = str(direct.resolve())
                            break
                    except OSError:
                        pass
                    try:
                        for child in root.iterdir():
                            if not child.is_dir():
                                continue
                            sub_exe = child / exe_name
                            if sub_exe.is_file():
                                found_path = str(sub_exe.resolve())
                                break
                            # Support WinGet package subdirectories (1 extra level inside WinGet\Packages)
                            if root.name.lower() == "packages":
                                for grand in child.glob(f"*/{exe_name}"):
                                    if grand.is_file():
                                        found_path = str(grand.resolve())
                                        break
                            if found_path:
                                break
                    except OSError:
                        pass
                    if found_path:
                        break
                if found_path:
                    break

        discovered[tool_key] = {
            "installed": found_path is not None,
            "path": found_path,
        }
    return discovered


def collect_hardware_audit() -> Dict[str, Any]:
    """Run full read-only hardware, topology & workload audit."""
    ps_data = _run_powershell_probe()
    hags_info = query_d3dkmt_hags()

    cpu_raw = ps_data.get("cpu", {}) if isinstance(ps_data, dict) else {}
    ev55 = cpu_raw.get("cppc_event55", {}) if isinstance(cpu_raw, dict) else {}
    raw_eff = ev55.get("distinct_efficiency_classes", []) if isinstance(ev55, dict) else []
    if isinstance(raw_eff, int):
        eff_classes = [raw_eff]
    elif isinstance(raw_eff, list):
        eff_classes = [int(x) for x in raw_eff]
    else:
        eff_classes = []
    if isinstance(ev55, dict):
        ev55["distinct_efficiency_classes"] = eff_classes

    topo = classify_cpu_topology(
        name=str(cpu_raw.get("name", platform.processor())),
        manufacturer=str(cpu_raw.get("manufacturer", "")),
        cores=int(cpu_raw.get("cores", 0) or 0),
        enabled_cores=int(cpu_raw.get("enabled_cores", 0) or 0),
        logical=int(cpu_raw.get("logical_processors", os.cpu_count() or 0) or 0),
        l3_kb=int(cpu_raw.get("l3_cache_kb", 0) or 0),
        distinct_efficiency_classes=eff_classes,
    )

    vcache_svc_str = str(cpu_raw.get("amd3dvcache_service", "NotInstalled"))
    stale_vcache = (
        topo["classification"] in ("single_ccd_x3d", "symmetric_ryzen")
        and "Running" in vcache_svc_str
    )
    if stale_vcache:
        topo["topology_warnings"].append(
            "Stale amd3dvcacheSvc is running on a non-Dual-CCD CPU (likely migrated OS); risk of erroneous core parking."
        )

    cpu_section = {
        **cpu_raw,
        **topo,
        "stale_amd3dvcache_warning": stale_vcache,
    }

    bb_raw = ps_data.get("board_bios", {}) if isinstance(ps_data, dict) else {}
    split_lock = evaluate_split_boot_lock(
        esp_disk_number=bb_raw.get("esp_disk_number"),
        esp_bus_type=bb_raw.get("esp_bus_type"),
        boot_disk_number=bb_raw.get("boot_disk_number"),
        boot_bus_type=bb_raw.get("boot_bus_type"),
    )
    board_section = {
        **bb_raw,
        **split_lock,
    }

    gpus_raw = ps_data.get("gpus", []) if isinstance(ps_data, dict) else []
    has_dgpu = any(
        g.get("vendor_id") in ("VEN_10DE", "VEN_1002", "VEN_8086")
        and not re.search(r"Radeon\(TM\)\s+Graphics|UHD\s+Graphics|Iris", str(g.get("name", "")), re.IGNORECASE)
        for g in gpus_raw
    )
    has_igpu = any(
        re.search(r"Radeon\(TM\)\s+Graphics|UHD\s+Graphics|Iris", str(g.get("name", "")), re.IGNORECASE)
        for g in gpus_raw
    )
    has_nvidia = any(g.get("vendor_id") == "VEN_10DE" for g in gpus_raw)
    nvidia_smi = _query_nvidia_smi() if has_nvidia else {"available": False}

    mem_raw = ps_data.get("memory", {}) if isinstance(ps_data, dict) else {}
    os_raw = ps_data.get("os", {}) if isinstance(ps_data, dict) else {}
    installed_gb = float(mem_raw.get("installed_bytes", 0) or 0) / (1024 ** 3)
    visible_gb = float(os_raw.get("visible_ram_kb", 0) or 0) / (1024 ** 2)
    carveout = evaluate_memory_carveout(installed_gb, visible_gb, has_dgpu, has_igpu)
    cfg_mhz = int(mem_raw.get("configured_speed_mhz", 0) or 0)
    jedec_mhz = int(mem_raw.get("jedec_speed_mhz", 0) or 0)
    memory_section = {
        **mem_raw,
        **carveout,
        "expo_xmp_active": cfg_mhz > 4800 or (jedec_mhz > 0 and cfg_mhz > jedec_mhz),
    }

    storage_raw = ps_data.get("storage", {}) if isinstance(ps_data, dict) else {}
    enriched_vols: List[Dict[str, Any]] = []
    for v in storage_raw.get("volumes", []):
        space = evaluate_drive_space(int(v.get("size_bytes", 0) or 0), int(v.get("free_bytes", 0) or 0))
        enriched_vols.append({**v, **space})
    storage_section = {
        **storage_raw,
        "volumes": enriched_vols,
        "any_low_space_drive": any(v.get("low_space_warning") for v in enriched_vols),
        "trim_enabled": int(storage_raw.get("trim_disable_delete_notify", 0) or 0) == 0,
    }

    workloads_raw = ps_data.get("workloads", {}) if isinstance(ps_data, dict) else {}
    sec_run = workloads_raw.get("security_services_run", [])
    if isinstance(sec_run, int):
        workloads_raw["security_services_run"] = [sec_run]
    workloads_section = {
        **workloads_raw,
        "wslconfig": _read_wslconfig_summary(),
    }

    gpu_section = {
        "adapters": gpus_raw,
        "has_discrete_gpu": has_dgpu,
        "has_igpu_enabled": has_igpu,
        "nvidia_smi": nvidia_smi,
        "hags": hags_info,
        "gamebar_dvr": ps_data.get("gamebar_dvr", {}),
    }

    tools_section = _discover_tools()

    # Recommend default profile heuristically for Phase 1 interview
    anti_cheat = workloads_section.get("anti_cheat", {})
    has_dev = (
        workloads_section.get("wslconfig", {}).get("exists")
        or workloads_section.get("wsl2_vmmem_running")
        or workloads_section.get("docker_installed")
    )
    has_gaming = bool(
        anti_cheat.get("riot_vanguard_present")
        or anti_cheat.get("easy_anti_cheat") != "NotDetected"
        or anti_cheat.get("battleye") != "NotDetected"
        or has_dgpu
    )
    if has_dev and has_gaming:
        suggested_profile = "HybridDevGaming"
    elif has_gaming:
        suggested_profile = "CompetitiveGaming"
    else:
        suggested_profile = "QuietWorkstation"

    report: Dict[str, Any] = {
        "schema_version": "1.0.0",
        "read_only": True,
        "os": os_raw,
        "cpu": cpu_section,
        "board_bios": board_section,
        "memory": memory_section,
        "gpu": gpu_section,
        "storage": storage_section,
        "workloads": workloads_section,
        "tools": tools_section,
        "summary_flags": {
            "cpu_class": cpu_section.get("classification"),
            "smt_intact": cpu_section.get("smt_intact"),
            "pcie_refclk_locked": board_section.get("pcie_refclk_locked"),
            "hvci_locked": bool(anti_cheat.get("hvci_locked")),
            "hags_active": bool(hags_info.get("hw_sch_enabled")),
            "any_ssd_low_space": storage_section.get("any_low_space_drive"),
            "suggested_profile": suggested_profile,
        },
    }
    if "probe_error" in ps_data:
        report["probe_error"] = ps_data["probe_error"]
    return report


def format_human_summary(report: Dict[str, Any]) -> str:
    """Format a concise human-readable hardware & workload recon summary."""
    cpu = report.get("cpu", {})
    bb = report.get("board_bios", {})
    mem = report.get("memory", {})
    gpu = report.get("gpu", {})
    sto = report.get("storage", {})
    wl = report.get("workloads", {})
    ac = wl.get("anti_cheat", {})
    tools = report.get("tools", {})
    flags = report.get("summary_flags", {})

    lines = [
        "=== SiliconForge Read-Only Hardware & Workload Audit ===",
        f"CPU        : {cpu.get('name')} [{cpu.get('classification')}] | {cpu.get('cores')}C/{cpu.get('logical_processors')}T | SMT Intact: {cpu.get('smt_intact')} | L3: {cpu.get('l3_cache_kb')} KB",
        f"X3D / CPPC : AMDI0101={cpu.get('amdi0101_present')} ({cpu.get('amdi0101_status')}) | amd3dvcacheSvc={cpu.get('amd3dvcache_service')} | UserAgent={cpu.get('amd3dvcache_user_running')}",
        f"Power Plan : {cpu.get('active_power_scheme_name')} ({cpu.get('active_power_scheme_guid')}) | OverlayBlocking={cpu.get('best_perf_overlay_blocking')}",
        f"Board/BIOS : {bb.get('board_manufacturer')} {bb.get('board_product')} | BIOS {bb.get('smbios_bios_ver')} ({bb.get('bios_release_date')})",
        f"Boot Lock  : pcie_refclk_locked={bb.get('pcie_refclk_locked')} ({bb.get('reason')})",
        f"Memory     : {mem.get('installed_gb')} GB installed ({mem.get('visible_gb')} GB visible, {mem.get('dimm_count')} DIMMs @ {mem.get('configured_speed_mhz')} MT/s) | UMA Carveout Suspected={mem.get('igpu_uma_carveout_suspected')}",
        f"GPU / HAGS : {[a.get('name') for a in gpu.get('adapters', [])]} | D3DKMT HAGS={gpu.get('hags', {}).get('hw_sch_enabled')} (Reg={gpu.get('hags', {}).get('hw_sch_mode_registry')}) | ReBAR={gpu.get('nvidia_smi', {}).get('rebar_enabled')}",
        f"Storage    : TRIM={sto.get('trim_enabled')} | SysMain={sto.get('sysmain_status')} ({sto.get('sysmain_start_type')}) | MemCompression={sto.get('mmagent', {}).get('memory_compression')} | RAPID={sto.get('samsung_rapid', {}).get('active')}",
    ]
    for v in sto.get("volumes", []):
        warn = " [LOW SPACE <20%!]" if v.get("low_space_warning") else ""
        lines.append(f"  Drive {v.get('drive')} : {v.get('free_gb')} / {v.get('size_gb')} GB free ({v.get('free_percent')}%){warn}")
    lines.extend(
        [
            f"Workloads  : WSL2={wl.get('wsl2_service')} (vmmem={wl.get('wsl2_vmmem_running')}) | Docker={wl.get('docker_installed')} | VBS={wl.get('vbs_running')} | HVCI={wl.get('hvci_running')}",
            f"Anti-Cheat : Vanguard={ac.get('riot_vanguard_present')} (hvci_locked={ac.get('hvci_locked')}) | EAC={ac.get('easy_anti_cheat')} | BattlEye={ac.get('battleye')}",
            f"Tools      : " + ", ".join(f"{k}={'OK' if v.get('installed') else 'Missing'}" for k, v in tools.items()),
            f"Suggested  : Profile={flags.get('suggested_profile')}",
        ]
    )
    for w in cpu.get("topology_warnings", []):
        lines.append(f"WARNING    : {w}")
    return "\n".join(lines)


class _AuditHardwareSelfTests(unittest.TestCase):
    def test_dual_ccd_x3d_classification_and_smt(self) -> None:
        res = classify_cpu_topology(
            "AMD Ryzen 9 7950X3D 16-Core Processor",
            "AuthenticAMD",
            cores=16,
            enabled_cores=16,
            logical=32,
            l3_kb=131072,
            distinct_efficiency_classes=[0, 1],
        )
        self.assertEqual(res["classification"], "dual_ccd_x3d")
        self.assertTrue(res["smt_intact"])
        self.assertFalse(res["x3d_turbo_mode_trap"])
        self.assertTrue(res["requires_balanced_power_plan"])

    def test_x3d_turbo_mode_bios_trap_detected(self) -> None:
        # BIOS X3D Turbo Mode disables SMT & CCD1 on 7950X3D (8C/8T)
        res = classify_cpu_topology(
            "AMD Ryzen 9 9950X3D 16-Core Processor",
            "AuthenticAMD",
            cores=8,
            enabled_cores=8,
            logical=8,
            l3_kb=98304,
            distinct_efficiency_classes=[0],
        )
        self.assertEqual(res["classification"], "dual_ccd_x3d")
        self.assertFalse(res["smt_intact"])
        self.assertTrue(res["x3d_turbo_mode_trap"])
        self.assertGreaterEqual(len(res["topology_warnings"]), 1)

    def test_single_ccd_x3d_and_symmetric_ryzen(self) -> None:
        s_res = classify_cpu_topology(
            "AMD Ryzen 7 9800X3D 8-Core Processor",
            "AuthenticAMD",
            cores=8,
            enabled_cores=8,
            logical=16,
            l3_kb=98304,
            distinct_efficiency_classes=[0],
        )
        self.assertEqual(s_res["classification"], "single_ccd_x3d")
        self.assertTrue(s_res["smt_intact"])

        r_res = classify_cpu_topology(
            "AMD Ryzen 9 9950X 16-Core Processor",
            "AuthenticAMD",
            cores=16,
            enabled_cores=16,
            logical=32,
            l3_kb=65536,
            distinct_efficiency_classes=[0],
        )
        self.assertEqual(r_res["classification"], "symmetric_ryzen")

    def test_intel_hybrid_vs_monolithic(self) -> None:
        hyb = classify_cpu_topology(
            "Intel(R) Core(TM) i9-14900K",
            "GenuineIntel",
            cores=24,
            enabled_cores=24,
            logical=32,
            l3_kb=36864,
            distinct_efficiency_classes=[0, 1],
        )
        self.assertEqual(hyb["classification"], "intel_hybrid")
        self.assertTrue(hyb["smt_intact"])

        arl = classify_cpu_topology(
            "Intel(R) Core(TM) Ultra 9 285K",
            "GenuineIntel",
            cores=24,
            enabled_cores=24,
            logical=24,
            l3_kb=36864,
            distinct_efficiency_classes=[0, 1],
        )
        self.assertEqual(arl["classification"], "intel_hybrid")
        self.assertTrue(arl["smt_intact"])

        mono = classify_cpu_topology(
            "Intel(R) Core(TM) i9-10900K CPU @ 3.70GHz",
            "GenuineIntel",
            cores=10,
            enabled_cores=10,
            logical=20,
            l3_kb=20480,
            distinct_efficiency_classes=[0],
        )
        self.assertEqual(mono["classification"], "intel_monolithic")
        self.assertTrue(mono["smt_intact"])

    def test_split_boot_refclk_lock(self) -> None:
        locked = evaluate_split_boot_lock(0, "SATA", 2, "NVMe")
        self.assertTrue(locked["split_boot_detected"])
        self.assertTrue(locked["cross_bus_boot"])
        self.assertTrue(locked["pcie_refclk_locked"])

        unified = evaluate_split_boot_lock(1, "NVMe", 1, "NVMe")
        self.assertFalse(unified["split_boot_detected"])
        self.assertFalse(unified["pcie_refclk_locked"])

    def test_wddm_2_7_caps_decode(self) -> None:
        caps = decode_wddm_2_7_caps(0xB)
        self.assertTrue(caps["hw_sch_supported"])
        self.assertTrue(caps["hw_sch_enabled"])
        self.assertFalse(caps["hw_sch_enabled_by_default"])
        self.assertTrue(caps["independent_vidpn_vsync"])

    def test_memory_carveout_and_ssd_space(self) -> None:
        mem_stolen = evaluate_memory_carveout(64.0, 61.8, has_discrete_gpu=True, has_igpu_adapter=True)
        self.assertTrue(mem_stolen["igpu_uma_carveout_suspected"])

        mem_clean = evaluate_memory_carveout(64.0, 63.66, has_discrete_gpu=True, has_igpu_adapter=False)
        self.assertFalse(mem_clean["igpu_uma_carveout_suspected"])

        low_ssd = evaluate_drive_space(1000 * 1024 ** 3, 55 * 1024 ** 3)
        self.assertTrue(low_ssd["low_space_warning"])
        self.assertTrue(low_ssd["critical_space_warning"])


def run_self_tests() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(_AuditHardwareSelfTests)
    runner = unittest.TextTestRunner(stream=sys.stdout, verbosity=2)
    res = runner.run(suite)
    if res.wasSuccessful():
        print("SELF-TEST PASSED")
        return 0
    return 1


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="audit_hardware.py",
        description="SiliconForge strictly read-only hardware, CPU topology, storage, and workload recon tool.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON report to stdout.",
    )
    parser.add_argument(
        "--pretty",
        action="store_true",
        help="Pretty-print JSON output (or show formatted human summary when used without --json).",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run offline deterministic unit tests and exit.",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_tests()

    report = collect_hardware_audit()
    if args.json:
        indent = 2 if args.pretty else 2
        sys.stdout.write(json.dumps(report, indent=indent, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(format_human_summary(report) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
