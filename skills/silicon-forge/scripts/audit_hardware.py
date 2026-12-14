#!/usr/bin/env python3
"""
SiliconForge Read-Only Hardware, Topology, Network & Anti-Pattern Reconnaissance CLI (v1.0.4).

Strictly read-only, zero-dependency Python 3 stdlib hardware probe for Windows 10/11.
Collects CPU architecture, zero-elevation XState AVX-512 enablement & 3D V-Cache 4-pillar
state, motherboard/BIOS/split-boot PCIe RefClk lock & orphan NB Azalia PCIe HD-Audio check,
RAM/UMA carveout, GPU/PCIe/ReBAR/D3DKMT HAGS/GameBar KGL state, SSD free-space/TRIM/SysMain/
MMAgent/Samsung RAPID status, zero-DNS-hang TCP IPv4/IPv6 retransmissions & VPN HoL-blocking
risk, non-elevated NIC/NDIS/WDF low-latency posture, Fault Tolerant Heap (FTH) & harmful
anti-example damage audit, HVCI-safe ZenStates-Core.dll / PawnIO capability vs current-shell
Admin SMU readiness, active workloads (WSL2, Docker, Hyper-V, VBS/HVCI), kernel anti-cheats,
wireless/8K HID devices, tuning tools, and non-blocking cached SiliconForge skill update status.
"""

from __future__ import annotations

import os
import sys

# Enforce zero bytecode emission before importing stdlib or sibling modules.
sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

import argparse
import ctypes
import json
import platform
import re
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

try:
    import auto_updater as _auto_updater  # type: ignore[import-not-found]
except Exception:
    _auto_updater = None  # type: ignore[assignment]

SCHEMA_VERSION = "1.0.4"
SKILL_UPDATE_CMD = "python scripts/auto_updater.py ensure-latest"

# Win32 XState & ProcessorFeature constants:
# NOTE: Never pass 49 to IsProcessorFeaturePresent() for AVX-512 on x64 Windows — 49 is
# PF_ARM_V83_LRCPC_INSTRUCTIONS_AVAILABLE in winnt.h and returns False on AVX-512 Zen 4/5!
# Use kernel32.GetEnabledXStateFeatures() & 0xE0 == 0xE0 (k0..k7 opmask + ZMM_Hi256 + Hi16_ZMM).
PF_AVX2_INSTRUCTIONS_AVAILABLE = 40
XSTATE_MASK_AVX = 0x04
XSTATE_MASK_AVX512 = 0xE0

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


def decode_xstate_features(xstate_mask: int, avx2_present: Optional[bool] = None) -> Dict[str, Any]:
    """Decode Win32 GetEnabledXStateFeatures() bitmask for zero-elevation AVX / AVX-512 verification."""
    mask = int(xstate_mask or 0) & 0xFFFFFFFFFFFFFFFF
    avx_enabled = (mask & XSTATE_MASK_AVX) == XSTATE_MASK_AVX
    avx512_enabled = (mask & XSTATE_MASK_AVX512) == XSTATE_MASK_AVX512
    return {
        "xstate_mask": mask,
        "xstate_mask_hex": f"0x{mask:X}",
        "avx_os_xstate_enabled": avx_enabled,
        "avx2_present": bool(avx2_present) if avx2_present is not None else avx_enabled,
        "avx512_os_xstate_enabled": avx512_enabled,
        "avx512_kmask_enabled": bool(mask & 0x20),
        "avx512_zmm_hi256_enabled": bool(mask & 0x40),
        "avx512_hi16_zmm_enabled": bool(mask & 0x80),
    }


def query_cpu_isa_xstate() -> Dict[str, Any]:
    """Query OS-enabled AVX2 & AVX-512 XState features via kernel32.GetEnabledXStateFeatures()."""
    if sys.platform != "win32":
        return {
            **decode_xstate_features(0, avx2_present=False),
            "queried": False,
            "error": "non_win32_platform",
        }
    try:
        k32 = ctypes.windll.kernel32
        get_xstate = k32.GetEnabledXStateFeatures
        get_xstate.argtypes = []
        get_xstate.restype = ctypes.c_uint64
        mask = int(get_xstate())

        is_pf = k32.IsProcessorFeaturePresent
        is_pf.argtypes = [ctypes.c_uint32]
        is_pf.restype = ctypes.c_int
        avx2 = bool(is_pf(PF_AVX2_INSTRUCTIONS_AVAILABLE))
        return {
            **decode_xstate_features(mask, avx2_present=avx2),
            "queried": True,
        }
    except Exception as exc:
        return {
            **decode_xstate_features(0, avx2_present=False),
            "queried": False,
            "error": f"kernel32_xstate_failed: {exc}",
        }


def evaluate_amd_telemetry_readiness(
    is_amd_cpu: bool,
    zenstates_core_dll_path: Optional[str],
    pawnio_installed: bool,
    pawnio_state: str,
    zentimings_installed: bool,
    is_elevated: bool,
) -> Dict[str, Any]:
    """
    Distinguish ZenStates-Core.dll / PawnIO installation capability from current-shell SMU readiness.

    Prevents non-elevated CoreException false positives ('PawnIO Ryzen SMN module could not be loaded')
    when is_elevated is False.
    """
    dll_found = bool(zenstates_core_dll_path)
    capable = bool(is_amd_cpu and dll_found and (pawnio_installed or zentimings_installed))
    ready_in_shell = bool(capable and is_elevated)
    return {
        "is_amd_cpu": bool(is_amd_cpu),
        "is_elevated": bool(is_elevated),
        "zenstates_core_dll_found": dll_found,
        "zenstates_core_dll_path": zenstates_core_dll_path,
        "pawnio_installed": bool(pawnio_installed),
        "pawnio_state": str(pawnio_state or "NotDetected"),
        "zenstates_pawnio_capable": capable,
        "elevation_required_for_smu": True,
        "smu_ready_in_current_shell": ready_in_shell,
        "hvci_ephemeral_umc_spd_smu_ready": ready_in_shell,
    }


def evaluate_orphan_nb_azalia(
    is_amd_cpu: bool,
    has_discrete_gpu: bool,
    has_igpu_enabled: bool,
    has_amd_dgpu: bool,
    nb_azalia_raw: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Detect orphaned AMD Northbridge HD-Audio ('NB Azalia' / 'AMD High Definition Audio')
    active with 0 audio endpoints when Raphael/Granite Ridge iGPU is disabled.
    """
    raw = nb_azalia_raw if isinstance(nb_azalia_raw, dict) else {}
    pci_devs = [d for d in (raw.get("pci_controllers") or []) if isinstance(d, dict)]
    media_devs = [d for d in (raw.get("media_codecs") or []) if isinstance(d, dict)]
    ep_count = max(0, int(raw.get("active_audio_endpoints", 0) or 0))

    active_nb_pci = [
        d for d in pci_devs if str(d.get("status", "")).strip().upper() in ("OK", "")
    ]
    active_nb_media = [
        d
        for d in media_devs
        if str(d.get("status", "")).strip().upper() in ("OK", "")
        and (
            bool(d.get("is_nb_parent"))
            or (not str(d.get("parent_id", "")).strip() and not has_amd_dgpu)
        )
    ]
    controller_active = bool(active_nb_pci or active_nb_media)
    orphan = bool(
        is_amd_cpu
        and controller_active
        and (not has_igpu_enabled)
        and ep_count == 0
    )
    return {
        "nb_azalia_controller_active": controller_active,
        "active_audio_endpoints": ep_count,
        "has_discrete_gpu": bool(has_discrete_gpu),
        "has_igpu_enabled": bool(has_igpu_enabled),
        "pci_controllers": pci_devs,
        "media_codecs": media_devs,
        "orphan_nb_azalia_present": orphan,
        "bios_recommendation": (
            "Set AMD CBS > NBIO Common Options > GFX Configuration > NB Azalia = Disabled (0) "
            "to prune orphaned Northbridge PCIe HD-Audio function & IRQ while iGPU is disabled."
            if orphan
            else None
        ),
    }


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


def evaluate_tcp_retransmissions(
    segments_sent: int,
    segments_retransmitted: int,
    min_sample_segments: int = 500,
) -> Dict[str, Any]:
    """Evaluate TCP segment retransmission ratio and WebSocket Head-of-Line (HoL) blocking risk."""
    sent = max(0, int(segments_sent or 0))
    resent = max(0, int(segments_retransmitted or 0))
    pct = round((resent * 100.0) / max(1, sent), 3) if sent > 0 else 0.0
    sufficient = sent >= min_sample_segments
    if not sufficient:
        status = "low_sample"
    elif pct > 0.5:
        status = "critical_hol_blocking"
    elif pct >= 0.1:
        status = "elevated_jitter"
    else:
        status = "healthy"
    return {
        "segments_sent": sent,
        "segments_retransmitted": resent,
        "retransmit_percent": pct,
        "sample_sufficient": sufficient,
        "status": status,
        "hol_blocking_risk": bool(sufficient and pct > 0.5),
    }


def evaluate_network_posture(network_raw: Dict[str, Any]) -> Dict[str, Any]:
    """Evaluate TCP HoL-blocking, VPN metric/MTU blackholes, and NIC/NDIS low-latency readiness."""
    raw = network_raw if isinstance(network_raw, dict) else {}
    tcp4_raw = raw.get("tcp_ipv4", {}) if isinstance(raw.get("tcp_ipv4"), dict) else {}
    tcp6_raw = raw.get("tcp_ipv6", {}) if isinstance(raw.get("tcp_ipv6"), dict) else {}
    tcp4 = evaluate_tcp_retransmissions(
        int(tcp4_raw.get("segments_sent", 0) or 0),
        int(tcp4_raw.get("segments_retransmitted", 0) or 0),
    )
    tcp6 = evaluate_tcp_retransmissions(
        int(tcp6_raw.get("segments_sent", 0) or 0),
        int(tcp6_raw.get("segments_retransmitted", 0) or 0),
    )

    global_stack = raw.get("global_stack", {}) if isinstance(raw.get("global_stack"), dict) else {}
    rsc_state = str(global_stack.get("rsc", "") or "")
    rss_state = str(global_stack.get("rss", "") or "")
    pcf_state = str(global_stack.get("packet_coalescing_filter", "") or "")
    autotune = str(global_stack.get("autotuning_level", "") or "")

    phys_nics: List[Dict[str, Any]] = [
        n for n in (raw.get("physical_ethernet_nics", []) or []) if isinstance(n, dict)
    ]
    vpn_tunnels: List[Dict[str, Any]] = [
        v for v in (raw.get("vpn_tunnels", []) or []) if isinstance(v, dict)
    ]
    wifi_nics: List[Dict[str, Any]] = [
        w for w in (raw.get("wifi_adapters", []) or []) if isinstance(w, dict)
    ]

    up_eth = [n for n in phys_nics if str(n.get("status", "")).lower() == "up"]
    primary_eth = up_eth[0] if up_eth else (phys_nics[0] if phys_nics else None)
    eth_metric: Optional[int] = None
    if primary_eth and primary_eth.get("ipv4_metric") is not None:
        eth_metric = int(primary_eth["ipv4_metric"])

    warnings: List[str] = []
    if tcp4["hol_blocking_risk"]:
        warnings.append(
            f"TCP IPv4 Retransmissions at {tcp4['retransmit_percent']}% "
            f"({tcp4['segments_retransmitted']}/{tcp4['segments_sent']} segments, threshold >0.5%): "
            "causes +40-300 ms TCP/TLS WebSocket Head-of-Line blocking freezes."
        )
    elif tcp4["status"] == "elevated_jitter":
        warnings.append(
            f"Elevated TCP IPv4 Retransmissions at {tcp4['retransmit_percent']}% "
            f"({tcp4['segments_retransmitted']}/{tcp4['segments_sent']} segments, healthy wired <0.1%)."
        )
    if tcp6["hol_blocking_risk"]:
        warnings.append(
            f"TCP IPv6 Retransmissions at {tcp6['retransmit_percent']}% "
            f"({tcp6['segments_retransmitted']}/{tcp6['segments_sent']} segments, threshold >0.5%)."
        )

    active_vpns: List[Dict[str, Any]] = []
    vpn_metric_hijack = False
    vpn_packet_error_or_mtu_risk = False
    for vpn in vpn_tunnels:
        is_active = str(vpn.get("status", "")).lower() == "up" or bool(vpn.get("ipv4_connected"))
        if not is_active:
            continue
        active_vpns.append(vpn)
        v_metric = int(vpn["ipv4_metric"]) if vpn.get("ipv4_metric") is not None else None
        v_mtu = int(vpn["nl_mtu"]) if vpn.get("nl_mtu") is not None else None
        out_err = int(vpn.get("outbound_packet_errors", 0) or 0)
        rx_disc = int(vpn.get("received_discarded_packets", 0) or 0)
        hijacks_eth = bool(v_metric is not None and eth_metric is not None and v_metric < eth_metric)
        if hijacks_eth:
            vpn_metric_hijack = True
            warnings.append(
                f"Active VPN/tunnel '{vpn.get('name')}' ({vpn.get('description')}) has InterfaceMetric={v_metric} "
                f"< physical Ethernet metric={eth_metric}, routing default TCP/WebSocket traffic through the tunnel."
            )
        if out_err > 0 or rx_disc > 0:
            vpn_packet_error_or_mtu_risk = True
            warnings.append(
                f"Active VPN/tunnel '{vpn.get('name')}' logged OutboundPacketErrors={out_err}, "
                f"ReceivedDiscardedPackets={rx_disc} (NlMtu={v_mtu}): likely outer UDP/PPPoE MTU fragmentation "
                "(bypass VPN for non-geoblocked exchanges or lower WireGuard MTU to 1380-1400)."
            )
        elif hijacks_eth and v_mtu is not None and 1400 < v_mtu < 1500:
            vpn_packet_error_or_mtu_risk = True
            warnings.append(
                f"Active VPN/tunnel '{vpn.get('name')}' uses NlMtu={v_mtu} while overriding Ethernet metric; "
                "lower MTU to 1380-1400 if encapsulated WAN/PPPoE hops cause TCP retransmissions."
            )

    concurrent_wifi = False
    if up_eth:
        enabled_wifi = [w for w in wifi_nics if str(w.get("status", "")).lower() not in ("disabled", "not present", "")]
        if enabled_wifi:
            concurrent_wifi = True
            names = ", ".join(str(w.get("name") or w.get("description")) for w in enabled_wifi)
            warnings.append(
                f"Unused Wi-Fi adapter(s) [{names}] remain enabled while wired Ethernet is Up -> "
                "periodic background WLAN channel scans introduce avoidable NDIS DPC spikes."
            )

    rsc_enabled = rsc_state.lower() == "enabled"
    pcf_enabled = pcf_state.lower() == "enabled"
    nic_ready = bool(
        primary_eth
        and not rsc_enabled
        and not pcf_enabled
        and rss_state.lower() == "enabled"
        and autotune.lower() in ("normal", "experimental")
    )
    if primary_eth:
        ndis = primary_eth.get("ndis_class", {}) if isinstance(primary_eth.get("ndis_class"), dict) else {}
        tcp_if = primary_eth.get("tcp_interface", {}) if isinstance(primary_eth.get("tcp_interface"), dict) else {}
        wdf_idle = primary_eth.get("wdf_idle_in_working_state")
        if str(ndis.get("*InterruptModeration", "")) not in ("0", "") and str(ndis.get("ITR", "")) not in ("0", "32"):
            nic_ready = False
        if tcp_if.get("TcpAckFrequency") != 1 or tcp_if.get("TCPNoDelay") != 1:
            nic_ready = False
        if wdf_idle is not None and int(wdf_idle) != 0:
            nic_ready = False

    return {
        **raw,
        "tcp_ipv4": tcp4,
        "tcp_ipv6": tcp6,
        "rsc_enabled": rsc_enabled,
        "active_vpn_count": len(active_vpns),
        "vpn_metric_hijack": vpn_metric_hijack,
        "vpn_packet_error_or_mtu_risk": vpn_packet_error_or_mtu_risk,
        "concurrent_wifi_while_ethernet_up": concurrent_wifi,
        "nic_low_latency_ready": nic_ready,
        "transport_warnings": warnings,
    }


def evaluate_anti_pattern_damage(
    os_raw: Dict[str, Any],
    storage_raw: Dict[str, Any],
    gamebar_raw: Dict[str, Any],
    anti_raw: Dict[str, Any],
    network_section: Dict[str, Any],
    cpu_class: str,
) -> Tuple[Dict[str, Any], List[str]]:
    """Detect prior harmful 'booster/debloat' tweaks and Fault Tolerant Heap (FTH) damage."""
    os_d = os_raw if isinstance(os_raw, dict) else {}
    sto_d = storage_raw if isinstance(storage_raw, dict) else {}
    gb_d = gamebar_raw if isinstance(gamebar_raw, dict) else {}
    ap_d = anti_raw if isinstance(anti_raw, dict) else {}
    net_d = network_section if isinstance(network_section, dict) else {}
    g_stack = net_d.get("global_stack", {}) if isinstance(net_d.get("global_stack"), dict) else {}

    warnings: List[str] = []

    vuln_blocklist = os_d.get("vulnerable_driver_blocklist_enable")
    vuln_blocklist_disabled = (vuln_blocklist is not None and int(vuln_blocklist) == 0)
    if vuln_blocklist_disabled:
        warnings.append(
            "BYOVD / ANTI-CHEAT DAMAGE: HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Config\\VulnerableDriverBlocklistEnable == 0 "
            "(exposes kernel to vulnerable-driver exploits and triggers Riot Vanguard / FACEIT / EAC launch blocks)."
        )

    rwdrv_present = bool(ap_d.get("rwdrv_present"))
    if rwdrv_present:
        warnings.append(
            "BYOVD DRIVER DETECTED: RW-Everything driver (RwDrv.sys / XHCI-IMOD) is installed or loaded; "
            "opens arbitrary physical-memory/MMIO R/W surface, triggers anti-cheat bans, and is obsolete vs Win11 50 us default xHCI IMOD."
        )

    pw_act = gb_d.get("presence_writer_activation_type")
    renamed_bins = [str(x) for x in (ap_d.get("renamed_system_binaries") or []) if x]
    pw_renamed = any("gamebarpresencewriter" in b.lower() for b in renamed_bins)
    presence_writer_broken = (pw_act is not None and int(pw_act) == 0) or pw_renamed
    if presence_writer_broken and cpu_class == "dual_ccd_x3d":
        warnings.append(
            "X3D CORE-PARKING DAMAGE: GameBarPresenceWriter is disabled (ActivationType == 0 or renamed .exee) on Dual-CCD X3D, "
            "breaking foreground game presence notifications and preventing amd3dvcacheSvc from parking CCD1."
        )

    maint_dis = sto_d.get("maintenance_disabled")
    maintenance_killed = (maint_dis is not None and int(maint_dis) == 1)
    if maintenance_killed:
        warnings.append(
            "SSD TRIM DAMAGE: HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\Maintenance\\MaintenanceDisabled == 1 "
            "(silently prevents ScheduledDefrag periodic NVMe/SATA SSD TRIM from executing)."
        )

    rss_val = str(g_stack.get("rss", "") or "").strip().lower()
    rss_disabled = rss_val in ("disabled", "false", "0")
    if rss_disabled:
        warnings.append(
            "NETWORK DPC DAMAGE: Receive-Side Scaling (RSS) is Disabled, funneling 100% of network interrupts onto Logical Processor 0."
        )

    autotune_val = str(g_stack.get("autotuning_level", "") or "").strip().lower()
    autotune_disabled = autotune_val in ("disabled", "highlyrestricted", "restricted")
    if autotune_disabled:
        warnings.append(
            f"TCP RWIN DAMAGE: TCP AutoTuningLevel is '{g_stack.get('autotuning_level')}', clamping Receive Window and throttling high-BDP WebSocket/CDN streams (restore 'normal')."
        )

    phys_nics = [n for n in (net_d.get("physical_ethernet_nics") or []) if isinstance(n, dict)]
    up_nics = [n for n in phys_nics if str(n.get("status", "")).lower() == "up"] or phys_nics
    ms_pacer_unbound = False
    intel_idle_zero = False
    rx_buffers_shrunk = False
    for nic in up_nics:
        binds = nic.get("bindings", {}) if isinstance(nic.get("bindings"), dict) else {}
        if binds.get("ms_pacer") is False:
            ms_pacer_unbound = True
            warnings.append(
                f"QOS SCHEDULER DAMAGE: ms_pacer (QoS Packet Scheduler) is unbound on '{nic.get('name')}' "
                "(debunked 20% bandwidth myth; breaks DSCP packet prioritization)."
            )
        ndis = nic.get("ndis_class", {}) if isinstance(nic.get("ndis_class"), dict) else {}
        desc = str(nic.get("description", "") or "")
        idle_rest = ndis.get("*IdleRestriction")
        if idle_rest is not None and str(idle_rest).strip() == "0" and ("intel" in desc.lower() or "killer" in desc.lower()):
            intel_idle_zero = True
            warnings.append(
                f"INVERTED NIC SLEEP TRAP: '{nic.get('name')}' has Intel *IdleRestriction='0', which removes the idle restriction and lets the NIC enter RTD3 sleep every 5s (must be '1')."
            )
        rx_raw = ndis.get("*ReceiveBuffers")
        if rx_raw is not None and str(rx_raw).strip().isdigit():
            rx_num = int(str(rx_raw).strip())
            if 0 < rx_num < 512:
                rx_buffers_shrunk = True
                warnings.append(
                    f"NIC RX RING STARVATION: '{nic.get('name')}' has *ReceiveBuffers={rx_num} (<512), risking burst packet drops and +40-300 ms TCP Head-of-Line stalls (use 2048)."
                )

    bcd_clock = bool(os_d.get("bcd_useplatformclock"))
    if bcd_clock:
        warnings.append(
            "TIMER DAMAGE: bcdedit useplatformclock is enabled, forcing ~1000+ cycle MMIO HPET queries instead of ~20-cycle invariant CPU TSC."
        )

    gpu_p0_forced = bool(ap_d.get("gpu_disable_dynamic_pstate"))
    if gpu_p0_forced:
        warnings.append(
            "GPU P0 LOCK DAMAGE: DisableDynamicPstate == 1 forces 24/7 desktop P0 idle power/heat instead of per-game Prefer Maximum Performance."
        )

    msisadrv_start = ap_d.get("msisadrv_start")
    msisadrv_disabled = (msisadrv_start is not None and int(msisadrv_start) == 4)
    if msisadrv_disabled:
        warnings.append(
            "BOOT/ISA BRIDGE DAMAGE: msisadrv service is disabled (Start == 4), risking boot/EC instability for zero MSI/MSI-X gain."
        )

    if renamed_bins:
        warnings.append(
            f"SYSTEM BINARY CORRUPTION: Renamed System32 binaries (.exee/.dlll from NSudo/service-list-builder) detected: {', '.join(renamed_bins[:8])}."
        )

    fth_enabled_val = os_d.get("fth_enabled")
    fth_enabled = (fth_enabled_val is None) or (int(fth_enabled_val) != 0)
    fth_apps = [str(a) for a in (os_d.get("fth_shimmed_apps") or []) if a]
    if fth_enabled and fth_apps:
        warnings.append(
            f"FAULT TOLERANT HEAP (FTH) ACTIVE SHIM: AcXtrnal.dll heap serialization shim is attached to {len(fth_apps)} executable(s) "
            f"[{', '.join(fth_apps[:6])}], degrading frame pacing until FTH\\Enabled=0 and FTH\\State is cleared."
        )

    details = {
        "fth_enabled": fth_enabled,
        "fth_shimmed_apps": fth_apps,
        "vulnerable_driver_blocklist_disabled": vuln_blocklist_disabled,
        "rwdrv_present": rwdrv_present,
        "gamebar_presence_writer_disabled": presence_writer_broken,
        "maintenance_disabled_killing_trim": maintenance_killed,
        "rss_disabled": rss_disabled,
        "autotuning_disabled": autotune_disabled,
        "ms_pacer_unbound": ms_pacer_unbound,
        "bcd_useplatformclock": bcd_clock,
        "intel_idle_restriction_inverted_zero": intel_idle_zero,
        "nic_rx_buffers_shrunk": rx_buffers_shrunk,
        "gpu_disable_dynamic_pstate": gpu_p0_forced,
        "msisadrv_disabled": msisadrv_disabled,
        "renamed_system_binaries": renamed_bins,
        "damage_detected": len(warnings) > 0,
    }
    return details, warnings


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
$hiberbootVal = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name 'HiberbootEnabled' -ErrorAction SilentlyContinue).HiberbootEnabled
$fthVal = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\FTH' -Name 'Enabled' -ErrorAction SilentlyContinue).Enabled
$fthApps = @()
try {
    if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\FTH\State') {
        $fthKey = Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\FTH\State' -ErrorAction SilentlyContinue
        if ($fthKey) {
            $fthApps = @($fthKey.GetValueNames() | Where-Object { $_ -and $_ -ne '(Default)' } | Select-Object -First 30)
        }
    }
} catch {}
$vulnBlk = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' -Name 'VulnerableDriverBlocklistEnable' -ErrorAction SilentlyContinue).VulnerableDriverBlocklistEnable
$wuExPol = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -Name 'ExcludeWUDriversInQualityUpdate' -ErrorAction SilentlyContinue).ExcludeWUDriversInQualityUpdate
$wuExUx  = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' -Name 'ExcludeWUDriversInQualityUpdate' -ErrorAction SilentlyContinue).ExcludeWUDriversInQualityUpdate
$bcdUsePlatClock = $false
try {
    if ($isAdmin) {
        $bcdOut = (& bcdedit.exe /enum '{current}' 2>$null) -join "`n"
        if ($bcdOut -match '(?im)^\s*useplatformclock\s+(Yes|True|1)\b') { $bcdUsePlatClock = $true }
    } elseif (Test-Path -LiteralPath 'HKLM:\BCD00000000\Objects') {
        foreach ($obj in @(Get-ChildItem -LiteralPath 'HKLM:\BCD00000000\Objects' -ErrorAction SilentlyContinue)) {
            $el = Join-Path $obj.PSPath 'Elements\26000072'
            if (Test-Path -LiteralPath $el) {
                $ev = (Get-ItemProperty -LiteralPath $el -Name 'Element' -ErrorAction SilentlyContinue).Element
                if ($ev -and $ev.Length -gt 0 -and $ev[0] -ne 0) { $bcdUsePlatClock = $true; break }
            }
        }
    }
} catch {}

$out.os = [ordered]@{
    caption                            = if ($os) { "$($os.Caption)".Trim() } else { '' }
    version                            = if ($os) { "$($os.Version)" } else { '' }
    build                              = if ($os) { "$($os.BuildNumber)" } else { '' }
    last_boot                          = if ($os -and $os.LastBootUpTime) { $os.LastBootUpTime.ToString('o') } else { '' }
    visible_ram_kb                     = if ($os) { [int64]$os.TotalVisibleMemorySize } else { 0 }
    free_ram_kb                        = if ($os) { [int64]$os.FreePhysicalMemory } else { 0 }
    hypervisor_present                 = if ($cs) { [bool]$cs.HypervisorPresent } else { $false }
    is_elevated                        = $isAdmin
    hiberboot_enabled                  = $hiberbootVal
    fth_enabled                        = $fthVal
    fth_shimmed_apps                   = $fthApps
    vulnerable_driver_blocklist_enable = $vulnBlk
    wu_exclude_drivers_policy          = $wuExPol
    wu_exclude_drivers_ux              = $wuExUx
    bcd_useplatformclock               = $bcdUsePlatClock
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

$pwPath = 'HKLM:\SOFTWARE\Microsoft\WindowsRuntime\ActivatableClassId\Windows.Gaming.GameBar.PresenceServer.Internal.PresenceWriter'
$out.gamebar_dvr = [ordered]@{
    game_dvr_enabled                = (Get-ItemProperty 'HKCU:\System\GameConfigStore' -Name 'GameDVR_Enabled' -ErrorAction SilentlyContinue).GameDVR_Enabled
    allow_game_dvr_policy           = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR' -Name 'AllowGameDVR' -ErrorAction SilentlyContinue).AllowGameDVR
    auto_game_mode_enabled          = (Get-ItemProperty 'HKCU:\Software\Microsoft\GameBar' -Name 'AutoGameModeEnabled' -ErrorAction SilentlyContinue).AutoGameModeEnabled
    app_capture_enabled             = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR' -Name 'AppCaptureEnabled' -ErrorAction SilentlyContinue).AppCaptureEnabled
    historical_capture_enabled      = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR' -Name 'HistoricalCaptureEnabled' -ErrorAction SilentlyContinue).HistoricalCaptureEnabled
    presence_writer_activation_type = (Get-ItemProperty -LiteralPath $pwPath -Name 'ActivationType' -ErrorAction SilentlyContinue).ActivationType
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

$maintDisabled = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\Maintenance' -Name 'MaintenanceDisabled' -ErrorAction SilentlyContinue).MaintenanceDisabled
$out.storage = [ordered]@{
    volumes                       = $vols
    physical_disks                = $physDisks
    trim_disable_delete_notify    = if ($fsKey -and $null -ne $fsKey.DisableDeleteNotify) { [int]$fsKey.DisableDeleteNotify } else { 0 }
    refs_disable_delete_notify    = if ($fsKey -and $null -ne $fsKey.RefsDisableDeleteNotify) { [int]$fsKey.RefsDisableDeleteNotify } else { 0 }
    ntfs_disable_last_access      = if ($fsKey -and $null -ne $fsKey.NtfsDisableLastAccessUpdate) { [int64]$fsKey.NtfsDisableLastAccessUpdate } else { $null }
    ntfs_disable_8dot3            = if ($fsKey -and $null -ne $fsKey.NtfsDisable8dot3NameCreation) { [int]$fsKey.NtfsDisable8dot3NameCreation } else { $null }
    maintenance_disabled          = $maintDisabled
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

$allPnpPresent = @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue)
$pnpUsb = @($allPnpPresent | Where-Object {
    $_.InstanceId -match '^USB\\|^HID\\|^BTH' -and $_.FriendlyName -match '8K|4K|Dongle|Wireless|Receiver|Headset|Maxwell|Razer|Logitech|Pulsar|Lamzu|VXE|Finalmouse|Wooting|Audeze|Audio|DAC|Microphone'
} | Select-Object -First 25 | ForEach-Object {
    [ordered]@{ name = "$($_.FriendlyName)"; instance_id = "$($_.InstanceId)"; class = "$($_.Class)" }
})

# NB Azalia (AMD Northbridge PCIe HD-Audio) & AudioEndpoint sink check
$nbAzaliaPci = @()
$amdHdAudioMedia = @()
$amdNbEndpointCount = 0
try {
    $nbPciHits = @($allPnpPresent | Where-Object {
        $_.InstanceId -match '^PCI\\VEN_1002&DEV_(1640|15E3|1637|1487|1457)\b'
    })
    foreach ($np in $nbPciHits) {
        $nbAzaliaPci += [ordered]@{
            name        = "$($np.FriendlyName)"
            instance_id = "$($np.InstanceId)"
            status      = "$($np.Status)"
        }
    }
    $nbPciIds = @($nbPciHits | Where-Object { "$($_.Status)" -eq 'OK' } | ForEach-Object { "$($_.InstanceId)".ToUpperInvariant() })
    $mediaHits = @($allPnpPresent | Where-Object {
        "$($_.Class)" -eq 'MEDIA' -and (
            $_.InstanceId -match '^HDAUDIO\\FUNC_01&VEN_1002\b' -or "$($_.FriendlyName)" -match 'AMD High Definition Audio'
        )
    })
    $nbCodecIds = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($md in $mediaHits) {
        $parentVal = ''
        try {
            $pp = Get-PnpDeviceProperty -InstanceId $md.InstanceId -KeyName 'DEVPKEY_Device_Parent' -ErrorAction SilentlyContinue
            if ($pp -and $pp.Data) { $parentVal = "$($pp.Data)".ToUpperInvariant() }
        } catch {}
        $isNbParent = ($parentVal -match '^PCI\\VEN_1002&DEV_(1640|15E3|1637|1487|1457)\b') -or ($nbPciIds -contains $parentVal)
        $amdHdAudioMedia += [ordered]@{
            name         = "$($md.FriendlyName)"
            instance_id  = "$($md.InstanceId)"
            status       = "$($md.Status)"
            parent_id    = $parentVal
            is_nb_parent = [bool]$isNbParent
        }
        if ("$($md.Status)" -eq 'OK' -and ($isNbParent -or $parentVal -eq '')) {
            [void]$nbCodecIds.Add("$($md.InstanceId)".ToUpperInvariant())
        }
    }
    if ($nbCodecIds.Count -gt 0) {
        $epHits = @($allPnpPresent | Where-Object { "$($_.Class)" -eq 'AudioEndpoint' -and "$($_.Status)" -eq 'OK' })
        foreach ($ep in $epHits) {
            try {
                $epp = Get-PnpDeviceProperty -InstanceId $ep.InstanceId -KeyName 'DEVPKEY_Device_Parent' -ErrorAction SilentlyContinue
                if ($epp -and $epp.Data -and $nbCodecIds.Contains("$($epp.Data)".ToUpperInvariant())) {
                    $amdNbEndpointCount++
                }
            } catch {}
        }
    }
} catch {}
$out.nb_azalia = [ordered]@{
    pci_controllers        = $nbAzaliaPci
    media_codecs           = $amdHdAudioMedia
    active_audio_endpoints = $amdNbEndpointCount
}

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

# 8. Transport, VPN HoL-Blocking & Non-Elevated NIC/NDIS/WDF Low-Latency Recon
$tcpV4Sent = 0; $tcpV4Resent = 0
$tcpV6Sent = 0; $tcpV6Resent = 0
try {
    if (Get-Command Get-NetTCPStatistics -ErrorAction SilentlyContinue) {
        $st4 = Get-NetTCPStatistics -AddressFamily IPv4 -ErrorAction SilentlyContinue
        $st6 = Get-NetTCPStatistics -AddressFamily IPv6 -ErrorAction SilentlyContinue
        if ($st4) {
            $tcpV4Sent = [int64]$st4.SegmentsSent
            $tcpV4Resent = if ($null -ne $st4.SegmentsRetransmitted) { [int64]$st4.SegmentsRetransmitted } else { [int64]$st4.SegmentsResent }
        }
        if ($st6) {
            $tcpV6Sent = [int64]$st6.SegmentsSent
            $tcpV6Resent = if ($null -ne $st6.SegmentsRetransmitted) { [int64]$st6.SegmentsRetransmitted } else { [int64]$st6.SegmentsResent }
        }
    } else {
        $ipGlob = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
        $st4 = $ipGlob.GetTcpIPv4Statistics()
        $st6 = $ipGlob.GetTcpIPv6Statistics()
        if ($st4) { $tcpV4Sent = [int64]$st4.SegmentsSent; $tcpV4Resent = [int64]$st4.SegmentsResent }
        if ($st6) { $tcpV6Sent = [int64]$st6.SegmentsSent; $tcpV6Resent = [int64]$st6.SegmentsResent }
    }
} catch {}

$offloadGlob = Get-NetOffloadGlobalSetting -ErrorAction SilentlyContinue
$tcpInet = Get-NetTCPSetting -SettingName Internet -ErrorAction SilentlyContinue
$autoTuneStr = if ($tcpInet -and $null -ne $tcpInet.AutoTuningLevelLocal) { "$($tcpInet.AutoTuningLevelLocal)" } else { '' }
$ecnStr = if ($tcpInet -and $null -ne $tcpInet.EcnCapability) { "$($tcpInet.EcnCapability)" } else { '' }
$tsStr  = if ($tcpInet -and $null -ne $tcpInet.Timestamps) { "$($tcpInet.Timestamps)" } else { '' }
if (-not $autoTuneStr) {
    $netshTcp = (& netsh.exe int tcp show global 2>$null) -join "`n"
    if ($netshTcp -match '(?im)Auto-Tuning Level\s*:\s*(\S+)') { $autoTuneStr = $Matches[1].Trim() }
}

$ndisClassRoot = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}'
$ndisByGuid = @{}
if (Test-Path -LiteralPath $ndisClassRoot) {
    foreach ($sub in @(Get-ChildItem -LiteralPath $ndisClassRoot -ErrorAction SilentlyContinue)) {
        if ($sub.PSChildName -notmatch '^\d{4}$') { continue }
        $p = Get-ItemProperty -LiteralPath $sub.PSPath -ErrorAction SilentlyContinue
        if ($p -and $p.PSObject.Properties['NetCfgInstanceId'] -and $p.NetCfgInstanceId) {
            $ndisByGuid["$($p.NetCfgInstanceId)".ToUpperInvariant()] = [ordered]@{
                subkey = $sub.PSChildName
                pspath = $sub.PSPath
                props  = $p
            }
        }
    }
}

$ipIfByIndex = @{}
foreach ($ipf in @(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
    $ipIfByIndex[[int]$ipf.InterfaceIndex] = $ipf
}
$statByName = @{}
foreach ($ns in @(Get-NetAdapterStatistics -ErrorAction SilentlyContinue)) {
    $statByName["$($ns.Name)"] = $ns
}

$physEthList = @()
$vpnList     = @()
$wifiList    = @()
$ndisPropNames = @(
    '*IdleRestriction', 'PnPCapabilities', '*InterruptModeration', 'ITR', 'TxIntDelay',
    '*ReceiveBuffers', '*TransmitBuffers', '*NumRssQueues', '*EEE', '*FlowControl',
    '*LsoV2IPv4', '*LsoV2IPv6', '*SpeedDuplex', 'DMACoalescing', 'EnableModernStandby',
    '*ModernStandbyWoLMagicPacket', 'EnablePME', '*WakeOnMagicPacket', '*WakeOnPattern',
    '*PMARPOffload', '*PMNSOffload', '*SelectiveSuspend', '*DeviceSleepOnDisconnect'
)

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

    $tcpIfPath = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$nGuid"
    $tcpIfProp = Get-ItemProperty -LiteralPath $tcpIfPath -ErrorAction SilentlyContinue
    $netbtPath = "HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_$nGuid"
    $netbtProp = Get-ItemProperty -LiteralPath $netbtPath -ErrorAction SilentlyContinue

    $isVpn = ($nDesc -match 'WireGuard|Wintun|TAP-Windows|OpenVPN|Tun|ZeroTier|Tailscale|NordLynx') -or ($nPnp -match 'WireGuard|WINTUN|tap0901')
    $isWifi = (-not $isVpn) -and (($nMed -match '802\.11|Wireless|Native 802\.11') -or ($nDesc -match 'Wi-Fi|Wireless LAN|802\.11'))
    $isPhysEth = (-not $isVpn) -and (-not $isWifi) -and (-not $nVirt) -and (
        ($nMed -eq '802.3') -or ($nPnp -match '^PCI\\' -and $nDesc -notmatch 'Xbox Wireless|Bluetooth')
    )

    if ($isVpn) {
        $vpnList += [ordered]@{
            name                       = $nName
            description                = $nDesc
            status                     = "$($nic.Status)"
            interface_guid             = $nGuid
            ipv4_connected             = $conn
            ipv4_metric                = $metric
            nl_mtu                     = $mtu
            outbound_packet_errors     = if ($st) { [int64]$st.OutboundPacketErrors } else { 0 }
            received_discarded_packets = if ($st) { [int64]$st.ReceivedDiscardedPackets } else { 0 }
            tcp_ack_frequency          = if ($tcpIfProp) { $tcpIfProp.TcpAckFrequency } else { $null }
            tcp_no_delay               = if ($tcpIfProp) { $tcpIfProp.TCPNoDelay } else { $null }
        }
    } elseif ($isWifi) {
        $wifiPinned = $false
        if ($nPnp) {
            $affK = "HKLM:\SYSTEM\CurrentControlSet\Enum\$nPnp\Device Parameters\Interrupt Management\Affinity Policy"
            if (Test-Path -LiteralPath $affK) {
                $itA = Get-Item -LiteralPath $affK -ErrorAction SilentlyContinue
                if ($itA -and ($itA.GetValueNames() -contains 'AssignmentSetOverride')) { $wifiPinned = $true }
            }
        }
        $wifiList += [ordered]@{
            name              = $nName
            description       = $nDesc
            status            = "$($nic.Status)"
            pnp_device_id     = $nPnp
            ipv4_metric       = $metric
            manual_irq_pinned = $wifiPinned
        }
    } elseif ($isPhysEth) {
        $ndisMap = [ordered]@{}
        $classSub = $null
        $drvVer = ''
        $infName = ''
        if ($ndisByGuid.ContainsKey($nGuid)) {
            $entry = $ndisByGuid[$nGuid]
            $classSub = $entry.subkey
            $prObj = $entry.props
            if ($prObj.PSObject.Properties['DriverVersion']) { $drvVer = "$($prObj.DriverVersion)" }
            if ($prObj.PSObject.Properties['InfPath']) { $infName = "$($prObj.InfPath)" }
            foreach ($kn in $ndisPropNames) {
                if ($prObj.PSObject.Properties[$kn]) {
                    $ndisMap[$kn] = $prObj.$kn
                }
            }
        }

        $wdfIdle = $null
        $msiSup  = $null
        $msiLim  = $null
        $irqPin  = $false
        if ($nPnp) {
            $dpBase = "HKLM:\SYSTEM\CurrentControlSet\Enum\$nPnp\Device Parameters"
            $wdfKey = Join-Path $dpBase 'WDF'
            if (Test-Path -LiteralPath $wdfKey) {
                $wdfIdle = (Get-ItemProperty -LiteralPath $wdfKey -Name 'IdleInWorkingState' -ErrorAction SilentlyContinue).IdleInWorkingState
            }
            $msiKey = Join-Path $dpBase 'Interrupt Management\MessageSignaledInterruptProperties'
            if (Test-Path -LiteralPath $msiKey) {
                $mp = Get-ItemProperty -LiteralPath $msiKey -ErrorAction SilentlyContinue
                if ($mp) {
                    $msiSup = $mp.MSISupported
                    $msiLim = $mp.MessageNumberLimit
                }
            }
            $affKey = Join-Path $dpBase 'Interrupt Management\Affinity Policy'
            if (Test-Path -LiteralPath $affKey) {
                $itA = Get-Item -LiteralPath $affKey -ErrorAction SilentlyContinue
                if ($itA -and ($itA.GetValueNames() -contains 'AssignmentSetOverride')) { $irqPin = $true }
            }
        }

        $bindMap = [ordered]@{}
        foreach ($b in @(Get-NetAdapterBinding -Name $nName -ErrorAction SilentlyContinue)) {
            if ($b.ComponentID -in @('ms_lldp', 'ms_lltdio', 'ms_rspndr', 'ms_pacer', 'ms_tcpip', 'ms_tcpip6')) {
                $bindMap["$($b.ComponentID)"] = [bool]$b.Enabled
            }
        }

        $physEthList += [ordered]@{
            name                       = $nName
            description                = $nDesc
            status                     = "$($nic.Status)"
            link_speed                 = "$($nic.LinkSpeed)"
            interface_guid             = $nGuid
            pnp_device_id              = $nPnp
            class_subkey               = $classSub
            driver_version             = $drvVer
            inf_path                   = $infName
            ipv4_metric                = $metric
            nl_mtu                     = $mtu
            received_packet_errors     = if ($st) { [int64]$st.ReceivedPacketErrors } else { 0 }
            received_discarded_packets = if ($st) { [int64]$st.ReceivedDiscardedPackets } else { 0 }
            outbound_packet_errors     = if ($st) { [int64]$st.OutboundPacketErrors } else { 0 }
            wdf_idle_in_working_state  = $wdfIdle
            msi_supported              = $msiSup
            msi_message_limit          = $msiLim
            manual_irq_pinned          = $irqPin
            ndis_class                 = $ndisMap
            tcp_interface              = [ordered]@{
                TcpAckFrequency = if ($tcpIfProp) { $tcpIfProp.TcpAckFrequency } else { $null }
                TCPNoDelay      = if ($tcpIfProp) { $tcpIfProp.TCPNoDelay } else { $null }
                TcpDelAckTicks  = if ($tcpIfProp) { $tcpIfProp.TcpDelAckTicks } else { $null }
                NetbiosOptions  = if ($netbtProp) { $netbtProp.NetbiosOptions } else { $null }
            }
            bindings                   = $bindMap
        }
    }
}

$out.network = [ordered]@{
    tcp_ipv4 = [ordered]@{
        segments_sent          = $tcpV4Sent
        segments_retransmitted = $tcpV4Resent
    }
    tcp_ipv6 = [ordered]@{
        segments_sent          = $tcpV6Sent
        segments_retransmitted = $tcpV6Resent
    }
    global_stack = [ordered]@{
        rsc                      = if ($offloadGlob) { "$($offloadGlob.ReceiveSegmentCoalescing)" } else { '' }
        rss                      = if ($offloadGlob) { "$($offloadGlob.ReceiveSideScaling)" } else { '' }
        packet_coalescing_filter = if ($offloadGlob) { "$($offloadGlob.PacketCoalescingFilter)" } else { '' }
        autotuning_level         = $autoTuneStr
        ecn_capability           = $ecnStr
        timestamps               = $tsStr
    }
    physical_ethernet_nics = $physEthList
    vpn_tunnels            = $vpnList
    wifi_adapters          = $wifiList
}

# 9. Harmful Anti-Example Damage & PawnIO Ephemeral Telemetry Probe
$rwDrv = $allDrv | Where-Object { $_.Name -match '^RwDrv$' } | Select-Object -First 1
$rwPresent = ($null -ne $rwDrv) -or (Test-Path -LiteralPath "$env:SystemRoot\System32\drivers\RwDrv.sys") -or (Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\RwDrv')
$msisaStart = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\msisadrv' -Name 'Start' -ErrorAction SilentlyContinue).Start

$gpuDynPstate = $false
$dispClassRoot = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}'
if (Test-Path -LiteralPath $dispClassRoot) {
    foreach ($dSub in @('0000', '0001', '0002')) {
        $dpPath = Join-Path $dispClassRoot $dSub
        if (Test-Path -LiteralPath $dpPath) {
            $ddp = (Get-ItemProperty -LiteralPath $dpPath -Name 'DisableDynamicPstate' -ErrorAction SilentlyContinue).DisableDynamicPstate
            if ($null -ne $ddp -and [int]$ddp -eq 1) { $gpuDynPstate = $true; break }
        }
    }
}

$renamedBins = @(Get-ChildItem -Path "$env:SystemRoot\System32\*.exee", "$env:SystemRoot\System32\*.dlll" -ErrorAction SilentlyContinue | Select-Object -First 20 | ForEach-Object { $_.Name })

$pawnDrv = $allDrv | Where-Object { $_.Name -match '^PawnIO$' } | Select-Object -First 1
$pawnPresent = ($null -ne $pawnDrv) -or (Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\PawnIO') -or (Test-Path -LiteralPath "$env:ProgramFiles\PawnIO")

$out.anti_patterns = [ordered]@{
    rwdrv_present              = $rwPresent
    rwdrv_state                = if ($rwDrv) { "$($rwDrv.State)" } elseif ($rwPresent) { 'PresentOnDiskOrRegistry' } else { 'NotPresent' }
    msisadrv_start             = $msisaStart
    gpu_disable_dynamic_pstate = $gpuDynPstate
    renamed_system_binaries    = $renamedBins
}
$out.pawnio = [ordered]@{
    installed = $pawnPresent
    state     = if ($pawnDrv) { "$($pawnDrv.State) ($($pawnDrv.StartMode))" } elseif ($pawnPresent) { 'Installed' } else { 'NotDetected' }
}

$out | ConvertTo-Json -Depth 9 -Compress
"""


def _run_powershell_probe(timeout_sec: int = 25) -> Dict[str, Any]:
    """Execute the single read-only PowerShell batch query with strict timeout and fallback."""
    if sys.platform != "win32":
        return {}
    pwsh = shutil.which("powershell.exe") or shutil.which("pwsh.exe") or "powershell.exe"
    try:
        proc = subprocess.run(
            [pwsh, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "-"],
            input=_POWERSHELL_BATCH_PROBE,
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
            "networking_mode": kv.get("networkingmode"),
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
        "smudebugtool": ["SMUDebugTool.exe", "ZenStatesDebugTool.exe"],
        "zenstates_core": ["ZenStates-Core.dll"],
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

    # Fallback: resolve ZenStates-Core.dll directly beside discovered ZenTimings or SMUDebugTool
    if not discovered.get("zenstates_core", {}).get("installed"):
        for sibling_key in ("zentimings", "smudebugtool"):
            sib_path = discovered.get(sibling_key, {}).get("path")
            if sib_path:
                cand_dll = Path(sib_path).parent / "ZenStates-Core.dll"
                if cand_dll.is_file():
                    discovered["zenstates_core"] = {
                        "installed": True,
                        "path": str(cand_dll.resolve()),
                    }
                    break
    return discovered


def query_skill_update_status(
    timeout_sec: float = 2.0,
    *,
    cache_file: Optional[Path] = None,
    api_url: Optional[str] = None,
    allow_loopback_test: bool = False,
    current_skill_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Non-blocking cached SiliconForge skill version check (never fails offline)."""
    skill_dir = current_skill_dir if current_skill_dir is not None else Path(__file__).resolve().parent.parent
    try:
        if _auto_updater is not None:
            kwargs: Dict[str, Any] = {
                "timeout_sec": timeout_sec,
                "cache_file": cache_file,
                "allow_loopback_test": allow_loopback_test,
                "current_skill_dir": skill_dir,
            }
            if api_url is not None:
                kwargs["api_url"] = api_url
            return _auto_updater.check_for_updates_summary(**kwargs)
    except Exception:
        pass
    raw_policy = os.environ.get("SILICONFORGE_AUTO_UPDATE", "").strip().lower()
    policy = raw_policy if raw_policy in ("auto", "check", "off") else ("auto" if not raw_policy else "check")
    return {
        "current_version": SCHEMA_VERSION,
        "latest_version": None,
        "update_available": False,
        "policy": policy,
        "cached": False,
        "offline": True,
        "update_cmd": SKILL_UPDATE_CMD,
    }


def collect_hardware_audit() -> Dict[str, Any]:
    """Run full read-only hardware, topology & workload audit."""
    ps_data = _run_powershell_probe()
    hags_info = query_d3dkmt_hags()
    isa_xstate = query_cpu_isa_xstate()
    skill_update = query_skill_update_status(timeout_sec=2.0)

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
        "avx2_present": bool(isa_xstate.get("avx2_present")),
        "avx512_os_xstate_enabled": bool(isa_xstate.get("avx512_os_xstate_enabled")),
        "xstate_mask_hex": str(isa_xstate.get("xstate_mask_hex", "0x0")),
        "isa_extensions": isa_xstate,
    }

    bb_raw = ps_data.get("board_bios", {}) if isinstance(ps_data, dict) else {}
    split_lock = evaluate_split_boot_lock(
        esp_disk_number=bb_raw.get("esp_disk_number"),
        esp_bus_type=bb_raw.get("esp_bus_type"),
        boot_disk_number=bb_raw.get("boot_disk_number"),
        boot_bus_type=bb_raw.get("boot_bus_type"),
    )

    gpus_raw = ps_data.get("gpus", []) if isinstance(ps_data, dict) else []
    has_dgpu = any(
        g.get("vendor_id") in ("VEN_10DE", "VEN_1002", "VEN_8086")
        and not re.search(r"Radeon\(TM\)\s+Graphics|UHD\s+Graphics|Iris", str(g.get("name", "")), re.IGNORECASE)
        for g in gpus_raw
    )
    has_amd_dgpu = any(
        g.get("vendor_id") == "VEN_1002"
        and not re.search(r"Radeon\(TM\)\s+Graphics", str(g.get("name", "")), re.IGNORECASE)
        for g in gpus_raw
    )
    has_igpu = any(
        re.search(r"Radeon\(TM\)\s+Graphics|UHD\s+Graphics|Iris", str(g.get("name", "")), re.IGNORECASE)
        for g in gpus_raw
    )
    has_nvidia = any(g.get("vendor_id") == "VEN_10DE" for g in gpus_raw)
    nvidia_smi = _query_nvidia_smi() if has_nvidia else {"available": False}

    nb_azalia_raw = ps_data.get("nb_azalia", {}) if isinstance(ps_data, dict) else {}
    nb_azalia_eval = evaluate_orphan_nb_azalia(
        is_amd_cpu=bool(cpu_section.get("is_amd")),
        has_discrete_gpu=has_dgpu,
        has_igpu_enabled=has_igpu,
        has_amd_dgpu=has_amd_dgpu,
        nb_azalia_raw=nb_azalia_raw,
    )
    cpu_section["orphan_nb_azalia_present"] = nb_azalia_eval["orphan_nb_azalia_present"]
    if nb_azalia_eval["orphan_nb_azalia_present"]:
        cpu_section["topology_warnings"].append(
            "Orphaned AMD Northbridge HD-Audio ('NB Azalia' / 'AMD High Definition Audio') is active on PCIe bus "
            "with 0 audio endpoints while iGPU is disabled -> set BIOS 'NB Azalia = Disabled (0)'."
        )

    board_section = {
        **bb_raw,
        **split_lock,
        "orphan_nb_azalia_present": nb_azalia_eval["orphan_nb_azalia_present"],
        "nb_azalia": nb_azalia_eval,
    }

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
        "trim_enabled": (
            int(storage_raw.get("trim_disable_delete_notify", 0) or 0) == 0
            and int(storage_raw.get("maintenance_disabled", 0) or 0) != 1
        ),
    }

    workloads_raw = ps_data.get("workloads", {}) if isinstance(ps_data, dict) else {}
    sec_run = workloads_raw.get("security_services_run", [])
    if isinstance(sec_run, int):
        workloads_raw["security_services_run"] = [sec_run]
    workloads_section = {
        **workloads_raw,
        "wslconfig": _read_wslconfig_summary(),
    }

    gamebar_raw = ps_data.get("gamebar_dvr", {}) if isinstance(ps_data, dict) else {}
    gpu_section = {
        "adapters": gpus_raw,
        "has_discrete_gpu": has_dgpu,
        "has_igpu_enabled": has_igpu,
        "nvidia_smi": nvidia_smi,
        "hags": hags_info,
        "gamebar_dvr": gamebar_raw,
    }

    network_raw = ps_data.get("network", {}) if isinstance(ps_data, dict) else {}
    network_section = evaluate_network_posture(network_raw)

    anti_raw = ps_data.get("anti_patterns", {}) if isinstance(ps_data, dict) else {}
    anti_audit, anti_warnings = evaluate_anti_pattern_damage(
        os_raw=os_raw,
        storage_raw=storage_raw,
        gamebar_raw=gamebar_raw,
        anti_raw=anti_raw,
        network_section=network_section,
        cpu_class=str(cpu_section.get("classification", "unknown")),
    )

    tools_section = _discover_tools()
    pawnio_raw = ps_data.get("pawnio", {}) if isinstance(ps_data, dict) else {}
    pawnio_installed = bool(pawnio_raw.get("installed"))
    zs_dll = tools_section.get("zenstates_core", {}).get("path")
    amd_telemetry = evaluate_amd_telemetry_readiness(
        is_amd_cpu=bool(cpu_section.get("is_amd")),
        zenstates_core_dll_path=zs_dll,
        pawnio_installed=pawnio_installed,
        pawnio_state=str(pawnio_raw.get("state", "NotDetected")),
        zentimings_installed=bool(tools_section.get("zentimings", {}).get("installed")),
        is_elevated=bool(os_raw.get("is_elevated")),
    )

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
        "schema_version": SCHEMA_VERSION,
        "read_only": True,
        "skill_update": skill_update,
        "os": os_raw,
        "cpu": cpu_section,
        "board_bios": board_section,
        "memory": memory_section,
        "gpu": gpu_section,
        "storage": storage_section,
        "network": network_section,
        "workloads": workloads_section,
        "tools": tools_section,
        "amd_telemetry": amd_telemetry,
        "anti_pattern_audit": anti_audit,
        "anti_pattern_warnings": anti_warnings,
        "summary_flags": {
            "cpu_class": cpu_section.get("classification"),
            "smt_intact": cpu_section.get("smt_intact"),
            "avx512_os_xstate_enabled": bool(cpu_section.get("avx512_os_xstate_enabled")),
            "orphan_nb_azalia_present": bool(board_section.get("orphan_nb_azalia_present")),
            "pcie_refclk_locked": board_section.get("pcie_refclk_locked"),
            "hvci_locked": bool(anti_cheat.get("hvci_locked")),
            "hags_active": bool(hags_info.get("hw_sch_enabled")),
            "any_ssd_low_space": storage_section.get("any_low_space_drive"),
            "rsc_enabled": bool(network_section.get("rsc_enabled")),
            "vpn_tunnel_active": int(network_section.get("active_vpn_count", 0) or 0) > 0,
            "tcp_hol_blocking_risk": bool(
                network_section.get("tcp_ipv4", {}).get("hol_blocking_risk")
                or network_section.get("tcp_ipv6", {}).get("hol_blocking_risk")
            ),
            "nic_low_latency_ready": bool(network_section.get("nic_low_latency_ready")),
            "anti_pattern_damage_detected": bool(anti_audit.get("damage_detected")),
            "anti_pattern_warning_count": len(anti_warnings),
            "zenstates_pawnio_capable": bool(amd_telemetry.get("zenstates_pawnio_capable")),
            "smu_ready_in_current_shell": bool(amd_telemetry.get("smu_ready_in_current_shell")),
            "zenstates_pawnio_ready": bool(amd_telemetry.get("smu_ready_in_current_shell")),
            "skill_update_available": bool(skill_update.get("update_available")),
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
    net = report.get("network", {})
    wl = report.get("workloads", {})
    ac = wl.get("anti_cheat", {})
    tools = report.get("tools", {})
    amd_t = report.get("amd_telemetry", {})
    anti_a = report.get("anti_pattern_audit", {})
    flags = report.get("summary_flags", {})
    sk_upd = report.get("skill_update", {})
    tcp4 = net.get("tcp_ipv4", {})
    g_net = net.get("global_stack", {})

    elev_hint = (
        " (Admin elevation required for live SMN readback)"
        if amd_t.get("zenstates_pawnio_capable") and not amd_t.get("is_elevated")
        else ""
    )

    lines = [
        f"=== SiliconForge Read-Only Hardware, Network & Anti-Pattern Audit (v{report.get('schema_version', SCHEMA_VERSION)}) ===",
        f"Skill Ver  : current=v{sk_upd.get('current_version')} | latest={sk_upd.get('latest_version')} | update_available={sk_upd.get('update_available')} | policy={sk_upd.get('policy')}",
        f"CPU        : {cpu.get('name')} [{cpu.get('classification')}] | {cpu.get('cores')}C/{cpu.get('logical_processors')}T | SMT Intact: {cpu.get('smt_intact')} | L3: {cpu.get('l3_cache_kb')} KB | AVX-512 XState: {cpu.get('avx512_os_xstate_enabled')} ({cpu.get('xstate_mask_hex')})",
        f"X3D / CPPC : AMDI0101={cpu.get('amdi0101_present')} ({cpu.get('amdi0101_status')}) | amd3dvcacheSvc={cpu.get('amd3dvcache_service')} | UserAgent={cpu.get('amd3dvcache_user_running')}",
        f"Power Plan : {cpu.get('active_power_scheme_name')} ({cpu.get('active_power_scheme_guid')}) | OverlayBlocking={cpu.get('best_perf_overlay_blocking')}",
        f"Board/BIOS : {bb.get('board_manufacturer')} {bb.get('board_product')} | BIOS {bb.get('smbios_bios_ver')} ({bb.get('bios_release_date')}) | OrphanNBAzalia={bb.get('orphan_nb_azalia_present')}",
        f"Boot Lock  : pcie_refclk_locked={bb.get('pcie_refclk_locked')} ({bb.get('reason')})",
        f"Memory     : {mem.get('installed_gb')} GB installed ({mem.get('visible_gb')} GB visible, {mem.get('dimm_count')} DIMMs @ {mem.get('configured_speed_mhz')} MT/s) | UMA Carveout Suspected={mem.get('igpu_uma_carveout_suspected')}",
        f"GPU / HAGS : {[a.get('name') for a in gpu.get('adapters', [])]} | D3DKMT HAGS={gpu.get('hags', {}).get('hw_sch_enabled')} (Reg={gpu.get('hags', {}).get('hw_sch_mode_registry')}) | ReBAR={gpu.get('nvidia_smi', {}).get('rebar_enabled')}",
        f"Storage    : TRIM={sto.get('trim_enabled')} (MaintDis={sto.get('maintenance_disabled')}) | 8dot3={sto.get('ntfs_disable_8dot3')} | SysMain={sto.get('sysmain_status')} | MemComp={sto.get('mmagent', {}).get('memory_compression')} | RAPID={sto.get('samsung_rapid', {}).get('active')}",
    ]
    for v in sto.get("volumes", []):
        warn = " [LOW SPACE <20%!]" if v.get("low_space_warning") else ""
        lines.append(f"  Drive {v.get('drive')} : {v.get('free_gb')} / {v.get('size_gb')} GB free ({v.get('free_percent')}%){warn}")
    lines.extend(
        [
            f"Network    : TCPv4 Retrans={tcp4.get('retransmit_percent')}% ({tcp4.get('status')}) | RSC={g_net.get('rsc')} | RSS={g_net.get('rss')} | PCF={g_net.get('packet_coalescing_filter')} | AutoTune={g_net.get('autotuning_level')} | NICReady={net.get('nic_low_latency_ready')} | ActiveVPNs={net.get('active_vpn_count')}",
            f"OS Hygiene : FTH_Enabled={anti_a.get('fth_enabled')} (ShimmedApps={len(anti_a.get('fth_shimmed_apps', []))}) | Hiberboot={report.get('os', {}).get('hiberboot_enabled')} | WU_ExcludeDrivers={report.get('os', {}).get('wu_exclude_drivers_policy')}",
            f"Workloads  : WSL2={wl.get('wsl2_service')} (vmmem={wl.get('wsl2_vmmem_running')}, net={wl.get('wslconfig', {}).get('networking_mode')}) | Docker={wl.get('docker_installed')} | VBS={wl.get('vbs_running')} | HVCI={wl.get('hvci_running')}",
            f"Anti-Cheat : Vanguard={ac.get('riot_vanguard_present')} (hvci_locked={ac.get('hvci_locked')}) | EAC={ac.get('easy_anti_cheat')} | BattlEye={ac.get('battleye')}",
            f"AMD Probe  : ZenStates-Core={amd_t.get('zenstates_core_dll_found')} | PawnIO={amd_t.get('pawnio_installed')} ({amd_t.get('pawnio_state')}) | Capable={amd_t.get('zenstates_pawnio_capable')} | SMUReadyInShell={amd_t.get('smu_ready_in_current_shell')}{elev_hint}",
            f"Tools      : " + ", ".join(f"{k}={'OK' if v.get('installed') else 'Missing'}" for k, v in tools.items()),
            f"Suggested  : Profile={flags.get('suggested_profile')}",
        ]
    )
    for w in cpu.get("topology_warnings", []):
        lines.append(f"WARNING    : {w}")
    for nw in net.get("transport_warnings", []):
        lines.append(f"NET WARN   : {nw}")
    for aw in report.get("anti_pattern_warnings", []):
        lines.append(f"ANTI-EX    : {aw}")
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

    def test_tcp_retransmissions_and_vpn_hol_blocking(self) -> None:
        crit = evaluate_tcp_retransmissions(1_212_931, 22_477)
        self.assertTrue(crit["hol_blocking_risk"])
        self.assertEqual(crit["status"], "critical_hol_blocking")
        self.assertGreater(crit["retransmit_percent"], 1.8)

        tiny = evaluate_tcp_retransmissions(52, 4)
        self.assertFalse(tiny["hol_blocking_risk"])
        self.assertEqual(tiny["status"], "low_sample")

        net_eval = evaluate_network_posture(
            {
                "tcp_ipv4": {"segments_sent": 100_000, "segments_retransmitted": 1_850},
                "tcp_ipv6": {"segments_sent": 40, "segments_retransmitted": 2},
                "global_stack": {
                    "rsc": "Disabled",
                    "rss": "Enabled",
                    "packet_coalescing_filter": "Disabled",
                    "autotuning_level": "Normal",
                },
                "physical_ethernet_nics": [
                    {
                        "name": "Ethernet",
                        "description": "Intel(R) Ethernet Controller (3) I225-V",
                        "status": "Up",
                        "ipv4_metric": 25,
                        "wdf_idle_in_working_state": 0,
                        "ndis_class": {"*InterruptModeration": "0", "ITR": "0", "*IdleRestriction": "1", "*ReceiveBuffers": "2048"},
                        "tcp_interface": {"TcpAckFrequency": 1, "TCPNoDelay": 1, "TcpDelAckTicks": 0},
                        "bindings": {"ms_pacer": True, "ms_lldp": False},
                    }
                ],
                "vpn_tunnels": [
                    {
                        "name": "LUCKY_VPN",
                        "description": "WireGuard Tunnel",
                        "status": "Up",
                        "ipv4_connected": True,
                        "ipv4_metric": 5,
                        "nl_mtu": 1420,
                        "outbound_packet_errors": 583,
                        "received_discarded_packets": 0,
                    }
                ],
                "wifi_adapters": [{"name": "Wi-Fi", "description": "Intel Wi-Fi 6E AX210", "status": "Disconnected"}],
            }
        )
        self.assertTrue(net_eval["nic_low_latency_ready"])
        self.assertTrue(net_eval["vpn_metric_hijack"])
        self.assertTrue(net_eval["vpn_packet_error_or_mtu_risk"])
        self.assertTrue(net_eval["concurrent_wifi_while_ethernet_up"])
        self.assertGreaterEqual(len(net_eval["transport_warnings"]), 3)

    def test_anti_pattern_damage_detection(self) -> None:
        damaged_net = {
            "global_stack": {"rss": "Disabled", "autotuning_level": "Disabled"},
            "physical_ethernet_nics": [
                {
                    "name": "Ethernet",
                    "description": "Intel(R) Ethernet Controller I226-V",
                    "status": "Up",
                    "ndis_class": {"*IdleRestriction": "0", "*ReceiveBuffers": "128"},
                    "bindings": {"ms_pacer": False},
                }
            ],
        }
        details, warnings = evaluate_anti_pattern_damage(
            os_raw={
                "vulnerable_driver_blocklist_enable": 0,
                "bcd_useplatformclock": True,
                "fth_enabled": 1,
                "fth_shimmed_apps": ["cs2.exe", "valorant.exe"],
            },
            storage_raw={"maintenance_disabled": 1},
            gamebar_raw={"presence_writer_activation_type": 0},
            anti_raw={
                "rwdrv_present": True,
                "gpu_disable_dynamic_pstate": True,
                "msisadrv_start": 4,
                "renamed_system_binaries": ["mcupdate_AuthenticAMD.dlll"],
            },
            network_section=damaged_net,
            cpu_class="dual_ccd_x3d",
        )
        self.assertTrue(details["damage_detected"])
        self.assertTrue(details["vulnerable_driver_blocklist_disabled"])
        self.assertTrue(details["rwdrv_present"])
        self.assertTrue(details["gamebar_presence_writer_disabled"])
        self.assertTrue(details["maintenance_disabled_killing_trim"])
        self.assertTrue(details["rss_disabled"])
        self.assertTrue(details["autotuning_disabled"])
        self.assertTrue(details["ms_pacer_unbound"])
        self.assertTrue(details["bcd_useplatformclock"])
        self.assertTrue(details["intel_idle_restriction_inverted_zero"])
        self.assertTrue(details["nic_rx_buffers_shrunk"])
        self.assertGreaterEqual(len(warnings), 12)

        # Clean baseline produces zero anti-pattern warnings
        clean_details, clean_warnings = evaluate_anti_pattern_damage(
            os_raw={"vulnerable_driver_blocklist_enable": 1, "bcd_useplatformclock": False, "fth_enabled": 0, "fth_shimmed_apps": []},
            storage_raw={"maintenance_disabled": 0},
            gamebar_raw={"presence_writer_activation_type": 1},
            anti_raw={"rwdrv_present": False, "gpu_disable_dynamic_pstate": False, "msisadrv_start": 0, "renamed_system_binaries": []},
            network_section={
                "global_stack": {"rss": "Enabled", "autotuning_level": "Normal"},
                "physical_ethernet_nics": [
                    {
                        "name": "Ethernet",
                        "description": "Intel(R) Ethernet Controller I225-V",
                        "status": "Up",
                        "ndis_class": {"*IdleRestriction": "1", "*ReceiveBuffers": "2048"},
                        "bindings": {"ms_pacer": True},
                    }
                ],
            },
            cpu_class="dual_ccd_x3d",
        )
        self.assertFalse(clean_details["damage_detected"])
        self.assertEqual(clean_warnings, [])

    def test_xstate_avx512_smu_elevation_and_orphan_nb_azalia(self) -> None:
        # 1. XState AVX-512 bitmask (0xE0 = bits 5,6,7) via GetEnabledXStateFeatures()
        xs_zen4 = decode_xstate_features(0x8E7, avx2_present=True)
        self.assertTrue(xs_zen4["avx_os_xstate_enabled"])
        self.assertTrue(xs_zen4["avx2_present"])
        self.assertTrue(xs_zen4["avx512_os_xstate_enabled"])
        self.assertEqual(xs_zen4["xstate_mask_hex"], "0x8E7")

        xs_no_avx512 = decode_xstate_features(0x7, avx2_present=True)
        self.assertTrue(xs_no_avx512["avx_os_xstate_enabled"])
        self.assertFalse(xs_no_avx512["avx512_os_xstate_enabled"])

        xs_partial = decode_xstate_features(0x67, avx2_present=True)
        self.assertFalse(xs_partial["avx512_os_xstate_enabled"])

        # 2. Split ZenStates-Core/PawnIO capability vs current-shell SMU readiness
        non_elev = evaluate_amd_telemetry_readiness(
            is_amd_cpu=True,
            zenstates_core_dll_path=r"C:\Tools\ZenTimings\ZenStates-Core.dll",
            pawnio_installed=True,
            pawnio_state="Running (Auto)",
            zentimings_installed=True,
            is_elevated=False,
        )
        self.assertTrue(non_elev["zenstates_pawnio_capable"])
        self.assertTrue(non_elev["elevation_required_for_smu"])
        self.assertFalse(non_elev["smu_ready_in_current_shell"])
        self.assertFalse(non_elev["hvci_ephemeral_umc_spd_smu_ready"])

        elev = evaluate_amd_telemetry_readiness(
            is_amd_cpu=True,
            zenstates_core_dll_path=r"C:\Tools\ZenTimings\ZenStates-Core.dll",
            pawnio_installed=True,
            pawnio_state="Running (Auto)",
            zentimings_installed=True,
            is_elevated=True,
        )
        self.assertTrue(elev["zenstates_pawnio_capable"])
        self.assertTrue(elev["smu_ready_in_current_shell"])
        self.assertTrue(elev["hvci_ephemeral_umc_spd_smu_ready"])

        # 3. Orphan NB Azalia detection when Raphael/Granite Ridge iGPU is disabled with 0 endpoints
        orphan = evaluate_orphan_nb_azalia(
            is_amd_cpu=True,
            has_discrete_gpu=True,
            has_igpu_enabled=False,
            has_amd_dgpu=False,
            nb_azalia_raw={
                "pci_controllers": [
                    {
                        "name": "High Definition Audio Controller",
                        "instance_id": r"PCI\VEN_1002&DEV_1640&SUBSYS_88771043",
                        "status": "OK",
                    }
                ],
                "media_codecs": [
                    {
                        "name": "AMD High Definition Audio Device",
                        "instance_id": r"HDAUDIO\FUNC_01&VEN_1002&DEV_AA01",
                        "status": "OK",
                        "parent_id": r"PCI\VEN_1002&DEV_1640&SUBSYS_88771043",
                        "is_nb_parent": True,
                    }
                ],
                "active_audio_endpoints": 0,
            },
        )
        self.assertTrue(orphan["nb_azalia_controller_active"])
        self.assertTrue(orphan["orphan_nb_azalia_present"])
        self.assertIn("NB Azalia = Disabled", orphan["bios_recommendation"])

        # Radeon discrete GPU HD-Audio (DEV_AB30) with NB Azalia disabled must NOT trigger false positive
        radeon_dgpu_clean = evaluate_orphan_nb_azalia(
            is_amd_cpu=True,
            has_discrete_gpu=True,
            has_igpu_enabled=False,
            has_amd_dgpu=True,
            nb_azalia_raw={
                "pci_controllers": [],
                "media_codecs": [
                    {
                        "name": "AMD High Definition Audio Device",
                        "instance_id": r"HDAUDIO\FUNC_01&VEN_1002&DEV_AA01",
                        "status": "OK",
                        "parent_id": r"PCI\VEN_1002&DEV_AB30&SUBSYS_E4711DA2",
                        "is_nb_parent": False,
                    }
                ],
                "active_audio_endpoints": 0,
            },
        )
        self.assertFalse(radeon_dgpu_clean["orphan_nb_azalia_present"])

        # Active iGPU HDMI monitor audio endpoint must NOT flag orphan
        igpu_in_use = evaluate_orphan_nb_azalia(
            is_amd_cpu=True,
            has_discrete_gpu=True,
            has_igpu_enabled=True,
            has_amd_dgpu=False,
            nb_azalia_raw={
                "pci_controllers": [{"name": "High Definition Audio Controller", "instance_id": r"PCI\VEN_1002&DEV_1640", "status": "OK"}],
                "media_codecs": [],
                "active_audio_endpoints": 1,
            },
        )
        self.assertFalse(igpu_in_use["orphan_nb_azalia_present"])

    def test_schema_version_and_skill_update_probe(self) -> None:
        self.assertEqual(SCHEMA_VERSION, "1.0.4")
        with tempfile.TemporaryDirectory(prefix="sf_audit_upd_test_") as tmp_str:
            tmp_dir = Path(tmp_str)
            mock_skill = tmp_dir / "silicon-forge"
            mock_skill.mkdir(parents=True, exist_ok=True)
            (mock_skill / "SKILL.md").write_text(
                "---\n"
                "name: silicon-forge\n"
                'description: "SiliconForge test skill"\n'
                "metadata:\n"
                '  version: "1.0.4"\n'
                "---\n",
                encoding="utf-8",
            )
            cache_path = tmp_dir / "update_cache.json"

            # 1. Unreachable offline endpoint must never raise and must report update_available=False
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", 0))
            closed_port = sock.getsockname()[1]
            sock.close()
            dead_url = f"http://127.0.0.1:{closed_port}/repos/decoded-brain/SiliconForge/releases/latest"

            saved_pol = os.environ.pop("SILICONFORGE_AUTO_UPDATE", None)
            try:
                offline_status = query_skill_update_status(
                    timeout_sec=0.3,
                    cache_file=cache_path,
                    api_url=dead_url,
                    allow_loopback_test=True,
                    current_skill_dir=mock_skill,
                )
                self.assertEqual(offline_status["current_version"], "1.0.4")
                self.assertFalse(offline_status["update_available"])
                self.assertTrue(offline_status["offline"])
                self.assertEqual(offline_status["policy"], "auto")
                self.assertEqual(offline_status["update_cmd"], "python scripts/auto_updater.py ensure-latest")

                # 2. Fresh TTL cache hit reporting newer v1.0.5 release
                cache_path.write_text(
                    json.dumps(
                        {
                            "schema_version": "1.0.4",
                            "api_url": dead_url,
                            "checked_at_epoch": time.time(),
                            "checked_at_utc": "2026-12-14T12:00:00Z",
                            "tag_name": "v1.0.5",
                            "latest_version": "1.0.5",
                            "zipball_url": f"http://127.0.0.1:{closed_port}/zipball/v1.0.5.zip",
                        }
                    ),
                    encoding="utf-8",
                )
                cached_status = query_skill_update_status(
                    timeout_sec=0.3,
                    cache_file=cache_path,
                    api_url=dead_url,
                    allow_loopback_test=True,
                    current_skill_dir=mock_skill,
                )
                self.assertEqual(cached_status["current_version"], "1.0.4")
                self.assertEqual(cached_status["latest_version"], "1.0.5")
                self.assertTrue(cached_status["update_available"])
                self.assertTrue(cached_status["cached"])
                self.assertFalse(cached_status["offline"])
                self.assertEqual(cached_status["update_cmd"], "python scripts/auto_updater.py ensure-latest")
            finally:
                if saved_pol is not None:
                    os.environ["SILICONFORGE_AUTO_UPDATE"] = saved_pol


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
