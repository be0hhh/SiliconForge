#!/usr/bin/env python3
"""
SiliconForge Universal Stress-Test Orchestrator & Crash-Forensics CLI.

Zero-external-dependency Python 3 CLI supporting AMD & Intel CPUs/RAM and
NVIDIA, AMD Radeon, & Intel Arc GPUs:
  - check-tools: Auto-discovers OCCT.exe, y-cruncher.exe, MSIAfterburner.exe,
    and ZenTimings.exe; prints approved winget / official portable release
    commands when missing (refusing to certify final OC stability without heavy
    stress tools).
  - occt-core-cycle-config: Generates OCCT 17 CpuOnlyOcct schedules (1 Min/Core,
    1 Thread/Core, Normal, Variable — covering all 16+ physical cores inside
    OCCT Personal's 60-minute cap) and GPU 3D Adaptive Variable (20->100%) +
    VRAM (85%) schedules.
  - parse-occt-crash: Parses %TEMP%\\OCCT\\State\\schedule_execution*.json across
    soft math errors and Kernel-Power 41 hard resets to pinpoint the exact
    failing physical core #N and compute deterministic CO / V-F step-backs
    (+10 hard reset, +8..10 sustained errors, +6..8 handoff micro-errors).
  - ycruncher-cmd: Computes safe memory allocation clamp(floor(FreeRAM*0.80), 16, 46)
    GiB and builds headless VT3 FFTv4 N63 SVT SNT BKT CLI commands.
  - parse-ycruncher-log: Detects both mathematical failures and silent FFTv4
    iter-0 vs iter-1+ throughput drops (FCLK/IMC link-retry or DIMM thermal soak).
  - check-whea: Read-only query of Microsoft-Windows-WHEA-Logger count since
    LastBootUpTime (enforcing WHEA == 0).
"""

from __future__ import annotations

import argparse
import copy
import ctypes
import json
import math
import os
import pathlib
import re
import shutil
import subprocess
import sys
from collections import Counter
from typing import Any


# ============================================================================
# Tool Auto-Discovery Catalog & Approved Installation Instructions
# ============================================================================
TOOL_SPECS: dict[str, dict[str, Any]] = {
    "occt": {
        "exe_names": ["OCCT.exe"],
        "required_for": ["cpu_stability", "gpu_3d_vram_stability"],
        "install_cmd": "winget install --id OCBase.OCCT.Personal -e",
        "official_url": "https://www.ocbase.com/download",
    },
    "y_cruncher": {
        "exe_names": ["y-cruncher.exe"],
        "required_for": ["ram_imc_fclk_stability", "cpu_avx_multicore_stability"],
        "install_cmd": "Download official portable archive from GitHub: Mysticial/y-cruncher/releases",
        "official_url": "http://www.numberworld.org/y-cruncher/",
    },
    "msi_afterburner": {
        "exe_names": ["MSIAfterburner.exe"],
        "required_for": ["gpu_vf_profile_persistence", "gpu_software_fan_curve"],
        "install_cmd": "winget install --id Guru3D.Afterburner -e",
        "official_url": "https://www.msi.com/Landing/afterburner/graphics-cards",
    },
    "zentimings": {
        "exe_names": ["ZenTimings.exe"],
        "required_for": ["amd_am4_am5_ddr_divider_audit"],
        "install_cmd": "winget install --id irusanov.ZenTimings -e",
        "official_url": "https://zentimings.com/",
    },
}


def _candidate_search_roots() -> list[pathlib.Path]:
    roots: list[pathlib.Path] = []
    env_vars = ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA", "USERPROFILE")
    for ev in env_vars:
        val = os.environ.get(ev)
        if val:
            p = pathlib.Path(val)
            roots.append(p)
            for sub in ("MSI Afterburner", "OCCT", "ZenTimings", "Programs", "Downloads", "Desktop", "Tools"):
                cand = p / sub
                if cand.exists():
                    roots.append(cand)
    for drive in ("C:", "D:", "E:", "F:", "G:", "H:", "I:", "J:"):
        dp = pathlib.Path(drive + "\\")
        if dp.exists():
            for folder in (
                "Tools",
                "Portable",
                "Portable Programs",
                r"For Windows\Portable Programs",
                "Benchmarks",
                "OC",
            ):
                cp = dp / folder
                if cp.exists():
                    roots.append(cp)
    return roots


def discover_external_tools() -> dict[str, Any]:
    roots = _candidate_search_roots()
    found: dict[str, dict[str, Any]] = {}
    for key, spec in TOOL_SPECS.items():
        exe_path: str | None = None
        for exe_name in spec["exe_names"]:
            w = shutil.which(exe_name)
            if w:
                exe_path = str(pathlib.Path(w).resolve())
                break
        if not exe_path:
            for root in roots:
                for exe_name in spec["exe_names"]:
                    direct = root / exe_name
                    if direct.is_file():
                        exe_path = str(direct.resolve())
                        break
                    # Check one directory level deeper (e.g. y-cruncher v0.8.x\y-cruncher.exe)
                    try:
                        for child in root.iterdir():
                            if child.is_dir():
                                sub_exe = child / exe_name
                                if sub_exe.is_file():
                                    exe_path = str(sub_exe.resolve())
                                    break
                    except OSError:
                        pass
                    if exe_path:
                        break
                if exe_path:
                    break

        found[key] = {
            "installed": exe_path is not None,
            "path": exe_path,
            "required_for": spec["required_for"],
            "approved_install": None if exe_path else spec["install_cmd"],
            "official_url": spec["official_url"],
        }

    cpu_ram_gate_ready = found["occt"]["installed"] and found["y_cruncher"]["installed"]
    gpu_gate_ready = found["occt"]["installed"]
    return {
        "tools": found,
        "cpu_ram_final_stability_gate_ready": cpu_ram_gate_ready,
        "gpu_final_stability_gate_ready": gpu_gate_ready,
        "policy": (
            "NEVER mark any CPU, RAM, or GPU overclock final-verified unless the heavy "
            "stress suite (OCCT + y-cruncher for CPU/RAM; OCCT 3D Adaptive + VRAM for GPU) "
            "has completed with 0 errors and WHEA == 0."
        ),
    }


# ============================================================================
# OCCT 17 Schedule Config Builder (CPU Core Cycling & GPU 3D Adaptive + VRAM)
# ============================================================================
def build_occt_schedule_config(
    profile: str,
    physical_cores: int = 16,
    minutes_per_core: int = 1,
    threads_per_core: int = 1,
    custom_cores: list[int] | None = None,
    duration_minutes: int | None = None,
    vram_percent: int = 85,
    template: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Builds an OCCT 17 OCCT.config.json structure:
      - cpu-core-cycle: CpuOnlyOcct, Large, Auto ISA, Normal, Variable load,
        1 Min/Core, 1 Thread/Core (ensuring all 16+ cores complete inside OCCT
        Personal's 60-minute cap and peak single-thread boost is reached).
        NOTE: StartAtCycle=1 (sets Variable wave #1, NOT core index!).
      - gpu-3d-vram: Combined GpuUnreal (3D Adaptive Variable 20%->100%) +
        Vram (85%), exposing light-load 20..50% UE5 voltage overshoots and P0 GDDR errors.
    """
    if physical_cores < 1:
        raise ValueError("physical_cores must be >= 1")
    vram_pct = max(50, min(95, int(vram_percent)))

    base = copy.deepcopy(template) if template else {"Version": 1210, "SelectedArea": 0, "StabilitySchedule": {"ScheduleType": "Stability", "StabilityCertificateType": "System", "IsPrivate": False, "Periods": [{}]}}
    base["SelectedArea"] = 0
    periods = base.setdefault("StabilitySchedule", {}).setdefault("Periods", [{}])
    if not periods:
        periods.append({})
    period = periods[0]
    period.setdefault("Version", "170020072000")
    period["IsInfinite"] = False

    if profile == "cpu-core-cycle":
        if custom_cores:
            active_set = set(custom_cores)
            adv_type = "Custom"
            est_mins = max(1, len(active_set) * minutes_per_core)
        else:
            active_set = {0}
            adv_type = "CycleAllCores"
            est_mins = physical_cores * minutes_per_core

        total_mins = min(60, duration_minutes if duration_minutes is not None else max(16, est_mins))
        hh, mm = divmod(total_mins, 60)
        period["Duration"] = f"{hh:02d}:{mm:02d}:00"
        period["TestType"] = "CpuOnlyOcct"

        core_configs = [
            {"CoreNumber": i, "State": 2 if i in active_set else 1}
            for i in range(physical_cores)
        ]
        cpu_only_cfg = {
            "DataSet": "Large",
            "OcctInstructionSet": "Auto",
            "LoadType": "Variable",
            "Mode": "Normal",
            "Threads": "Advanced",
            "FixedThreadCount": physical_cores * 2,
            "StartAtCycle": 1,
            "AdvancedThreadConfig": {
                "AdvancedThreadType": adv_type,
                "CycleActiveCoreInterval": int(minutes_per_core),
                "CycleActiveCoreIntervalUnit": "Minutes",
                "CoreConfigs": core_configs,
                "NumThreadsPerGroup": int(threads_per_core),
            },
            "Priority": "Normal",
        }
        period["CpuOnlyOcctConfig"] = cpu_only_cfg
    elif profile in ("gpu-3d-vram", "gpu-3d-adaptive", "gpu-vram"):
        total_mins = min(60, duration_minutes if duration_minutes is not None else 15)
        hh, mm = divmod(total_mins, 60)
        period["Duration"] = f"{hh:02d}:{mm:02d}:00"

        unreal_cfg = {
            "IntensityType": "Variable",
            "SteadyIntensityType": "Extreme",
            "SteadyLoad": 50,
            "VariableIntensityIncreaseIntervalTimeSpan": "00:00:20",
            "VariableIntensityIncreaseStep": 10,
            "VariableMinIntensity": 20,
            "VariableMaxIntensity": 100,
            "SwitchInterval": 500,
            "SwitchFirstIntensity": 25,
            "SwitchSecondIntensity": 100,
            "GpuIndexes": [0],
            "TestAllGpus": False,
            "SelectType": 2,
            "CoilWhinePartition": "SpinningCat",
            "Priority": "Normal",
        }
        vram_cfg = {
            "GpuIndexes": [0],
            "TestAllGpus": False,
            "GpuIndex": 0,
            "MemoryInMiB": 0,
            "MemoryInPercent": vram_pct,
            "MemoryMemUnit": "Percent",
            "SelectType": 2,
            "Priority": "Normal",
        }

        if profile == "gpu-3d-adaptive":
            period["TestType"] = "GpuUnreal"
            period["GpuUnrealConfig"] = unreal_cfg
        elif profile == "gpu-vram":
            period["TestType"] = "Vram"
            period["VramConfig"] = vram_cfg
        else:
            period["TestType"] = "Combined"
            period["GpuUnrealConfig"] = copy.deepcopy(unreal_cfg)
            period["VramConfig"] = copy.deepcopy(vram_cfg)
            comb = period.setdefault("CombinedConfig", {})
            for k in ("CpuOcct", "CpuOnlyOcct", "CpuLinpack", "Memory", "Gpu3d", "GpuCompute"):
                comb[k] = False
            comb["GpuUnreal"] = True
            comb["Vram"] = True
            comb["GpuUnrealConfig"] = unreal_cfg
            comb["VramConfig"] = vram_cfg
    else:
        raise ValueError(f"Unsupported OCCT profile: {profile}")

    return base


# ============================================================================
# OCCT schedule_execution*.json Flight-Recorder Crash Parser
# ============================================================================
def _parse_hhmmss_to_seconds(ts: str | None) -> float:
    if not ts:
        return 0.0
    m = re.match(r"^\s*(\d+):(\d{2}):(\d{2}(?:\.\d+)?)\s*$", str(ts))
    if not m:
        return 0.0
    return int(m.group(1)) * 3600.0 + int(m.group(2)) * 60.0 + float(m.group(3))


def analyze_occt_execution_dict(
    data: dict[str, Any],
    had_kernel_power_41: bool = False,
) -> dict[str, Any]:
    """
    Analyzes a single OCCT schedule_execution*.json payload across soft errors
    and Kernel-Power 41 hard resets, pinpointing physical core #N and returning
    deterministic CO / V-F step-back recommendations:
      - Hard reset (Kernel-Power 41 or abrupt null Ended on active test): +10 CO (+40 mV)
      - Sustained math errors (>5 entries or >3s window): +8..10 CO (+30..40 mV)
      - Handoff micro-errors (1..5 entries within <=3s of core switch): +6..8 CO (+20..25 mV)
    """
    elapsed_str = data.get("Elapsed") or "00:00:00"
    elapsed_sec = _parse_hhmmss_to_seconds(elapsed_str)
    ended = data.get("Ended")
    result_str = str(data.get("Result") or "")
    whea_errors = int(data.get("WheaErrors") or 0)

    # Extract CycleActiveCoreInterval & core count if present in ScheduledTasks
    interval_sec = 60.0
    num_cores = 16
    for st in data.get("ScheduledTasks", []) or []:
        cfg = st.get("CpuOnlyOcctConfig") or st.get("CpuOcctConfig") or {}
        adv = cfg.get("AdvancedThreadConfig") or {}
        if adv.get("CycleActiveCoreInterval"):
            val = float(adv["CycleActiveCoreInterval"])
            unit = str(adv.get("CycleActiveCoreIntervalUnit", "Minutes")).lower()
            interval_sec = val * 60.0 if "min" in unit else val
        if adv.get("CoreConfigs"):
            num_cores = max(1, len(adv["CoreConfigs"]))

    core_error_counts: Counter[int] = Counter()
    core_time_bounds: dict[int, list[float]] = {}
    non_core_errors: list[str] = []
    last_cycled_core: int | None = None

    for entry in data.get("Log", []) or []:
        line = str(entry.get("LineStr") or "")
        etype = str(entry.get("Type") or "")
        t_sec = _parse_hhmmss_to_seconds(entry.get("Time"))
        m_core = re.search(r"physical core #(\d+)", line, flags=re.IGNORECASE)
        if m_core:
            cid = int(m_core.group(1))
            last_cycled_core = cid
            if etype.lower() == "error" or "error" in line.lower():
                core_error_counts[cid] += 1
                if cid not in core_time_bounds:
                    core_time_bounds[cid] = [t_sec, t_sec]
                else:
                    core_time_bounds[cid][0] = min(core_time_bounds[cid][0], t_sec)
                    core_time_bounds[cid][1] = max(core_time_bounds[cid][1], t_sec)
        elif etype.lower() == "error":
            non_core_errors.append(line)

    abrupt_hard_reset = bool(had_kernel_power_41) or (
        not ended and elapsed_sec > 1.0 and result_str.lower() not in ("running", "inprogress")
    )

    recommendations: list[dict[str, Any]] = []
    for cid in sorted(core_error_counts):
        cnt = core_error_counts[cid]
        t0, t1 = core_time_bounds[cid]
        span_s = round(max(0.0, t1 - t0), 2)
        if cnt <= 5 and span_s <= 3.0:
            fault_class = "handoff_micro_error"
            co_step = 6 if cnt <= 2 else 8
            co_range = "+6..+8"
            intel_mv = "+20..+25 mV"
        else:
            fault_class = "sustained_math_error"
            co_step = 10 if cnt >= 25 else 8
            co_range = "+8..+10"
            intel_mv = "+30..+40 mV"
        recommendations.append(
            {
                "physical_core": cid,
                "fault_class": fault_class,
                "error_entries": cnt,
                "error_span_sec": span_s,
                "recommended_amd_co_stepback": f"+{co_step}",
                "amd_co_rule_band": co_range,
                "recommended_intel_vf_stepback": intel_mv,
            }
        )

    if abrupt_hard_reset:
        # Pinpoint exact core active at the final second before reset
        if last_cycled_core is not None and last_cycled_core not in core_error_counts:
            reset_core = last_cycled_core
        elif interval_sec > 0:
            reset_core = int(elapsed_sec // interval_sec) % num_cores
        else:
            reset_core = last_cycled_core if last_cycled_core is not None else 0

        existing = next((r for r in recommendations if r["physical_core"] == reset_core), None)
        if existing:
            existing["fault_class"] = "hard_reset_kernel_power_41"
            existing["recommended_amd_co_stepback"] = "+10"
            existing["amd_co_rule_band"] = "+10"
            existing["recommended_intel_vf_stepback"] = "+40..+50 mV"
        else:
            recommendations.append(
                {
                    "physical_core": reset_core,
                    "fault_class": "hard_reset_kernel_power_41",
                    "error_entries": 0,
                    "error_span_sec": 0.0,
                    "recommended_amd_co_stepback": "+10",
                    "amd_co_rule_band": "+10",
                    "recommended_intel_vf_stepback": "+40..+50 mV",
                    "note": "Pinpointed from last flushed 1s flight-recorder timestamp before power loss; if already >= -5 CO, set to 0.",
                }
            )

    recommendations.sort(key=lambda r: r["physical_core"])
    clean_pass = (
        not abrupt_hard_reset
        and len(recommendations) == 0
        and len(non_core_errors) == 0
        and whea_errors == 0
    )
    return {
        "clean_pass": clean_pass,
        "elapsed": elapsed_str,
        "elapsed_sec": round(elapsed_sec, 1),
        "ended": ended,
        "result": result_str,
        "abrupt_hard_reset": abrupt_hard_reset,
        "whea_errors": whea_errors,
        "failing_cores": recommendations,
        "non_core_errors": non_core_errors[:20],
    }


# ============================================================================
# Headless y-cruncher Sizing, Command Builder & Log Regression Parser
# ============================================================================
class _MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def query_system_free_ram_gib() -> tuple[float, float]:
    """Returns (free_phys_gib, total_phys_gib) via Win32 GlobalMemoryStatusEx (read-only)."""
    if sys.platform != "win32":
        return 32.0, 64.0
    stat = _MEMORYSTATUSEX()
    stat.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
        raise RuntimeError("GlobalMemoryStatusEx failed")
    gib = float(1024**3)
    return round(stat.ullAvailPhys / gib, 2), round(stat.ullTotalPhys / gib, 2)


def compute_ycruncher_alloc_gib(free_ram_gib: float) -> dict[str, Any]:
    """Computes safe y-cruncher allocation: clamp(floor(FreeRAM * 0.80), 16, 46) GiB."""
    raw_80 = math.floor(float(free_ram_gib) * 0.80)
    clamped = max(16, min(46, int(raw_80)))
    return {
        "free_ram_gib": round(float(free_ram_gib), 2),
        "raw_80pct_floor_gib": int(raw_80),
        "allocated_gib": clamped,
        "low_free_ram_warning": float(free_ram_gib) < 20.0,
    }


def build_ycruncher_headless_cmd(
    exe_path: str,
    alloc_gib: int,
    log_path: str,
    per_test_sec: int = 90,
    total_sec: int = 900,
    tests: tuple[str, ...] = ("VT3", "FFTv4", "N63", "SVT", "SNT", "BKT"),
) -> dict[str, Any]:
    argv = [
        exe_path,
        "skip-warnings",
        "pause:-2",
        "colors:0",
        "status:none",
        f"logfile:{log_path}",
        "stress",
        f"-M:{int(alloc_gib)}G",
        f"-D:{int(per_test_sec)}",
        f"-TL:{int(total_sec)}",
        *tests,
    ]
    ps_cmd = (
        f'& "{exe_path}" skip-warnings pause:-2 colors:0 status:none '
        f'logfile:"{log_path}" stress "-M:{int(alloc_gib)}G" -D:{int(per_test_sec)} '
        f"-TL:{int(total_sec)} " + " ".join(tests)
    )
    return {
        "argv": argv,
        "powershell_command": ps_cmd,
        "allocated_gib": int(alloc_gib),
        "per_test_duration_sec": int(per_test_sec),
        "total_duration_sec": int(total_sec),
        "tests": list(tests),
    }


def parse_ycruncher_stress_log(log_text: str, max_fftv4_drop_pct: float = 3.0) -> dict[str, Any]:
    """
    Parses y-cruncher stress log output for:
      1. Hard computation / memory errors (Failed, Error, Exception, Mismatch).
      2. FFTv4 (and VT3) iter-0 vs iter-1+ throughput drop (> max_fftv4_drop_pct),
         catching silent FCLK/IMC link-retry stalls and DIMM tREFI thermal error retries.
    """
    cur_iter = 0
    speeds_by_test: dict[str, list[tuple[int, float]]] = {}
    failed_tests: list[str] = []
    error_lines: list[str] = []

    re_iter = re.compile(r"^\s*Iteration:\s*(\d+)", re.IGNORECASE)
    re_run = re.compile(
        r"^\s*Running\s+([A-Za-z0-9_+-]+):\s*([A-Za-z ]+?)(?:\s+Test Speed:\s*([0-9.]+)\s*\*\s*10\^([+-]?\d+)\s*bits\s*/\s*sec)?\s*$",
        re.IGNORECASE,
    )
    re_hard_err = re.compile(
        r"(?:\bRedundancy Check Failed\b|\bHardware Failure\b|\bCoefficient is out of range\b|\bException\b|\bMismatch\b|\bError:\b)",
        re.IGNORECASE,
    )

    for raw_line in log_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m_it = re_iter.match(line)
        if m_it:
            cur_iter = int(m_it.group(1))
            continue
        m_run = re_run.match(line)
        if m_run:
            tag = m_run.group(1)
            status = m_run.group(2).strip()
            if status.lower() != "passed":
                failed_tests.append(f"{tag}@iter{cur_iter}:{status}")
            if m_run.group(3) and m_run.group(4):
                bps = float(m_run.group(3)) * (10.0 ** int(m_run.group(4)))
                speeds_by_test.setdefault(tag, []).append((cur_iter, bps))
            continue
        if re_hard_err.search(line) and "Stop on Error:" not in line:
            error_lines.append(line)

    fftv4_runs = speeds_by_test.get("FFTv4", [])
    fftv4_regression = False
    fftv4_drop_pct = 0.0
    if len(fftv4_runs) >= 2:
        iter0_bps = fftv4_runs[0][1]
        min_later_bps = min(bps for _, bps in fftv4_runs[1:])
        if iter0_bps > 0:
            fftv4_drop_pct = round(((iter0_bps - min_later_bps) / iter0_bps) * 100.0, 2)
            if fftv4_drop_pct > float(max_fftv4_drop_pct):
                fftv4_regression = True

    vt3_runs = speeds_by_test.get("VT3", [])
    vt3_regression = False
    vt3_drop_pct = 0.0
    if len(vt3_runs) >= 2:
        v0 = vt3_runs[0][1]
        v_min = min(bps for _, bps in vt3_runs[1:])
        if v0 > 0:
            vt3_drop_pct = round(((v0 - v_min) / v0) * 100.0, 2)
            if vt3_drop_pct > float(max_fftv4_drop_pct):
                vt3_regression = True

    total_passes = sum(len(v) for v in speeds_by_test.values())
    ok = (
        total_passes > 0
        and not failed_tests
        and not error_lines
        and not fftv4_regression
        and not vt3_regression
    )
    return {
        "ok": ok,
        "total_completed_subtests": total_passes,
        "failed_tests": failed_tests,
        "error_lines": error_lines,
        "fftv4_speed_regression": fftv4_regression,
        "fftv4_max_drop_pct": fftv4_drop_pct,
        "vt3_speed_regression": vt3_regression,
        "vt3_max_drop_pct": vt3_drop_pct,
        "speeds_bits_per_sec": {
            k: [{"iter": it, "bits_per_sec": round(bps, 3)} for it, bps in v]
            for k, v in speeds_by_test.items()
        },
        "diagnostic_hint": (
            "FFTv4/VT3 throughput dropped across iterations despite 0 hard errors: "
            "suspect DIMM thermal error-retry (drop tREFI 50000 -> 32768 if SPD > 58 C) "
            "or FCLK error-correction link retries (step FCLK back toward 2133/2000 MHz)."
            if (fftv4_regression or vt3_regression)
            else None
        ),
    }


# ============================================================================
# Read-Only Windows WHEA & Kernel-Power 41 Event Log Gate
# ============================================================================
def query_whea_since_boot() -> dict[str, Any]:
    ps_script = (
        "$ErrorActionPreference = 'SilentlyContinue'; "
        "$os = Get-CimInstance Win32_OperatingSystem; "
        "$boot = $os.LastBootUpTime; "
        "$whea = @(Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-WHEA-Logger'; StartTime=$boot}); "
        "$kp41 = @(Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-Kernel-Power'; Id=41} -MaxEvents 5); "
        "$out = [ordered]@{ "
        "  last_boot_utc = $boot.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); "
        "  whea_count_since_boot = $whea.Count; "
        "  whea_events = @($whea | Select-Object -First 10 | ForEach-Object { @{id=$_.Id; time=$_.TimeCreated.ToString('o'); msg=$_.Message} }); "
        "  recent_kernel_power_41 = @($kp41 | ForEach-Object { @{time=$_.TimeCreated.ToString('o')} }) "
        "}; "
        "$out | ConvertTo-Json -Depth 4 -Compress"
    )
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        raise RuntimeError(f"WHEA PowerShell query failed: {proc.stderr.strip()}")
    parsed = json.loads(proc.stdout.strip())
    parsed["pass_gate"] = int(parsed.get("whea_count_since_boot", -1)) == 0
    return parsed


# ============================================================================
# CLI Subcommands
# ============================================================================
def cmd_check_tools(_args: argparse.Namespace) -> int:
    print(json.dumps(discover_external_tools(), indent=2))
    return 0


def cmd_occt_core_cycle_config(args: argparse.Namespace) -> int:
    template: dict[str, Any] | None = None
    if args.template:
        tp = pathlib.Path(args.template)
        template = json.loads(tp.read_text(encoding="utf-8"))
    custom_cores = [int(x.strip()) for x in args.cores.split(",") if x.strip()] if args.cores else None

    cfg = build_occt_schedule_config(
        profile=args.profile,
        physical_cores=args.physical_cores,
        minutes_per_core=args.minutes_per_core,
        threads_per_core=args.threads_per_core,
        custom_cores=custom_cores,
        duration_minutes=args.duration_minutes,
        vram_percent=args.vram_percent,
        template=template,
    )
    if args.out:
        out_p = pathlib.Path(args.out)
        if out_p.exists():
            bak_p = out_p.with_suffix(out_p.suffix + ".bak")
            if not bak_p.exists():
                shutil.copy2(out_p, bak_p)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        print(json.dumps({"ok": True, "profile": args.profile, "written_path": str(out_p.resolve())}, indent=2))
    else:
        print(json.dumps(cfg, indent=2))
    return 0


def cmd_parse_occt_crash(args: argparse.Namespace) -> int:
    if args.json_file:
        target_files = [pathlib.Path(args.json_file)]
    else:
        state_dir = (
            pathlib.Path(args.state_dir)
            if args.state_dir
            else (pathlib.Path(os.environ.get("TEMP", "")) / "OCCT" / "State")
        )
        if not state_dir.exists():
            print(json.dumps({"ok": False, "error": f"OCCT State folder not found: {state_dir}"}, indent=2))
            return 1
        target_files = sorted(state_dir.glob("schedule_execution*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        if not target_files:
            print(json.dumps({"ok": False, "error": f"No schedule_execution*.json files in {state_dir}"}, indent=2))
            return 1

    reports = []
    for fp in target_files[: max(1, args.max_files)]:
        data = json.loads(fp.read_text(encoding="utf-8"))
        rep = analyze_occt_execution_dict(data, had_kernel_power_41=args.kernel_power_41)
        rep["file"] = str(fp)
        reports.append(rep)

    print(json.dumps({"ok": True, "latest": reports[0], "history": reports}, indent=2))
    return 0


def cmd_ycruncher_cmd(args: argparse.Namespace) -> int:
    if args.free_ram_gib is not None:
        free_gib, total_gib = float(args.free_ram_gib), None
    else:
        free_gib, total_gib = query_system_free_ram_gib()
    sizing = compute_ycruncher_alloc_gib(free_gib)
    sizing["total_ram_gib"] = total_gib

    discovered = discover_external_tools()["tools"]["y_cruncher"]["path"]
    exe = args.exe or discovered or "y-cruncher.exe"
    cmd_info = build_ycruncher_headless_cmd(
        exe_path=exe,
        alloc_gib=sizing["allocated_gib"],
        log_path=args.logfile,
        per_test_sec=args.per_test_sec,
        total_sec=args.total_sec,
    )
    print(json.dumps({"ok": True, "ram_sizing": sizing, "command": cmd_info}, indent=2))
    return 0


def cmd_parse_ycruncher_log(args: argparse.Namespace) -> int:
    chosen = args.logfile or args.logfile_pos
    if not chosen:
        raise ValueError("Provide a y-cruncher log path either positionally or via --logfile.")
    log_p = pathlib.Path(chosen)
    txt = log_p.read_text(encoding="utf-8", errors="replace")
    res = parse_ycruncher_stress_log(txt, max_fftv4_drop_pct=args.max_drop_pct)
    res["logfile"] = str(log_p)
    print(json.dumps(res, indent=2))
    return 0 if res["ok"] else 2


def cmd_check_whea(_args: argparse.Namespace) -> int:
    res = query_whea_since_boot()
    print(json.dumps(res, indent=2))
    return 0 if res.get("pass_gate") else 2


# ============================================================================
# 100% Offline, Read-Only Self-Test (--self-test)
# ============================================================================
def run_self_test() -> int:
    # 1. Verify RAM sizing math: clamp(floor(FreeRAM * 0.80), 16, 46)
    s_norm = compute_ycruncher_alloc_gib(50.2)
    assert s_norm["allocated_gib"] == 40 and not s_norm["low_free_ram_warning"]
    s_high = compute_ycruncher_alloc_gib(62.0)
    assert s_high["allocated_gib"] == 46
    s_low = compute_ycruncher_alloc_gib(14.5)
    assert s_low["allocated_gib"] == 16 and s_low["low_free_ram_warning"]

    cmd = build_ycruncher_headless_cmd("y-cruncher.exe", s_norm["allocated_gib"], "ycruncher_stress.log")
    assert cmd["tests"] == ["VT3", "FFTv4", "N63", "SVT", "SNT", "BKT"]
    assert "-M:40G" in cmd["argv"] and "pause:-2" in cmd["argv"]

    # 2. Verify OCCT schedule builder (CPU 1m/core 1T/core Variable <= 60m cap, plus GPU 3D Adaptive + VRAM 85%)
    cpu_cfg = build_occt_schedule_config("cpu-core-cycle", physical_cores=16, minutes_per_core=1, threads_per_core=1)
    p0 = cpu_cfg["StabilitySchedule"]["Periods"][0]
    assert p0["TestType"] == "CpuOnlyOcct" and p0["Duration"] == "00:16:00"
    adv = p0["CpuOnlyOcctConfig"]["AdvancedThreadConfig"]
    assert p0["CpuOnlyOcctConfig"]["LoadType"] == "Variable"
    assert p0["CpuOnlyOcctConfig"]["Mode"] == "Normal"
    assert adv["CycleActiveCoreInterval"] == 1 and adv["NumThreadsPerGroup"] == 1
    assert len(adv["CoreConfigs"]) == 16

    gpu_cfg = build_occt_schedule_config("gpu-3d-vram", vram_percent=85)
    gp0 = gpu_cfg["StabilitySchedule"]["Periods"][0]
    assert gp0["TestType"] == "Combined"
    assert gp0["CombinedConfig"]["GpuUnreal"] is True and gp0["CombinedConfig"]["Vram"] is True
    assert gp0["GpuUnrealConfig"]["IntensityType"] == "Variable"
    assert gp0["GpuUnrealConfig"]["VariableMinIntensity"] == 20
    assert gp0["GpuUnrealConfig"]["VariableMaxIntensity"] == 100
    assert gp0["VramConfig"]["MemoryInPercent"] == 85

    gpu_3d_only = build_occt_schedule_config("gpu-3d-adaptive", duration_minutes=15)
    g3d0 = gpu_3d_only["StabilitySchedule"]["Periods"][0]
    assert g3d0["TestType"] == "GpuUnreal" and g3d0["Duration"] == "00:15:00"
    assert g3d0["GpuUnrealConfig"]["IntensityType"] == "Variable"
    assert g3d0["GpuUnrealConfig"]["VariableMinIntensity"] == 20
    assert g3d0["GpuUnrealConfig"]["VariableMaxIntensity"] == 100
    assert "CombinedConfig" not in g3d0

    gpu_vram_only = build_occt_schedule_config("gpu-vram", vram_percent=90, duration_minutes=15)
    gvr0 = gpu_vram_only["StabilitySchedule"]["Periods"][0]
    assert gvr0["TestType"] == "Vram" and gvr0["Duration"] == "00:15:00"
    assert gvr0["VramConfig"]["MemoryInPercent"] == 90
    assert gvr0["VramConfig"]["MemoryMemUnit"] == "Percent"
    assert "CombinedConfig" not in gvr0

    # 3. Verify synthetic OCCT crash JSON parsing across soft errors, handoff errors, and Kernel-Power 41 hard reset
    synth_occt_crash = {
        "Elapsed": "00:13:03",
        "Ended": None,
        "Result": "Aborted",
        "WheaErrors": 0,
        "ScheduledTasks": [{"CpuOnlyOcctConfig": p0["CpuOnlyOcctConfig"]}],
        "Log": [
            {"Time": "00:09:05", "Type": "Error", "LineStr": "CPU - 12 error(s) found on physical core #9 - logical core #18"}
            for _ in range(30)
        ]
        + [
            {"Time": "00:09:48", "Type": "Error", "LineStr": "CPU - 4 error(s) found on physical core #9 - logical core #18"},
            {"Time": "00:12:00", "Type": "Error", "LineStr": "CPU - 1 error(s) found on physical core #12 - logical core #24"},
            {"Time": "00:12:01", "Type": "Error", "LineStr": "CPU - 1 error(s) found on physical core #12 - logical core #24"},
            {"Time": "00:12:02", "Type": "Error", "LineStr": "CPU - 1 error(s) found on physical core #12 - logical core #24"},
        ],
    }
    crash_rep = analyze_occt_execution_dict(synth_occt_crash, had_kernel_power_41=True)
    assert not crash_rep["clean_pass"] and crash_rep["abrupt_hard_reset"]
    by_core = {c["physical_core"]: c for c in crash_rep["failing_cores"]}
    assert by_core[9]["fault_class"] == "sustained_math_error" and by_core[9]["amd_co_rule_band"] == "+8..+10"
    assert by_core[12]["fault_class"] == "handoff_micro_error" and by_core[12]["amd_co_rule_band"] == "+6..+8"
    assert by_core[13]["fault_class"] == "hard_reset_kernel_power_41" and by_core[13]["recommended_amd_co_stepback"] == "+10"

    # 4. Verify y-cruncher log parser (clean vs silent FFTv4 thermal/FCLK speed drop vs hard math failure)
    clean_log = (
        "Iteration: 0  Total Elapsed Time: 4.8 seconds\n"
        "Running FFTv4: Passed  Test Speed:  2.91 * 10^09  bits / sec\n"
        "Running VT3: Passed  Test Speed:  1.39 * 10^10  bits / sec\n"
        "Iteration: 1  Total Elapsed Time: 549.0 seconds\n"
        "Running FFTv4: Passed  Test Speed:  2.98 * 10^09  bits / sec\n"
        "Running VT3: Passed  Test Speed:  1.40 * 10^10  bits / sec\n"
    )
    r_clean = parse_ycruncher_stress_log(clean_log)
    assert r_clean["ok"] and not r_clean["fftv4_speed_regression"]

    reg_log = (
        "Iteration: 0  Total Elapsed Time: 4.8 seconds\n"
        "Running FFTv4: Passed  Test Speed:  2.95 * 10^09  bits / sec\n"
        "Iteration: 1  Total Elapsed Time: 549.0 seconds\n"
        "Running FFTv4: Passed  Test Speed:  2.62 * 10^09  bits / sec\n"
    )
    r_reg = parse_ycruncher_stress_log(reg_log)
    assert not r_reg["ok"] and r_reg["fftv4_speed_regression"] and r_reg["fftv4_max_drop_pct"] > 10.0

    err_log = (
        "Iteration: 0  Total Elapsed Time: 4.8 seconds\n"
        "Running VT3: Failed\n"
        "Redundancy Check Failed on Logical Core 7\n"
    )
    r_err = parse_ycruncher_stress_log(err_log)
    assert not r_err["ok"] and len(r_err["failed_tests"]) == 1

    print(
        json.dumps(
            {
                "self_test": "PASSED",
                "system_mutations": 0,
                "verified": [
                    "ycruncher_ram_sizing_clamp_16_46_gib",
                    "occt_1min_1thread_core_cycle_and_gpu_3d_adaptive_vram_combined_builder",
                    "occt_crash_json_parser_sustained_handoff_kp41",
                    "ycruncher_log_parser_errors_and_fftv4_speed_regression",
                ],
            },
            indent=2,
        )
    )
    return 0


# ============================================================================
# Argument Parser
# ============================================================================
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="stress_orchestrator.py",
        description="SiliconForge universal OCCT, y-cruncher & WHEA stress-test orchestrator and crash analyzer.",
    )
    p.add_argument("--self-test", action="store_true", help="Run offline synthetic OCCT/y-cruncher/RAM unit tests.")
    p.add_argument("--check-tools", action="store_true", help="Alias for the check-tools subcommand.")

    sub = p.add_subparsers(dest="subcommand")

    sub.add_parser("check-tools", help="Auto-discover OCCT, y-cruncher, MSI Afterburner, and ZenTimings.")

    p_oc = sub.add_parser(
        "occt-core-cycle-config",
        help="Generate OCCT 17 CPU Core-Cycling or GPU 3D Adaptive / VRAM / Combined schedule JSON.",
    )
    p_oc.add_argument(
        "--profile",
        choices=["cpu-core-cycle", "gpu-3d-vram", "gpu-3d-adaptive", "gpu-vram"],
        default="cpu-core-cycle",
    )
    p_oc.add_argument("--physical-cores", type=int, default=os.cpu_count() // 2 if os.cpu_count() else 16)
    p_oc.add_argument("--minutes-per-core", type=int, default=1, help="Interval per physical core (default: 1 min).")
    p_oc.add_argument("--threads-per-core", type=int, default=1, help="Threads per core (1 forces peak single-core boost).")
    p_oc.add_argument("--cores", help="Optional comma-separated physical core indices for Custom targeted re-test.")
    p_oc.add_argument("--duration-minutes", type=int, help="Explicit total duration in minutes (<= 60 for OCCT Personal).")
    p_oc.add_argument("--vram-percent", type=int, default=85, help="GPU VRAM test allocation percentage (default: 85).")
    p_oc.add_argument("--template", help="Optional existing OCCT.config.json to merge schedule into.")
    p_oc.add_argument("--out", help="Optional output path (creates .bak if target exists; prints to stdout if omitted).")

    p_pc = sub.add_parser("parse-occt-crash", help="Parse %%TEMP%%\\OCCT\\State\\schedule_execution*.json after errors/reset.")
    p_pc.add_argument("--state-dir", help="Override %%TEMP%%\\OCCT\\State folder path.")
    p_pc.add_argument("--json-file", help="Parse a specific schedule_executionN.json file.")
    p_pc.add_argument("--max-files", type=int, default=5, help="Maximum rotating ring-buffer JSON files to inspect.")
    p_pc.add_argument("--kernel-power-41", action="store_true", help="Flag that a Kernel-Power 41 hard reset occurred.")

    p_yc = sub.add_parser("ycruncher-cmd", help="Compute safe 80%% FreeRAM allocation and headless y-cruncher CLI command.")
    p_yc.add_argument("--exe", help="Explicit path to y-cruncher.exe.")
    p_yc.add_argument("--free-ram-gib", type=float, help="Override live FreePhysicalMemory GiB for offline calculation.")
    p_yc.add_argument("--logfile", default="ycruncher_stress.log", help="Target stress log filename.")
    p_yc.add_argument("--per-test-sec", type=int, default=90, help="Seconds per algorithm (-D:90).")
    p_yc.add_argument("--total-sec", type=int, default=900, help="Total stress soak seconds (-TL:900).")

    p_yl = sub.add_parser("parse-ycruncher-log", help="Parse y-cruncher log for errors and FFTv4 iter-0 vs iter-1 speed drops.")
    p_yl.add_argument("logfile_pos", nargs="?", help="Optional positional path to y-cruncher stress log file.")
    p_yl.add_argument("--logfile", help="Path to y-cruncher stress log file.")
    p_yl.add_argument("--max-drop-pct", type=float, default=3.0, help="Max allowed FFTv4/VT3 iteration speed drop %%.")

    sub.add_parser("check-whea", help="Read-only query of Microsoft-Windows-WHEA-Logger count since LastBootUpTime.")

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()
    if args.check_tools:
        return cmd_check_tools(args)

    dispatch = {
        "check-tools": cmd_check_tools,
        "occt-core-cycle-config": cmd_occt_core_cycle_config,
        "parse-occt-crash": cmd_parse_occt_crash,
        "ycruncher-cmd": cmd_ycruncher_cmd,
        "parse-ycruncher-log": cmd_parse_ycruncher_log,
        "check-whea": cmd_check_whea,
    }
    fn = dispatch.get(args.subcommand)
    if fn is None:
        parser.print_help()
        return 1
    try:
        return fn(args)
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
