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
    OCCT Personal's 60-minute cap) with true 3-state physical core exclusion
    (State=0 Excluded on non-selected cores, preventing minute-2 rotation onto
    CCD1, and --custom-mode cycle|all-active), plus GPU 3D Adaptive Variable
    (20->100%) + VRAM (85%) schedules.
  - parse-occt-crash: Parses %TEMP%\\OCCT\\State\\schedule_execution*.json across
    soft math errors and Kernel-Power 41 hard resets to pinpoint the exact
    failing physical core #N and compute deterministic CO / V-F step-backs.
  - ycruncher-cmd: Requires a 16 GiB minimum within 80% of free RAM (46 GiB cap) and builds headless VT3 FFTv4 N63 SVT SNT BKT CLI commands.
  - parse-ycruncher-log: Detects both mathematical failures and silent FFTv4
    iter-0 vs iter-1+ throughput drops (FCLK/IMC link-retry or DIMM thermal soak).
  - ycruncher-bench-cmd & parse-ycruncher-pi: Resolves y-cruncher's direct ISA
    worker binary (Binaries\\*.exe) and emits CCD-affinity-pinned Chudnovsky Pi
    commands ('cmd /c start "" /b /wait /affinity <MASK> "<Binaries_exe>" bench <digits> -od:0',
    strictly omitting -PF:none and -NW), then compares baseline vs test compute/wall
    seconds to catch silent Zen 4/5 DLDO clock stretching at WHEA == 0.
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
import statistics
import subprocess
import sys
from collections import Counter
from typing import Any

sys.dont_write_bytecode = True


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
        "required_for": ["ram_imc_fclk_stability", "cpu_avx_multicore_stability", "dldo_pi_stretch_verification"],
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

VALID_PI_DIGITS = ("100m", "250m", "500m", "1b", "2.5b")
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _find_steam_occt(drives: list[pathlib.Path]) -> str | None:
    """Probe exact OCCT paths only; never add Steam libraries to general tool discovery."""
    for drive in drives:
        for base in (drive, drive / "Program Files (x86)", drive / "Program Files"):
            for library in ("Steam", "SteamLibrary"):
                exe = base / library / "steamapps" / "common" / "OCCT" / "OCCT.exe"
                try:
                    # Reject junctions and links before descending into a redirected (possibly remote) path.
                    if sys.platform == "win32" and any(
                        part.lstat().st_file_attributes & 0x400  # FILE_ATTRIBUTE_REPARSE_POINT
                        for part in (*reversed(exe.parents), exe)
                    ):
                        continue
                    if exe.is_file():
                        return str(exe)
                except OSError:
                    continue
    return None


def _candidate_search_roots() -> tuple[list[pathlib.Path], list[pathlib.Path]]:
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
    fixed_drives: list[pathlib.Path] = []
    for drive in ("C:", "D:", "E:", "F:", "G:", "H:", "I:", "J:"):
        dp = pathlib.Path(drive + "\\")
        drive_type = ctypes.windll.kernel32.GetDriveTypeW(str(dp)) if sys.platform == "win32" else 0
        if drive_type == 4:  # DRIVE_REMOTE
            continue
        if dp.exists():
            if drive_type == 3:  # DRIVE_FIXED
                fixed_drives.append(dp)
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
    return roots, fixed_drives


def discover_external_tools() -> dict[str, Any]:
    roots, fixed_drives = _candidate_search_roots()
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

        if key == "occt" and not exe_path:
            exe_path = _find_steam_occt(fixed_drives)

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
# OCCT 17 Schedule Config Builder (3-State Physical Core Exclusion & GPU Gates)
# ============================================================================
def build_occt_schedule_config(
    profile: str,
    physical_cores: int = 16,
    minutes_per_core: int = 1,
    threads_per_core: int = 1,
    custom_cores: list[int] | None = None,
    custom_mode: str = "cycle",
    duration_minutes: int | None = None,
    vram_percent: int = 85,
    template: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Builds an OCCT 17 OCCT.config.json structure:
      - cpu-core-cycle: CpuOnlyOcct, Large, Auto ISA, Normal, Variable load,
        1 Min/Core, 1 Thread/Core.
        OCCT 17 3-State CoreConfigs semantics:
          State = 2 (✓): Active immediately on Cycle 1
          State = 1 (➜): Cycle-Eligible Standby (load rotates onto these cores on minute 2+)
          State = 0 (✕): Excluded / Disabled completely
        When custom_cores is provided:
          - Non-selected cores ALWAYS receive State = 0 (never State = 1!).
          - custom_mode == 'cycle': first selected core gets State = 2, remaining selected
            cores get State = 1, excluded cores get State = 0.
          - custom_mode == 'all-active': all selected cores get State = 2 simultaneously,
            excluded cores get State = 0.
      - gpu-3d-vram / gpu-3d-adaptive / gpu-vram: GpuUnreal (3D Adaptive Variable 20%->100%)
        and/or Vram (85%), exposing partial-load voltage overshoots and P0 GDDR errors.
    """
    if physical_cores < 1:
        raise ValueError("physical_cores must be >= 1")
    cmode = (custom_mode or "cycle").strip().lower()
    if cmode not in ("cycle", "all-active"):
        raise ValueError(f"Unsupported custom_mode: {custom_mode!r} (expected 'cycle' or 'all-active')")
    vram_pct = max(50, min(95, int(vram_percent)))

    base = (
        copy.deepcopy(template)
        if template
        else {
            "Version": 1210,
            "SelectedArea": 0,
            "StabilitySchedule": {
                "ScheduleType": "Stability",
                "StabilityCertificateType": "System",
                "IsPrivate": False,
                "Periods": [{}],
            },
        }
    )
    base["SelectedArea"] = 0
    periods = base.setdefault("StabilitySchedule", {}).setdefault("Periods", [{}])
    if not periods:
        periods.append({})
    period = periods[0]
    period.setdefault("Version", "170020072000")
    period["IsInfinite"] = False

    if profile == "cpu-core-cycle":
        if custom_cores:
            ordered_custom = list(dict.fromkeys(int(c) for c in custom_cores))
            out_of_range = [c for c in ordered_custom if c < 0 or c >= physical_cores]
            if out_of_range:
                raise ValueError(
                    f"custom_cores {out_of_range} out of range for physical_cores={physical_cores} (valid: 0..{physical_cores - 1})"
                )
            selected_set = set(ordered_custom)
            adv_type = "Custom"
            est_mins = max(1, len(selected_set) * minutes_per_core)
            first_core = ordered_custom[0]
            core_configs = []
            for i in range(physical_cores):
                if i not in selected_set:
                    state = 0  # Excluded (✕) — never rotate load onto excluded CCD!
                elif cmode == "all-active":
                    state = 2  # All selected cores active simultaneously (✓)
                else:
                    state = 2 if i == first_core else 1  # Cycle selected subset [2, 1, 1, ...]
                core_configs.append({"CoreNumber": i, "State": state})
        else:
            adv_type = "CycleAllCores"
            est_mins = physical_cores * minutes_per_core
            core_configs = [
                {"CoreNumber": i, "State": 2 if i == 0 else 1}
                for i in range(physical_cores)
            ]

        total_mins = min(60, duration_minutes if duration_minutes is not None else max(16, est_mins))
        hh, mm = divmod(total_mins, 60)
        period["Duration"] = f"{hh:02d}:{mm:02d}:00"
        period["TestType"] = "CpuOnlyOcct"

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

    # Extract CycleActiveCoreInterval & eligible (State != 0) core sequence if present in ScheduledTasks
    interval_sec = 60.0
    eligible_cores: list[int] = list(range(16))
    for st in data.get("ScheduledTasks", []) or []:
        cfg = st.get("CpuOnlyOcctConfig") or st.get("CpuOcctConfig") or {}
        adv = cfg.get("AdvancedThreadConfig") or {}
        if adv.get("CycleActiveCoreInterval"):
            val = float(adv["CycleActiveCoreInterval"])
            unit = str(adv.get("CycleActiveCoreIntervalUnit", "Minutes")).lower()
            interval_sec = val * 60.0 if "min" in unit else val
        if adv.get("CoreConfigs"):
            active_first = [int(c["CoreNumber"]) for c in adv["CoreConfigs"] if int(c.get("State", 1)) == 2]
            standby_next = [int(c["CoreNumber"]) for c in adv["CoreConfigs"] if int(c.get("State", 1)) == 1]
            combined = active_first + standby_next
            if combined:
                eligible_cores = combined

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
        elif interval_sec > 0 and eligible_cores:
            slot_idx = int(elapsed_sec // interval_sec) % len(eligible_cores)
            reset_core = eligible_cores[slot_idx]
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
# Headless y-cruncher Sizing, Stress Builder, Direct Binaries\ Pi Bench & Parsers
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
        raise RuntimeError("Free RAM detection requires Windows Python; use --free-ram-gib for offline sizing.")
    stat = _MEMORYSTATUSEX()
    stat.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
        raise RuntimeError("GlobalMemoryStatusEx failed")
    gib = float(1024**3)
    return stat.ullAvailPhys / gib, stat.ullTotalPhys / gib


def query_os_avx512_xstate_enabled() -> bool:
    """Zero-elevation Win32 GetEnabledXStateFeatures() & 0xE0 == 0xE0 check for AVX-512."""
    if sys.platform != "win32":
        return False
    try:
        fn = ctypes.windll.kernel32.GetEnabledXStateFeatures
        fn.restype = ctypes.c_uint64
        fn.argtypes = []
        mask = int(fn())
        return (mask & 0xE0) == 0xE0
    except Exception:
        return False


def compute_ycruncher_alloc_gib(free_ram_gib: float) -> dict[str, Any]:
    """Refuse the preset if its minimum exceeds the free-memory budget."""
    if not math.isfinite(free_ram_gib) or free_ram_gib < 0:
        raise ValueError("Free RAM must be a non-negative finite GiB value.")
    # Don't round a reading just below 20 GiB up to the eligibility threshold.
    numerator, denominator = free_ram_gib.as_integer_ratio()
    budget = (numerator * 4) // (denominator * 5)
    if budget < 16:
        raise ValueError("This 16 GiB preset needs at least 20 GiB free RAM to stay within the 80% budget.")
    return {
        "free_ram_gib": free_ram_gib,
        "raw_80pct_floor_gib": budget,
        "allocated_gib": min(46, budget),
        "low_free_ram_warning": False,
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


def parse_affinity_mask_value(
    affinity_mask: str | int | None,
    ccd_index: int = 0,
    physical_cores: int = 16,
    ccd_count: int | None = None,
    smt_enabled: bool = True,
) -> dict[str, Any]:
    """
    Parses an explicit hex/int affinity mask (e.g. '0xFFFF' or 'FFFF') or computes
    the exact target CCD logical processor mask dynamically (e.g. 0xFFFF for 8C/16T
    CCD0, 0xFFFF0000 for 8C/16T CCD1, 0x0FFF for 6C/12T CCD0).
    """
    if affinity_mask is not None and str(affinity_mask).strip():
        raw = str(affinity_mask).strip()
        clean_hex = raw[2:] if raw.lower().startswith("0x") else raw
        try:
            mask_int = int(clean_hex, 16)
        except ValueError as exc:
            raise ValueError(f"Invalid hex affinity mask {affinity_mask!r}; expected hex like 'FFFF' or '0xFFFF'") from exc
    else:
        pcores = max(1, int(physical_cores))
        ccds = int(ccd_count) if ccd_count is not None else (2 if pcores >= 12 else 1)
        if ccd_index < 0 or ccd_index >= ccds:
            raise ValueError(f"ccd_index={ccd_index} out of range for ccd_count={ccds}")
        cores_per_ccd = max(1, pcores // ccds)
        threads_per_ccd = cores_per_ccd * (2 if smt_enabled else 1)
        mask_int = ((1 << threads_per_ccd) - 1) << (ccd_index * threads_per_ccd)

    if mask_int <= 0:
        raise ValueError("Affinity mask must have at least 1 logical processor bit set (> 0)")

    mask_hex = f"{mask_int:X}"
    thread_count = bin(mask_int).count("1")
    return {
        "mask_int": mask_int,
        "mask_hex": mask_hex,
        "mask_0x": f"0x{mask_int:04X}",
        "logical_threads": thread_count,
    }


def select_ycruncher_worker_binary(
    ycruncher_exe_or_dir: str | pathlib.Path | None,
    isa_hint: str | None = None,
    proc_identifier: str | None = None,
    avx512_enabled: bool | None = None,
) -> dict[str, Any]:
    """
    Resolves the direct ISA-specific worker executable inside y-cruncher's 'Binaries\\'
    directory so 'start /affinity <MASK>' strictly binds the real compute worker rather
    than racing against y-cruncher.exe's child-process spawn.
    """
    avx512 = query_os_avx512_xstate_enabled() if avx512_enabled is None else bool(avx512_enabled)
    ident = (proc_identifier if proc_identifier is not None else os.environ.get("PROCESSOR_IDENTIFIER", "")).upper()

    is_amd = "AMD" in ident
    m_fam = re.search(r"FAMILY\s+(\d+)", ident)
    cpu_family = int(m_fam.group(1)) if m_fam else (25 if is_amd else 6)

    if isa_hint and isa_hint.strip():
        hint_up = isa_hint.strip().upper()
        preferred_tags = [hint_up]
    elif is_amd:
        if cpu_family >= 26 and avx512:
            preferred_tags = ["24-ZN5", "22-ZN4", "18-CNL", "17-SKX", "19-ZN2", "14-BDW"]
        elif cpu_family == 25 and avx512:
            preferred_tags = ["22-ZN4", "18-CNL", "17-SKX", "19-ZN2", "14-BDW"]
        else:
            preferred_tags = ["19-ZN2", "17-ZN1", "14-BDW", "13-HSW", "11-SNB"]
    else:
        if avx512:
            preferred_tags = ["18-CNL", "17-SKX", "14-BDW", "13-HSW", "11-SNB"]
        else:
            preferred_tags = ["14-BDW", "13-HSW", "11-SNB", "08-NHM", "05-A64"]

    if ycruncher_exe_or_dir is None:
        return {
            "worker_exe": r"Binaries\22-ZN4 ~ Kizuna.exe" if (is_amd and avx512) else r"Binaries\14-BDW ~ Kurumi.exe",
            "resolved_from_binaries_dir": False,
            "avx512_enabled": avx512,
            "preferred_tags": preferred_tags,
        }

    p = pathlib.Path(ycruncher_exe_or_dir)
    if p.parent.name.lower() == "binaries" or (p.is_file() and p.name.lower() != "y-cruncher.exe"):
        return {
            "worker_exe": str(p),
            "resolved_from_binaries_dir": True,
            "avx512_enabled": avx512,
            "preferred_tags": preferred_tags,
        }

    base_dir = p if p.is_dir() else p.parent
    bin_dir = base_dir / "Binaries"
    if bin_dir.is_dir():
        exes = sorted(bin_dir.glob("*.exe"))
        for tag in preferred_tags:
            for cand in exes:
                if tag in cand.name.upper():
                    return {
                        "worker_exe": str(cand.resolve()),
                        "resolved_from_binaries_dir": True,
                        "avx512_enabled": avx512,
                        "preferred_tags": preferred_tags,
                    }
        if exes:
            safe_exes = [
                c for c in exes if avx512 or not any(t in c.name.upper() for t in ("ZN4", "ZN5", "SKX", "CNL"))
            ]
            chosen = (safe_exes or exes)[-1]
            return {
                "worker_exe": str(chosen.resolve()),
                "resolved_from_binaries_dir": True,
                "avx512_enabled": avx512,
                "preferred_tags": preferred_tags,
            }

    return {
        "worker_exe": str(p),
        "resolved_from_binaries_dir": False,
        "avx512_enabled": avx512,
        "preferred_tags": preferred_tags,
    }


def build_ycruncher_bench_cmd(
    worker_exe: str,
    digits: str = "500m",
    affinity_mask: str | int | None = None,
    ccd_index: int = 0,
    physical_cores: int = 16,
    threads: int | None = None,
    logfile: str | None = None,
) -> dict[str, Any]:
    """
    Generates a deterministic, non-hanging CCD-pinned y-cruncher Pi benchmark command:
      cmd /c start "" /b /wait /affinity <MASK> "<Binaries_exe>" bench <digits> -od:0
    Never emits -PF:none (which forces 1-thread 3.1% efficiency) or -NW (invalid bench
    flag that stalls on an interactive prompt when stdout is redirected).
    """
    dig = str(digits).strip().lower()
    if dig not in VALID_PI_DIGITS:
        raise ValueError(f"Unsupported Pi digit preset {digits!r}; expected one of {VALID_PI_DIGITS}")

    mask_info = parse_affinity_mask_value(
        affinity_mask=affinity_mask,
        ccd_index=ccd_index,
        physical_cores=physical_cores,
    )
    mask_hex = mask_info["mask_hex"]

    td_suffix = f" -TD:{int(threads)}" if threads is not None else ""
    core_cmd = f'cmd /c start "" /b /wait /affinity {mask_hex} "{worker_exe}" bench {dig} -od:0{td_suffix}'
    headless_redirect_cmd = (
        f'cmd /c "start "" /b /wait /affinity {mask_hex} "{worker_exe}" skip-warnings bench {dig}'
        f' -TD:{int(threads) if threads is not None else mask_info["logical_threads"]} -od:0 < NUL'
        + (f' > "{logfile}" 2>&1"' if logfile else '"')
    )

    assert "-PF:none" not in core_cmd and "-NW" not in core_cmd
    assert "-PF:none" not in headless_redirect_cmd and "-NW" not in headless_redirect_cmd

    return {
        "worker_exe": worker_exe,
        "digits": dig,
        "affinity_mask_hex": mask_hex,
        "affinity_mask_0x": mask_info["mask_0x"],
        "logical_threads": int(threads) if threads is not None else mask_info["logical_threads"],
        "command": core_cmd,
        "headless_batch_command": headless_redirect_cmd,
        "logfile": logfile,
    }


def parse_ycruncher_pi_output(log_text: str) -> dict[str, Any]:
    """
    Extracts Computation Time, Start-to-End Wall Time, CPU Utilization %, and
    Multi-Threading Efficiency % from y-cruncher Pi bench console stdout or .txt files.
    """
    clean_txt = ANSI_ESCAPE_RE.sub("", log_text or "")
    comp_matches = [
        float(m.group(1))
        for m in re.finditer(r"(?:Total\s+)?Computation\s+Time\s*:\s*([0-9]+(?:\.[0-9]+)?)\s*seconds", clean_txt, re.I)
    ]
    wall_matches = [
        float(m.group(1))
        for m in re.finditer(
            r"(?:Start-to-End\s+Wall\s+Time|Total\s+Time|Wall\s+Time)\s*:\s*([0-9]+(?:\.[0-9]+)?)\s*seconds",
            clean_txt,
            re.I,
        )
    ]
    util_matches = [
        float(m.group(1))
        for m in re.finditer(r"CPU\s+Utilization\s*:\s*([0-9]+(?:\.[0-9]+)?)\s*%", clean_txt, re.I)
    ]
    eff_matches = [
        float(m.group(1))
        for m in re.finditer(r"Multi-Threading\s+Efficiency\s*:\s*([0-9]+(?:\.[0-9]+)?)\s*%", clean_txt, re.I)
    ]
    mt_none = bool(re.search(r"Multi-Threading\s*:\s*None\b", clean_txt, re.I))

    re_err = re.compile(
        r"(?:\bRedundancy Check Failed\b|\bHardware Failure\b|\bCoefficient is out of range\b|\bException\b|\bMismatch\b|\bEncountered an error\b)",
        re.IGNORECASE,
    )
    hard_errors = [ln.strip() for ln in clean_txt.splitlines() if re_err.search(ln)]

    single_thread_trap = mt_none or (bool(eff_matches) and min(eff_matches) < 15.0)
    return {
        "runs_parsed": max(len(comp_matches), len(wall_matches)),
        "comp_seconds_runs": [round(x, 4) for x in comp_matches],
        "wall_seconds_runs": [round(x, 4) for x in wall_matches],
        "median_comp_sec": round(statistics.median(comp_matches), 4) if comp_matches else None,
        "best_comp_sec": round(min(comp_matches), 4) if comp_matches else None,
        "median_wall_sec": round(statistics.median(wall_matches), 4) if wall_matches else None,
        "best_wall_sec": round(min(wall_matches), 4) if wall_matches else None,
        "median_cpu_utilization_pct": round(statistics.median(util_matches), 2) if util_matches else None,
        "median_mt_efficiency_pct": round(statistics.median(eff_matches), 2) if eff_matches else None,
        "single_thread_pf_none_trap": single_thread_trap,
        "hard_errors": hard_errors,
    }


def compare_ycruncher_pi_runs(
    baseline_comp_sec: float | None,
    test_comp_sec: float | None,
    baseline_wall_sec: float | None = None,
    test_wall_sec: float | None = None,
    max_regression_pct: float = 1.5,
    whea_count: int = 0,
    hard_errors: list[str] | None = None,
    single_thread_trap: bool = False,
    baseline_set_mhz: float | None = None,
    test_set_mhz: float | None = None,
    baseline_eff_mhz: float | None = None,
    test_eff_mhz: float | None = None,
) -> dict[str, Any]:
    """
    Compares baseline vs test y-cruncher Pi compute/wall seconds to catch silent
    Zen 4/5 DLDO clock stretching (where requested SetClock rises while true
    EffectiveClock and Pi throughput drop by -2..14% with WHEA == 0).
    """
    errs = list(hard_errors or [])
    comp_slowdown_pct: float | None = None
    throughput_delta_pct: float | None = None
    if baseline_comp_sec is not None and test_comp_sec is not None and baseline_comp_sec > 0 and test_comp_sec > 0:
        comp_slowdown_pct = round(((test_comp_sec - baseline_comp_sec) / baseline_comp_sec) * 100.0, 2)
        throughput_delta_pct = round(((baseline_comp_sec / test_comp_sec) - 1.0) * 100.0, 2)

    wall_slowdown_pct: float | None = None
    if baseline_wall_sec is not None and test_wall_sec is not None and baseline_wall_sec > 0 and test_wall_sec > 0:
        wall_slowdown_pct = round(((test_wall_sec - baseline_wall_sec) / baseline_wall_sec) * 100.0, 2)

    if comp_slowdown_pct is None and wall_slowdown_pct is None:
        raise ValueError(
            "Both baseline and test compute (or wall) seconds are required to evaluate DLDO clock stretching."
        )

    primary_slowdown_pct = comp_slowdown_pct if comp_slowdown_pct is not None else wall_slowdown_pct
    assert primary_slowdown_pct is not None

    smu_stretch_widening_mhz: float | None = None
    fake_mhz_inflation = False
    if (
        baseline_set_mhz is not None
        and test_set_mhz is not None
        and baseline_eff_mhz is not None
        and test_eff_mhz is not None
    ):
        base_gap = baseline_set_mhz - baseline_eff_mhz
        test_gap = test_set_mhz - test_eff_mhz
        smu_stretch_widening_mhz = round(test_gap - base_gap, 2)
        if test_set_mhz > baseline_set_mhz and test_eff_mhz < baseline_eff_mhz:
            fake_mhz_inflation = True

    smu_stretch_flag = (
        smu_stretch_widening_mhz is not None
        and smu_stretch_widening_mhz > 15.0
        and test_eff_mhz is not None
        and baseline_eff_mhz is not None
        and test_eff_mhz < baseline_eff_mhz
    )
    time_stretch_flag = primary_slowdown_pct > float(max_regression_pct)
    clock_stretching_detected = (not single_thread_trap) and (time_stretch_flag or smu_stretch_flag)

    if errs or whea_count > 0:
        classification = "hard_compute_or_whea_failure"
    elif single_thread_trap:
        classification = "single_thread_pf_none_trap"
    elif clock_stretching_detected:
        classification = (
            "severe_dldo_clock_stretching" if primary_slowdown_pct >= 5.0 else "mild_dldo_micro_stretching"
        )
    else:
        classification = "unstretched_pass"

    pass_gate = (
        len(errs) == 0
        and int(whea_count) == 0
        and not single_thread_trap
        and not clock_stretching_detected
    )

    remediation: str | None = None
    if single_thread_trap:
        remediation = "Remove '-PF:none' from y-cruncher invocation and pass '-TD:<CCD_THREADS>' so multi-threading stays enabled."
    elif clock_stretching_detected:
        remediation = (
            "Silent DLDO clock stretching detected (real Pi compute throughput regressed while WHEA == 0"
            + (" and requested SetClock inflated higher" if fake_mhz_inflation else "")
            + "): effective core voltage breached the ~1.004 V DLDO floor. Step the CCD Curve Optimizer vector "
            "back +2..+4 points toward 0 to the last unstretched peak stage."
        )
    elif errs or whea_count > 0:
        remediation = "Hard computation error or WHEA logged: step back Curve Optimizer +6..+10 points and re-verify IMC/DRAM stability."

    return {
        "ok": pass_gate,
        "pass_gate": pass_gate,
        "classification": classification,
        "dldo_clock_stretching_detected": clock_stretching_detected,
        "silent_whea_zero_stretch": bool(clock_stretching_detected and int(whea_count) == 0 and not errs),
        "fake_setclock_inflation_detected": fake_mhz_inflation,
        "max_allowed_regression_pct": float(max_regression_pct),
        "baseline_comp_sec": baseline_comp_sec,
        "test_comp_sec": test_comp_sec,
        "comp_slowdown_pct": comp_slowdown_pct,
        "throughput_delta_pct": throughput_delta_pct,
        "baseline_wall_sec": baseline_wall_sec,
        "test_wall_sec": test_wall_sec,
        "wall_slowdown_pct": wall_slowdown_pct,
        "smu_stretch_widening_mhz": smu_stretch_widening_mhz,
        "whea_count": int(whea_count),
        "hard_errors": errs,
        "remediation": remediation,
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
WHEA_QUERY = r"""
$ErrorActionPreference = 'Stop'
function Read-Events([hashtable]$Filter, [int]$Limit = 0) {
    $params = @{FilterHashtable=$Filter; ErrorAction='Stop'}
    if ($Limit -gt 0) { $params.MaxEvents = $Limit }
    try { Get-WinEvent @params }
    catch {
        # An empty successful query is not the same as denied access or a missing log.
        if (($_.FullyQualifiedErrorId -split ',')[0] -ne 'NoMatchingEventsFound') { throw }
    }
}
$boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
if ($null -eq $boot) { throw 'Boot time unavailable' }
$whea = @(Read-Events @{LogName='System'; ProviderName='Microsoft-Windows-WHEA-Logger'; StartTime=$boot})
$kp41 = @(Read-Events @{LogName='System'; ProviderName='Microsoft-Windows-Kernel-Power'; Id=41} 5)
[ordered]@{
    last_boot_utc = $boot.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    whea_count_since_boot = $whea.Count
    whea_events = @($whea | Select-Object -First 10 | ForEach-Object {
        @{id=$_.Id; time=$_.TimeCreated.ToString('o'); msg=$_.Message}
    })
    recent_kernel_power_41 = @($kp41 | ForEach-Object { @{time=$_.TimeCreated.ToString('o')} })
} | ConvertTo-Json -Depth 4 -Compress
"""


def query_whea_since_boot() -> dict[str, Any]:
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", WHEA_QUERY],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        raise RuntimeError(f"WHEA PowerShell query failed: {proc.stderr.strip()}")
    try:
        parsed = json.loads(proc.stdout.strip())
    except json.JSONDecodeError as exc:
        raise RuntimeError("WHEA query returned malformed JSON") from exc
    if not isinstance(parsed, dict) or not parsed.get("last_boot_utc"):
        raise RuntimeError("WHEA query returned no boot time")
    count = parsed.get("whea_count_since_boot")
    if type(count) is not int or count < 0 or not isinstance(parsed.get("whea_events"), list):
        raise RuntimeError("Missing or invalid WHEA measurements")
    if len(parsed["whea_events"]) != min(count, 10):
        raise RuntimeError("Inconsistent WHEA count and sample")
    parsed["pass_gate"] = count == 0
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
        custom_mode=args.custom_mode,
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
        print(
            json.dumps(
                {
                    "ok": True,
                    "profile": args.profile,
                    "custom_mode": args.custom_mode if custom_cores else None,
                    "written_path": str(out_p.resolve()),
                },
                indent=2,
            )
        )
    else:
        print(json.dumps(cfg, indent=2))
    return 0


def cmd_parse_occt_crash(args: argparse.Namespace) -> int:
    manual_gui_hint = (
        "OCCT 17 writes schedule_execution*.json only for Stability Schedule runs; "
        "interactive manual tab runs do not emit schedule_execution JSON unless started via Stability Schedule."
    )
    if args.json_file:
        target_files = [pathlib.Path(args.json_file)]
    else:
        state_dir = (
            pathlib.Path(args.state_dir)
            if args.state_dir
            else (pathlib.Path(os.environ.get("TEMP", "")) / "OCCT" / "State")
        )
        if not state_dir.exists():
            print(
                json.dumps(
                    {"ok": False, "error": f"OCCT State folder not found: {state_dir}", "hint": manual_gui_hint},
                    indent=2,
                )
            )
            return 1
        target_files = sorted(state_dir.glob("schedule_execution*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        if not target_files:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "error": f"No schedule_execution*.json files in {state_dir}",
                        "hint": manual_gui_hint,
                    },
                    indent=2,
                )
            )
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


def cmd_ycruncher_bench_cmd(args: argparse.Namespace) -> int:
    discovered = None if args.exe else discover_external_tools()["tools"]["y_cruncher"]["path"]
    worker_info = select_ycruncher_worker_binary(
        ycruncher_exe_or_dir=args.exe or discovered,
        isa_hint=args.isa_hint,
    )
    bench_info = build_ycruncher_bench_cmd(
        worker_exe=worker_info["worker_exe"],
        digits=args.digits,
        affinity_mask=args.affinity_mask,
        ccd_index=args.ccd_index,
        physical_cores=args.physical_cores,
        threads=args.threads,
        logfile=args.logfile,
    )
    print(
        json.dumps(
            {
                "ok": True,
                "worker_resolution": worker_info,
                **bench_info,
            },
            indent=2,
        )
    )
    return 0


def cmd_parse_ycruncher_pi(args: argparse.Namespace) -> int:
    base_parsed: dict[str, Any] | None = None
    test_parsed: dict[str, Any] | None = None

    if args.baseline_log:
        bp = pathlib.Path(args.baseline_log)
        base_parsed = parse_ycruncher_pi_output(bp.read_text(encoding="utf-8", errors="replace"))
        base_parsed["logfile"] = str(bp)

    chosen_test_log = args.test_log or args.test_log_pos
    if chosen_test_log:
        tp = pathlib.Path(chosen_test_log)
        test_parsed = parse_ycruncher_pi_output(tp.read_text(encoding="utf-8", errors="replace"))
        test_parsed["logfile"] = str(tp)

    base_comp = (
        float(args.baseline_comp_sec)
        if args.baseline_comp_sec is not None
        else (base_parsed["median_comp_sec"] if base_parsed else None)
    )
    base_wall = (
        float(args.baseline_wall_sec)
        if args.baseline_wall_sec is not None
        else (base_parsed["median_wall_sec"] if base_parsed else None)
    )
    test_comp = (
        float(args.test_comp_sec)
        if args.test_comp_sec is not None
        else (test_parsed["median_comp_sec"] if test_parsed else None)
    )
    test_wall = (
        float(args.test_wall_sec)
        if args.test_wall_sec is not None
        else (test_parsed["median_wall_sec"] if test_parsed else None)
    )

    # Single-log parse mode if no baseline was supplied
    if base_comp is None and base_wall is None and test_parsed is not None:
        single_ok = (
            test_parsed["runs_parsed"] > 0
            and not test_parsed["hard_errors"]
            and not test_parsed["single_thread_pf_none_trap"]
        )
        out_single = {
            "ok": single_ok,
            "mode": "single_log_extract",
            "parsed": test_parsed,
        }
        print(json.dumps(out_single, indent=2))
        return 0 if single_ok else 2

    combined_errors: list[str] = []
    if base_parsed:
        combined_errors.extend(base_parsed["hard_errors"])
    if test_parsed:
        combined_errors.extend(test_parsed["hard_errors"])
    st_trap = bool((base_parsed and base_parsed["single_thread_pf_none_trap"]) or (test_parsed and test_parsed["single_thread_pf_none_trap"]))

    cmp_res = compare_ycruncher_pi_runs(
        baseline_comp_sec=base_comp,
        test_comp_sec=test_comp,
        baseline_wall_sec=base_wall,
        test_wall_sec=test_wall,
        max_regression_pct=args.max_regression_pct,
        whea_count=args.whea_count,
        hard_errors=combined_errors,
        single_thread_trap=st_trap,
        baseline_set_mhz=args.baseline_set_mhz,
        test_set_mhz=args.test_set_mhz,
        baseline_eff_mhz=args.baseline_eff_mhz,
        test_eff_mhz=args.test_eff_mhz,
    )
    cmp_res["baseline_log_summary"] = base_parsed
    cmp_res["test_log_summary"] = test_parsed
    print(json.dumps(cmp_res, indent=2))
    return 0 if cmp_res["pass_gate"] else 2


def cmd_check_whea(_args: argparse.Namespace) -> int:
    res = query_whea_since_boot()
    print(json.dumps(res, indent=2))
    return 0 if res.get("pass_gate") else 2


# ============================================================================
# 100% Offline, Read-Only Self-Test (--self-test)
# ============================================================================
def run_self_test() -> int:
    import tempfile

    # 1. Reject missing or insufficient memory before generating a runnable command.
    s_norm = compute_ycruncher_alloc_gib(50.2)
    assert s_norm["allocated_gib"] == 40 and not s_norm["low_free_ram_warning"]
    s_high = compute_ycruncher_alloc_gib(62.0)
    assert s_high["allocated_gib"] == 46
    assert compute_ycruncher_alloc_gib(20.0)["allocated_gib"] == 16
    assert compute_ycruncher_alloc_gib(57.5)["allocated_gib"] == 46
    from contextlib import redirect_stderr, redirect_stdout
    from io import StringIO
    from unittest.mock import patch

    for free in ("-1", "0", "14.5", "19.99999", "nan", "inf", None):
        args = ["ycruncher-cmd"] + (["--free-ram-gib", free] if free is not None else [])
        out, err = StringIO(), StringIO()
        with patch.object(sys, "platform", "linux"), redirect_stdout(out), redirect_stderr(err):
            rc = main(args)
        assert rc != 0 and not out.getvalue()
        error = json.loads(err.getvalue())
        assert error["ok"] is False and "command" not in error
        assert ("Windows Python" if free is None else "RAM") in error["error"]

    cmd = build_ycruncher_headless_cmd("y-cruncher.exe", s_norm["allocated_gib"], "ycruncher_stress.log")
    assert cmd["tests"] == ["VT3", "FFTv4", "N63", "SVT", "SNT", "BKT"]
    assert "-M:40G" in cmd["argv"] and "pause:-2" in cmd["argv"]

    # 2. Verify OCCT 17 schedule builder: CycleAllCores + Custom 3-state State=0 exclusion (cycle & all-active) + GPU
    cpu_cfg = build_occt_schedule_config("cpu-core-cycle", physical_cores=16, minutes_per_core=1, threads_per_core=1)
    p0 = cpu_cfg["StabilitySchedule"]["Periods"][0]
    assert p0["TestType"] == "CpuOnlyOcct" and p0["Duration"] == "00:16:00"
    adv = p0["CpuOnlyOcctConfig"]["AdvancedThreadConfig"]
    assert p0["CpuOnlyOcctConfig"]["LoadType"] == "Variable"
    assert p0["CpuOnlyOcctConfig"]["Mode"] == "Normal"
    assert adv["AdvancedThreadType"] == "CycleAllCores"
    assert adv["CycleActiveCoreInterval"] == 1 and adv["NumThreadsPerGroup"] == 1
    assert [c["State"] for c in adv["CoreConfigs"]] == [2] + [1] * 15

    # Critical v1.0.4 fix: --cores 0,1,2,3,4,5,6,7 MUST set CCD1 cores 8..15 to State=0 (Excluded), NEVER State=1!
    ccd0_cycle = build_occt_schedule_config(
        "cpu-core-cycle",
        physical_cores=16,
        custom_cores=[0, 1, 2, 3, 4, 5, 6, 7],
        custom_mode="cycle",
    )
    cc_cycle = ccd0_cycle["StabilitySchedule"]["Periods"][0]["CpuOnlyOcctConfig"]["AdvancedThreadConfig"]["CoreConfigs"]
    assert [c["State"] for c in cc_cycle[:8]] == [2, 1, 1, 1, 1, 1, 1, 1]
    assert [c["State"] for c in cc_cycle[8:]] == [0] * 8

    ccd0_all = build_occt_schedule_config(
        "cpu-core-cycle",
        physical_cores=16,
        custom_cores=[0, 1, 2, 3, 4, 5, 6, 7],
        custom_mode="all-active",
        duration_minutes=15,
    )
    cc_all = ccd0_all["StabilitySchedule"]["Periods"][0]["CpuOnlyOcctConfig"]["AdvancedThreadConfig"]["CoreConfigs"]
    assert [c["State"] for c in cc_all[:8]] == [2] * 8
    assert [c["State"] for c in cc_all[8:]] == [0] * 8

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
    assert "CombinedConfig" not in g3d0

    gpu_vram_only = build_occt_schedule_config("gpu-vram", vram_percent=90, duration_minutes=15)
    gvr0 = gpu_vram_only["StabilitySchedule"]["Periods"][0]
    assert gvr0["TestType"] == "Vram" and gvr0["Duration"] == "00:15:00"
    assert gvr0["VramConfig"]["MemoryInPercent"] == 90
    assert "CombinedConfig" not in gvr0

    with tempfile.TemporaryDirectory(prefix="sf_occt_") as tmp:
        drive = pathlib.Path(tmp)
        common = drive / "Steam" / "steamapps" / "common"
        (common / "Other").mkdir(parents=True)
        (common / "Other" / "OCCT.exe").touch()
        direct = common / "OCCT" / "OCCT.exe"
        direct.mkdir(parents=True)
        assert _find_steam_occt([drive]) is None
        direct.rmdir()
        # Leave earlier fixtures in place to verify deterministic precedence.
        for base in (drive / "Program Files" / "Steam", drive / "Program Files (x86)" / "Steam",
                     drive / "SteamLibrary", drive / "Steam"):
            exe = base / "steamapps" / "common" / "OCCT" / "OCCT.exe"
            exe.parent.mkdir(parents=True, exist_ok=True)
            exe.touch()
            assert _find_steam_occt([drive]) == str(exe)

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

    # 4. Verify y-cruncher stress log parser (clean vs silent FFTv4 thermal/FCLK speed drop vs hard math failure)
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

    # 5. Verify ycruncher-bench-cmd ISA worker binary selection, CCD affinity mask, and zero -PF:none / -NW
    with tempfile.TemporaryDirectory(prefix="sf_yc_bin_") as tmpd:
        yc_root = pathlib.Path(tmpd)
        (yc_root / "y-cruncher.exe").write_bytes(b"MZ")
        bdir = yc_root / "Binaries"
        bdir.mkdir()
        (bdir / "14-BDW ~ Kurumi.exe").write_bytes(b"MZ")
        zn4_exe = bdir / "22-ZN4 ~ Kizuna.exe"
        zn4_exe.write_bytes(b"MZ")
        (bdir / "24-ZN5 ~ Komari.exe").write_bytes(b"MZ")

        sel_zn4 = select_ycruncher_worker_binary(
            yc_root / "y-cruncher.exe",
            proc_identifier="AMD64 Family 25 Model 97 Stepping 2, AuthenticAMD",
            avx512_enabled=True,
        )
        assert pathlib.Path(sel_zn4["worker_exe"]).name == "22-ZN4 ~ Kizuna.exe"

        sel_no_avx512 = select_ycruncher_worker_binary(
            yc_root / "y-cruncher.exe",
            proc_identifier="AMD64 Family 25 Model 97 Stepping 2, AuthenticAMD",
            avx512_enabled=False,
        )
        assert pathlib.Path(sel_no_avx512["worker_exe"]).name == "14-BDW ~ Kurumi.exe"

        bcmd = build_ycruncher_bench_cmd(sel_zn4["worker_exe"], digits="500M", affinity_mask="0xFFFF")
        assert bcmd["command"] == f'cmd /c start "" /b /wait /affinity FFFF "{sel_zn4["worker_exe"]}" bench 500m -od:0'
        assert "-PF:none" not in bcmd["command"] and "-NW" not in bcmd["command"]
        assert bcmd["logical_threads"] == 16

    # 6. Verify parse-ycruncher-pi DLDO silent clock-stretching detection (WHEA == 0, SetClock up, Pi slower)
    base_pi_txt = (
        "Benchmark:            500,000,000 Digits of Pi\n"
        "Multi-Threading:      Push Pool\n"
        "Total Computation Time:   6.865 seconds\n"
        "Start-to-End Wall Time:   7.012 seconds\n"
        "CPU Utilization:          1568.42 %\n"
        "Multi-Threading Efficiency: 98.03 %\n"
    )
    peak_pi_txt = (
        "Total Computation Time:   6.868 seconds\n"
        "Start-to-End Wall Time:   7.015 seconds\n"
        "Multi-Threading Efficiency: 98.01 %\n"
    )
    stretched_pi_txt = (
        "Total Computation Time:   7.807 seconds\n"
        "Start-to-End Wall Time:   7.962 seconds\n"
        "Multi-Threading Efficiency: 97.90 %\n"
    )
    p_base = parse_ycruncher_pi_output(base_pi_txt)
    p_peak = parse_ycruncher_pi_output(peak_pi_txt)
    p_str = parse_ycruncher_pi_output(stretched_pi_txt)

    cmp_ok = compare_ycruncher_pi_runs(
        p_base["median_comp_sec"],
        p_peak["median_comp_sec"],
        p_base["median_wall_sec"],
        p_peak["median_wall_sec"],
    )
    assert cmp_ok["pass_gate"] is True and cmp_ok["classification"] == "unstretched_pass"

    cmp_stretch = compare_ycruncher_pi_runs(
        p_base["median_comp_sec"],
        p_str["median_comp_sec"],
        p_base["median_wall_sec"],
        p_str["median_wall_sec"],
        whea_count=0,
        baseline_set_mhz=4666.3,
        test_set_mhz=4708.8,
        baseline_eff_mhz=4182.7,
        test_eff_mhz=4173.3,
    )
    assert cmp_stretch["pass_gate"] is False
    assert cmp_stretch["dldo_clock_stretching_detected"] is True
    assert cmp_stretch["silent_whea_zero_stretch"] is True
    assert cmp_stretch["fake_setclock_inflation_detected"] is True
    assert cmp_stretch["classification"] == "severe_dldo_clock_stretching"
    assert cmp_stretch["comp_slowdown_pct"] > 13.0

    from unittest.mock import patch

    sample = {"last_boot_utc": "2026-01-01T00:00:00Z", "whea_count_since_boot": 0, "whea_events": []}
    for payload, rc, expected in (
        (sample, 0, True), ({**sample, "whea_count_since_boot": 1, "whea_events": [{}]}, 0, False),
        (sample, 1, None), ({**sample, "whea_count_since_boot": False}, 0, None),
        ({**sample, "whea_events": [{}]}, 0, None), ({**sample, "last_boot_utc": None}, 0, None),
        ("{malformed", 0, None),
    ):
        raw_out = payload if isinstance(payload, str) else json.dumps(payload)
        proc = subprocess.CompletedProcess([], rc, raw_out, "")
        with patch.object(subprocess, "run", return_value=proc):
            try:
                result = query_whea_since_boot()
            except RuntimeError:
                assert expected is None
            else:
                assert expected is not None and result["pass_gate"] is expected

    # 7. Verify universal --json acceptance across all subcommands (including check-whea --json!)
    cli_parser = build_parser()
    for sample_argv in (
        ["check-tools", "--json"],
        ["occt-core-cycle-config", "--cores", "0,1,2,3,4,5,6,7", "--custom-mode", "all-active", "--json"],
        ["parse-occt-crash", "--json"],
        ["ycruncher-cmd", "--free-ram-gib", "48", "--json"],
        ["parse-ycruncher-log", "--logfile", "x.log", "--json"],
        ["ycruncher-bench-cmd", "--digits", "500m", "--affinity-mask", "0xFFFF", "--json"],
        ["parse-ycruncher-pi", "--baseline-sec", "6.865", "--test-sec", "6.868", "--json"],
        ["check-whea", "--json"],
    ):
        parsed = cli_parser.parse_args(sample_argv)
        assert parsed.json is True

    print(
        json.dumps(
            {
                "self_test": "PASSED",
                "system_mutations": 0,
                "verified": [
                    "ycruncher_ram_budget_minimum_cap_and_missing_host_data",
                    "occt_17_3state_coreconfigs_state0_exclusion_cycle_and_all_active",
                    "occt_gpu_3d_adaptive_vram_combined_builder",
                    "steam_occt_discovery",
                    "occt_crash_json_parser_sustained_handoff_kp41",
                    "ycruncher_log_parser_errors_and_fftv4_speed_regression",
                    "ycruncher_bench_cmd_binaries_worker_affinity_no_pf_none_no_nw",
                    "parse_ycruncher_pi_silent_dldo_clock_stretching_gate",
                    "reject_unavailable_and_inconsistent_whea_data",
                    "universal_json_cli_flag_including_check_whea",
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
        description="SiliconForge universal OCCT, y-cruncher, DLDO Pi stretch & WHEA stress-test orchestrator.",
    )
    p.add_argument("--self-test", action="store_true", help="Run offline synthetic OCCT/y-cruncher/DLDO-Pi/RAM unit tests.")
    p.add_argument("--check-tools", action="store_true", help="Alias for the check-tools subcommand.")
    p.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")

    sub = p.add_subparsers(dest="subcommand")

    p_ct = sub.add_parser("check-tools", help="Auto-discover OCCT, y-cruncher, MSI Afterburner, and ZenTimings.")
    p_ct.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")

    p_oc = sub.add_parser(
        "occt-core-cycle-config",
        help="Generate OCCT 17 CPU Core-Cycling (with State=0 exclusion) or GPU 3D Adaptive / VRAM / Combined JSON.",
    )
    p_oc.add_argument(
        "--profile",
        choices=["cpu-core-cycle", "gpu-3d-vram", "gpu-3d-adaptive", "gpu-vram"],
        default="cpu-core-cycle",
    )
    p_oc.add_argument("--physical-cores", type=int, default=os.cpu_count() // 2 if os.cpu_count() else 16)
    p_oc.add_argument("--minutes-per-core", type=int, default=1, help="Interval per physical core (default: 1 min).")
    p_oc.add_argument("--threads-per-core", type=int, default=1, help="Threads per core (1 forces peak single-core boost).")
    p_oc.add_argument("--cores", help="Optional comma-separated physical core indices (non-selected cores get State=0 Excluded).")
    p_oc.add_argument(
        "--custom-mode",
        choices=["cycle", "all-active"],
        default="cycle",
        help="Custom core mode: 'cycle' ([2, 1, 1, ...], excluded 0) or 'all-active' (selected 2, excluded 0).",
    )
    p_oc.add_argument("--duration-minutes", type=int, help="Explicit total duration in minutes (<= 60 for OCCT Personal).")
    p_oc.add_argument("--vram-percent", type=int, default=85, help="GPU VRAM test allocation percentage (default: 85).")
    p_oc.add_argument("--template", help="Optional existing OCCT.config.json to merge schedule into.")
    p_oc.add_argument("--out", help="Optional output path (creates .bak if target exists; prints to stdout if omitted).")
    p_oc.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")

    p_pc = sub.add_parser("parse-occt-crash", help="Parse %%TEMP%%\\OCCT\\State\\schedule_execution*.json after errors/reset.")
    p_pc.add_argument("--state-dir", help="Override %%TEMP%%\\OCCT\\State folder path.")
    p_pc.add_argument("--json-file", help="Parse a specific schedule_executionN.json file.")
    p_pc.add_argument("--max-files", type=int, default=5, help="Maximum rotating ring-buffer JSON files to inspect.")
    p_pc.add_argument("--kernel-power-41", action="store_true", help="Flag that a Kernel-Power 41 hard reset occurred.")
    p_pc.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")

    p_yc = sub.add_parser("ycruncher-cmd", help="Compute safe 80%% FreeRAM allocation and headless y-cruncher CLI command.")
    p_yc.add_argument("--exe", help="Explicit path to y-cruncher.exe.")
    p_yc.add_argument("--free-ram-gib", type=float, help="Override live FreePhysicalMemory GiB for offline calculation.")
    p_yc.add_argument("--logfile", default="ycruncher_stress.log", help="Target stress log filename.")
    p_yc.add_argument("--per-test-sec", type=int, default=90, help="Seconds per algorithm (-D:90).")
    p_yc.add_argument("--total-sec", type=int, default=900, help="Total stress soak seconds (-TL:900).")
    p_yc.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")

    p_yl = sub.add_parser("parse-ycruncher-log", help="Parse y-cruncher log for errors and FFTv4 iter-0 vs iter-1 speed drops.")
    p_yl.add_argument("logfile_pos", nargs="?", help="Optional positional path to y-cruncher stress log file.")
    p_yl.add_argument("--logfile", help="Path to y-cruncher stress log file.")
    p_yl.add_argument("--max-drop-pct", type=float, default=3.0, help="Max allowed FFTv4/VT3 iteration speed drop %%.")
    p_yl.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")

    p_yb = sub.add_parser(
        "ycruncher-bench-cmd",
        help="Generate CCD-affinity-pinned y-cruncher Binaries\\*.exe Pi command (without -PF:none or -NW).",
    )
    p_yb.add_argument(
        "--digits",
        type=lambda s: s.strip().lower(),
        choices=list(VALID_PI_DIGITS),
        default="500m",
        help="Pi digit count preset (default: 500m; choices: 100m, 250m, 500m, 1b, 2.5b).",
    )
    p_yb.add_argument("--affinity-mask", help="Hex logical-processor affinity mask (e.g. FFFF or 0xFFFF for 8C/16T CCD0).")
    p_yb.add_argument("--ccd-index", type=int, default=0, help="Target CCD index when --affinity-mask is omitted (default: 0).")
    p_yb.add_argument("--physical-cores", type=int, default=os.cpu_count() // 2 if os.cpu_count() else 16)
    p_yb.add_argument("--threads", type=int, help="Optional explicit -TD:<threads> count.")
    p_yb.add_argument("--exe", help="Optional path to y-cruncher.exe or Binaries\\<worker>.exe.")
    p_yb.add_argument("--isa-hint", help="Optional ISA binary tag hint (e.g. 22-ZN4, 24-ZN5, 18-CNL, 14-BDW).")
    p_yb.add_argument("--logfile", help="Optional output stdout log path for headless batch execution.")
    p_yb.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")

    p_yp = sub.add_parser(
        "parse-ycruncher-pi",
        help="Compare baseline vs test y-cruncher Pi compute/wall seconds to catch silent DLDO clock stretching at WHEA==0.",
    )
    p_yp.add_argument("test_log_pos", nargs="?", help="Optional positional path to test y-cruncher Pi output log.")
    p_yp.add_argument("--baseline-log", help="Path to baseline y-cruncher Pi output log.")
    p_yp.add_argument("--test-log", "--logfile", dest="test_log", help="Path to test y-cruncher Pi output log.")
    p_yp.add_argument("--baseline-sec", "--baseline-comp-sec", dest="baseline_comp_sec", type=float, help="Baseline compute time in seconds.")
    p_yp.add_argument("--baseline-wall-sec", type=float, help="Baseline wall time in seconds.")
    p_yp.add_argument("--test-sec", "--test-comp-sec", dest="test_comp_sec", type=float, help="Test compute time in seconds.")
    p_yp.add_argument("--test-wall-sec", type=float, help="Test wall time in seconds.")
    p_yp.add_argument(
        "--max-regression-pct",
        "--threshold-pct",
        dest="max_regression_pct",
        type=float,
        default=1.5,
        help="Max allowed compute slowdown %% before flagging DLDO clock stretching (default: 1.5).",
    )
    p_yp.add_argument("--whea-count", type=int, default=0, help="Observed WHEA count during run (default: 0).")
    p_yp.add_argument("--baseline-set-mhz", type=float, help="Optional baseline average SMU SetClock MHz.")
    p_yp.add_argument("--test-set-mhz", type=float, help="Optional test average SMU SetClock MHz.")
    p_yp.add_argument("--baseline-eff-mhz", type=float, help="Optional baseline average SMU EffectiveClock MHz.")
    p_yp.add_argument("--test-eff-mhz", type=float, help="Optional test average SMU EffectiveClock MHz.")
    p_yp.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")

    p_wh = sub.add_parser("check-whea", help="Read-only query of Microsoft-Windows-WHEA-Logger count since LastBootUpTime.")
    p_wh.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")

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
        "ycruncher-bench-cmd": cmd_ycruncher_bench_cmd,
        "parse-ycruncher-pi": cmd_parse_ycruncher_pi,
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
