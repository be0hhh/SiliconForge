#!/usr/bin/env python3
"""
SiliconForge NVIDIA GeForce Safe Overclocking, VF-Curve & PTX Watchdog Engine.

Zero-external-dependency Python 3 CLI implementing:
  - Unprivileged nvml.dll + nvapi64.dll live telemetry (microvolt GetCurrentVoltage
    0x465F9BCF, clocks, temperatures, power, fan RPM, throttle bitmasks), masked
    127-point VF hardware readback (read-vf), and nvlddmkm / LiveKernelEvent TDR
    crash forensics (diagnose-tdr).
  - Elevated nvapi64.dll ClockBoostTable (0x0733E009 + ClockBoostMask 0x507B4B59,
    127 core VF kHz deltas + Mem P0/P2), CoreVoltageBoostSet(0%) (0xB9306D9B),
    and ClientPowerPoliciesSetStatus (0xAD95F5ED), gated behind mandatory stock
    JSON backup before any hardware write.
  - Four built-in GPU physics guardrails:
      1) P2 -> P0 VRAM guardband (-400..-1200 MHz automatic backoff from CUDA P2 max,
         covering -900..-1000 MHz DX12 GPUUploadHeaps + ReBAR GDDR7 margin).
      2) Zero-stretch horizontal UV plateau (delta = target_mhz - base_mhz for
         v >= cap_mv, preventing negative cliffs that trigger NAFLL clock stretching).
      3) Partial-load 3D boost ceiling clamp (fracture_mhz - 90 MHz raster or
         fracture_mhz - 200 MHz dx12-tensor flat ceiling across >= 1015 mV with
         smooth 770..795 mV entry ramp to prevent partial-load Vmin TDRs).
      4) Mid-voltage knee (795 -> 975 mV) proportional voltage-margin ramp & strict
         127-point F(V_i) >= F(V_{i-1}) monotonicity for concurrent DX12 Async Compute +
         DLSS 4 Transformer (FP8/FP16 Tensor) + Frame Generation + Reflex Boost loads.
  - Isolated nvcuda.dll inline-PTX worker (--worker) supervised by a 25..45 s
    watchdog timeout that restores stock NVAPI clocks immediately on hang/error.
"""

from __future__ import annotations

import argparse
import configparser
import ctypes
import json
import math
import pathlib
import re
import statistics
import struct
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from typing import Any

sys.dont_write_bytecode = True


# ============================================================================
# NVAPI Function IDs & Binary Struct Constants
# ============================================================================
NVAPI_ID_INITIALIZE = 0x0150E828
NVAPI_ID_ENUM_PHYSICAL_GPUS = 0xE5AC921F
NVAPI_ID_CLOCK_BOOST_MASK = 0x507B4B59
NVAPI_ID_CLOCK_BOOST_RANGES = 0x64B43A6A
NVAPI_ID_GET_CLOCK_BOOST_TABLE = 0x23F1B133
NVAPI_ID_SET_CLOCK_BOOST_TABLE = 0x0733E009
NVAPI_ID_CORE_VOLTAGE_BOOST_GET = 0x9DF23CA1
NVAPI_ID_CORE_VOLTAGE_BOOST_SET = 0xB9306D9B
NVAPI_ID_POWER_POLICIES_GET_INFO = 0x34206D86
NVAPI_ID_POWER_POLICIES_GET_STATUS = 0x70916171
NVAPI_ID_POWER_POLICIES_SET_STATUS = 0xAD95F5ED
NVAPI_ID_GET_CURRENT_VOLTAGE = 0x465F9BCF
NVAPI_ID_GET_ALL_CLOCK_FREQUENCIES = 0xDCB616C3
NVAPI_ID_FAN_COOLERS_GET_INFO = 0xFB85B01E
NVAPI_ID_FAN_COOLERS_GET_STATUS = 0x35AED5E8
NVAPI_ID_FAN_COOLERS_GET_CONTROL = 0x814B209F
NVAPI_ID_FAN_COOLERS_SET_CONTROL = 0xA58971A5

FAN_COOLERS_MAX_ENTRIES = 32
FAN_COOLERS_INFO_SIZE = 1580      # 44B header + 32 * 48B entries (v1 = 0x0001062C = 67116)
FAN_COOLERS_INFO_HDR_SIZE = 44
FAN_COOLERS_INFO_ENTRY_STRIDE = 48

FAN_COOLERS_STATUS_SIZE = 1704    # 40B header + 32 * 52B entries (v1 = 0x000106A8 = 67240)
FAN_COOLERS_STATUS_HDR_SIZE = 40
FAN_COOLERS_STATUS_ENTRY_STRIDE = 52

FAN_COOLERS_CONTROL_SIZE = 1452   # 44B header + 32 * 44B entries (v1 = 0x000105AC = 66988)
FAN_COOLERS_CONTROL_HDR_SIZE = 44
FAN_COOLERS_CONTROL_ENTRY_STRIDE = 44
FAN_CONTROL_MODE_AUTO = 0         # VBIOS Firmware Control
FAN_CONTROL_MODE_MANUAL = 1       # Manual Software Duty %
FAN_MANUAL_MIN_SAFE_PCT = 25

CLOCK_BOOST_MASK_SIZE = 6188
CLOCK_BOOST_TABLE_SIZE = 9248
CLOCK_BOOST_ENTRY_STRIDE = 36
CLOCK_BOOST_FIRST_DELTA_OFFSET = 88  # Header (68B) + Entry delta field (+20B)
CLOCK_BOOST_CORE_POINTS = 127
CLOCK_BOOST_MEM_P0_INDEX = 130  # Offset 88 + 130*36 = 4768
CLOCK_BOOST_MEM_P2_INDEX = 131  # Offset 88 + 131*36 = 4804

NVAPI_CORE_MIN_KHZ = -1_000_000
NVAPI_CORE_MAX_KHZ = 1_000_000
NVAPI_MEM_MIN_KHZ = -1_000_000
NVAPI_MEM_MAX_KHZ = 3_000_000

DEFAULT_BACKUP_PATH = pathlib.Path("nvapi_stock_backup.json")
DEFAULT_AB_PROFILES_DIR = pathlib.Path(r"C:\Program Files (x86)\MSI Afterburner\Profiles")
AB_CURVE_SENTINEL_CLK_BOOST = -502296
VF_CHECKPOINT_VOLTAGES_MV = (
    450.0,
    770.0,
    795.0,
    850.0,
    900.0,
    925.0,
    960.0,
    975.0,
    1000.0,
    1010.0,
    1015.0,
    1040.0,
    1240.0,
)
VF_FALLBACK_CHECKPOINT_INDICES = (0, 51, 55, 64, 72, 76, 81, 84, 88, 90, 95, 126)


def nvapi_struct_version(ver: int, size_bytes: int) -> int:
    return ((ver & 0xFFFF) << 16) | (size_bytes & 0xFFFF)


def count_mask_bits(mask_bytes: bytes) -> int:
    return sum(bin(b).count("1") for b in mask_bytes)


def normalize_workload_mode(workload_mode: str | None) -> str:
    m = (workload_mode or "raster").strip().lower()
    if m in ("raster", "standard"):
        return "raster"
    if m == "dx12-tensor":
        return "dx12-tensor"
    raise ValueError(f"Unsupported workload_mode: {workload_mode!r} (expected 'raster' or 'dx12-tensor')")


def normalize_ab_slot_name(slot_raw: str) -> str:
    s = str(slot_raw).strip()
    if s in ("1", "2", "3", "4", "5"):
        return f"Profile{s}"
    if s.lower() == "startup":
        return "Startup"
    if s.lower().startswith("profile") and s[7:] in ("1", "2", "3", "4", "5"):
        return f"Profile{s[7:]}"
    return s


# ============================================================================
# Pure Offline VF Curve & ClockBoostTable Builders (Used by CLI & --self-test)
# ============================================================================
def clamp_p2_to_p0_guardband_mhz(guardband_mhz: int) -> int:
    """Enforces the -400..-1200 MHz P2 -> P0 GDDR6X/GDDR7 3D & DX12 GPUUploadHeaps guardband."""
    return max(400, min(1200, int(guardband_mhz)))


def compute_p0_safe_vram_offset_mhz(cuda_p2_ceiling_mhz: int, guardband_mhz: int = 500) -> dict[str, int]:
    """
    Converts maximum clean CUDA P2 VRAM offset into a 24/7 3D P0-safe VRAM offset.
    NVIDIA shifts memory down by -200 MHz in P2 whenever a CUDA context is active;
    backing off 400..1200 MHz covers the +200 MHz P0 jump, 3D thermal soak, and
    optional -900..-1000 MHz DX12 GPUUploadHeaps + ReBAR GDDR7 signal-integrity margin.
    """
    gb = clamp_p2_to_p0_guardband_mhz(guardband_mhz)
    p2 = int(cuda_p2_ceiling_mhz)
    safe_p0 = max(0, p2 - gb) if p2 > 0 else 0
    return {
        "cuda_p2_ceiling_mhz": p2,
        "applied_guardband_mhz": gb,
        "recommended_p0_offset_mhz": safe_p0,
    }


def decode_afterburner_vf_blob(hex_str: str) -> list[tuple[float, float, float]]:
    """Decodes MSI Afterburner 3224-byte VFCurve hex blob into 127 (v_mv, base_mhz, delta_mhz) triples."""
    raw = bytes.fromhex(hex_str.strip())
    if len(raw) != 3224:
        raise ValueError(f"Expected a 3224-byte VFCurve, got {len(raw)} bytes")
    ver, count, pad = struct.unpack_from("<3I", raw, 0)
    # Never report slot parity after silently comparing only a prefix.
    if ver != 0x00020000 or count != CLOCK_BOOST_CORE_POINTS:
        raise ValueError(f"Unexpected VFCurve header: ver=0x{ver:08X}, count={count}")
    if pad or any(raw[12 + count * 12 :]):
        raise ValueError("Read-only VFCurve: non-zero reserved bytes")
    pts: list[tuple[float, float, float]] = []
    for i in range(CLOCK_BOOST_CORE_POINTS):
        v_mv, base_mhz, delta_mhz = struct.unpack_from("<3f", raw, 12 + i * 12)
        pts.append((float(v_mv), float(base_mhz), float(delta_mhz)))
    return pts


def _parse_ab_cfg(cfg_path: pathlib.Path) -> configparser.ConfigParser:
    txt = cfg_path.read_text(encoding="latin1")
    parser = configparser.ConfigParser(strict=False)
    parser.optionxform = str
    parser.read_string(txt)
    return parser


def load_defaults_vf_points_from_cfg(cfg_path: pathlib.Path) -> list[tuple[float, float]]:
    """Reads 127 stock (v_mv, base_mhz) points from MSI Afterburner [Defaults].VFCurve (read-only)."""
    parser = _parse_ab_cfg(cfg_path)
    if "Defaults" not in parser or "VFCurve" not in parser["Defaults"] or not parser["Defaults"]["VFCurve"].strip():
        raise ValueError(f"[Defaults].VFCurve missing in {cfg_path}")
    triples = decode_afterburner_vf_blob(parser["Defaults"]["VFCurve"])
    return [(v_mv, base_mhz) for v_mv, base_mhz, _ in triples]


def discover_nvidia_afterburner_cfg(
    profiles_dir: pathlib.Path | None = None,
    explicit_cfg: pathlib.Path | None = None,
) -> pathlib.Path | None:
    """Use an explicit configuration or one unambiguous NVIDIA candidate.

    Filtering by decodability first could silently substitute a stale 127-point
    file for an active 128-point GPU. Never infer identity from size or bus rank.
    """
    if explicit_cfg is not None:
        return explicit_cfg if explicit_cfg.is_file() else None
    pdir = profiles_dir if profiles_dir is not None else DEFAULT_AB_PROFILES_DIR
    candidates = [p for p in pdir.glob("VEN_10DE*.cfg") if p.is_file()
                  and "DEV_0000" not in p.name.upper() and ".BAK" not in p.name.upper()]
    return candidates[0] if len(candidates) == 1 else None


def discover_afterburner_defaults_points(
    explicit_cfg: pathlib.Path | None = None,
    profiles_dir: pathlib.Path | None = None,
) -> list[tuple[float, float]] | None:
    if explicit_cfg is not None:
        return load_defaults_vf_points_from_cfg(explicit_cfg)
    best_cfg = discover_nvidia_afterburner_cfg(profiles_dir=profiles_dir)
    if best_cfg is not None:
        try:
            return load_defaults_vf_points_from_cfg(best_cfg)
        except Exception:
            return None
    return None


def load_afterburner_slot_vf_from_cfg(cfg_path: pathlib.Path, slot_raw: str) -> dict[str, Any]:
    """Loads expected 127 core VF deltas (MHz) and MemClkBoost (MHz) from [<Slot>] in VEN_10DE*.cfg."""
    slot_name = normalize_ab_slot_name(slot_raw)
    parser = _parse_ab_cfg(cfg_path)
    if slot_name not in parser:
        raise ValueError(f"Section [{slot_name}] not found in {cfg_path}")
    sec = parser[slot_name]
    vf_hex = sec.get("VFCurve", "").strip()
    core_clk_raw = sec.get("CoreClkBoost", "").strip()
    mem_clk_raw = sec.get("MemClkBoost", "").strip()
    pwr_raw = sec.get("PowerLimit", "").strip()
    vboost_raw = sec.get("CoreVoltageBoost", "").strip()

    if vf_hex:
        triples = decode_afterburner_vf_blob(vf_hex)
        slot_deltas_mhz = [round(d, 3) for _, _, d in triples]
        base_pts = [(v, b) for v, b, _ in triples]
    elif core_clk_raw and int(core_clk_raw) != AB_CURVE_SENTINEL_CLK_BOOST:
        unif_mhz = round(int(core_clk_raw) / 1000.0, 3)
        slot_deltas_mhz = [unif_mhz] * CLOCK_BOOST_CORE_POINTS
        base_pts = load_defaults_vf_points_from_cfg(cfg_path) if "Defaults" in parser else []
    else:
        raise ValueError(
            f"Section [{slot_name}] in {cfg_path} has neither a populated VFCurve nor a scalar CoreClkBoost"
        )

    return {
        "slot": slot_name,
        "cfg_path": str(cfg_path),
        "core_clk_boost_raw": core_clk_raw,
        "slot_deltas_mhz": slot_deltas_mhz,
        "base_points": base_pts,
        "mem_offset_mhz": round(int(mem_clk_raw) / 1000.0, 3) if mem_clk_raw else None,
        "power_limit_pct": int(pwr_raw) if pwr_raw else None,
        "voltage_boost_pct": int(vboost_raw) if vboost_raw else None,
    }


def build_safe_vf_curve(
    base_points: list[tuple[float, float]],
    offset_mhz: float,
    cap_mv: float | None = None,
    fracture_mhz: float | None = None,
    ceiling_mhz: float | None = None,
    partial_load_guardband_mhz: float = 90.0,
    entry_offset_mhz: float | None = None,
    ramp_end_mv: float = 975.0,
    workload_mode: str = "raster",
) -> dict[str, Any]:
    """
    Builds a 127-point VF curve (in both MHz float deltas and NVAPI kHz int32 deltas)
    enforcing all four SiliconForge GPU physics guardrails:
      1. Idle / Decode Protection: v_mv < 770 mV -> delta = 0.0 MHz.
      2. Smooth Entry Ramp: 770 mV <= v_mv < 795 mV -> linear ramp 0 -> eff_entry_mhz.
      3. Guardrail 4 Mid-Voltage Knee Proportional Ramp (795 -> ramp_end_mv, default 975 mV):
         Linearly scales eff_entry_mhz -> offset_mhz across 795..975 mV so concurrent
         DLSS 4 Transformer (FP8/FP16 Tensor) + FrameGen + DX12 Async Compute + Reflex Boost
         never starve 850..965 mV mid-knee bins (in dx12-tensor mode, eff_entry_mhz defaults
         to 0.60 * offset_mhz and partial-load ceiling guardband widens to fracture_mhz - 200 MHz).
      4. Zero-Stretch Horizontal UV Plateau + Partial-Load Ceiling Clamp + Strict Monotonicity:
         For v_mv >= cap_mv, delta = uv_target_mhz - base_mhz; across all bins, base_mhz + delta
         is clamped <= effective_ceiling and enforced strictly non-decreasing F(V_i) >= F(V_{i-1})
         with 1 kHz (round(..., 3)) quantization parity.
    """
    if len(base_points) != CLOCK_BOOST_CORE_POINTS:
        raise ValueError(f"Expected {CLOCK_BOOST_CORE_POINTS} VF points, got {len(base_points)}")

    mode = normalize_workload_mode(workload_mode)
    peak_offset = float(offset_mhz)
    if mode == "dx12-tensor":
        eff_entry_mhz = round(peak_offset * 0.60, 1) if entry_offset_mhz is None else float(entry_offset_mhz)
        eff_guardband_mhz = max(float(partial_load_guardband_mhz), 200.0)
    else:
        eff_entry_mhz = peak_offset if entry_offset_mhz is None else float(entry_offset_mhz)
        eff_guardband_mhz = float(partial_load_guardband_mhz)

    ramp_end = float(ramp_end_mv)
    if ramp_end < 795.0:
        raise ValueError(f"ramp_end_mv ({ramp_end}) must be >= 795.0 mV")
    if abs(eff_entry_mhz - peak_offset) > 1e-6 and ramp_end <= 795.0:
        raise ValueError("ramp_end_mv must be > 795.0 mV when entry_offset_mhz differs from offset_mhz")

    eff_ceiling: float | None = None
    if fracture_mhz is not None:
        eff_ceiling = float(fracture_mhz) - eff_guardband_mhz
    if ceiling_mhz is not None:
        eff_ceiling = float(ceiling_mhz) if eff_ceiling is None else min(eff_ceiling, float(ceiling_mhz))

    def _raw_shaped_delta(v_mv: float) -> float:
        if v_mv < 770.0:
            return 0.0
        if v_mv < 795.0:
            return eff_entry_mhz * ((v_mv - 770.0) / 25.0)
        if ramp_end > 795.0 and v_mv < ramp_end:
            frac = (v_mv - 795.0) / (ramp_end - 795.0)
            return eff_entry_mhz + (peak_offset - eff_entry_mhz) * frac
        return peak_offset

    uv_target_mhz: float | None = None
    if cap_mv is not None:
        if cap_mv < 795.0:
            raise ValueError(f"cap_mv ({cap_mv}) must be >= 795.0 mV")
        eligible = [b + _raw_shaped_delta(v) for (v, b) in base_points if v <= float(cap_mv) + 0.1]
        if not eligible:
            raise ValueError(f"No VF points found at or below cap_mv={cap_mv}")
        uv_target_mhz = eligible[-1]
        if eff_ceiling is not None:
            uv_target_mhz = min(uv_target_mhz, eff_ceiling)

    deltas_mhz: list[float] = []
    deltas_khz: list[int] = []
    resulting_mhz: list[float] = []
    prev_total_mhz = -1.0
    prev_res_mhz = -1.0

    for v_mv, base_mhz in base_points:
        d_mhz = _raw_shaped_delta(v_mv)
        if v_mv < 770.0:
            d_mhz = 0.0
        elif v_mv < 795.0:
            if eff_ceiling is not None and (base_mhz + d_mhz) > eff_ceiling:
                d_mhz = max(0.0, eff_ceiling - base_mhz)
        else:
            if cap_mv is not None and uv_target_mhz is not None and v_mv >= float(cap_mv) - 1e-4:
                # Guardrail 2: Horizontal UV plateau (delta = target_mhz - base_mhz)
                d_mhz = uv_target_mhz - base_mhz
            if eff_ceiling is not None and (base_mhz + d_mhz) > eff_ceiling:
                # Guardrail 3/4: Partial-load 3D / DX12-Tensor ceiling clamp
                d_mhz = eff_ceiling - base_mhz

        # Strict monotonicity pass: prevent any negative frequency step across i = 0..126
        if (base_mhz + d_mhz) + 1e-4 < prev_total_mhz:
            d_mhz = prev_total_mhz - base_mhz

        d_khz = max(NVAPI_CORE_MIN_KHZ, min(NVAPI_CORE_MAX_KHZ, int(round(d_mhz * 1000.0))))
        actual_d_mhz = d_khz / 1000.0
        res_mhz = round(base_mhz + actual_d_mhz, 3)
        while res_mhz < prev_res_mhz and d_khz < NVAPI_CORE_MAX_KHZ:
            d_khz += 1
            actual_d_mhz = d_khz / 1000.0
            res_mhz = round(base_mhz + actual_d_mhz, 3)

        prev_total_mhz = max(prev_total_mhz, base_mhz + actual_d_mhz)
        prev_res_mhz = res_mhz
        deltas_mhz.append(round(actual_d_mhz, 3))
        deltas_khz.append(d_khz)
        resulting_mhz.append(res_mhz)

    return {
        "workload_mode": mode,
        "offset_mhz": peak_offset,
        "entry_offset_mhz": round(eff_entry_mhz, 3),
        "ramp_end_mv": round(ramp_end, 1),
        "applied_ceiling_guardband_mhz": round(eff_guardband_mhz, 1) if fracture_mhz is not None else None,
        "cap_mv": float(cap_mv) if cap_mv is not None else None,
        "uv_target_mhz": round(uv_target_mhz, 2) if uv_target_mhz is not None else None,
        "fracture_mhz": float(fracture_mhz) if fracture_mhz is not None else None,
        "effective_ceiling_mhz": round(eff_ceiling, 2) if eff_ceiling is not None else None,
        "monotonic_non_decreasing": all(
            resulting_mhz[i] >= resulting_mhz[i - 1] for i in range(1, len(resulting_mhz))
        ),
        "deltas_mhz": deltas_mhz,
        "deltas_khz": deltas_khz,
        "resulting_mhz": resulting_mhz,
    }


def pack_clock_boost_table(
    template_buf: bytes,
    mask_32b: bytes,
    core_offsets_khz: list[int] | int,
    mem_p0_khz: int,
    mem_p2_khz: int | None = None,
) -> bytes:
    """Packs mask + 127 core VF offsets + Mem P0/P2 offsets into a 9248-byte NVAPI ClockBoostTable."""
    if len(template_buf) != CLOCK_BOOST_TABLE_SIZE:
        raise ValueError(f"ClockBoostTable must be {CLOCK_BOOST_TABLE_SIZE} bytes, got {len(template_buf)}")
    if len(mask_32b) != 32:
        raise ValueError(f"ClockBoostMask slice must be 32 bytes, got {len(mask_32b)}")
    if count_mask_bits(mask_32b) == 0:
        raise ValueError(
            "ClockBoostMask slice [4:36] is all-zero: refuses to pack an unmasked ClockBoostTable."
        )

    if isinstance(core_offsets_khz, int):
        core_list = [int(core_offsets_khz)] * CLOCK_BOOST_CORE_POINTS
    else:
        if len(core_offsets_khz) != CLOCK_BOOST_CORE_POINTS:
            raise ValueError(f"Expected {CLOCK_BOOST_CORE_POINTS} core kHz entries, got {len(core_offsets_khz)}")
        core_list = [int(x) for x in core_offsets_khz]

    p0_val = max(NVAPI_MEM_MIN_KHZ, min(NVAPI_MEM_MAX_KHZ, int(mem_p0_khz)))
    p2_val = p0_val if mem_p2_khz is None else max(NVAPI_MEM_MIN_KHZ, min(NVAPI_MEM_MAX_KHZ, int(mem_p2_khz)))

    arr = bytearray(template_buf)
    struct.pack_into("<I", arr, 0, nvapi_struct_version(1, CLOCK_BOOST_TABLE_SIZE))
    arr[4:36] = mask_32b

    for i in range(CLOCK_BOOST_CORE_POINTS):
        clamped = max(NVAPI_CORE_MIN_KHZ, min(NVAPI_CORE_MAX_KHZ, core_list[i]))
        struct.pack_into("<i", arr, CLOCK_BOOST_FIRST_DELTA_OFFSET + i * CLOCK_BOOST_ENTRY_STRIDE, clamped)

    struct.pack_into(
        "<i", arr, CLOCK_BOOST_FIRST_DELTA_OFFSET + CLOCK_BOOST_MEM_P0_INDEX * CLOCK_BOOST_ENTRY_STRIDE, p0_val
    )
    struct.pack_into(
        "<i", arr, CLOCK_BOOST_FIRST_DELTA_OFFSET + CLOCK_BOOST_MEM_P2_INDEX * CLOCK_BOOST_ENTRY_STRIDE, p2_val
    )
    return bytes(arr)


def unpack_clock_boost_table(buf: bytes, require_nonzero_mask: bool = True) -> dict[str, Any]:
    """
    Unpacks 127 core VF kHz deltas and Mem P0/P2 kHz deltas from a 9248-byte ClockBoostTable.
    Fails closed when buf[4:36] mask bytes are all-zero, preventing silent rc=0 all-zero
    readback bugs when ClockClientGetClockBoostMask (0x507B4B59) was not pre-populated.
    """
    if len(buf) != CLOCK_BOOST_TABLE_SIZE:
        raise ValueError(f"ClockBoostTable must be {CLOCK_BOOST_TABLE_SIZE} bytes, got {len(buf)}")
    mask_bytes = buf[4:36]
    mask_bit_count = count_mask_bits(mask_bytes)
    if require_nonzero_mask and mask_bit_count == 0:
        raise ValueError(
            "ClockBoostTable[4:36] mask is all-zero: populate 32-byte ClockBoostMask (0x507B4B59) "
            "before calling ClockClientGetClockBoostTable (0x23F1B133), otherwise NVAPI returns rc=0 "
            "with false all-zero offsets."
        )
    hdr = struct.unpack_from("<I", buf, 0)[0]
    core_khz = [
        struct.unpack_from("<i", buf, CLOCK_BOOST_FIRST_DELTA_OFFSET + i * CLOCK_BOOST_ENTRY_STRIDE)[0]
        for i in range(CLOCK_BOOST_CORE_POINTS)
    ]
    mem_p0_khz = struct.unpack_from(
        "<i", buf, CLOCK_BOOST_FIRST_DELTA_OFFSET + CLOCK_BOOST_MEM_P0_INDEX * CLOCK_BOOST_ENTRY_STRIDE
    )[0]
    mem_p2_khz = struct.unpack_from(
        "<i", buf, CLOCK_BOOST_FIRST_DELTA_OFFSET + CLOCK_BOOST_MEM_P2_INDEX * CLOCK_BOOST_ENTRY_STRIDE
    )[0]
    return {
        "header": hdr,
        "mask_hex": mask_bytes.hex(),
        "mask_bit_count": mask_bit_count,
        "core_khz": core_khz,
        "mem_p0_khz": mem_p0_khz,
        "mem_p2_khz": mem_p2_khz,
    }


def unpack_fan_coolers_info(buf: bytes) -> dict[str, Any]:
    """Unpacks NVAPI ClientFanCoolersGetInfo (0xFB85B01E, v1 / 1580B = 44B header + 32 * 48B entries)."""
    if len(buf) != FAN_COOLERS_INFO_SIZE:
        raise ValueError(f"FanCoolersInfo must be {FAN_COOLERS_INFO_SIZE} bytes, got {len(buf)}")
    hdr, flags, count = struct.unpack_from("<3I", buf, 0)
    n = min(FAN_COOLERS_MAX_ENTRIES, max(0, int(count)))
    coolers: list[dict[str, Any]] = []
    for i in range(n):
        off = FAN_COOLERS_INFO_HDR_SIZE + i * FAN_COOLERS_INFO_ENTRY_STRIDE
        words = struct.unpack_from("<12I", buf, off)
        coolers.append(
            {
                "index": i,
                "cooler_id": int(words[0]),
                "controller_flags": int(words[1]),
                "policy_flags": int(words[2]),
                "max_rpm": int(words[3]),
            }
        )
    return {"header": int(hdr), "flags": int(flags), "count": n, "coolers": coolers}


def unpack_fan_coolers_status(buf: bytes) -> dict[str, Any]:
    """Unpacks NVAPI ClientFanCoolersGetStatus (0x35AED5E8, v1 / 1704B = 40B header + 32 * 52B entries)."""
    if len(buf) != FAN_COOLERS_STATUS_SIZE:
        raise ValueError(f"FanCoolersStatus must be {FAN_COOLERS_STATUS_SIZE} bytes, got {len(buf)}")
    hdr, count = struct.unpack_from("<2I", buf, 0)
    n = min(FAN_COOLERS_MAX_ENTRIES, max(0, int(count)))
    coolers: list[dict[str, Any]] = []
    for i in range(n):
        off = FAN_COOLERS_STATUS_HDR_SIZE + i * FAN_COOLERS_STATUS_ENTRY_STRIDE
        cid, rpm, min_lvl, max_lvl, cur_lvl = struct.unpack_from("<5I", buf, off)
        coolers.append(
            {
                "index": i,
                "cooler_id": int(cid),
                "rpm": int(rpm),
                "min_level_pct": int(min_lvl),
                "max_level_pct": int(max_lvl),
                "current_level_pct": int(cur_lvl),
            }
        )
    return {"header": int(hdr), "count": n, "coolers": coolers}


def unpack_fan_coolers_control(buf: bytes) -> dict[str, Any]:
    """Unpacks NVAPI ClientFanCoolersGetControl (0x814B209F, v1 / 1452B = 44B header + 32 * 44B entries)."""
    if len(buf) != FAN_COOLERS_CONTROL_SIZE:
        raise ValueError(f"FanCoolersControl must be {FAN_COOLERS_CONTROL_SIZE} bytes, got {len(buf)}")
    hdr, flags, count = struct.unpack_from("<3I", buf, 0)
    n = min(FAN_COOLERS_MAX_ENTRIES, max(0, int(count)))
    coolers: list[dict[str, Any]] = []
    for i in range(n):
        off = FAN_COOLERS_CONTROL_HDR_SIZE + i * FAN_COOLERS_CONTROL_ENTRY_STRIDE
        cid, level_pct, mode_u32 = struct.unpack_from("<3I", buf, off)
        coolers.append(
            {
                "index": i,
                "cooler_id": int(cid),
                "level_pct": int(level_pct),
                "control_mode": int(mode_u32),
                "mode_name": "auto_vbios_firmware" if mode_u32 == FAN_CONTROL_MODE_AUTO else "manual_software",
            }
        )
    all_auto = all(c["control_mode"] == FAN_CONTROL_MODE_AUTO for c in coolers)
    return {
        "header": int(hdr),
        "flags": int(flags),
        "count": n,
        "all_auto_vbios": all_auto,
        "coolers": coolers,
    }


def pack_fan_coolers_control(
    template_buf: bytes,
    mode: str = "auto",
    duty_pct: int = 0,
    allow_low_fan: bool = False,
) -> bytes:
    """
    Packs NVAPI ClientFanCoolersSetControl (0xA58971A5, v1 / 1452B) from a GetControl template:
      - mode == 'auto': control_mode = 0, level_pct = 0 (restores VBIOS firmware fan control).
      - mode == 'manual': control_mode = 1, level_pct = duty_pct (25..100% thermal safety floor by default).
    """
    if len(template_buf) != FAN_COOLERS_CONTROL_SIZE:
        raise ValueError(f"FanCoolersControl template must be {FAN_COOLERS_CONTROL_SIZE} bytes, got {len(template_buf)}")
    mode_norm = mode.strip().lower()
    if mode_norm not in ("auto", "manual"):
        raise ValueError(f"Unsupported fan control mode: {mode!r} (expected 'auto' or 'manual')")

    _, _, count = struct.unpack_from("<3I", template_buf, 0)
    n = min(FAN_COOLERS_MAX_ENTRIES, max(0, int(count)))
    if n == 0:
        raise ValueError("FanCoolersControl template reports 0 controllable fan coolers")

    if mode_norm == "auto":
        target_level = 0
        target_mode = FAN_CONTROL_MODE_AUTO
    else:
        target_level = max(0, min(100, int(duty_pct)))
        if target_level < FAN_MANUAL_MIN_SAFE_PCT and not allow_low_fan:
            raise ValueError(
                f"Refusing manual GPU fan speed {target_level}% (< {FAN_MANUAL_MIN_SAFE_PCT}% thermal safety floor; "
                "use restore-fan-auto for VBIOS Zero-RPM or pass --allow-low-fan)"
            )
        target_mode = FAN_CONTROL_MODE_MANUAL

    arr = bytearray(template_buf)
    struct.pack_into("<I", arr, 0, nvapi_struct_version(1, FAN_COOLERS_CONTROL_SIZE))
    for i in range(n):
        off = FAN_COOLERS_CONTROL_HDR_SIZE + i * FAN_COOLERS_CONTROL_ENTRY_STRIDE
        struct.pack_into("<2I", arr, off + 4, target_level, target_mode)
    return bytes(arr)


# ============================================================================
# Lazy Hardware Bindings: NVML + NVAPI (Never loaded during --self-test/--help)
# ============================================================================
class NvidiaHardwareBridge:
    def __init__(self, gpu_index: int = 0) -> None:
        self.gpu_index = gpu_index
        self.nvml = None
        self.nvml_dev = ctypes.c_void_p()
        try:
            self.nvml = ctypes.WinDLL("nvml.dll")
            if self.nvml.nvmlInit_v2() == 0:
                self.nvml.nvmlDeviceGetHandleByIndex_v2(gpu_index, ctypes.byref(self.nvml_dev))
        except OSError:
            self.nvml = None

        self.nvapi = ctypes.WinDLL("nvapi64.dll")
        self.nvapi.nvapi_QueryInterface.restype = ctypes.c_void_p
        self.nvapi.nvapi_QueryInterface.argtypes = [ctypes.c_uint32]

        init_fn = self._fn(NVAPI_ID_INITIALIZE)
        if not init_fn or init_fn() != 0:
            raise RuntimeError("NvAPI_Initialize failed (no supported NVIDIA driver detected)")

        gpus = (ctypes.c_void_p * 64)()
        cnt = ctypes.c_uint32()
        enum_fn = self._fn(
            NVAPI_ID_ENUM_PHYSICAL_GPUS,
            ctypes.c_int,
            [ctypes.POINTER(ctypes.c_void_p * 64), ctypes.POINTER(ctypes.c_uint32)],
        )
        if not enum_fn or enum_fn(ctypes.byref(gpus), ctypes.byref(cnt)) != 0 or not 0 <= gpu_index < cnt.value:
            raise RuntimeError(f"NvAPI_EnumPhysicalGPUs failed or gpu_index={gpu_index} out of range (count={cnt.value})")
        self.gpu_count = cnt.value
        self.gpu = gpus[gpu_index]

    def _fn(self, fid: int, restype: Any = ctypes.c_int, argtypes: tuple[Any, ...] = ()) -> Any:
        ptr = self.nvapi.nvapi_QueryInterface(fid)
        return ctypes.CFUNCTYPE(restype, *argtypes)(ptr) if ptr else None

    def _call_struct(self, fid: int, ver: int, sz: int, prefill: bytes | None = None) -> tuple[int, bytes]:
        f = self._fn(fid, ctypes.c_int, [ctypes.c_void_p, ctypes.c_void_p])
        if not f:
            raise RuntimeError(f"NVAPI interface 0x{fid:08X} unavailable")
        buf = (ctypes.c_uint8 * sz)()
        if prefill:
            ctypes.memmove(buf, prefill, min(sz, len(prefill)))
        ctypes.cast(buf, ctypes.POINTER(ctypes.c_uint32))[0] = nvapi_struct_version(ver, sz)
        rc = f(self.gpu, ctypes.byref(buf))
        return rc, bytes(buf)

    def get_mask(self) -> bytes:
        rc, bm = self._call_struct(NVAPI_ID_CLOCK_BOOST_MASK, 1, CLOCK_BOOST_MASK_SIZE)
        if rc != 0:
            raise RuntimeError(f"ClockClientGetClockBoostMask failed: rc={rc}")
        mask = bm[4:36]
        if count_mask_bits(mask) == 0:
            raise RuntimeError(
                "ClockClientGetClockBoostMask returned an all-zero [4:36] bitmask; refusing unmasked boost table access."
            )
        return mask

    def get_boost_table(self) -> tuple[bytes, bytes, dict[str, Any]]:
        mask = self.get_mask()
        pre = bytearray(CLOCK_BOOST_TABLE_SIZE)
        pre[4:36] = mask
        rc, bt = self._call_struct(NVAPI_ID_GET_CLOCK_BOOST_TABLE, 1, CLOCK_BOOST_TABLE_SIZE, bytes(pre))
        if rc != 0:
            raise RuntimeError(f"ClockClientGetClockBoostTable failed: rc={rc}")
        return bt, mask, unpack_clock_boost_table(bt, require_nonzero_mask=True)

    def set_boost_table(
        self,
        core_offsets_khz: list[int] | int,
        mem_p0_khz: int,
        mem_p2_khz: int | None = None,
    ) -> None:
        bt, mask, _ = self.get_boost_table()
        packed = pack_clock_boost_table(bt, mask, core_offsets_khz, mem_p0_khz, mem_p2_khz)
        rc, _ = self._call_struct(NVAPI_ID_SET_CLOCK_BOOST_TABLE, 1, CLOCK_BOOST_TABLE_SIZE, packed)
        if rc != 0:
            hint = " (run from an Administrator shell: NVAPI_INVALID_USER_PRIVILEGE)" if rc == -137 else ""
            raise RuntimeError(f"ClockClientSetClockBoostTable failed: rc={rc}{hint}")

    def get_voltage_boost_pct(self) -> int:
        rc, b = self._call_struct(NVAPI_ID_CORE_VOLTAGE_BOOST_GET, 1, 40)
        if rc != 0:
            raise RuntimeError(f"CoreVoltageBoostGet failed: rc={rc}")
        return int(struct.unpack_from("<i", b, 4)[0])

    def set_voltage_boost_pct(self, pct: int = 0) -> None:
        pct_clamped = max(0, min(100, int(pct)))
        rc, b = self._call_struct(NVAPI_ID_CORE_VOLTAGE_BOOST_GET, 1, 40)
        if rc != 0:
            raise RuntimeError(f"CoreVoltageBoostGet failed: rc={rc}")
        arr = bytearray(b)
        struct.pack_into("<i", arr, 4, pct_clamped)
        rc2, _ = self._call_struct(NVAPI_ID_CORE_VOLTAGE_BOOST_SET, 1, 40, bytes(arr))
        if rc2 != 0:
            hint = " (Administrator elevation required)" if rc2 == -137 else ""
            raise RuntimeError(f"CoreVoltageBoostSet({pct_clamped}%) failed: rc={rc2}{hint}")

    def get_power_policy_bounds(self) -> dict[str, int]:
        rc, b = self._call_struct(NVAPI_ID_POWER_POLICIES_GET_INFO, 1, 184)
        if rc != 0:
            return {"min_milli_pct": 50000, "def_milli_pct": 100000, "max_milli_pct": 115000}
        u32s = struct.unpack_from("<12I", b, 0)
        vals = sorted([v for v in u32s[2:10] if 20000 <= v <= 200000])
        if len(vals) >= 3:
            return {"min_milli_pct": vals[0], "def_milli_pct": 100000, "max_milli_pct": vals[-1]}
        return {"min_milli_pct": 50000, "def_milli_pct": 100000, "max_milli_pct": 115000}

    def get_power_limit_milli_pct(self) -> int:
        rc, b = self._call_struct(NVAPI_ID_POWER_POLICIES_GET_STATUS, 1, 72)
        if rc != 0:
            raise RuntimeError(f"ClientPowerPoliciesGetStatus failed: rc={rc}")
        return int(struct.unpack_from("<I", b, 16)[0])

    def set_power_limit_milli_pct(self, target_milli_pct: int) -> int:
        bounds = self.get_power_policy_bounds()
        clamped = max(bounds["min_milli_pct"], min(bounds["max_milli_pct"], int(target_milli_pct)))
        rc, b = self._call_struct(NVAPI_ID_POWER_POLICIES_GET_STATUS, 1, 72)
        if rc != 0:
            raise RuntimeError(f"ClientPowerPoliciesGetStatus failed: rc={rc}")
        arr = bytearray(b)
        struct.pack_into("<I", arr, 4, 1)
        struct.pack_into("<I", arr, 16, clamped)
        rc2, _ = self._call_struct(NVAPI_ID_POWER_POLICIES_SET_STATUS, 1, 72, bytes(arr))
        if rc2 != 0:
            hint = " (Administrator elevation required)" if rc2 == -137 else ""
            raise RuntimeError(f"ClientPowerPoliciesSetStatus({clamped}) failed: rc={rc2}{hint}")
        return clamped

    def get_current_clocks_khz(self) -> tuple[int, int]:
        f = self._fn(NVAPI_ID_GET_ALL_CLOCK_FREQUENCIES, ctypes.c_int, [ctypes.c_void_p, ctypes.c_void_p])
        if not f:
            return 0, 0
        buf = (ctypes.c_uint8 * 264)()
        ctypes.cast(buf, ctypes.POINTER(ctypes.c_uint32))[0] = nvapi_struct_version(1, 264)
        ctypes.cast(buf, ctypes.POINTER(ctypes.c_uint32))[1] = 0  # Current clocks
        if f(self.gpu, ctypes.byref(buf)) != 0:
            return 0, 0
        raw = bytes(buf)
        gpc_khz = struct.unpack_from("<2I", raw, 8 + 0 * 8)[1]
        mem_khz = struct.unpack_from("<2I", raw, 8 + 4 * 8)[1]
        return int(gpc_khz), int(mem_khz)

    def get_fan_coolers_info(self) -> dict[str, Any]:
        rc, ibuf = self._call_struct(NVAPI_ID_FAN_COOLERS_GET_INFO, 1, FAN_COOLERS_INFO_SIZE)
        if rc != 0:
            raise RuntimeError(f"ClientFanCoolersGetInfo failed: rc={rc}")
        return unpack_fan_coolers_info(ibuf)

    def get_fan_coolers_status(self) -> dict[str, Any]:
        rc, sbuf = self._call_struct(NVAPI_ID_FAN_COOLERS_GET_STATUS, 1, FAN_COOLERS_STATUS_SIZE)
        if rc != 0:
            raise RuntimeError(f"ClientFanCoolersGetStatus failed: rc={rc}")
        return unpack_fan_coolers_status(sbuf)

    def get_fan_coolers_control(self) -> tuple[bytes, dict[str, Any]]:
        rc, cbuf = self._call_struct(NVAPI_ID_FAN_COOLERS_GET_CONTROL, 1, FAN_COOLERS_CONTROL_SIZE)
        if rc != 0:
            raise RuntimeError(f"ClientFanCoolersGetControl failed: rc={rc}")
        return cbuf, unpack_fan_coolers_control(cbuf)

    def set_fan_coolers_control(
        self,
        mode: str = "auto",
        duty_pct: int = 0,
        allow_low_fan: bool = False,
    ) -> dict[str, Any]:
        tmpl, _ = self.get_fan_coolers_control()
        packed = pack_fan_coolers_control(tmpl, mode=mode, duty_pct=duty_pct, allow_low_fan=allow_low_fan)
        rc, _ = self._call_struct(NVAPI_ID_FAN_COOLERS_SET_CONTROL, 1, FAN_COOLERS_CONTROL_SIZE, packed)
        if rc != 0:
            hint = " (Administrator elevation required: NVAPI_INVALID_USER_PRIVILEGE)" if rc == -137 else ""
            raise RuntimeError(f"ClientFanCoolersSetControl({mode}, {duty_pct}%) failed: rc={rc}{hint}")
        _, readback = self.get_fan_coolers_control()
        return readback

    def restore_fan_coolers_auto(self) -> dict[str, Any]:
        return self.set_fan_coolers_control(mode="auto", duty_pct=0)

    def read_fan_coolers_snapshot(self) -> dict[str, Any] | None:
        try:
            info = self.get_fan_coolers_info()
            status = self.get_fan_coolers_status()
            _, ctrl = self.get_fan_coolers_control()
            return {"info": info, "status": status, "control": ctrl}
        except Exception:
            return None

    def read_telemetry(self) -> dict[str, Any]:
        gclk = ctypes.c_uint(0)
        mclk = ctypes.c_uint(0)
        pwr = ctypes.c_uint(0)
        temp = ctypes.c_uint(0)
        fan = ctypes.c_uint(0)
        reasons = ctypes.c_ulonglong(0)

        if self.nvml and self.nvml_dev.value:
            self.nvml.nvmlDeviceGetClockInfo(self.nvml_dev, 0, ctypes.byref(gclk))
            self.nvml.nvmlDeviceGetClockInfo(self.nvml_dev, 2, ctypes.byref(mclk))
            self.nvml.nvmlDeviceGetPowerUsage(self.nvml_dev, ctypes.byref(pwr))
            self.nvml.nvmlDeviceGetTemperature(self.nvml_dev, 0, ctypes.byref(temp))
            self.nvml.nvmlDeviceGetFanSpeed(self.nvml_dev, ctypes.byref(fan))
            self.nvml.nvmlDeviceGetCurrentClocksEventReasons(self.nvml_dev, ctypes.byref(reasons))
        else:
            g_khz, m_khz = self.get_current_clocks_khz()
            gclk.value = g_khz // 1000
            mclk.value = m_khz // 1000

        volt_uv = 0
        try:
            rc_v, vbuf = self._call_struct(NVAPI_ID_GET_CURRENT_VOLTAGE, 1, 76)
            if rc_v == 0:
                volt_uv = int(struct.unpack_from("<I", vbuf, 40)[0])
        except Exception:
            volt_uv = 0

        fan_rpm = 0
        try:
            rc_f, fbuf = self._call_struct(NVAPI_ID_FAN_COOLERS_GET_STATUS, 1, 1704)
            if rc_f == 0:
                fan_rpm = int(struct.unpack_from("<I", fbuf, 44)[0])
        except Exception:
            fan_rpm = 0

        r = reasons.value
        r_flags: list[str] = []
        if r & 0x01:
            r_flags.append("GpuIdle")
        if r & 0x02:
            r_flags.append("AppClocksSetting")
        if r & 0x04:
            r_flags.append("SwPowerCap")
        if r & 0x08:
            r_flags.append("HwSlowdown")
        if r & 0x10:
            r_flags.append("SyncBoost")
        if r & 0x20:
            r_flags.append("SwThermal")
        if r & 0x40:
            r_flags.append("HwThermal")
        if r & 0x80:
            r_flags.append("HwPowerBrake")

        return {
            "core_mhz": int(gclk.value),
            "mem_mhz": int(mclk.value),
            "volt_uv": volt_uv,
            "volt_mv": round(volt_uv / 1000.0, 2),
            "power_w": round(pwr.value / 1000.0, 2),
            "temp_c": int(temp.value),
            "fan_pct": int(fan.value),
            "fan_rpm": fan_rpm,
            "throttle_bitmask": f"0x{r:08X}",
            "throttle_reasons": r_flags,
        }


class TelemetrySampler:
    def __init__(self, bridge: NvidiaHardwareBridge, interval: float = 0.06) -> None:
        self.bridge = bridge
        self.interval = interval
        self.samples: list[dict[str, Any]] = []
        self._stop = threading.Event()
        self._thr: threading.Thread | None = None

    def start(self) -> None:
        self.samples.clear()
        self._stop.clear()
        self._thr = threading.Thread(target=self._run, daemon=True)
        self._thr.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.samples.append(self.bridge.read_telemetry())
            except Exception:
                pass
            time.sleep(self.interval)

    def stop(self) -> dict[str, Any]:
        self._stop.set()
        if self._thr:
            self._thr.join(timeout=1.0)
        active = [s for s in self.samples if s["power_w"] > 60.0] or self.samples
        if not active:
            return {}
        n = len(active)
        throttles: set[str] = set()
        for s in active:
            throttles.update(t for t in s["throttle_reasons"] if t != "GpuIdle")
        return {
            "samples": n,
            "avg_core_mhz": round(sum(s["core_mhz"] for s in active) / n, 1),
            "max_core_mhz": max(s["core_mhz"] for s in active),
            "avg_mem_mhz": round(sum(s["mem_mhz"] for s in active) / n, 1),
            "avg_volt_mv": round(sum(s["volt_mv"] for s in active) / n, 2),
            "max_volt_mv": round(max(s["volt_mv"] for s in active), 2),
            "avg_power_w": round(sum(s["power_w"] for s in active) / n, 1),
            "max_power_w": round(max(s["power_w"] for s in active), 1),
            "max_temp_c": max(s["temp_c"] for s in active),
            "max_fan_pct": max(s["fan_pct"] for s in active),
            "max_fan_rpm": max(s["fan_rpm"] for s in active),
            "throttles": sorted(throttles),
        }


# ============================================================================
# Zero-Dependency Inline nvcuda.dll PTX Torture Kernels (--worker)
# ============================================================================
PTX_SRC = b"""
.version 8.0
.target sm_80
.address_size 64

// Kernel 1: 128-bit SplitMix64 high-entropy VRAM initializer (lane2 = lane0 ^ 0xA5A55A5A, lane3 = ~lane1)
.visible .entry init_vram(
    .param .u64 p_buf,
    .param .u64 p_n_vec4
)
{
    .reg .u64 %rd<10>;
    .reg .u32 %r<10>;
    .reg .pred %p1;

    ld.param.u64 %rd1, [p_buf];
    ld.param.u64 %rd2, [p_n_vec4];

    mov.u32 %r1, %ctaid.x;
    mov.u32 %r2, %ntid.x;
    mov.u32 %r3, %tid.x;
    mad.lo.u32 %r4, %r1, %r2, %r3;
    cvt.u64.u32 %rd3, %r4;

    mov.u32 %r5, %nctaid.x;
    mul.lo.u32 %r6, %r5, %r2;
    cvt.u64.u32 %rd4, %r6;

L_INIT:
    setp.ge.u64 %p1, %rd3, %rd2;
    @%p1 bra L_INIT_END;

    mul.lo.u64 %rd5, %rd3, 0x9E3779B97F4A7C15;
    add.u64 %rd5, %rd5, 0xBF58476D1CE4E5B9;
    xor.b64 %rd6, %rd5, 0x5555AAAA5555AAAA;

    cvt.u32.u64 %r7, %rd5;
    shr.u64 %rd7, %rd5, 32;
    cvt.u32.u64 %r8, %rd7;
    xor.b32 %r9, %r7, 0xA5A55A5A;
    not.b32 %r0, %r8;

    shl.b64 %rd8, %rd3, 4;
    add.u64 %rd9, %rd1, %rd8;
    st.global.v4.u32 [%rd9], {%r7, %r8, %r9, %r0};

    add.u64 %rd3, %rd3, %rd4;
    bra L_INIT;
L_INIT_END:
    ret;
}

// Kernel 2: 128-bit streaming VRAM copy + bit-exact XOR/NOT invariant verification
.visible .entry copy_verify_vram(
    .param .u64 p_src,
    .param .u64 p_dst,
    .param .u64 p_err,
    .param .u64 p_n_vec4,
    .param .u32 p_seed_xor
)
{
    .reg .u64 %rd<12>;
    .reg .u32 %r<18>;
    .reg .pred %p<3>;

    ld.param.u64 %rd1, [p_src];
    ld.param.u64 %rd2, [p_dst];
    ld.param.u64 %rd3, [p_err];
    ld.param.u64 %rd4, [p_n_vec4];
    ld.param.u32 %r10, [p_seed_xor];

    mov.u32 %r1, %ctaid.x;
    mov.u32 %r2, %ntid.x;
    mov.u32 %r3, %tid.x;
    mad.lo.u32 %r4, %r1, %r2, %r3;
    cvt.u64.u32 %rd5, %r4;

    mov.u32 %r5, %nctaid.x;
    mul.lo.u32 %r6, %r5, %r2;
    cvt.u64.u32 %rd6, %r6;

L_CPY:
    setp.ge.u64 %p1, %rd5, %rd4;
    @%p1 bra L_CPY_END;

    shl.b64 %rd7, %rd5, 4;
    add.u64 %rd8, %rd1, %rd7;
    add.u64 %rd9, %rd2, %rd7;

    ld.global.ca.v4.u32 {%r11, %r12, %r13, %r14}, [%rd8];

    xor.b32 %r15, %r11, 0xA5A55A5A;
    not.b32 %r16, %r12;
    xor.b32 %r15, %r15, %r13;
    xor.b32 %r16, %r16, %r14;
    or.b32 %r17, %r15, %r16;
    setp.ne.u32 %p2, %r17, 0;
    @%p2 atom.global.add.u32 %r0, [%rd3], 1;

    st.global.cs.v4.u32 [%rd9], {%r11, %r12, %r13, %r14};

    add.u64 %rd5, %rd5, %rd6;
    bra L_CPY;
L_CPY_END:
    ret;
}

// Kernel 3: FP32 FMA + SFU (sin/cos/rsqrt) + INT32 LCG/XOR golden-hash & stretch torture
.visible .entry shader_stress(
    .param .u64 p_gold,
    .param .u64 p_err,
    .param .u32 p_iters,
    .param .u32 p_verify
)
{
    .reg .u64 %rd<6>;
    .reg .u32 %r<14>;
    .reg .f32 %f<16>;
    .reg .pred %p<4>;

    ld.param.u64 %rd1, [p_gold];
    ld.param.u64 %rd2, [p_err];
    ld.param.u32 %r5, [p_iters];
    ld.param.u32 %r6, [p_verify];

    mov.u32 %r1, %ctaid.x;
    mov.u32 %r2, %ntid.x;
    mov.u32 %r3, %tid.x;
    mad.lo.u32 %r4, %r1, %r2, %r3;

    and.b32 %r7, %r4, 1023;
    cvt.rn.f32.u32 %f1, %r7;
    mul.f32 %f1, %f1, 0f3A83126F;
    add.f32 %f1, %f1, 0f3F800000;
    mov.f32 %f2, 0f3FA00000;
    mov.f32 %f3, 0f3F400000;
    mov.f32 %f4, 0f3FB00000;
    mov.f32 %f5, 0f3F9DF3B6;
    mov.f32 %f6, 0fBF7AE148;
    xor.b32 %r8, %r4, 0x13579BDF;

    mov.u32 %r9, 0;
L_LOOP:
    setp.ge.u32 %p1, %r9, %r5;
    @%p1 bra L_DONE;

    fma.rn.f32 %f1, %f1, %f5, %f6;
    fma.rn.f32 %f2, %f2, %f5, %f6;
    fma.rn.f32 %f3, %f3, %f5, %f6;
    fma.rn.f32 %f4, %f4, %f5, %f6;

    sin.approx.f32 %f7, %f1;
    cos.approx.f32 %f8, %f2;
    abs.f32 %f9, %f3;
    add.f32 %f9, %f9, 0f3F000000;
    rsqrt.approx.f32 %f10, %f9;

    fma.rn.f32 %f1, %f7, 0f3F000000, 0f3F800000;
    fma.rn.f32 %f2, %f8, 0f3F000000, 0f3F800000;
    fma.rn.f32 %f3, %f10, 0f3F400000, %f7;
    fma.rn.f32 %f4, %f4, 0f3F000000, %f8;

    mad.lo.u32 %r8, %r8, 1664525, 1013904223;
    xor.b32 %r8, %r8, %r9;

    add.u32 %r9, %r9, 1;
    bra L_LOOP;

L_DONE:
    add.f32 %f11, %f1, %f2;
    add.f32 %f12, %f3, %f4;
    add.f32 %f13, %f11, %f12;
    mov.b32 %r10, %f13;
    xor.b32 %r11, %r10, %r8;

    cvt.u64.u32 %rd3, %r4;
    shl.b64 %rd4, %rd3, 2;
    add.u64 %rd5, %rd1, %rd4;

    setp.eq.u32 %p2, %r6, 0;
    @%p2 bra L_WRITE_GOLD;

    ld.global.u32 %r12, [%rd5];
    setp.ne.u32 %p3, %r11, %r12;
    @%p3 atom.global.add.u32 %r0, [%rd2], 1;
    ret;

L_WRITE_GOLD:
    st.global.u32 [%rd5], %r11;
    ret;
}
"""


def select_ptx(major: int, minor: int, *, turing_bench: bool) -> bytes:
    """Only a standalone benchmark may select the experimental SM 7.5 target."""
    if turing_bench:
        if (major, minor) != (7, 5):
            raise RuntimeError("--turing requires compute capability 7.5")
        return PTX_SRC.replace(b".target sm_80", b".target sm_75", 1)
    if major < 8:
        raise RuntimeError(f"SM {major}.{minor} cannot use sm_80. SM 7.5 supports bench --turing only.")
    return PTX_SRC


def vram_buffer_bytes(size_gib: float, available: int) -> int:
    # The copy workload needs two full buffers plus its error counter.
    if not math.isfinite(size_gib) or size_gib <= 0 or available < 0:
        raise ValueError("VRAM buffer size must be a positive finite GiB value")
    size = int(size_gib * (1 << 30)) // 16 * 16
    if size < 16 or 2 * size + 16 > available:
        raise ValueError("Two VRAM buffers and an error counter must fit; reduce --vram-gib")
    return size


class CudaTortureWorker:
    def __init__(self, gpu_index: int = 0, *, turing_bench: bool = False) -> None:
        self.bridge = NvidiaHardwareBridge(gpu_index=gpu_index)
        self.cu = ctypes.WinDLL("nvcuda.dll")
        self._chk(self.cu.cuInit(0), "cuInit")
        self.dev = ctypes.c_int()
        self._chk(self.cu.cuDeviceGet(ctypes.byref(self.dev), gpu_index), "cuDeviceGet")
        major, minor = ctypes.c_int(), ctypes.c_int()
        # CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR / MINOR, not the NVML ordinal.
        for attribute, dest in ((75, major), (76, minor)):
            self._chk(self.cu.cuDeviceGetAttribute(ctypes.byref(dest), attribute, self.dev), "cuDeviceGetAttribute")
        self.capability = (major.value, minor.value)
        ptx = select_ptx(*self.capability, turing_bench=turing_bench)
        self.ctx = ctypes.c_void_p()
        self._chk(self.cu.cuCtxCreate_v2(ctypes.byref(self.ctx), 0, self.dev.value), "cuCtxCreate")
        self.mod = ctypes.c_void_p()
        self._chk(self.cu.cuModuleLoadData(ctypes.byref(self.mod), ptx), "cuModuleLoadData")
        self.fn_init = self._get_fn(b"init_vram")
        self.fn_copy = self._get_fn(b"copy_verify_vram")
        self.fn_shader = self._get_fn(b"shader_stress")

    def _chk(self, rc: int, name: str) -> None:
        if rc != 0:
            raise RuntimeError(f"CUDA error in {name}: rc={rc}")

    def _get_fn(self, name: bytes) -> ctypes.c_void_p:
        f = ctypes.c_void_p()
        self._chk(self.cu.cuModuleGetFunction(ctypes.byref(f), self.mod, name), name.decode())
        return f

    def alloc(self, nbytes: int) -> ctypes.c_uint64:
        ptr = ctypes.c_uint64()
        self._chk(self.cu.cuMemAlloc_v2(ctypes.byref(ptr), ctypes.c_size_t(nbytes)), "cuMemAlloc")
        return ptr

    def free(self, ptr: ctypes.c_uint64) -> None:
        self.cu.cuMemFree_v2(ptr)

    def zero_u32(self, ptr: ctypes.c_uint64) -> None:
        self._chk(self.cu.cuMemsetD32_v2(ptr, 0, ctypes.c_size_t(1)), "cuMemsetD32")

    def read_u32(self, ptr: ctypes.c_uint64) -> int:
        val = ctypes.c_uint32()
        self._chk(self.cu.cuMemcpyDtoH_v2(ctypes.byref(val), ptr, ctypes.c_size_t(4)), "cuMemcpyDtoH")
        return int(val.value)

    def launch(self, fn: ctypes.c_void_p, grid: int, block: int, args: list[Any]) -> None:
        void_ptrs = (ctypes.c_void_p * len(args))(*[ctypes.addressof(a) for a in args])
        rc = self.cu.cuLaunchKernel(
            fn, grid, 1, 1, block, 1, 1, 0, ctypes.c_void_p(0), void_ptrs, ctypes.c_void_p(0)
        )
        self._chk(rc, "cuLaunchKernel")

    def sync(self) -> None:
        self._chk(self.cu.cuCtxSynchronize(), "cuCtxSynchronize")

    def close(self) -> None:
        if getattr(self, "ctx", None) and self.ctx.value:
            self.cu.cuCtxDestroy_v2(self.ctx)
            self.ctx = ctypes.c_void_p()

    def buffer_size(self, size_gib: float) -> int:
        free, total = ctypes.c_size_t(), ctypes.c_size_t()
        self._chk(self.cu.cuMemGetInfo_v2(ctypes.byref(free), ctypes.byref(total)), "cuMemGetInfo")
        return vram_buffer_bytes(size_gib, free.value)

    def bench_vram(self, size_gib: float = 2.5, passes: int = 24) -> dict[str, Any]:
        passes = max(2, (int(passes) // 2) * 2)
        n_bytes = self.buffer_size(size_gib)
        n_vec4 = n_bytes // 16
        d_a = self.alloc(n_bytes)
        d_b = self.alloc(n_bytes)
        d_err = self.alloc(16)
        try:
            self.zero_u32(d_err)
            a_buf = ctypes.c_uint64(d_a.value)
            b_buf = ctypes.c_uint64(d_b.value)
            e_buf = ctypes.c_uint64(d_err.value)
            a_n = ctypes.c_uint64(n_vec4)
            seed = ctypes.c_uint32(0)

            self.launch(self.fn_init, 2048, 256, [a_buf, a_n])
            self.sync()
            for _ in range(2):
                self.launch(self.fn_copy, 2048, 256, [a_buf, b_buf, e_buf, a_n, seed])
                self.launch(self.fn_copy, 2048, 256, [b_buf, a_buf, e_buf, a_n, seed])
            self.sync()

            ev_start, ev_end = ctypes.c_void_p(), ctypes.c_void_p()
            self.cu.cuEventCreate(ctypes.byref(ev_start), 0)
            self.cu.cuEventCreate(ctypes.byref(ev_end), 0)

            sampler = TelemetrySampler(self.bridge, 0.05)
            sampler.start()
            self.cu.cuEventRecord(ev_start, 0)
            for _ in range(passes // 2):
                self.launch(self.fn_copy, 2048, 256, [a_buf, b_buf, e_buf, a_n, seed])
                self.launch(self.fn_copy, 2048, 256, [b_buf, a_buf, e_buf, a_n, seed])
            self.cu.cuEventRecord(ev_end, 0)
            self.cu.cuEventSynchronize(ev_end)
            tel = sampler.stop()

            ms = ctypes.c_float()
            self.cu.cuEventElapsedTime(ctypes.byref(ms), ev_start, ev_end)
            self.cu.cuEventDestroy_v2(ev_start)
            self.cu.cuEventDestroy_v2(ev_end)

            errs = self.read_u32(d_err)
            total_bytes = passes * 2 * n_bytes
            gbps = (total_bytes / 1e9) / max(1e-6, ms.value / 1000.0)
            return {
                "vram_gbps": round(gbps, 2),
                "elapsed_ms": round(ms.value, 2),
                "vram_errors": errs,
                "telemetry": tel,
            }
        finally:
            self.free(d_a)
            self.free(d_b)
            self.free(d_err)

    def bench_shader_sustained(self, duration_sec: float = 4.0, iters: int = 60000) -> dict[str, Any]:
        grid, block = 2688, 256
        n_threads = grid * block
        d_gold = self.alloc(n_threads * 4)
        d_err = self.alloc(16)
        try:
            self.zero_u32(d_err)
            a_gold = ctypes.c_uint64(d_gold.value)
            a_err = ctypes.c_uint64(d_err.value)
            a_iters = ctypes.c_uint32(iters)
            w0, v1 = ctypes.c_uint32(0), ctypes.c_uint32(1)

            self.launch(self.fn_shader, grid, block, [a_gold, a_err, a_iters, w0])
            self.sync()

            sampler = TelemetrySampler(self.bridge, 0.06)
            sampler.start()
            t0 = time.perf_counter()
            loops = 0
            total_ms = 0.0
            ev_s, ev_e = ctypes.c_void_p(), ctypes.c_void_p()
            self.cu.cuEventCreate(ctypes.byref(ev_s), 0)
            self.cu.cuEventCreate(ctypes.byref(ev_e), 0)

            while (time.perf_counter() - t0) < duration_sec:
                self.cu.cuEventRecord(ev_s, 0)
                self.launch(self.fn_shader, grid, block, [a_gold, a_err, a_iters, v1])
                self.cu.cuEventRecord(ev_e, 0)
                self.cu.cuEventSynchronize(ev_e)
                ms = ctypes.c_float()
                self.cu.cuEventElapsedTime(ctypes.byref(ms), ev_s, ev_e)
                total_ms += ms.value
                loops += 1

            tel = sampler.stop()
            self.cu.cuEventDestroy_v2(ev_s)
            self.cu.cuEventDestroy_v2(ev_e)
            errs = self.read_u32(d_err)
            work_per_sec = (loops * n_threads * (iters / 1000.0)) / max(1e-6, total_ms / 1000.0) / 1e9
            return {
                "sustained_score": round(work_per_sec, 3),
                "loops": loops,
                "shader_errors": errs,
                "telemetry": tel,
            }
        finally:
            self.free(d_gold)
            self.free(d_err)

    def stress_transient_variable(self, duration_sec: float = 5.0) -> dict[str, Any]:
        """Light boost-spike bursts + 4ms sleep + sudden full-chip heavy slam (dI/dt Vdroop torture)."""
        grid_heavy, grid_light, block = 2688, 168, 256
        d_gold_h = self.alloc(grid_heavy * block * 4)
        d_gold_l = self.alloc(grid_light * block * 4)
        d_err = self.alloc(16)
        try:
            self.zero_u32(d_err)
            a_gh = ctypes.c_uint64(d_gold_h.value)
            a_gl = ctypes.c_uint64(d_gold_l.value)
            a_err = ctypes.c_uint64(d_err.value)
            it_h = ctypes.c_uint32(35000)
            it_l = ctypes.c_uint32(25000)
            w0, v1 = ctypes.c_uint32(0), ctypes.c_uint32(1)

            self.launch(self.fn_shader, grid_heavy, block, [a_gh, a_err, it_h, w0])
            self.launch(self.fn_shader, grid_light, block, [a_gl, a_err, it_l, w0])
            self.sync()

            sampler = TelemetrySampler(self.bridge, 0.04)
            sampler.start()
            t0 = time.perf_counter()
            bursts = 0
            while (time.perf_counter() - t0) < duration_sec:
                for _ in range(3):
                    self.launch(self.fn_shader, grid_light, block, [a_gl, a_err, it_l, v1])
                self.sync()
                time.sleep(0.004)
                self.launch(self.fn_shader, grid_heavy, block, [a_gh, a_err, it_h, v1])
                self.sync()
                time.sleep(0.006)
                bursts += 1

            tel = sampler.stop()
            errs = self.read_u32(d_err)
            return {
                "bursts": bursts,
                "transient_errors": errs,
                "telemetry": tel,
            }
        finally:
            self.free(d_gold_h)
            self.free(d_gold_l)
            self.free(d_err)


# ============================================================================
# Backup Gate & Supervisor Watchdog Orchestration
# ============================================================================
def require_valid_backup(backup_path: pathlib.Path) -> dict[str, Any]:
    """Fail-closed check: mandatory stock JSON backup must exist before any hardware write."""
    if not backup_path.exists():
        raise RuntimeError(
            f"Mandatory stock backup '{backup_path}' not found. "
            f"Run 'python {pathlib.Path(__file__).name} backup --out {backup_path}' BEFORE mutating clocks."
        )
    data = json.loads(backup_path.read_text(encoding="utf-8"))
    if (
        not isinstance(data.get("core_khz"), list)
        or len(data["core_khz"]) != CLOCK_BOOST_CORE_POINTS
        or "mem_p0_khz" not in data
        or "voltage_boost_pct" not in data
        or "power_limit_milli_pct" not in data
    ):
        raise RuntimeError(f"Stock backup '{backup_path}' is incomplete or corrupt.")
    return data


def restore_stock_from_dict(bridge: NvidiaHardwareBridge, stock: dict[str, Any]) -> None:
    bridge.set_power_limit_milli_pct(int(stock["power_limit_milli_pct"]))
    bridge.set_voltage_boost_pct(int(stock["voltage_boost_pct"]))
    bridge.set_boost_table(
        [int(x) for x in stock["core_khz"]],
        int(stock["mem_p0_khz"]),
        int(stock.get("mem_p2_khz", stock["mem_p0_khz"])),
    )


def run_supervised_worker(worker_args: list[str], timeout_sec: int) -> dict[str, Any]:
    """Return measured outcomes only. A failed worker is not an unstable clock bin."""
    watchdog_s = max(25, min(45, int(timeout_sec)))
    cmd = [sys.executable, str(pathlib.Path(__file__).resolve()), "--worker"] + worker_args
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=watchdog_s)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"CUDA worker timed out after {watchdog_s}s") from exc

    prefix = "RESULT_JSON:"
    lines = [ln[len(prefix):] for ln in proc.stdout.splitlines() if ln.startswith(prefix)]
    if proc.returncode not in (0, 2) or len(lines) != 1:
        raise RuntimeError(f"CUDA worker failed (rc={proc.returncode}): {proc.stderr[-400:]}")
    result = json.loads(lines[0])
    # The worker deliberately exits 2 with a measurement on a math error.
    if not isinstance(result, dict) or result.get("ok") is not (proc.returncode == 0):
        raise RuntimeError("Invalid CUDA worker result")
    return result


def preflight_worker(args: argparse.Namespace, stock: dict[str, Any] | None) -> dict[str, Any]:
    """Load the real PTX and resolve its entry points before any possible NVAPI write."""
    if args.gpu_index < 0:
        raise ValueError("Invalid GPU index or backup from a different GPU index")
    if stock is not None:
        _check_backup_gpu_index(stock, args.gpu_index)
    probe = ["--worker-mode", "probe", "--gpu-index", str(args.gpu_index)]
    if args.subcommand in ("sweep-vram", "bench"):
        probe += ["--probe-vram", "--vram-gib", str(args.vram_gib)]
    if args.subcommand in ("probe-cuda", "bench") and args.turing:
        probe.append("--worker-turing")
    result = run_supervised_worker(probe, args.timeout)
    if not result["ok"] or result.get("stage") != "probe":
        raise RuntimeError("CUDA preflight did not complete")
    # NVAPI and CUDA ordinals are not a physical device identity on multi-GPU hosts.
    if stock is not None and (result.get("gpu_count") != 1 or args.gpu_index != 0):
        raise RuntimeError("Cannot safely match NVAPI and CUDA devices for writes on multi-GPU hosts")
    return result


@contextmanager
def guarded_sweep(args: argparse.Namespace, stock: dict[str, Any]):
    preflight_worker(args, stock)
    bridge = NvidiaHardwareBridge(gpu_index=args.gpu_index)
    if bridge.gpu_count != 1:
        raise RuntimeError("Expected a single physical NVIDIA GPU before changing clocks")
    try:
        bridge.set_voltage_boost_pct(0)
        if args.max_power_limit:
            bounds = bridge.get_power_policy_bounds()
            bridge.set_power_limit_milli_pct(bounds["max_milli_pct"])
        yield bridge
    except BaseException:
        # Includes interruption, failed setters, invalid worker output and watchdog timeouts.
        restore_stock_from_dict(bridge, stock)
        raise


# ============================================================================
# Offline Masked VF Readback Merger, Slot Verifier & TDR XML Event Forensics
# ============================================================================
def merge_live_vf_readback(
    bt_info: dict[str, Any],
    base_points: list[tuple[float, float]] | None = None,
    include_all_points: bool = False,
) -> dict[str, Any]:
    """
    Merges unpacked masked NVAPI ClockBoostTable deltas with optional 127 stock
    (v_mv, base_mhz) points from Afterburner [Defaults].VFCurve.
    """
    core_khz = bt_info["core_khz"]
    if len(core_khz) != CLOCK_BOOST_CORE_POINTS:
        raise ValueError(f"Expected {CLOCK_BOOST_CORE_POINTS} core_khz points, got {len(core_khz)}")
    if base_points is not None and len(base_points) != CLOCK_BOOST_CORE_POINTS:
        raise ValueError(f"Expected {CLOCK_BOOST_CORE_POINTS} base_points, got {len(base_points)}")

    all_pts: list[dict[str, Any]] = []
    for idx in range(CLOCK_BOOST_CORE_POINTS):
        dkhz = int(core_khz[idx])
        dmhz = round(dkhz / 1000.0, 3)
        if base_points is not None:
            v_mv, b_mhz = base_points[idx]
            all_pts.append(
                {
                    "idx": idx,
                    "v_mv": round(float(v_mv), 2),
                    "stock_base_mhz": round(float(b_mhz), 3),
                    "live_delta_khz": dkhz,
                    "live_delta_mhz": dmhz,
                    "live_target_mhz": round(float(b_mhz) + dmhz, 3),
                }
            )
        else:
            all_pts.append(
                {
                    "idx": idx,
                    "v_mv": None,
                    "stock_base_mhz": None,
                    "live_delta_khz": dkhz,
                    "live_delta_mhz": dmhz,
                    "live_target_mhz": None,
                }
            )

    checkpoints: list[dict[str, Any]] = []
    seen_indices: set[int] = set()
    if base_points is not None:
        for target_mv in VF_CHECKPOINT_VOLTAGES_MV:
            best_idx = min(
                range(CLOCK_BOOST_CORE_POINTS),
                key=lambda i: abs(base_points[i][0] - target_mv),
            )
            if best_idx not in seen_indices:
                seen_indices.add(best_idx)
                checkpoints.append(dict(all_pts[best_idx], requested_checkpoint_mv=target_mv))
    else:
        for idx in VF_FALLBACK_CHECKPOINT_INDICES:
            checkpoints.append(dict(all_pts[idx]))

    monotonic_ok: bool | None = None
    min_step_mhz: float | None = None
    if base_points is not None:
        steps = [
            round(all_pts[i]["live_target_mhz"] - all_pts[i - 1]["live_target_mhz"], 3)
            for i in range(1, CLOCK_BOOST_CORE_POINTS)
        ]
        min_step_mhz = min(steps)
        monotonic_ok = all(s >= -0.001 for s in steps)

    res: dict[str, Any] = {
        "mask_hex": bt_info["mask_hex"],
        "mask_bit_count": bt_info["mask_bit_count"],
        "mem_p0_offset_mhz": round(bt_info["mem_p0_khz"] / 1000.0, 3),
        "mem_p2_offset_mhz": round(bt_info["mem_p2_khz"] / 1000.0, 3),
        "has_defaults_base_curve": base_points is not None,
        "monotonic_non_decreasing": monotonic_ok,
        "min_adjacent_target_step_mhz": min_step_mhz,
        "checkpoints": checkpoints,
    }
    if include_all_points:
        res["all_points"] = all_pts
    return res


def verify_boost_table_against_slot(
    bt_info: dict[str, Any],
    cfg_path: pathlib.Path,
    slot_raw: str,
    tolerance_mhz: float = 1.0,
) -> dict[str, Any]:
    """
    Verifies live masked NVAPI ClockBoostTable 127-point core deltas and Mem P0 offset
    against [<Slot>] inside MSI Afterburner VEN_10DE*.cfg.
    """
    slot_info = load_afterburner_slot_vf_from_cfg(cfg_path, slot_raw)
    slot_deltas = slot_info["slot_deltas_mhz"]
    live_deltas = [round(k / 1000.0, 3) for k in bt_info["core_khz"]]

    mismatches: list[dict[str, Any]] = []
    max_diff = 0.0
    for idx in range(CLOCK_BOOST_CORE_POINTS):
        diff = abs(live_deltas[idx] - slot_deltas[idx])
        if diff > max_diff:
            max_diff = diff
        if diff > float(tolerance_mhz):
            v_mv = round(slot_info["base_points"][idx][0], 2) if slot_info["base_points"] else None
            mismatches.append(
                {
                    "idx": idx,
                    "v_mv": v_mv,
                    "live_delta_mhz": live_deltas[idx],
                    "slot_delta_mhz": slot_deltas[idx],
                    "abs_diff_mhz": round(diff, 3),
                }
            )

    live_mem_mhz = round(bt_info["mem_p0_khz"] / 1000.0, 3)
    slot_mem_mhz = slot_info["mem_offset_mhz"]
    mem_diff = abs(live_mem_mhz - slot_mem_mhz) if slot_mem_mhz is not None else 0.0
    mem_ok = True if slot_mem_mhz is None else (mem_diff <= max(1.0, float(tolerance_mhz)))

    parity_ok = (len(mismatches) == 0) and mem_ok
    return {
        "slot": slot_info["slot"],
        "cfg_path": slot_info["cfg_path"],
        "tolerance_mhz": float(tolerance_mhz),
        "slot_parity_ok": parity_ok,
        "core_parity_ok": len(mismatches) == 0,
        "mem_parity_ok": mem_ok,
        "max_core_abs_diff_mhz": round(max_diff, 3),
        "live_mem_p0_offset_mhz": live_mem_mhz,
        "slot_mem_offset_mhz": slot_mem_mhz,
        "mismatched_core_point_count": len(mismatches),
        "mismatched_core_points_preview": mismatches[:12],
    }


def parse_tdr_event_xml(xml_str: str) -> dict[str, Any]:
    """
    Extracts Provider, EventID, TimeCreated, and raw <EventData> (<Data> strings + <Binary> hex)
    from Windows Event Log XML, recovering nvlddmkm Event 153/13/14 and WER LiveKernelEvent
    141/117 payloads even when Windows Get-WinEvent formats .Message as an empty string.
    """
    if not xml_str or not xml_str.strip():
        return {"provider": None, "event_id": None, "time_utc": None, "data_items": [], "binary_hex": None}
    root = ET.fromstring(xml_str.strip())
    provider: str | None = None
    event_id: int | None = None
    time_utc: str | None = None
    data_items: list[str] = []
    binary_hex: str | None = None

    for elem in root.iter():
        local = elem.tag.split("}")[-1]
        if local == "Provider" and provider is None:
            provider = elem.attrib.get("Name")
        elif local == "EventID" and event_id is None and elem.text and elem.text.strip().isdigit():
            event_id = int(elem.text.strip())
        elif local == "TimeCreated" and time_utc is None:
            time_utc = elem.attrib.get("SystemTime")
        elif local == "Data":
            val = (elem.text or "").strip()
            if val:
                name_attr = elem.attrib.get("Name")
                data_items.append(f"{name_attr}={val}" if name_attr else val)
        elif local == "Binary" and elem.text and elem.text.strip():
            binary_hex = elem.text.strip().upper()

    return {
        "provider": provider,
        "event_id": event_id,
        "time_utc": time_utc,
        "data_items": data_items,
        "binary_hex": binary_hex,
    }


def normalize_tdr_event_record(raw_rec: dict[str, Any]) -> dict[str, Any] | None:
    """
    Normalizes a Windows Event record (combining .Message, raw $_.Properties, and .ToXml()),
    filtering Windows Error Reporting 1001 events to GPU LiveKernelEvent 141/117/193/1a8.
    """
    xml_parsed = parse_tdr_event_xml(str(raw_rec.get("xml") or ""))
    provider = str(raw_rec.get("provider") or xml_parsed["provider"] or "")
    ev_id = int(raw_rec.get("id") if raw_rec.get("id") is not None else (xml_parsed["event_id"] or 0))
    time_str = str(raw_rec.get("time") or xml_parsed["time_utc"] or "")
    msg_raw = str(raw_rec.get("message") or "").strip()

    props_in = raw_rec.get("properties") or []
    merged_props: list[str] = []
    for item in list(props_in) + xml_parsed["data_items"]:
        s = str(item).strip()
        if s and s not in merged_props:
            merged_props.append(s)

    bin_hex = str(raw_rec.get("binary_hex") or xml_parsed["binary_hex"] or "").strip().upper() or None
    joined_blob = " | ".join([msg_raw, *merged_props])

    live_kernel_code: str | None = None
    if provider.lower() == "windows error reporting" or ev_id == 1001:
        if "livekernelevent" not in joined_blob.lower():
            return None
        m_lk = re.search(r"\b(141|117|193|1a8|1b8)\b", joined_blob, flags=re.IGNORECASE)
        if not m_lk:
            for idx, tok in enumerate(merged_props):
                val = tok.split("=", 1)[-1].strip()
                if val.lower() == "livekernelevent" and idx + 1 < len(merged_props):
                    cand_code = merged_props[idx + 1].split("=", 1)[-1].strip()
                    if cand_code:
                        live_kernel_code = cand_code.upper()
                        break
        else:
            live_kernel_code = m_lk.group(1).upper()
        if live_kernel_code not in ("141", "117", "193", "1A8", "1B8"):
            return None

    kind = "gpu_driver_event"
    if provider.lower() == "nvlddmkm":
        if ev_id == 153:
            kind = "nvlddmkm_153_tdr_engine_error"
        elif ev_id in (13, 14):
            kind = f"nvlddmkm_{ev_id}_graphics_exception"
        else:
            kind = f"nvlddmkm_{ev_id}"
    elif provider.lower() == "display" and ev_id == 4101:
        kind = "display_4101_driver_timeout_recovery"
    elif live_kernel_code:
        kind = f"wer_livekernelevent_{live_kernel_code.lower()}"

    return {
        "provider": provider,
        "event_id": ev_id,
        "kind": kind,
        "live_kernel_code": live_kernel_code,
        "time": time_str,
        "message_was_empty": len(msg_raw) == 0,
        "message": msg_raw if msg_raw else None,
        "properties": merged_props,
        "binary_hex": bin_hex,
    }


def classify_tdr_events_and_vf(
    raw_events: list[dict[str, Any]],
    bt_info: dict[str, Any] | None = None,
    base_points: list[tuple[float, float]] | None = None,
    crash_core_mhz: float | None = None,
) -> dict[str, Any]:
    """
    Correlates decoded nvlddmkm / LiveKernelEvent TDR records with the active 127-point
    VF curve and optional crash telemetry clock to pinpoint mid-knee Tensor/DX12 Vmin
    starvation vs top-bin partial-load overshoot.
    """
    events = [norm for r in raw_events if (norm := normalize_tdr_event_record(r)) is not None]
    nvlddmkm_count = sum(1 for e in events if e["provider"].lower() == "nvlddmkm")
    lke_141_117_count = sum(1 for e in events if e["live_kernel_code"] in ("141", "117"))
    empty_msg_recovered = sum(1 for e in events if e["message_was_empty"] and len(e["properties"]) > 0)

    mid_knee_flat_risk = False
    mid_knee_deltas_mhz: list[float] = []
    top_deltas_mhz: list[float] = []
    pinpointed_bin: dict[str, Any] | None = None

    if bt_info is not None and base_points is not None and len(base_points) == CLOCK_BOOST_CORE_POINTS:
        merged = merge_live_vf_readback(bt_info, base_points=base_points, include_all_points=True)
        pts = merged["all_points"]
        mid_pts = [p for p in pts if 850.0 <= p["v_mv"] <= 965.0]
        top_pts = [p for p in pts if 980.0 <= p["v_mv"] <= 1010.0]
        mid_knee_deltas_mhz = [p["live_delta_mhz"] for p in mid_pts]
        top_deltas_mhz = [p["live_delta_mhz"] for p in top_pts]
        if mid_knee_deltas_mhz and top_deltas_mhz:
            max_mid = max(mid_knee_deltas_mhz)
            max_top = max(top_deltas_mhz)
            # Flag flat high-offset mid-knee curves (>= 180 MHz in 850..965 mV and >= 90% of peak offset)
            if max_mid >= 180.0 and max_top > 0 and (max_mid / max_top) >= 0.90:
                mid_knee_flat_risk = True

        if crash_core_mhz is not None:
            target = float(crash_core_mhz)
            best_pt = min(pts, key=lambda p: abs(p["live_target_mhz"] - target))
            bv = float(best_pt["v_mv"])
            if 800.0 <= bv <= 975.0:
                regime = "mid_knee_dx12_tensor_vmin_droop"
            elif bv >= 1015.0:
                regime = "top_bin_partial_load_overshoot"
            elif bv < 800.0:
                regime = "low_voltage_entry_starvation"
            else:
                regime = "sustained_high_load_or_vram_upload_heap_margin"
            pinpointed_bin = {
                "crash_core_mhz": target,
                "matched_idx": best_pt["idx"],
                "matched_v_mv": best_pt["v_mv"],
                "stock_base_mhz": best_pt["stock_base_mhz"],
                "live_delta_mhz": best_pt["live_delta_mhz"],
                "live_target_mhz": best_pt["live_target_mhz"],
                "fault_regime": regime,
            }

    recommendations: list[str] = []
    if (pinpointed_bin and pinpointed_bin["fault_regime"] == "mid_knee_dx12_tensor_vmin_droop") or mid_knee_flat_risk:
        recommendations.append(
            "Rebuild VF curve with Guardrail 4 (--workload-mode dx12-tensor --entry-offset-mhz <60%_of_peak>) "
            "so 795->975 mV ramps proportionally and ceiling clamps to fracture_mhz - 200 MHz for DLSS 4 Transformer + DX12 Async Compute."
        )
    if bt_info is not None and (bt_info["mem_p0_khz"] / 1000.0) > 2100.0:
        recommendations.append(
            "VRAM P0 offset exceeds +2100 MHz: widen --p0-guardband-mhz to 900..1000 MHz for DX12 GPUUploadHeaps + ReBAR GDDR7 signal integrity."
        )
    if events and not recommendations:
        recommendations.append(
            "GPU TDR detected (nvlddmkm / LiveKernelEvent): verify MSI Afterburner HwPollPeriod <= 2000 ms with +GPU temperature enabled, "
            "apply --workload-mode dx12-tensor, and re-verify with 'gpu_nvidia_oc.py read-vf --verify-slot Profile3'."
        )

    return {
        "tdr_detected": len(events) > 0,
        "total_tdr_events": len(events),
        "nvlddmkm_event_count": nvlddmkm_count,
        "live_kernel_141_117_count": lke_141_117_count,
        "empty_message_xml_recovered_count": empty_msg_recovered,
        "flat_mid_knee_curve_risk": mid_knee_flat_risk,
        "pinpointed_vf_bin": pinpointed_bin,
        "events": events,
        "recommendations": recommendations,
    }


def query_windows_tdr_events(hours: float = 24.0) -> list[dict[str, Any]]:
    """
    Read-only Windows Event Log query for nvlddmkm (153, 13, 14), Display (4101),
    and WER LiveKernelEvent (141, 117), extracting raw $_.Properties and $_.ToXml()
    so empty .Message strings never hide GPU fault payloads.
    """
    if sys.platform != "win32":
        return []
    lookback_h = max(0.1, float(hours))
    ps_script = (
        "$ErrorActionPreference = 'SilentlyContinue'; "
        f"$since = (Get-Date).AddHours(-{lookback_h:.4f}); "
        "$evSys = @(Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName=@('nvlddmkm','Display'); StartTime=$since} -MaxEvents 60); "
        "$evWer = @(Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='Windows Error Reporting'; Id=1001; StartTime=$since} -MaxEvents 80); "
        "$all = @($evSys) + @($evWer); "
        "$rows = foreach ($e in $all) { "
        "  if ($null -eq $e) { continue } "
        "  $props = @($e.Properties | ForEach-Object { "
        "    if ($_.Value -is [byte[]]) { [BitConverter]::ToString($_.Value).Replace('-','') } "
        "    elseif ($null -ne $_.Value) { [string]$_.Value } "
        "  }); "
        "  [ordered]@{ "
        "    provider = [string]$e.ProviderName; "
        "    id = [int]$e.Id; "
        "    time = $e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); "
        "    message = [string]$e.Message; "
        "    properties = $props; "
        "    xml = [string]$e.ToXml() "
        "  } "
        "}; "
        "@($rows) | ConvertTo-Json -Depth 5 -Compress"
    )
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
        capture_output=True,
        text=True,
        timeout=25,
        check=False,
    )
    out = proc.stdout.strip()
    if proc.returncode != 0 or not out:
        return []
    decoded = json.loads(out)
    if isinstance(decoded, dict):
        return [decoded]
    return list(decoded) if isinstance(decoded, list) else []


# ============================================================================
# CLI Subcommand Implementations
# ============================================================================
def cmd_telemetry(args: argparse.Namespace) -> int:
    bridge = NvidiaHardwareBridge(gpu_index=args.gpu_index)
    samples = []
    for idx in range(max(1, args.samples)):
        samples.append(bridge.read_telemetry())
        if idx + 1 < args.samples:
            time.sleep(args.interval)
    _, _, bt_info = bridge.get_boost_table()
    ck = bt_info["core_khz"]
    payload = {
        "gpu_index": args.gpu_index,
        "latest": samples[-1],
        "samples": samples if args.samples > 1 else None,
        "nvapi_oc_state": {
            "mask_bit_count": bt_info["mask_bit_count"],
            "core_offset_0_khz": ck[0],
            "core_offset_entry_795mv_khz": ck[55],
            "core_offset_mid_khz": ck[64],
            "core_offset_knee_925mv_khz": ck[76],
            "core_offset_knee_960mv_khz": ck[81],
            "core_offset_ramp_975mv_khz": ck[84],
            "core_offset_ceil_1015mv_khz": ck[90],
            "core_offset_top_khz": ck[126],
            "mem_p0_offset_mhz": round(bt_info["mem_p0_khz"] / 1000.0, 1),
            "mem_p2_offset_mhz": round(bt_info["mem_p2_khz"] / 1000.0, 1),
            "voltage_boost_pct": bridge.get_voltage_boost_pct(),
            "power_limit_pct": round(bridge.get_power_limit_milli_pct() / 1000.0, 2),
            "power_bounds": bridge.get_power_policy_bounds(),
        },
        "nvapi_fan_coolers": bridge.read_fan_coolers_snapshot(),
    }
    print(json.dumps(payload, indent=2))
    return 0


def cmd_read_vf(args: argparse.Namespace) -> int:
    bridge = NvidiaHardwareBridge(gpu_index=args.gpu_index)
    _, _, bt_info = bridge.get_boost_table()

    profiles_dir = pathlib.Path(args.profiles_dir) if args.profiles_dir else DEFAULT_AB_PROFILES_DIR
    explicit_cfg = pathlib.Path(args.defaults_cfg) if args.defaults_cfg else None
    ab_cfg = discover_nvidia_afterburner_cfg(profiles_dir=profiles_dir, explicit_cfg=explicit_cfg)
    base_pts: list[tuple[float, float]] | None = None
    if ab_cfg is not None:
        try:
            base_pts = load_defaults_vf_points_from_cfg(ab_cfg)
        except Exception:
            base_pts = None

    vf_report = merge_live_vf_readback(
        bt_info,
        base_points=base_pts,
        include_all_points=bool(args.all_points),
    )

    slot_verif: dict[str, Any] | None = None
    exit_code = 0
    if args.verify_slot:
        if ab_cfg is None:
            raise RuntimeError(
                f"Cannot verify slot {args.verify_slot!r}: no unique NVIDIA profile in {profiles_dir}; supply --defaults-cfg"
            )
        slot_verif = verify_boost_table_against_slot(
            bt_info,
            cfg_path=ab_cfg,
            slot_raw=args.verify_slot,
            tolerance_mhz=args.tolerance_mhz,
        )
        if not slot_verif["slot_parity_ok"]:
            exit_code = 2

    payload = {
        "ok": exit_code == 0,
        "gpu_index": args.gpu_index,
        "afterburner_cfg_path": str(ab_cfg) if ab_cfg else None,
        "voltage_boost_pct": bridge.get_voltage_boost_pct(),
        "power_limit_pct": round(bridge.get_power_limit_milli_pct() / 1000.0, 2),
        "telemetry": bridge.read_telemetry(),
        "fan_coolers": bridge.read_fan_coolers_snapshot(),
        "vf_readback": vf_report,
        "slot_verification": slot_verif,
    }
    print(json.dumps(payload, indent=2))
    return exit_code


def cmd_diagnose_tdr(args: argparse.Namespace) -> int:
    raw_events = query_windows_tdr_events(hours=args.hours)
    profiles_dir = pathlib.Path(args.profiles_dir) if args.profiles_dir else DEFAULT_AB_PROFILES_DIR
    explicit_cfg = pathlib.Path(args.defaults_cfg) if args.defaults_cfg else None
    ab_cfg = discover_nvidia_afterburner_cfg(profiles_dir=profiles_dir, explicit_cfg=explicit_cfg)
    base_pts: list[tuple[float, float]] | None = None
    if ab_cfg is not None:
        try:
            base_pts = load_defaults_vf_points_from_cfg(ab_cfg)
        except Exception:
            base_pts = None

    bt_info: dict[str, Any] | None = None
    tel: dict[str, Any] | None = None
    nvapi_error: str | None = None
    try:
        bridge = NvidiaHardwareBridge(gpu_index=args.gpu_index)
        _, _, bt_info = bridge.get_boost_table()
        tel = bridge.read_telemetry()
    except Exception as exc:
        nvapi_error = str(exc)

    analysis = classify_tdr_events_and_vf(
        raw_events=raw_events,
        bt_info=bt_info,
        base_points=base_pts,
        crash_core_mhz=args.crash_core_mhz,
    )
    payload = {
        "ok": True,
        "gpu_index": args.gpu_index,
        "lookback_hours": float(args.hours),
        "afterburner_cfg_path": str(ab_cfg) if ab_cfg else None,
        "live_telemetry": tel,
        "nvapi_readback_available": bt_info is not None,
        "nvapi_readback_error": nvapi_error,
        **analysis,
    }
    print(json.dumps(payload, indent=2))
    return 0


def cmd_backup(args: argparse.Namespace) -> int:
    if args.gpu_index < 0:
        raise ValueError("GPU index must be non-negative")
    out_path = pathlib.Path(args.out)
    if out_path.exists() and not args.force:
        print(
            json.dumps(
                {
                    "ok": True,
                    "preserved_existing": True,
                    "backup_path": str(out_path.resolve()),
                    "note": "Existing stock backup preserved (pass --force to overwrite).",
                },
                indent=2,
            )
        )
        return 0

    bridge = NvidiaHardwareBridge(gpu_index=args.gpu_index)
    _, _, bt = bridge.get_boost_table()
    def_pts = discover_afterburner_defaults_points(pathlib.Path(args.defaults_cfg) if args.defaults_cfg else None)
    snap = {
        "schema_version": 1,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "gpu_index": args.gpu_index,
        "core_khz": bt["core_khz"],
        "mem_p0_khz": bt["mem_p0_khz"],
        "mem_p2_khz": bt["mem_p2_khz"],
        "voltage_boost_pct": bridge.get_voltage_boost_pct(),
        "power_limit_milli_pct": bridge.get_power_limit_milli_pct(),
        "power_bounds": bridge.get_power_policy_bounds(),
        "defaults_vf_points": [[round(v, 3), round(b, 3)] for v, b in def_pts] if def_pts else None,
        "baseline_telemetry": bridge.read_telemetry(),
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(snap, indent=2), encoding="utf-8")
    print(json.dumps({"ok": True, "backup_path": str(out_path.resolve()), "has_defaults_vf": bool(def_pts)}, indent=2))
    return 0


def _check_backup_gpu_index(stock: dict[str, Any], gpu_index: int) -> None:
    # Matching enumeration indices do not establish physical device identity.
    saved = stock.get("gpu_index")
    if type(saved) is not int or saved < 0 or saved != gpu_index:
        raise ValueError(f"Backup gpu_index must match the requested non-negative index ({gpu_index})")


def cmd_restore(args: argparse.Namespace) -> int:
    backup_path = pathlib.Path(args.backup)
    stock = require_valid_backup(backup_path)
    _check_backup_gpu_index(stock, args.gpu_index)

    def check_int(field: str, value: Any, low: int, high: int) -> None:
        if type(value) is not int or not low <= value <= high:
            raise ValueError(f"Backup {field} must be an integer in [{low}, {high}]")

    for i, khz in enumerate(stock["core_khz"]):
        check_int(f"core_khz[{i}]", khz, NVAPI_CORE_MIN_KHZ, NVAPI_CORE_MAX_KHZ)
    for key in ("mem_p0_khz", "mem_p2_khz"):
        check_int(key, stock.get(key), NVAPI_MEM_MIN_KHZ, NVAPI_MEM_MAX_KHZ)
    check_int("voltage_boost_pct", stock["voltage_boost_pct"], 0, 100)
    bridge = NvidiaHardwareBridge(gpu_index=args.gpu_index)
    bounds = bridge.get_power_policy_bounds()
    check_int("power_limit_milli_pct", stock["power_limit_milli_pct"], bounds["min_milli_pct"], bounds["max_milli_pct"])
    restore_stock_from_dict(bridge, stock)
    fan_restored: dict[str, Any] | None = None
    if getattr(args, "restore_fan_auto", False):
        fan_restored = bridge.restore_fan_coolers_auto()
    time.sleep(0.3)
    _, _, table = bridge.get_boost_table()
    readback = {key: table[key] for key in ("core_khz", "mem_p0_khz", "mem_p2_khz")}
    readback["voltage_boost_pct"] = bridge.get_voltage_boost_pct()
    readback["power_limit_milli_pct"] = bridge.get_power_limit_milli_pct()
    mismatches = [key for key, value in readback.items() if value != stock[key]]
    if mismatches:
        raise RuntimeError(f"Restore readback mismatch: {', '.join(mismatches)}")
    print(
        json.dumps(
            {
                "ok": True,
                "restored_from": str(backup_path.resolve()),
                "readback_mem_p0_khz": readback["mem_p0_khz"],
                "readback_mem_p2_khz": readback["mem_p2_khz"],
                "readback_voltage_boost_pct": readback["voltage_boost_pct"],
                "readback_power_limit_milli_pct": readback["power_limit_milli_pct"],
                "fan_coolers_restored_auto": fan_restored,
            },
            indent=2,
        )
    )
    return 0


def cmd_fan_control(args: argparse.Namespace) -> int:
    mode = "manual" if (args.mode is None and args.duty_pct is not None) else (args.mode or "auto")
    duty = int(args.duty_pct or 0)
    bridge = NvidiaHardwareBridge(gpu_index=args.gpu_index)
    tmpl, cur_ctrl = bridge.get_fan_coolers_control()
    packed = pack_fan_coolers_control(tmpl, mode=mode, duty_pct=duty, allow_low_fan=args.allow_low_fan)
    preview = unpack_fan_coolers_control(packed)
    if args.dry_run:
        print(
            json.dumps(
                {
                    "ok": True,
                    "dry_run": True,
                    "gpu_index": args.gpu_index,
                    "current_control": cur_ctrl,
                    "target_control": preview,
                },
                indent=2,
            )
        )
        return 0

    readback = bridge.set_fan_coolers_control(mode=mode, duty_pct=duty, allow_low_fan=args.allow_low_fan)
    time.sleep(0.25)
    print(
        json.dumps(
            {
                "ok": True,
                "dry_run": False,
                "gpu_index": args.gpu_index,
                "applied_mode": mode,
                "applied_duty_pct": duty if mode == "manual" else 0,
                "fan_control_readback": readback,
                "fan_status": bridge.get_fan_coolers_status(),
            },
            indent=2,
        )
    )
    return 0


def cmd_restore_fan_auto(args: argparse.Namespace) -> int:
    bridge = NvidiaHardwareBridge(gpu_index=args.gpu_index)
    tmpl, cur_ctrl = bridge.get_fan_coolers_control()
    packed = pack_fan_coolers_control(tmpl, mode="auto", duty_pct=0)
    preview = unpack_fan_coolers_control(packed)
    if args.dry_run:
        print(
            json.dumps(
                {
                    "ok": True,
                    "dry_run": True,
                    "gpu_index": args.gpu_index,
                    "current_control": cur_ctrl,
                    "target_control": preview,
                },
                indent=2,
            )
        )
        return 0

    readback = bridge.restore_fan_coolers_auto()
    time.sleep(0.25)
    print(
        json.dumps(
            {
                "ok": True,
                "dry_run": False,
                "gpu_index": args.gpu_index,
                "restored_vbios_auto": readback["all_auto_vbios"],
                "fan_control_readback": readback,
                "fan_status": bridge.get_fan_coolers_status(),
            },
            indent=2,
        )
    )
    return 0


def _resolve_base_points(stock: dict[str, Any] | None, defaults_cfg: str | None) -> list[tuple[float, float]]:
    if defaults_cfg:
        return load_defaults_vf_points_from_cfg(pathlib.Path(defaults_cfg))
    if stock and stock.get("defaults_vf_points"):
        return [(float(p[0]), float(p[1])) for p in stock["defaults_vf_points"]]
    pts = discover_afterburner_defaults_points(None)
    if pts:
        return pts
    raise RuntimeError(
        "127 base (v_mv, base_mhz) VF points required for curve shaping. "
        "Pass --defaults-cfg pointing to MSI Afterburner Profiles\\VEN_10DE*.cfg."
    )


def cmd_apply_vf(args: argparse.Namespace) -> int:
    backup_path = pathlib.Path(args.backup)
    stock = require_valid_backup(backup_path) if not args.dry_run or backup_path.exists() else None

    if args.cuda_p2_max_mhz is not None:
        gb_info = compute_p0_safe_vram_offset_mhz(args.cuda_p2_max_mhz, args.p0_guardband_mhz)
        mem_offset_mhz = gb_info["recommended_p0_offset_mhz"]
    else:
        gb_info = None
        mem_offset_mhz = int(args.mem_offset_mhz)

    w_mode = normalize_workload_mode(args.workload_mode)
    needs_curve = (
        args.cap_mv is not None
        or args.fracture_mhz is not None
        or args.ceiling_mhz is not None
        or args.entry_offset_mhz is not None
        or w_mode == "dx12-tensor"
    )
    if needs_curve:
        base_pts = _resolve_base_points(stock, args.defaults_cfg)
        curve = build_safe_vf_curve(
            base_points=base_pts,
            offset_mhz=args.offset_mhz,
            cap_mv=args.cap_mv,
            fracture_mhz=args.fracture_mhz,
            ceiling_mhz=args.ceiling_mhz,
            entry_offset_mhz=args.entry_offset_mhz,
            ramp_end_mv=args.ramp_end_mv,
            workload_mode=w_mode,
        )
        core_khz_arg: list[int] | int = curve["deltas_khz"]
    else:
        curve = None
        core_khz_arg = int(round(args.offset_mhz * 1000.0))

    summary: dict[str, Any] = {
        "dry_run": bool(args.dry_run),
        "workload_mode": w_mode,
        "mem_offset_mhz": mem_offset_mhz,
        "p2_to_p0_guardband": gb_info,
        "voltage_boost_pct": 0,
        "power_limit_pct": args.power_limit_pct,
        "curve_summary": (
            {
                "workload_mode": curve["workload_mode"],
                "offset_mhz": curve["offset_mhz"],
                "entry_offset_mhz": curve["entry_offset_mhz"],
                "ramp_end_mv": curve["ramp_end_mv"],
                "applied_ceiling_guardband_mhz": curve["applied_ceiling_guardband_mhz"],
                "cap_mv": curve["cap_mv"],
                "uv_target_mhz": curve["uv_target_mhz"],
                "fracture_mhz": curve["fracture_mhz"],
                "effective_ceiling_mhz": curve["effective_ceiling_mhz"],
                "monotonic_non_decreasing": curve["monotonic_non_decreasing"],
                "sample_deltas_mhz": {
                    "idx_0": curve["deltas_mhz"][0],
                    "idx_55_795mv": curve["deltas_mhz"][55],
                    "idx_64_850mv": curve["deltas_mhz"][64],
                    "idx_76_925mv": curve["deltas_mhz"][76],
                    "idx_84_975mv": curve["deltas_mhz"][84],
                    "idx_90_1015mv": curve["deltas_mhz"][90],
                    "idx_126": curve["deltas_mhz"][126],
                },
            }
            if curve
            else {"uniform_offset_mhz": args.offset_mhz}
        ),
    }

    if args.dry_run:
        print(json.dumps(summary, indent=2))
        return 0

    assert stock is not None
    _check_backup_gpu_index(stock, args.gpu_index)
    bridge = NvidiaHardwareBridge(gpu_index=args.gpu_index)
    bridge.set_voltage_boost_pct(0)
    if args.power_limit_pct is not None:
        bridge.set_power_limit_milli_pct(int(round(args.power_limit_pct * 1000.0)))
    bridge.set_boost_table(core_khz_arg, mem_offset_mhz * 1000)
    time.sleep(0.3)
    summary["ok"] = True
    summary["telemetry_after"] = bridge.read_telemetry()
    print(json.dumps(summary, indent=2))
    return 0


def cmd_probe_cuda(args: argparse.Namespace) -> int:
    print(json.dumps(preflight_worker(args, None), indent=2))
    return 0


def cmd_bench(args: argparse.Namespace) -> int:
    if args.turing and args.backup is not None:
        raise ValueError("--turing is a stock-only benchmark; it cannot restore an NVAPI backup")
    backup_path = pathlib.Path(args.backup if args.backup is not None else DEFAULT_BACKUP_PATH)
    stock = require_valid_backup(backup_path) if not args.turing and backup_path.exists() else None
    preflight_worker(args, stock)
    bridge = NvidiaHardwareBridge(gpu_index=args.gpu_index) if stock else None
    if bridge and bridge.gpu_count != 1:
        raise RuntimeError("Cannot identify the GPU for benchmark rollback")
    w_args = [
        "--worker-mode",
        "full",
        "--gpu-index",
        str(args.gpu_index),
        "--vram-gib",
        str(args.vram_gib),
        "--vram-passes",
        str(args.vram_passes),
        "--sustained-sec",
        str(args.sustained_sec),
        "--transient-sec",
        str(args.transient_sec),
    ]
    if args.turing:
        w_args.append("--worker-turing")
    try:
        res = run_supervised_worker(w_args, args.timeout)
    except BaseException:
        if bridge and stock:
            restore_stock_from_dict(bridge, stock)
        raise
    if not res["ok"] and bridge and stock:
        restore_stock_from_dict(bridge, stock)
        res["restored_stock"] = True
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 1


def cmd_sweep_vram(args: argparse.Namespace) -> int:
    stock = require_valid_backup(pathlib.Path(args.backup))
    steps_mhz = [int(x.strip()) for x in args.steps.split(",") if x.strip()]
    if not steps_mhz:
        raise ValueError("No VRAM steps specified")
    with guarded_sweep(args, stock) as bridge:
        return sweep_vram(args, bridge, stock, steps_mhz)


def sweep_vram(args: argparse.Namespace, bridge: NvidiaHardwareBridge, stock: dict[str, Any], steps_mhz: list[int]) -> int:
    base_core_khz = [int(x) for x in stock["core_khz"]]
    results: list[dict[str, Any]] = []
    best_p2_mhz = 0
    best_gbps = 0.0

    for mhz in steps_mhz:
        bridge.set_boost_table(base_core_khz, mhz * 1000)
        time.sleep(0.30)
        w_args = [
            "--worker-mode",
            "vram",
            "--gpu-index",
            str(args.gpu_index),
            "--vram-gib",
            str(args.vram_gib),
            "--vram-passes",
            str(args.vram_passes),
        ]
        res = run_supervised_worker(w_args, args.timeout)
        res["offset_mhz"] = mhz
        results.append(res)

        if not res["ok"]:
            if not res.get("vram_errors") or not best_gbps:
                raise RuntimeError("No usable VRAM measurement")
            restore_stock_from_dict(bridge, stock)
            break

        med_gbps = float(res["median_gbps"])
        if not math.isfinite(med_gbps) or med_gbps <= 0:
            raise RuntimeError("Invalid VRAM bandwidth measurement")
        # GDDR6X/GDDR7 ECC link-retry bandwidth regression check
        if mhz > 0 and med_gbps < (best_gbps - 1.5):
            res["ok"] = False
            res["ecc_regression"] = True
            res["reason"] = f"ecc_bandwidth_regression ({med_gbps} < {best_gbps} - 1.5 GB/s)"
            restore_stock_from_dict(bridge, stock)
            break

        if not best_gbps or med_gbps > best_gbps + 1.0 or mhz == 0:
            best_gbps = med_gbps
            best_p2_mhz = mhz

    guard = compute_p0_safe_vram_offset_mhz(best_p2_mhz, args.guardband_mhz)
    safe_p0_mhz = guard["recommended_p0_offset_mhz"]
    bridge.set_boost_table(base_core_khz, safe_p0_mhz * 1000)
    time.sleep(0.25)

    out = {
        "ok": True,
        "best_cuda_p2_offset_mhz": best_p2_mhz,
        "best_median_gbps": best_gbps,
        "p2_to_p0_guardband": guard,
        "applied_p0_safe_mem_offset_mhz": safe_p0_mhz,
        "steps": results,
    }
    if args.out:
        pathlib.Path(args.out).write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))
    return 0


def cmd_sweep_core(args: argparse.Namespace) -> int:
    stock = require_valid_backup(pathlib.Path(args.backup))
    base_pts = _resolve_base_points(stock, args.defaults_cfg)
    coarse_steps = range(args.start_mhz, args.max_mhz + 1, 30)
    if not coarse_steps:
        raise ValueError("No core steps specified")
    with guarded_sweep(args, stock) as bridge:
        return sweep_core(args, bridge, stock, base_pts, coarse_steps)


def sweep_core(
    args: argparse.Namespace, bridge: NvidiaHardwareBridge, stock: dict[str, Any],
    base_pts: list[tuple[float, float]], coarse_steps: range,
) -> int:
    mem_khz = int(args.mem_offset_mhz) * 1000
    history: list[dict[str, Any]] = []
    max_passing_mhz = 0
    baseline_score = 0.0
    fracture_observed_mhz: float | None = None

    for mhz in coarse_steps:
        bridge.set_boost_table(mhz * 1000, mem_khz)
        time.sleep(0.35)
        w_args = [
            "--worker-mode",
            "core",
            "--gpu-index",
            str(args.gpu_index),
            "--sustained-sec",
            str(args.sustained_sec),
            "--transient-sec",
            str(args.transient_sec),
        ]
        r = run_supervised_worker(w_args, args.timeout)
        r["offset_mhz"] = mhz
        history.append(r)

        if r.get("ok"):
            score = float(r["sustained"]["sustained_score"])
            if not math.isfinite(score) or score <= 0:
                raise RuntimeError("Invalid shader measurement")
            if baseline_score == 0.0:
                baseline_score = score
            elif score < baseline_score * 0.92:
                r["ok"] = False
                r["reason"] = f"nafll_clock_stretch_detected ({score} vs {baseline_score})"
                restore_stock_from_dict(bridge, stock)
                break
            max_passing_mhz = mhz
        else:
            if not baseline_score or not (r.get("sustained", {}).get("shader_errors")
                                          or r.get("transient", {}).get("transient_errors")):
                raise RuntimeError("No usable shader measurement")
            restore_stock_from_dict(bridge, stock)
            tel_max = r.get("sustained", {}).get("telemetry", {}).get("max_core_mhz")
            fracture_observed_mhz = float(tel_max) if tel_max else (base_pts[-1][1] + mhz)
            # Fine +15 MHz bisection after restoring clean baseline
            mid_mhz = max_passing_mhz + 15
            if mid_mhz < mhz and max_passing_mhz > 0:
                time.sleep(1.5)
                bridge.set_boost_table(mid_mhz * 1000, mem_khz)
                time.sleep(0.35)
                r_mid = run_supervised_worker(w_args, args.timeout)
                r_mid["offset_mhz"] = mid_mhz
                history.append(r_mid)
                if not r_mid["ok"]:
                    restore_stock_from_dict(bridge, stock)
                else:
                    mid_score = float(r_mid["sustained"]["sustained_score"])
                    if not math.isfinite(mid_score) or mid_score < baseline_score * 0.92:
                        raise RuntimeError("Invalid or regressed intermediate shader measurement")
                    max_passing_mhz = mid_mhz
                    tel_mid = r_mid.get("sustained", {}).get("telemetry", {}).get("max_core_mhz")
                    if tel_mid:
                        fracture_observed_mhz = float(tel_mid)
            break

    if fracture_observed_mhz is None:
        # Estimate ceiling from highest passing run telemetry or top base point
        passing_tels = [
            h.get("sustained", {}).get("telemetry", {}).get("max_core_mhz", 0) for h in history if h.get("ok")
        ]
        fracture_observed_mhz = float(max(passing_tels)) if any(passing_tels) else (base_pts[95][1] + max_passing_mhz)

    w_mode = normalize_workload_mode(args.workload_mode)
    if w_mode == "dx12-tensor":
        backoff_mhz = max(90, int(round(max_passing_mhz * 0.35))) if max_passing_mhz >= 90 else 30
        safe_offset_mhz = max(0, max_passing_mhz - backoff_mhz) if max_passing_mhz >= 60 else max_passing_mhz
    else:
        safe_offset_mhz = max(0, max_passing_mhz - 30) if max_passing_mhz >= 60 else max_passing_mhz
    calibrated_curve = build_safe_vf_curve(
        base_points=base_pts,
        offset_mhz=float(safe_offset_mhz),
        cap_mv=args.cap_mv,
        fracture_mhz=fracture_observed_mhz,
        entry_offset_mhz=args.entry_offset_mhz,
        ramp_end_mv=args.ramp_end_mv,
        workload_mode=w_mode,
    )
    bridge.set_boost_table(calibrated_curve["deltas_khz"], mem_khz)
    time.sleep(0.30)

    out = {
        "ok": True,
        "workload_mode": w_mode,
        "max_cuda_passing_offset_mhz": max_passing_mhz,
        "estimated_fracture_mhz": round(fracture_observed_mhz, 1),
        "applied_3d_safe_offset_mhz": safe_offset_mhz,
        "entry_offset_mhz": calibrated_curve["entry_offset_mhz"],
        "ramp_end_mv": calibrated_curve["ramp_end_mv"],
        "partial_load_ceiling_mhz": calibrated_curve["effective_ceiling_mhz"],
        "uv_cap_mv": calibrated_curve["cap_mv"],
        "uv_target_mhz": calibrated_curve["uv_target_mhz"],
        "mem_offset_mhz": args.mem_offset_mhz,
        "steps": history,
    }
    if args.out:
        pathlib.Path(args.out).write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))
    return 0


def run_worker_entrypoint(args: argparse.Namespace) -> int:
    if args.worker_turing and args.worker_mode not in ("probe", "full"):
        raise ValueError("SM 7.5 is not supported for automated clock sweeps")
    suite = CudaTortureWorker(gpu_index=args.gpu_index, turing_bench=args.worker_turing)
    try:
        if args.worker_mode == "probe":
            out = {"ok": True, "stage": "probe", "gpu_count": suite.bridge.gpu_count,
                   "compute_capability": list(suite.capability)}
            if args.probe_vram:
                out["vram_buffer_bytes"] = suite.buffer_size(args.vram_gib)
        elif args.worker_mode == "vram":
            vals: list[float] = []
            errs = 0
            tel_last: dict[str, Any] = {}
            for _ in range(3):
                r = suite.bench_vram(size_gib=args.vram_gib, passes=args.vram_passes)
                vals.append(r["vram_gbps"])
                errs += r["vram_errors"]
                tel_last = r["telemetry"]
            out = {
                "ok": errs == 0,
                "median_gbps": round(statistics.median(vals), 2),
                "max_gbps": round(max(vals), 2),
                "trials": vals,
                "vram_errors": errs,
                "telemetry": tel_last,
            }
        elif args.worker_mode == "core":
            r_sust = suite.bench_shader_sustained(duration_sec=args.sustained_sec)
            if r_sust["shader_errors"] > 0:
                out = {"ok": False, "stage": "sustained", "sustained": r_sust}
            else:
                r_tran = suite.stress_transient_variable(duration_sec=args.transient_sec)
                out = {
                    "ok": r_sust["shader_errors"] == 0 and r_tran["transient_errors"] == 0,
                    "sustained": r_sust,
                    "transient": r_tran,
                }
        else:
            r_vram = suite.bench_vram(size_gib=args.vram_gib, passes=args.vram_passes)
            r_sust = suite.bench_shader_sustained(duration_sec=args.sustained_sec)
            r_tran = suite.stress_transient_variable(duration_sec=args.transient_sec)
            out = {
                "ok": (
                    r_vram["vram_errors"] == 0
                    and r_sust["shader_errors"] == 0
                    and r_tran["transient_errors"] == 0
                ),
                "vram": r_vram,
                "sustained": r_sust,
                "transient": r_tran,
            }
        print("RESULT_JSON:" + json.dumps(out))
        return 0 if out.get("ok") else 2
    finally:
        suite.close()


# ============================================================================
# 100% Offline, Read-Only Self-Test (--self-test)
# ============================================================================
def _test_worker_failures(base_points: list[tuple[float, float]]) -> None:
    from contextlib import redirect_stderr, redirect_stdout
    from io import StringIO
    from unittest.mock import Mock, patch

    def reply(**fields: Any) -> subprocess.CompletedProcess:
        fields.setdefault("ok", True)
        return subprocess.CompletedProcess([], 0 if fields["ok"] else 2, "RESULT_JSON:" + json.dumps(fields), "")

    stock = {"gpu_index": 0, "core_khz": [0] * CLOCK_BOOST_CORE_POINTS, "mem_p0_khz": 0,
             "voltage_boost_pct": 0, "power_limit_milli_pct": 100000, "defaults_vf_points": base_points}
    probe = reply(stage="probe", gpu_count=1)
    crash = subprocess.CompletedProcess([], 1, "", "cuModuleLoadData failed")
    malformed = subprocess.CompletedProcess([], 0, "RESULT_JSON:{", "")
    timeout = subprocess.TimeoutExpired("worker", 25)
    for command in ("probe-cuda", "sweep-core", "sweep-vram", "bench"):
        def simulate(responses: list[Any], expected: int, *flags: str, fail_set: bool = False) -> Mock:
            out, err = StringIO(), StringIO()
            with (patch.object(pathlib.Path, "exists", return_value=True),
                  patch.dict(globals(), require_valid_backup=Mock(return_value=stock), NvidiaHardwareBridge=Mock()),
                  patch.object(subprocess, "run", side_effect=responses) as run,
                  patch.object(time, "sleep"), redirect_stdout(out), redirect_stderr(err)):
                bridge = NvidiaHardwareBridge.return_value
                bridge.gpu_count = 1
                if fail_set:
                    bridge.set_boost_table.side_effect = [RuntimeError("write failed"), None]
                rc = main([command, *flags])
                assert rc == expected, (command, rc, out.getvalue(), err.getvalue())
                assert json.loads(err.getvalue() or out.getvalue())["ok"] is (rc == 0)
                if responses:
                    assert "probe" in run.call_args_list[0].args[0]
                    for invocation in run.call_args_list:
                        worker = build_parser().parse_args(invocation.args[0][2:])
                        assert worker.worker and worker.worker_turing == ("--turing" in flags)
                else:
                    run.assert_not_called()
                return bridge

        if command == "probe-cuda":
            for problem in (crash, malformed, timeout):
                assert not simulate([problem], 1).method_calls
            assert not simulate([], 1, "--gpu-index", "-1").method_calls
            assert not simulate([probe], 0).method_calls
            assert not simulate([reply(stage="probe", gpu_count=2)], 0).method_calls
            assert not simulate([probe], 0, "--turing").method_calls
            assert not simulate([crash], 1, "--turing").method_calls
            continue
        for problem in (crash, malformed, timeout, reply(stage="probe", gpu_count=2)):
            assert not simulate([problem], 1).method_calls
        assert not simulate([], 1, "--gpu-index", "1").method_calls
        with patch.dict(globals(), require_valid_backup=Mock(return_value={**stock, "gpu_index": False})):
            out_b, err_b = StringIO(), StringIO()
            with patch.object(pathlib.Path, "exists", return_value=True), patch.object(subprocess, "run") as run_b, redirect_stdout(out_b), redirect_stderr(err_b):
                assert main([command]) == 1
                run_b.assert_not_called()
        for problem in (crash, malformed, timeout):
            bridge = simulate([probe, problem], 1)
            # No fine search or final clock writes after the rollback.
            assert bridge.method_calls[-1].args == (stock["core_khz"], 0, 0)
            assert bridge.set_boost_table.call_count == (1 if command == "bench" else 2)
        if command == "bench":
            assert not simulate([probe, reply()], 0).method_calls
            assert not simulate([probe, crash], 1, "--turing").method_calls
            assert not simulate([], 1, "--turing", "--backup", "ignored.json").method_calls
            continue
        core = command == "sweep-core"
        good = reply(sustained={"sustained_score": 100.0}) if core else reply(median_gbps=200)
        bad = reply(ok=False, sustained={"shader_errors": 1}) if core else reply(ok=False, vram_errors=1)
        flags = ["--max-mhz", "120"] if core else ["--steps", "0"]
        assert simulate([probe, bad], 1).set_boost_table.call_count == 2
        assert simulate([probe], 1, fail_set=True).set_boost_table.call_count == 2
        assert simulate([probe, good, crash], 1).set_boost_table.call_count == 3
        bridge = simulate([probe, good], 0, *flags)
        bridge.set_power_limit_milli_pct.assert_not_called()
        assert bridge.set_boost_table.call_count == 2


def run_self_test() -> int:
    import tempfile

    # 1. Synthesize realistic concave 127-point GPU VF base curve (450..1240 mV, 1015 mV -> 2932 MHz, 1240 mV -> 3180 MHz)
    base_points: list[tuple[float, float]] = []
    for i in range(CLOCK_BOOST_CORE_POINTS):
        v_mv = round(450.0 + i * ((1240.0 - 450.0) / 126.0), 2)
        if v_mv < 750.0:
            b_mhz = 420.0
        elif v_mv <= 1015.0:
            b_mhz = round(1400.0 + ((v_mv - 750.0) / 265.0) * 1532.0, 2)
        else:
            b_mhz = round(2932.0 + ((v_mv - 1015.0) / 225.0) * 248.0, 2)
        base_points.append((v_mv, b_mhz))

    _test_worker_failures(base_points)
    assert select_ptx(8, 0, turing_bench=False) is PTX_SRC
    assert select_ptx(9, 0, turing_bench=False) is PTX_SRC
    assert b".target sm_75" in select_ptx(7, 5, turing_bench=True)
    for major, minor, opt_in in ((7, 5, False), (7, 0, True), (8, 0, True)):
        try:
            select_ptx(major, minor, turing_bench=opt_in)
        except RuntimeError:
            continue
        raise AssertionError("Unexpected PTX target accepted")
    assert vram_buffer_bytes(1.0, (2 << 30) + 16) == 1 << 30
    for size in (-1.0, 0.0, 1.0, float("nan"), float("inf")):
        try:
            vram_buffer_bytes(size, (2 << 30) + 15)
        except ValueError:
            continue
        raise AssertionError("Invalid buffer size accepted")

    # 2. Verify Guardrail 1: widened P2 -> P0 VRAM guardband (400..1200 MHz for DX12 GPUUploadHeaps GDDR7)
    gb_500 = compute_p0_safe_vram_offset_mhz(3000, 500)
    assert gb_500["recommended_p0_offset_mhz"] == 2500, gb_500
    gb_low_clamp = compute_p0_safe_vram_offset_mhz(3000, 150)
    assert gb_low_clamp["applied_guardband_mhz"] == 400 and gb_low_clamp["recommended_p0_offset_mhz"] == 2600
    gb_dx12_1000 = compute_p0_safe_vram_offset_mhz(3000, 1000)
    assert gb_dx12_1000["applied_guardband_mhz"] == 1000 and gb_dx12_1000["recommended_p0_offset_mhz"] == 2000
    gb_high_clamp = compute_p0_safe_vram_offset_mhz(3000, 1500)
    assert gb_high_clamp["applied_guardband_mhz"] == 1200 and gb_high_clamp["recommended_p0_offset_mhz"] == 1800

    # 3. Verify Guardrail 2: Zero-stretch horizontal UV plateau (delta = target_mhz - base_mhz for v >= cap_mv)
    uv_curve = build_safe_vf_curve(base_points, offset_mhz=330.0, cap_mv=995.0)
    uv_target = uv_curve["uv_target_mhz"]
    assert uv_target is not None and uv_curve["monotonic_non_decreasing"] is True
    for idx, (v_mv, _b_mhz) in enumerate(base_points):
        d_mhz = uv_curve["deltas_mhz"][idx]
        res_mhz = uv_curve["resulting_mhz"][idx]
        if v_mv < 770.0:
            assert d_mhz == 0.0, f"Idle bin {v_mv} mutated: {d_mhz}"
        elif v_mv < 795.0:
            assert 0.0 <= d_mhz <= 330.0, f"Ramp bin {v_mv} out of bounds: {d_mhz}"
        elif v_mv >= 995.0:
            assert abs(res_mhz - uv_target) <= 0.05, f"Plateau cliff at {v_mv}mV: {res_mhz} != {uv_target}"
            assert d_mhz > -950.0, f"NAFLL negative cliff detected at {v_mv}mV: {d_mhz}"
        if idx > 0:
            assert res_mhz >= uv_curve["resulting_mhz"][idx - 1], f"Non-monotonic VF cliff at idx={idx}!"

    # 4. Verify Guardrail 3 (Raster fracture - 90 MHz) & Guardrail 4 (DX12+Tensor 795->975 mV ramp + fracture - 200 MHz + strict monotonicity)
    fracture_mhz = 3330.0
    expected_ceiling = fracture_mhz - 90.0  # 3240.0 MHz
    capped = build_safe_vf_curve(base_points, offset_mhz=360.0, fracture_mhz=fracture_mhz)
    assert capped["effective_ceiling_mhz"] == expected_ceiling and capped["monotonic_non_decreasing"] is True
    high_v_checked = 0
    for idx, (v_mv, b_mhz) in enumerate(base_points):
        res_mhz = capped["resulting_mhz"][idx]
        assert res_mhz <= expected_ceiling + 0.05, f"Overshoot at {v_mv}mV: {res_mhz} > {expected_ceiling}"
        if idx > 0:
            assert res_mhz >= capped["resulting_mhz"][idx - 1], "Non-monotonic raster ceiling curve!"
        if v_mv >= 1015.0 and (b_mhz + 360.0) >= expected_ceiling:
            high_v_checked += 1
            assert abs(res_mhz - expected_ceiling) <= 0.05, f"Ceiling mismatch at {v_mv}mV: {res_mhz}"
    assert high_v_checked >= 15, "Insufficient >= 1015 mV bins verified"

    tensor_curve = build_safe_vf_curve(
        base_points,
        offset_mhz=225.0,
        fracture_mhz=3320.0,
        workload_mode="dx12-tensor",
    )
    assert tensor_curve["workload_mode"] == "dx12-tensor"
    assert tensor_curve["entry_offset_mhz"] == 135.0  # 60% of 225.0
    assert tensor_curve["effective_ceiling_mhz"] == 3120.0  # 3320.0 - 200.0
    assert tensor_curve["monotonic_non_decreasing"] is True
    for idx, (v_mv, _b_mhz) in enumerate(base_points):
        d_mhz = tensor_curve["deltas_mhz"][idx]
        res_mhz = tensor_curve["resulting_mhz"][idx]
        if v_mv < 770.0:
            assert d_mhz == 0.0
        elif 795.0 <= v_mv < 975.0:
            expected_ramp = 135.0 + (225.0 - 135.0) * ((v_mv - 795.0) / 180.0)
            assert abs(d_mhz - expected_ramp) <= 0.05 or abs(res_mhz - 3120.0) <= 0.05
        assert res_mhz <= 3120.05
        if idx > 0:
            assert res_mhz >= tensor_curve["resulting_mhz"][idx - 1], f"Non-monotonic tensor VF step at {idx}!"

    # 5. Verify NVAPI ClockBoostTable 9248-byte binary offsets, mask round-trip & unmasked all-zero fail-closed rejection
    assert CLOCK_BOOST_FIRST_DELTA_OFFSET + CLOCK_BOOST_MEM_P0_INDEX * CLOCK_BOOST_ENTRY_STRIDE == 4768
    assert CLOCK_BOOST_FIRST_DELTA_OFFSET + CLOCK_BOOST_MEM_P2_INDEX * CLOCK_BOOST_ENTRY_STRIDE == 4804
    try:
        unpack_clock_boost_table(bytes(CLOCK_BOOST_TABLE_SIZE))
        raise AssertionError("unpack_clock_boost_table failed to reject unmasked all-zero [4:36] buffer")
    except ValueError as exc:
        assert "mask is all-zero" in str(exc)
    try:
        pack_clock_boost_table(bytes(CLOCK_BOOST_TABLE_SIZE), bytes(32), 0, 0)
        raise AssertionError("pack_clock_boost_table failed to reject all-zero mask")
    except ValueError as exc:
        assert "all-zero" in str(exc)

    mask_32b = bytes([0xFF] * 16 + [0x0F] + [0x00] * 15)  # 132 active domain bits (0..131)
    packed = pack_clock_boost_table(
        bytes(CLOCK_BOOST_TABLE_SIZE),
        mask_32b,
        tensor_curve["deltas_khz"],
        mem_p0_khz=2_000_000,
        mem_p2_khz=2_000_000,
    )
    unpacked = unpack_clock_boost_table(packed)
    assert unpacked["header"] == nvapi_struct_version(1, CLOCK_BOOST_TABLE_SIZE)
    assert unpacked["mask_hex"] == mask_32b.hex()
    assert unpacked["mask_bit_count"] == 132
    assert unpacked["core_khz"] == tensor_curve["deltas_khz"]
    assert unpacked["mem_p0_khz"] == 2_000_000
    assert unpacked["mem_p2_khz"] == 2_000_000

    # 6. Verify read-vf merge + slot parity verification & VEN_0000/VEN_1002 exclusion offline
    merged_vf = merge_live_vf_readback(unpacked, base_points=base_points, include_all_points=True)
    assert merged_vf["mask_bit_count"] == 132 and merged_vf["monotonic_non_decreasing"] is True
    assert len(merged_vf["all_points"]) == 127 and len(merged_vf["checkpoints"]) >= 10

    def _encode_ab_vf_hex(pts_3: list[tuple[float, float, float]]) -> str:
        b = bytearray(3224)
        struct.pack_into("<3I", b, 0, 0x00020000, 127, 0)
        for idx_p, (vv, bb, dd) in enumerate(pts_3):
            struct.pack_into("<3f", b, 12 + idx_p * 12, float(vv), float(bb), float(dd))
        return bytes(b).hex().upper()

    with tempfile.TemporaryDirectory(prefix="sf_gpu_vf_test_") as tmpd:
        pdir = pathlib.Path(tmpd)
        (pdir / "VEN_0000&DEV_0000&SUBSYS_00000000&REV_00&BUS_0&DEV_0&FN_0.cfg").write_text(
            "[Startup]\r\nCoreClkBoost=330000\r\n", encoding="latin1"
        )
        def_blob = _encode_ab_vf_hex([(v, b, 0.0) for v, b in base_points])
        p3_blob = _encode_ab_vf_hex(
            [(base_points[i][0], base_points[i][1], tensor_curve["deltas_mhz"][i]) for i in range(127)]
        )
        dgpu_cfg = pdir / "VEN_10DE&DEV_2C02&SUBSYS_F3221569&REV_A1&BUS_1&DEV_0&FN_0.cfg"
        dgpu_cfg.write_text(
            f"[Defaults]\r\nVFCurve={def_blob}\r\n[Profile3]\r\nCoreClkBoost=-502296\r\nMemClkBoost=2000000\r\nVFCurve={p3_blob}\r\n",
            encoding="latin1",
        )
        disc_cfg = discover_nvidia_afterburner_cfg(profiles_dir=pdir)
        assert disc_cfg == dgpu_cfg
        verif_ok = verify_boost_table_against_slot(unpacked, dgpu_cfg, "3")
        assert verif_ok["slot_parity_ok"] is True and verif_ok["max_core_abs_diff_mhz"] <= 0.01

        stale = pdir / "VEN_10DE&DEV_1111&BUS_2&DEV_0.cfg"
        stale.write_bytes(dgpu_cfg.read_bytes())
        extended = bytearray.fromhex(p3_blob)
        struct.pack_into("<I", extended, 4, 128)
        struct.pack_into("<3f", extended, 12 + 127 * 12, 1250.0, 3200.0, 1.0)
        dgpu_cfg.write_text(f"[Profile3]\r\nVFCurve={extended.hex()}\r\n", encoding="latin1")
        assert discover_nvidia_afterburner_cfg(pdir) is None
        assert discover_nvidia_afterburner_cfg(pdir, stale) == stale
        for offset in (8, -1):
            reserved = bytearray.fromhex(p3_blob)
            reserved[offset] = 1
            try:
                decode_afterburner_vf_blob(reserved.hex())
            except ValueError as exc:
                assert "reserved bytes" in str(exc)
            else:
                raise AssertionError("Opaque profile accepted")
        try:
            verify_boost_table_against_slot(unpacked, dgpu_cfg, "3")
        except ValueError as exc:
            assert "count=128" in str(exc)
        else:
            raise AssertionError("Unsupported slot must not be verified using its first 127 points")

    # 7. Verify diagnose-tdr XML empty-Message parser (nvlddmkm 153 + LiveKernelEvent 141) & crash-bin pinpointing
    synth_nv153_xml = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        '<System><Provider Name="nvlddmkm"/><EventID>153</EventID>'
        '<TimeCreated SystemTime="2026-12-14T09:42:08Z"/></System>'
        '<EventData><Data>\\Device\\Video3</Data><Data>Error occurred on GPUID: 100</Data>'
        '<Binary>00000000020030000000000099000000</Binary></EventData></Event>'
    )
    synth_lke141_xml = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        '<System><Provider Name="Windows Error Reporting"/><EventID>1001</EventID>'
        '<TimeCreated SystemTime="2026-12-14T09:42:10Z"/></System>'
        '<EventData><Data>0</Data><Data>LiveKernelEvent</Data><Data>Not available</Data>'
        '<Data>0</Data><Data>141</Data><Data>FFFF9A8B12340000</Data></EventData></Event>'
    )
    flat_330_packed = pack_clock_boost_table(
        bytes(CLOCK_BOOST_TABLE_SIZE),
        mask_32b,
        capped["deltas_khz"],
        mem_p0_khz=2_400_000,
        mem_p2_khz=2_400_000,
    )
    flat_330_unpacked = unpack_clock_boost_table(flat_330_packed)
    tdr_rep = classify_tdr_events_and_vf(
        raw_events=[
            {"provider": "nvlddmkm", "id": 153, "message": "", "properties": [], "xml": synth_nv153_xml},
            {"provider": "Windows Error Reporting", "id": 1001, "message": "", "properties": [], "xml": synth_lke141_xml},
            {"provider": "Windows Error Reporting", "id": 1001, "message": "APPCRASH notepad.exe", "properties": ["APPCRASH"], "xml": ""},
        ],
        bt_info=flat_330_unpacked,
        base_points=base_points,
        crash_core_mhz=2980.0,
    )
    assert tdr_rep["tdr_detected"] is True and tdr_rep["total_tdr_events"] == 2
    assert tdr_rep["nvlddmkm_event_count"] == 1 and tdr_rep["live_kernel_141_117_count"] == 1
    assert tdr_rep["empty_message_xml_recovered_count"] == 2
    assert "Error occurred on GPUID: 100" in tdr_rep["events"][0]["properties"]
    assert tdr_rep["events"][0]["binary_hex"] == "00000000020030000000000099000000"
    assert tdr_rep["flat_mid_knee_curve_risk"] is True
    assert tdr_rep["pinpointed_vf_bin"]["fault_regime"] == "mid_knee_dx12_tensor_vmin_droop"

    # 8. Verify inline PTX kernel string assembly offline
    ptx_txt = PTX_SRC.decode("ascii")
    for token in (
        ".version 8.0",
        ".target sm_80",
        ".visible .entry init_vram(",
        ".visible .entry copy_verify_vram(",
        ".visible .entry shader_stress(",
        "0x9E3779B97F4A7C15",
        "0xA5A55A5A",
        "ld.global.ca.v4.u32",
        "st.global.cs.v4.u32",
        "fma.rn.f32",
        "sin.approx.f32",
        "rsqrt.approx.f32",
    ):
        assert token in ptx_txt, f"Missing PTX token: {token}"
    assert ptx_txt.count("{") == ptx_txt.count("}"), "Unbalanced PTX braces"

    # 9. Verify NVAPI FanCoolers Info (0xFB85B01E / 1580B), Status (0x35AED5E8 / 1704B),
    #    and GetControl/SetControl (0x814B209F & 0xA58971A5 / 1452B + restore-fan-auto) strictly offline
    assert FAN_COOLERS_INFO_HDR_SIZE + FAN_COOLERS_MAX_ENTRIES * FAN_COOLERS_INFO_ENTRY_STRIDE == 1580
    assert FAN_COOLERS_STATUS_HDR_SIZE + FAN_COOLERS_MAX_ENTRIES * FAN_COOLERS_STATUS_ENTRY_STRIDE == 1704
    assert FAN_COOLERS_CONTROL_HDR_SIZE + FAN_COOLERS_MAX_ENTRIES * FAN_COOLERS_CONTROL_ENTRY_STRIDE == 1452

    info_buf = bytearray(FAN_COOLERS_INFO_SIZE)
    struct.pack_into("<3I", info_buf, 0, nvapi_struct_version(1, FAN_COOLERS_INFO_SIZE), 1, 2)
    struct.pack_into("<4I", info_buf, 44, 1, 1, 1, 3200)
    struct.pack_into("<4I", info_buf, 44 + 48, 2, 1, 1, 3200)
    dec_info = unpack_fan_coolers_info(bytes(info_buf))
    assert dec_info["header"] == 67116 and dec_info["count"] == 2
    assert [c["cooler_id"] for c in dec_info["coolers"]] == [1, 2]

    st_buf = bytearray(FAN_COOLERS_STATUS_SIZE)
    struct.pack_into("<2I", st_buf, 0, nvapi_struct_version(1, FAN_COOLERS_STATUS_SIZE), 2)
    struct.pack_into("<5I", st_buf, 40, 1, 1322, 30, 100, 42)
    struct.pack_into("<5I", st_buf, 40 + 52, 2, 1318, 30, 100, 42)
    dec_st = unpack_fan_coolers_status(bytes(st_buf))
    assert dec_st["header"] == 67240 and [c["rpm"] for c in dec_st["coolers"]] == [1322, 1318]

    ctrl_tmpl = bytearray(FAN_COOLERS_CONTROL_SIZE)
    struct.pack_into("<3I", ctrl_tmpl, 0, nvapi_struct_version(1, FAN_COOLERS_CONTROL_SIZE), 0, 2)
    struct.pack_into("<3I", ctrl_tmpl, 44, 1, 0, FAN_CONTROL_MODE_AUTO)
    struct.pack_into("<3I", ctrl_tmpl, 88, 2, 0, FAN_CONTROL_MODE_AUTO)
    dec_ctrl_init = unpack_fan_coolers_control(bytes(ctrl_tmpl))
    assert dec_ctrl_init["header"] == 66988 and dec_ctrl_init["all_auto_vbios"] is True

    try:
        pack_fan_coolers_control(bytes(ctrl_tmpl), mode="manual", duty_pct=10)
        raise AssertionError("pack_fan_coolers_control failed to block <25% manual duty")
    except ValueError as exc:
        assert "thermal safety floor" in str(exc)

    packed_manual = pack_fan_coolers_control(bytes(ctrl_tmpl), mode="manual", duty_pct=72)
    dec_manual = unpack_fan_coolers_control(packed_manual)
    assert dec_manual["all_auto_vbios"] is False
    assert all(c["level_pct"] == 72 and c["control_mode"] == FAN_CONTROL_MODE_MANUAL for c in dec_manual["coolers"])

    packed_auto = pack_fan_coolers_control(packed_manual, mode="auto")
    dec_auto = unpack_fan_coolers_control(packed_auto)
    assert dec_auto["all_auto_vbios"] is True
    assert all(c["level_pct"] == 0 and c["control_mode"] == FAN_CONTROL_MODE_AUTO for c in dec_auto["coolers"])

    # 10. Verify --json acceptance across all CLI subcommands
    cli_parser = build_parser()
    for sample_argv in (
        ["telemetry", "--json"],
        ["read-vf", "--verify-slot", "3", "--json"],
        ["diagnose-tdr", "--hours", "12", "--json"],
        ["backup", "--json"],
        ["restore", "--json"],
        ["fan-control", "--dry-run", "--json"],
        ["restore-fan-auto", "--dry-run", "--json"],
        ["apply-vf", "--offset-mhz", "225", "--workload-mode", "dx12-tensor", "--dry-run", "--json"],
        ["probe-cuda", "--json"],
        ["probe-cuda", "--turing", "--json"],
        ["bench", "--json"],
        ["sweep-vram", "--guardband-mhz", "1000", "--json"],
        ["sweep-core", "--workload-mode", "dx12-tensor", "--json"],
    ):
        parsed = cli_parser.parse_args(sample_argv)
        assert parsed.json is True

    _test_restore_and_apply()
    print(
        json.dumps(
            {
                "self_test": "PASSED",
                "hardware_writes": 0,
                "verified": [
                    "p2_to_p0_vram_guardband_400_1200_mhz_dx12_upload_heaps",
                    "zero_stretch_horizontal_uv_plateau",
                    "partial_load_3d_ceiling_and_guardrail4_dx12_tensor_795_975mv_ramp",
                    "strict_127pt_monotonicity_1khz_parity",
                    "clock_boost_table_9248b_masked_fail_closed_and_read_vf_slot_parity",
                    "diagnose_tdr_nvlddmkm_153_empty_message_xml_and_livekernelevent_141",
                    "inline_ptx_kernels_init_copy_shader",
                    "sm75_target_selection_and_vram_budget_offline_only",
                    "preflight_without_writes_and_rollback_on_worker_failure",
                    "nvapi_fan_coolers_1580b_1704b_1452b_and_restore_auto",
                    "universal_json_cli_flag_parity",
                    "backup_gpu_index_restore_validation_and_exact_readback",
                ],
            },
            indent=2,
        )
    )
    return 0


def _test_restore_and_apply() -> None:
    from contextlib import redirect_stderr, redirect_stdout
    from io import StringIO
    from unittest.mock import Mock, patch

    stock = {"gpu_index": 0, "core_khz": list(range(CLOCK_BOOST_CORE_POINTS)),
             "mem_p0_khz": 1000, "mem_p2_khz": -2000, "voltage_boost_pct": 5, "power_limit_milli_pct": 100000}
    restore = ["restore", "--restore-fan-auto"]
    apply = ["apply-vf", "--offset-mhz", "0"]

    def simulate(argv: list[str], backup: dict[str, Any], expected: int,
                 actual: dict[str, Any] | None = None) -> dict[str, Any]:
        bridge = Mock()
        bridge.get_power_policy_bounds.return_value = {"min_milli_pct": 50000, "max_milli_pct": 110000}
        bridge.restore_fan_coolers_auto.return_value = {}
        if actual is not None:
            bridge.get_boost_table.return_value = (None, None, actual)
            bridge.get_voltage_boost_pct.return_value = actual["voltage_boost_pct"]
            bridge.get_power_limit_milli_pct.return_value = actual["power_limit_milli_pct"]
        output = StringIO()
        with (patch.object(pathlib.Path, "exists", return_value=True),
              patch.object(pathlib.Path, "read_text", return_value=json.dumps(backup)),
              patch.dict(globals(), NvidiaHardwareBridge=Mock(return_value=bridge)),
              patch.object(time, "sleep"), redirect_stdout(output), redirect_stderr(output)):
            rc = main(argv)
        report = json.loads(output.getvalue())
        assert rc == expected, (argv, report)
        if "--dry-run" in argv:
            assert report["dry_run"] and not bridge.method_calls
        else:
            assert report["ok"] is (rc == 0)
        if actual is None:
            bridge.set_power_limit_milli_pct.assert_not_called()
            bridge.set_voltage_boost_pct.assert_not_called()
            bridge.set_boost_table.assert_not_called()
            bridge.restore_fan_coolers_auto.assert_not_called()
        else:
            bridge.set_power_limit_milli_pct.assert_called_once_with(100000)
            bridge.set_voltage_boost_pct.assert_called_once_with(5)
            bridge.set_boost_table.assert_called_once_with(stock["core_khz"], 1000, -2000)
            bridge.restore_fan_coolers_auto.assert_called_once_with()
        return report

    parser = build_parser()
    for argv in (["backup"], restore, apply):
        assert parser.parse_args(["--gpu-index", "2", *argv]).gpu_index == 2
        assert parser.parse_args([*argv, "--gpu-index", "2"]).gpu_index == 2
        assert parser.parse_args(argv).gpu_index == 0
    for command in (restore, apply):
        simulate(["--gpu-index", "1", *command], stock, 1)
        simulate([*command, "--gpu-index", "-1"], dict(stock, gpu_index=-1), 1)
        simulate(command, dict(stock, gpu_index=False), 1)
        simulate(command, {k: v for k, v in stock.items() if k != "gpu_index"}, 1)
    simulate([*apply, "--gpu-index", "1", "--dry-run"], stock, 0)

    short = stock["core_khz"][:-1]
    simulate(restore, {k: v for k, v in stock.items() if k != "mem_p2_khz"}, 1)
    for invalid in ({"core_khz": short}, {"core_khz": short + ["0"]}, {"core_khz": short + [NVAPI_CORE_MAX_KHZ + 1]},
                    {"mem_p0_khz": False}, {"mem_p2_khz": NVAPI_MEM_MIN_KHZ - 1}, {"voltage_boost_pct": 101},
                    {"power_limit_milli_pct": 100000.0}, {"power_limit_milli_pct": 110001}):
        simulate(restore, {**stock, **invalid}, 1)

    simulate(restore, stock, 0, stock)
    for key in ("core_khz", "mem_p0_khz", "mem_p2_khz", "voltage_boost_pct", "power_limit_milli_pct"):
        changed = short + [-1] if key == "core_khz" else stock[key] + 1
        report = simulate(restore, stock, 1, {**stock, key: changed})
        assert key in report["error"]


# ============================================================================
# Argument Parser
# ============================================================================
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="gpu_nvidia_oc.py",
        description="SiliconForge NVIDIA GeForce NVAPI 127-point VF-curve, masked readback & PTX watchdog tuning CLI.",
    )
    p.add_argument("--self-test", action="store_true", help="Run 100%% offline math/struct/PTX unit tests (0 HW writes).")
    p.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")
    p.add_argument("--probe-vram", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--worker-turing", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--worker", action="store_true", help="Internal isolated nvcuda.dll PTX stress worker.")
    p.add_argument("--worker-mode", choices=["full", "vram", "core", "probe"], default="full", help=argparse.SUPPRESS)
    p.add_argument("--gpu-index", type=int, default=0, help="Physical NVIDIA GPU index (default: 0).")
    p.add_argument("--vram-gib", type=float, default=2.5, help=argparse.SUPPRESS)
    p.add_argument("--vram-passes", type=int, default=24, help=argparse.SUPPRESS)
    p.add_argument("--sustained-sec", type=float, default=4.0, help=argparse.SUPPRESS)
    p.add_argument("--transient-sec", type=float, default=5.0, help=argparse.SUPPRESS)

    sub = p.add_subparsers(dest="subcommand")

    p_tel = sub.add_parser("telemetry", help="Read live unprivileged NVML + NVAPI microvolt/clock/throttle telemetry.")
    p_tel.add_argument("--gpu-index", type=int, default=0)
    p_tel.add_argument("--samples", type=int, default=1, help="Number of telemetry samples to capture.")
    p_tel.add_argument("--interval", type=float, default=0.08, help="Sampling interval in seconds.")
    p_tel.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")

    p_rvf = sub.add_parser(
        "read-vf",
        help="Read unprivileged masked NVAPI 127-point ClockBoostTable merged with Afterburner [Defaults].VFCurve.",
    )
    p_rvf.add_argument("--gpu-index", type=int, default=0)
    p_rvf.add_argument("--profiles-dir", default=str(DEFAULT_AB_PROFILES_DIR), help="MSI Afterburner Profiles directory.")
    p_rvf.add_argument("--defaults-cfg", help="Optional explicit path to VEN_10DE*.cfg.")
    p_rvf.add_argument("--verify-slot", help="Verify live NVAPI 127-point parity against an Afterburner slot (e.g. 3 or Profile3).")
    p_rvf.add_argument("--tolerance-mhz", type=float, default=1.0, help="Max allowed per-point MHz delta discrepancy.")
    p_rvf.add_argument("--all-points", action="store_true", help="Include all 127 VF points in output JSON.")
    p_rvf.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")

    p_tdr = sub.add_parser(
        "diagnose-tdr",
        help="Read-only nvlddmkm (153/13/14) & LiveKernelEvent (141/117) raw XML forensics + crash-clock VF-bin pinpointer.",
    )
    p_tdr.add_argument("--gpu-index", type=int, default=0)
    p_tdr.add_argument("--hours", "--lookback-hours", dest="hours", type=float, default=24.0, help="Event Log lookback window in hours.")
    p_tdr.add_argument("--crash-core-mhz", type=float, help="Optional measured GPU core MHz from game/Aftermath crash dump.")
    p_tdr.add_argument("--profiles-dir", default=str(DEFAULT_AB_PROFILES_DIR), help="MSI Afterburner Profiles directory.")
    p_tdr.add_argument("--defaults-cfg", help="Optional explicit path to VEN_10DE*.cfg.")
    p_tdr.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")

    p_bak = sub.add_parser("backup", help="Capture mandatory stock NVAPI ClockBoostTable/voltage/power JSON backup.")
    p_bak.add_argument("--gpu-index", type=int, default=argparse.SUPPRESS)
    p_bak.add_argument("--out", default=str(DEFAULT_BACKUP_PATH), help="Output JSON backup path.")
    p_bak.add_argument("--defaults-cfg", help="Optional path to MSI Afterburner VEN_10DE*.cfg for 127 base VF points.")
    p_bak.add_argument("--force", action="store_true", help="Overwrite an existing backup JSON.")
    p_bak.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")

    p_res = sub.add_parser("restore", help="Immediately restore stock NVAPI clocks, voltage boost, and power limit.")
    p_res.add_argument("--gpu-index", type=int, default=argparse.SUPPRESS)
    p_res.add_argument("--backup", default=str(DEFAULT_BACKUP_PATH), help="Path to stock NVAPI JSON backup.")
    p_res.add_argument(
        "--restore-fan-auto",
        action="store_true",
        help="Also restore GPU fan coolers back to VBIOS firmware auto control (FanCoolersSetControl 0xA58971A5).",
    )
    p_res.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")

    p_fan = sub.add_parser(
        "fan-control",
        help="Read or set NVAPI FanCoolers control (0x814B209F / 0xA58971A5: VBIOS firmware auto or manual duty %%).",
    )
    p_fan.add_argument("--gpu-index", type=int, default=0)
    p_fan.add_argument("--mode", choices=["auto", "manual"], help="Control mode: 'auto' (VBIOS) or 'manual' (software %%).")
    p_fan.add_argument("--duty-pct", type=int, help="Manual fan duty percentage (25..100; implies --mode manual).")
    p_fan.add_argument("--allow-low-fan", action="store_true", help="Override 25%% minimum manual fan duty floor.")
    p_fan.add_argument("--dry-run", action="store_true", help="Preview packed FanCoolersControl state with 0 HW writes.")
    p_fan.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")

    p_rfa = sub.add_parser(
        "restore-fan-auto",
        help="Restore all GPU fan coolers back to VBIOS hardware/firmware automatic control (0xA58971A5).",
    )
    p_rfa.add_argument("--gpu-index", type=int, default=0)
    p_rfa.add_argument("--dry-run", action="store_true", help="Preview VBIOS auto restore state with 0 HW writes.")
    p_rfa.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")

    p_app = sub.add_parser("apply-vf", help="Build and apply a physics-guarded 127-point VF curve + VRAM offset.")
    p_app.add_argument("--gpu-index", type=int, default=argparse.SUPPRESS)
    p_app.add_argument("--backup", default=str(DEFAULT_BACKUP_PATH), help="Mandatory stock backup JSON.")
    p_app.add_argument("--defaults-cfg", help="Path to MSI Afterburner VEN_10DE*.cfg [Defaults].VFCurve.")
    p_app.add_argument("--offset-mhz", type=float, required=True, help="Peak core clock offset in MHz (>= ramp_end_mv).")
    p_app.add_argument(
        "--workload-mode",
        choices=["raster", "dx12-tensor", "standard"],
        default="raster",
        help="Workload physics profile: 'raster' (fracture-90 MHz) or 'dx12-tensor' (795->975 mV ramp + fracture-200 MHz).",
    )
    p_app.add_argument("--entry-offset-mhz", type=float, help="795 mV knee entry offset MHz (default: 60%% of offset in dx12-tensor).")
    p_app.add_argument("--ramp-end-mv", type=float, default=975.0, help="Mid-knee proportional ramp apex mV (default: 975.0).")
    p_app.add_argument("--cap-mv", type=float, help="Horizontal UV plateau cap voltage in mV (e.g. 995).")
    p_app.add_argument("--fracture-mhz", type=float, help="Observed CUDA fracture MHz (clamps >=1015 mV to fracture - 90/200).")
    p_app.add_argument("--ceiling-mhz", type=float, help="Explicit max frequency ceiling MHz across upper VF bins.")
    p_app.add_argument("--mem-offset-mhz", type=int, default=0, help="Direct P0 VRAM offset in MHz.")
    p_app.add_argument("--cuda-p2-max-mhz", type=int, help="CUDA P2 ceiling MHz (auto-applies -400..-1200 MHz P0 guardband).")
    p_app.add_argument("--p0-guardband-mhz", type=int, default=500, help="P2->P0 VRAM backoff MHz (clamped 400..1200).")
    p_app.add_argument("--power-limit-pct", type=float, help="Power limit percentage (e.g. 105.0).")
    p_app.add_argument("--dry-run", action="store_true", help="Compute and print VF curve JSON without touching hardware.")
    p_app.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")

    p_probe = sub.add_parser("probe-cuda", help="Load PTX and resolve kernels without launching a workload.")
    p_probe.add_argument("--gpu-index", type=int, default=0)
    p_probe.add_argument("--timeout", type=int, default=35)
    p_probe.add_argument("--json", action="store_true", default=True)
    p_probe.add_argument("--turing", action="store_true", help="Try the experimental SM 7.5 target.")

    p_ben = sub.add_parser("bench", help="Run watchdog-supervised inline PTX VRAM + SM golden-hash + dI/dt slam test.")
    p_ben.add_argument("--gpu-index", type=int, default=0)
    p_ben.add_argument("--turing", action="store_true", help="Experimental SM 7.5 benchmark at stock; no NVAPI writes or rollback.")
    p_ben.add_argument("--backup", help="Stock backup JSON for instant TDR rollback.")
    p_ben.add_argument("--vram-gib", type=float, default=2.5, help="Per-buffer VRAM test allocation in GiB.")
    p_ben.add_argument("--vram-passes", type=int, default=24, help="Number of 128-bit SplitMix copy/verify passes.")
    p_ben.add_argument("--sustained-sec", type=float, default=4.0, help="Sustained FP32+SFU+INT32 duration in seconds.")
    p_ben.add_argument("--transient-sec", type=float, default=5.0, help="dI/dt transient slam duration in seconds.")
    p_ben.add_argument("--timeout", type=int, default=35, help="Watchdog timeout in seconds (clamped 25..45).")
    p_ben.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")

    p_sv = sub.add_parser("sweep-vram", help="Watchdog-guarded GDDR6X/GDDR7 sweep with ECC regression & P2->P0 guardband.")
    p_sv.add_argument("--gpu-index", type=int, default=0)
    p_sv.add_argument("--backup", default=str(DEFAULT_BACKUP_PATH), help="Mandatory stock backup JSON.")
    p_sv.add_argument("--steps", default="0,500,1000,1500,2000,2250,2500,2750,3000", help="Comma-separated MHz steps.")
    p_sv.add_argument("--guardband-mhz", type=int, default=500, help="P2->P0 automatic backoff MHz (clamped 400..1200).")
    p_sv.add_argument("--vram-gib", type=float, default=2.5)
    p_sv.add_argument("--vram-passes", type=int, default=28)
    p_sv.add_argument("--timeout", type=int, default=28, help="Per-step watchdog timeout in seconds (clamped 25..45).")
    p_sv.add_argument("--max-power-limit", action="store_true", help="Opt in to the maximum supported power limit.")
    p_sv.add_argument("--out", help="Optional JSON report path.")
    p_sv.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")

    p_sc = sub.add_parser("sweep-core", help="Watchdog-guarded coarse-to-fine core sweep + calibrated 3D ceiling curve.")
    p_sc.add_argument("--gpu-index", type=int, default=0)
    p_sc.add_argument("--backup", default=str(DEFAULT_BACKUP_PATH), help="Mandatory stock backup JSON.")
    p_sc.add_argument("--defaults-cfg", help="Path to MSI Afterburner VEN_10DE*.cfg [Defaults].VFCurve.")
    p_sc.add_argument("--start-mhz", type=int, default=120, help="Starting core offset MHz.")
    p_sc.add_argument("--max-mhz", type=int, default=450, help="Maximum coarse core offset MHz.")
    p_sc.add_argument("--mem-offset-mhz", type=int, default=0, help="Validated P0-safe VRAM offset MHz during sweep.")
    p_sc.add_argument(
        "--workload-mode",
        choices=["raster", "dx12-tensor", "standard"],
        default="raster",
        help="Workload physics profile for final curve shaping ('raster' or 'dx12-tensor').",
    )
    p_sc.add_argument("--entry-offset-mhz", type=float, help="Optional 795 mV knee entry offset MHz.")
    p_sc.add_argument("--ramp-end-mv", type=float, default=975.0, help="Mid-knee proportional ramp apex mV (default: 975.0).")
    p_sc.add_argument("--cap-mv", type=float, help="Optional horizontal UV plateau voltage cap in mV.")
    p_sc.add_argument("--sustained-sec", type=float, default=4.0)
    p_sc.add_argument("--transient-sec", type=float, default=5.0)
    p_sc.add_argument("--timeout", type=int, default=30, help="Per-step watchdog timeout in seconds (clamped 25..45).")
    p_sc.add_argument("--max-power-limit", action="store_true", help="Opt in to the maximum supported power limit.")
    p_sc.add_argument("--out", help="Optional JSON report path.")
    p_sc.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()
    if args.worker:
        return run_worker_entrypoint(args)

    dispatch = {
        "telemetry": cmd_telemetry,
        "read-vf": cmd_read_vf,
        "diagnose-tdr": cmd_diagnose_tdr,
        "backup": cmd_backup,
        "restore": cmd_restore,
        "fan-control": cmd_fan_control,
        "restore-fan-auto": cmd_restore_fan_auto,
        "apply-vf": cmd_apply_vf,
        "probe-cuda": cmd_probe_cuda,
        "bench": cmd_bench,
        "sweep-vram": cmd_sweep_vram,
        "sweep-core": cmd_sweep_core,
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
