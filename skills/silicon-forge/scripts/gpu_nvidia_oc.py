#!/usr/bin/env python3
"""
SiliconForge NVIDIA GeForce Safe Overclocking, VF-Curve & PTX Watchdog Engine.

Zero-external-dependency Python 3 CLI implementing:
  - Unprivileged nvml.dll + nvapi64.dll live telemetry (microvolt GetCurrentVoltage
    0x465F9BCF, clocks, temperatures, power, fan RPM, throttle bitmasks).
  - Elevated nvapi64.dll ClockBoostTable (0x0733E009 + ClockBoostMask 0x507B4B59,
    127 core VF kHz deltas + Mem P0/P2), CoreVoltageBoostSet(0%) (0xB9306D9B),
    and ClientPowerPoliciesSetStatus (0xAD95F5ED), gated behind mandatory stock
    JSON backup before any hardware write.
  - Three built-in GPU physics guardrails:
      1) P2 -> P0 VRAM guardband (-400..-600 MHz automatic backoff from CUDA P2 max).
      2) Zero-stretch horizontal UV plateau (delta = target_mhz - base_mhz for
         v >= cap_mv, preventing negative cliffs that trigger NAFLL clock stretching).
      3) Partial-load 3D boost ceiling clamp (fracture_mhz - 90 MHz flat ceiling
         across >= 1015 mV with smooth 770..795 mV entry ramp to prevent UE5 Vmin TDRs).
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
import statistics
import struct
import subprocess
import sys
import threading
import time
from typing import Any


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


def nvapi_struct_version(ver: int, size_bytes: int) -> int:
    return ((ver & 0xFFFF) << 16) | (size_bytes & 0xFFFF)


# ============================================================================
# Pure Offline VF Curve & ClockBoostTable Builders (Used by CLI & --self-test)
# ============================================================================
def clamp_p2_to_p0_guardband_mhz(guardband_mhz: int) -> int:
    """Enforces the -400..-600 MHz P2 -> P0 GDDR6X/GDDR7 3D guardband."""
    return max(400, min(600, int(guardband_mhz)))


def compute_p0_safe_vram_offset_mhz(cuda_p2_ceiling_mhz: int, guardband_mhz: int = 500) -> dict[str, int]:
    """
    Converts maximum clean CUDA P2 VRAM offset into a 24/7 3D P0-safe VRAM offset.
    NVIDIA shifts memory down by -200 MHz in P2 whenever a CUDA context is active;
    backing off 400..600 MHz covers the +200 MHz P0 jump plus 3D case thermal soak.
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
    if len(raw) < 12 + CLOCK_BOOST_CORE_POINTS * 12:
        raise ValueError(f"VFCurve blob too short: {len(raw)} bytes")
    ver, count, _ = struct.unpack_from("<3I", raw, 0)
    if ver != 0x00020000 or count < CLOCK_BOOST_CORE_POINTS:
        raise ValueError(f"Unexpected VFCurve header: ver=0x{ver:08X}, count={count}")
    pts: list[tuple[float, float, float]] = []
    for i in range(CLOCK_BOOST_CORE_POINTS):
        v_mv, base_mhz, delta_mhz = struct.unpack_from("<3f", raw, 12 + i * 12)
        pts.append((float(v_mv), float(base_mhz), float(delta_mhz)))
    return pts


def load_defaults_vf_points_from_cfg(cfg_path: pathlib.Path) -> list[tuple[float, float]]:
    """Reads 127 stock (v_mv, base_mhz) points from MSI Afterburner [Defaults].VFCurve (read-only)."""
    txt = cfg_path.read_text(encoding="latin1")
    parser = configparser.ConfigParser(strict=False)
    parser.optionxform = str
    parser.read_string(txt)
    if "Defaults" not in parser or "VFCurve" not in parser["Defaults"]:
        raise ValueError(f"[Defaults].VFCurve missing in {cfg_path}")
    triples = decode_afterburner_vf_blob(parser["Defaults"]["VFCurve"])
    return [(v_mv, base_mhz) for v_mv, base_mhz, _ in triples]


def discover_afterburner_defaults_points(explicit_cfg: pathlib.Path | None = None) -> list[tuple[float, float]] | None:
    if explicit_cfg is not None:
        return load_defaults_vf_points_from_cfg(explicit_cfg)
    if DEFAULT_AB_PROFILES_DIR.exists():
        for cand in sorted(DEFAULT_AB_PROFILES_DIR.glob("VEN_10DE*.cfg")):
            try:
                pts = load_defaults_vf_points_from_cfg(cand)
                if len(pts) == CLOCK_BOOST_CORE_POINTS and pts[0][0] > 0:
                    return pts
            except Exception:
                continue
    return None


def build_safe_vf_curve(
    base_points: list[tuple[float, float]],
    offset_mhz: float,
    cap_mv: float | None = None,
    fracture_mhz: float | None = None,
    ceiling_mhz: float | None = None,
    partial_load_guardband_mhz: float = 90.0,
) -> dict[str, Any]:
    """
    Builds a 127-point VF curve (in both MHz float deltas and NVAPI kHz int32 deltas)
    enforcing SiliconForge's physics guardrails:
      1. Idle / Decode Protection: v_mv < 770 mV -> delta = 0.0 MHz.
      2. Smooth Entry Ramp: 770 mV <= v_mv < 795 mV -> linear ramp to offset_mhz.
      3. Partial-Load 3D Boost Ceiling Clamp:
         Effective ceiling = min(ceiling_mhz, fracture_mhz - 90 MHz).
         Clamps base_mhz + delta <= effective_ceiling across all upper bins (>= 1015 mV),
         preventing cool-chip 20..50% UE5 voltage spikes from exceeding silicon Vmin.
      4. Zero-Stretch Horizontal UV Plateau:
         For v_mv >= cap_mv, delta = target_mhz - base_mhz (true horizontal flat line,
         NEVER negative -1000 MHz cliffs that cause 24% NAFLL clock stretching).
    """
    if len(base_points) != CLOCK_BOOST_CORE_POINTS:
        raise ValueError(f"Expected {CLOCK_BOOST_CORE_POINTS} VF points, got {len(base_points)}")

    eff_ceiling: float | None = None
    if fracture_mhz is not None:
        eff_ceiling = float(fracture_mhz) - float(partial_load_guardband_mhz)
    if ceiling_mhz is not None:
        eff_ceiling = float(ceiling_mhz) if eff_ceiling is None else min(eff_ceiling, float(ceiling_mhz))

    uv_target_mhz: float | None = None
    if cap_mv is not None:
        if cap_mv < 795.0:
            raise ValueError(f"cap_mv ({cap_mv}) must be >= 795.0 mV")
        eligible = [b + float(offset_mhz) for (v, b) in base_points if v <= float(cap_mv) + 0.1]
        if not eligible:
            raise ValueError(f"No VF points found at or below cap_mv={cap_mv}")
        uv_target_mhz = eligible[-1]
        if eff_ceiling is not None:
            uv_target_mhz = min(uv_target_mhz, eff_ceiling)

    deltas_mhz: list[float] = []
    deltas_khz: list[int] = []
    resulting_mhz: list[float] = []

    for v_mv, base_mhz in base_points:
        if v_mv < 770.0:
            d_mhz = 0.0
        elif v_mv < 795.0:
            frac = (v_mv - 770.0) / 25.0
            d_mhz = float(offset_mhz) * frac
            if eff_ceiling is not None and (base_mhz + d_mhz) > eff_ceiling:
                d_mhz = max(0.0, eff_ceiling - base_mhz)
        else:
            d_mhz = float(offset_mhz)
            if cap_mv is not None and uv_target_mhz is not None and v_mv >= float(cap_mv) - 1e-4:
                # Guardrail 2: Horizontal UV plateau (delta = target_mhz - base_mhz)
                d_mhz = uv_target_mhz - base_mhz
            if eff_ceiling is not None and (base_mhz + d_mhz) > eff_ceiling:
                # Guardrail 3: Partial-load 3D boost ceiling clamp across >= 1015 mV (and any overshoot bin)
                d_mhz = eff_ceiling - base_mhz

        d_khz = max(NVAPI_CORE_MIN_KHZ, min(NVAPI_CORE_MAX_KHZ, int(round(d_mhz * 1000.0))))
        actual_d_mhz = d_khz / 1000.0
        deltas_mhz.append(round(actual_d_mhz, 3))
        deltas_khz.append(d_khz)
        resulting_mhz.append(round(base_mhz + actual_d_mhz, 3))

    return {
        "offset_mhz": float(offset_mhz),
        "cap_mv": float(cap_mv) if cap_mv is not None else None,
        "uv_target_mhz": round(uv_target_mhz, 2) if uv_target_mhz is not None else None,
        "fracture_mhz": float(fracture_mhz) if fracture_mhz is not None else None,
        "effective_ceiling_mhz": round(eff_ceiling, 2) if eff_ceiling is not None else None,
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


def unpack_clock_boost_table(buf: bytes) -> dict[str, Any]:
    """Unpacks 127 core VF kHz deltas and Mem P0/P2 kHz deltas from a 9248-byte ClockBoostTable."""
    if len(buf) != CLOCK_BOOST_TABLE_SIZE:
        raise ValueError(f"ClockBoostTable must be {CLOCK_BOOST_TABLE_SIZE} bytes, got {len(buf)}")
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
        "mask_hex": buf[4:36].hex(),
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
        if not enum_fn or enum_fn(ctypes.byref(gpus), ctypes.byref(cnt)) != 0 or gpu_index >= cnt.value:
            raise RuntimeError(f"NvAPI_EnumPhysicalGPUs failed or gpu_index={gpu_index} out of range (count={cnt.value})")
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
        return bm[4:36]

    def get_boost_table(self) -> tuple[bytes, bytes, dict[str, Any]]:
        mask = self.get_mask()
        pre = bytearray(CLOCK_BOOST_TABLE_SIZE)
        pre[4:36] = mask
        rc, bt = self._call_struct(NVAPI_ID_GET_CLOCK_BOOST_TABLE, 1, CLOCK_BOOST_TABLE_SIZE, bytes(pre))
        if rc != 0:
            raise RuntimeError(f"ClockClientGetClockBoostTable failed: rc={rc}")
        return bt, mask, unpack_clock_boost_table(bt)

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


class CudaTortureWorker:
    def __init__(self, gpu_index: int = 0) -> None:
        self.bridge = NvidiaHardwareBridge(gpu_index=gpu_index)
        self.cu = ctypes.WinDLL("nvcuda.dll")
        self._chk(self.cu.cuInit(0), "cuInit")
        self.dev = ctypes.c_int()
        self._chk(self.cu.cuDeviceGet(ctypes.byref(self.dev), gpu_index), "cuDeviceGet")
        self.ctx = ctypes.c_void_p()
        self._chk(self.cu.cuCtxCreate_v2(ctypes.byref(self.ctx), 0, self.dev.value), "cuCtxCreate")
        self.mod = ctypes.c_void_p()
        self._chk(self.cu.cuModuleLoadData(ctypes.byref(self.mod), PTX_SRC), "cuModuleLoadData")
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

    def bench_vram(self, size_gib: float = 2.5, passes: int = 24) -> dict[str, Any]:
        passes = max(2, (int(passes) // 2) * 2)
        n_bytes = (int(size_gib * (1024**3)) // 16) * 16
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


def run_supervised_worker(
    worker_args: list[str],
    timeout_sec: int,
    bridge: NvidiaHardwareBridge | None = None,
    stock_backup: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Executes --worker in an isolated subprocess under a 25..45 s watchdog timeout.
    Immediately restores stock NVAPI clocks on timeout, crash, TDR, or bit error.
    """
    watchdog_s = max(25, min(45, int(timeout_sec)))
    cmd = [sys.executable, str(pathlib.Path(__file__).resolve()), "--worker"] + worker_args
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=watchdog_s)
    except subprocess.TimeoutExpired:
        if bridge is not None and stock_backup is not None:
            restore_stock_from_dict(bridge, stock_backup)
            time.sleep(1.5)
        return {
            "ok": False,
            "reason": f"watchdog_timeout_{watchdog_s}s",
            "restored_stock": bool(bridge and stock_backup),
        }

    line = next((ln[len("RESULT_JSON:") :] for ln in proc.stdout.splitlines() if ln.startswith("RESULT_JSON:")), None)
    if proc.returncode != 0 or not line:
        if bridge is not None and stock_backup is not None:
            restore_stock_from_dict(bridge, stock_backup)
            time.sleep(1.5)
        return {
            "ok": False,
            "reason": f"worker_rc_{proc.returncode}",
            "stderr": proc.stderr[-400:],
            "restored_stock": bool(bridge and stock_backup),
        }

    res = json.loads(line)
    if not res.get("ok", False) and bridge is not None and stock_backup is not None:
        restore_stock_from_dict(bridge, stock_backup)
        time.sleep(1.0)
        res["restored_stock"] = True
    return res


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
    payload = {
        "gpu_index": args.gpu_index,
        "latest": samples[-1],
        "samples": samples if args.samples > 1 else None,
        "nvapi_oc_state": {
            "core_offset_0_khz": bt_info["core_khz"][0],
            "core_offset_mid_khz": bt_info["core_khz"][64],
            "core_offset_top_khz": bt_info["core_khz"][126],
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


def cmd_backup(args: argparse.Namespace) -> int:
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


def cmd_restore(args: argparse.Namespace) -> int:
    backup_path = pathlib.Path(args.backup)
    stock = require_valid_backup(backup_path)
    bridge = NvidiaHardwareBridge(gpu_index=args.gpu_index)
    restore_stock_from_dict(bridge, stock)
    fan_restored: dict[str, Any] | None = None
    if getattr(args, "restore_fan_auto", False):
        fan_restored = bridge.restore_fan_coolers_auto()
    time.sleep(0.3)
    _, _, readback = bridge.get_boost_table()
    print(
        json.dumps(
            {
                "ok": True,
                "restored_from": str(backup_path.resolve()),
                "readback_mem_p0_khz": readback["mem_p0_khz"],
                "readback_voltage_boost_pct": bridge.get_voltage_boost_pct(),
                "readback_power_limit_milli_pct": bridge.get_power_limit_milli_pct(),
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

    needs_curve = args.cap_mv is not None or args.fracture_mhz is not None or args.ceiling_mhz is not None
    if needs_curve:
        base_pts = _resolve_base_points(stock, args.defaults_cfg)
        curve = build_safe_vf_curve(
            base_points=base_pts,
            offset_mhz=args.offset_mhz,
            cap_mv=args.cap_mv,
            fracture_mhz=args.fracture_mhz,
            ceiling_mhz=args.ceiling_mhz,
        )
        core_khz_arg: list[int] | int = curve["deltas_khz"]
    else:
        curve = None
        core_khz_arg = int(round(args.offset_mhz * 1000.0))

    summary: dict[str, Any] = {
        "dry_run": bool(args.dry_run),
        "mem_offset_mhz": mem_offset_mhz,
        "p2_to_p0_guardband": gb_info,
        "voltage_boost_pct": 0,
        "power_limit_pct": args.power_limit_pct,
        "curve_summary": (
            {
                "offset_mhz": curve["offset_mhz"],
                "cap_mv": curve["cap_mv"],
                "uv_target_mhz": curve["uv_target_mhz"],
                "fracture_mhz": curve["fracture_mhz"],
                "effective_ceiling_mhz": curve["effective_ceiling_mhz"],
                "sample_deltas_mhz": {
                    "idx_0": curve["deltas_mhz"][0],
                    "idx_64": curve["deltas_mhz"][64],
                    "idx_90": curve["deltas_mhz"][90],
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


def cmd_bench(args: argparse.Namespace) -> int:
    backup_path = pathlib.Path(args.backup)
    stock = require_valid_backup(backup_path) if backup_path.exists() else None
    bridge = NvidiaHardwareBridge(gpu_index=args.gpu_index) if stock else None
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
    res = run_supervised_worker(w_args, timeout_sec=args.timeout, bridge=bridge, stock_backup=stock)
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 1


def cmd_sweep_vram(args: argparse.Namespace) -> int:
    stock = require_valid_backup(pathlib.Path(args.backup))
    bridge = NvidiaHardwareBridge(gpu_index=args.gpu_index)
    bridge.set_voltage_boost_pct(0)
    if args.max_power_limit:
        bounds = bridge.get_power_policy_bounds()
        bridge.set_power_limit_milli_pct(bounds["max_milli_pct"])

    steps_mhz = [int(x.strip()) for x in args.steps.split(",") if x.strip()]
    base_core_khz = [int(x) for x in stock["core_khz"]]
    results: list[dict[str, Any]] = []
    best_p2_mhz = 0
    best_gbps = 0.0

    for mhz in steps_mhz:
        try:
            bridge.set_boost_table(base_core_khz, mhz * 1000)
            time.sleep(0.30)
        except Exception as exc:
            restore_stock_from_dict(bridge, stock)
            results.append({"offset_mhz": mhz, "ok": False, "reason": f"nvapi_set_failed: {exc}"})
            break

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
        res = run_supervised_worker(w_args, timeout_sec=args.timeout, bridge=bridge, stock_backup=stock)
        res["offset_mhz"] = mhz
        results.append(res)

        if not res.get("ok"):
            break

        med_gbps = float(res["median_gbps"])
        # GDDR6X/GDDR7 ECC link-retry bandwidth regression check
        if mhz > 0 and med_gbps < (best_gbps - 1.5):
            res["ok"] = False
            res["ecc_regression"] = True
            res["reason"] = f"ecc_bandwidth_regression ({med_gbps} < {best_gbps} - 1.5 GB/s)"
            restore_stock_from_dict(bridge, stock)
            break

        if med_gbps > best_gbps + 1.0 or mhz == 0:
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
    bridge = NvidiaHardwareBridge(gpu_index=args.gpu_index)
    bridge.set_voltage_boost_pct(0)
    if args.max_power_limit:
        bounds = bridge.get_power_policy_bounds()
        bridge.set_power_limit_milli_pct(bounds["max_milli_pct"])

    mem_khz = int(args.mem_offset_mhz) * 1000
    coarse_steps = list(range(args.start_mhz, args.max_mhz + 1, 30))
    history: list[dict[str, Any]] = []
    max_passing_mhz = 0
    baseline_score = 0.0
    fracture_observed_mhz: float | None = None

    for mhz in coarse_steps:
        try:
            bridge.set_boost_table(mhz * 1000, mem_khz)
            time.sleep(0.35)
        except Exception as exc:
            restore_stock_from_dict(bridge, stock)
            history.append({"offset_mhz": mhz, "ok": False, "reason": f"nvapi_set_failed: {exc}"})
            break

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
        r = run_supervised_worker(w_args, timeout_sec=args.timeout, bridge=bridge, stock_backup=stock)
        r["offset_mhz"] = mhz
        history.append(r)

        if r.get("ok"):
            score = float(r["sustained"]["sustained_score"])
            if baseline_score == 0.0:
                baseline_score = score
            elif score < baseline_score * 0.92:
                r["ok"] = False
                r["reason"] = f"nafll_clock_stretch_detected ({score} vs {baseline_score})"
                restore_stock_from_dict(bridge, stock)
                break
            max_passing_mhz = mhz
        else:
            tel_max = r.get("sustained", {}).get("telemetry", {}).get("max_core_mhz")
            fracture_observed_mhz = float(tel_max) if tel_max else (base_pts[-1][1] + mhz)
            # Fine +15 MHz bisection after restoring clean baseline
            mid_mhz = max_passing_mhz + 15
            if mid_mhz < mhz and max_passing_mhz > 0:
                time.sleep(1.5)
                bridge.set_boost_table(mid_mhz * 1000, mem_khz)
                time.sleep(0.35)
                r_mid = run_supervised_worker(w_args, timeout_sec=args.timeout, bridge=bridge, stock_backup=stock)
                r_mid["offset_mhz"] = mid_mhz
                history.append(r_mid)
                if r_mid.get("ok"):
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

    safe_offset_mhz = max(0, max_passing_mhz - 30) if max_passing_mhz >= 60 else max_passing_mhz
    calibrated_curve = build_safe_vf_curve(
        base_points=base_pts,
        offset_mhz=float(safe_offset_mhz),
        cap_mv=args.cap_mv,
        fracture_mhz=fracture_observed_mhz,
    )
    bridge.set_boost_table(calibrated_curve["deltas_khz"], mem_khz)
    time.sleep(0.30)

    out = {
        "ok": True,
        "max_cuda_passing_offset_mhz": max_passing_mhz,
        "estimated_fracture_mhz": round(fracture_observed_mhz, 1),
        "applied_3d_safe_offset_mhz": safe_offset_mhz,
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
    suite = CudaTortureWorker(gpu_index=args.gpu_index)
    try:
        if args.worker_mode == "vram":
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
def run_self_test() -> int:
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

    # 2. Verify Guardrail 1: P2 -> P0 VRAM guardband (-400..-600 MHz automatic backoff)
    gb_500 = compute_p0_safe_vram_offset_mhz(3000, 500)
    assert gb_500["recommended_p0_offset_mhz"] == 2500, gb_500
    gb_low_clamp = compute_p0_safe_vram_offset_mhz(3000, 150)
    assert gb_low_clamp["applied_guardband_mhz"] == 400 and gb_low_clamp["recommended_p0_offset_mhz"] == 2600
    gb_high_clamp = compute_p0_safe_vram_offset_mhz(3000, 900)
    assert gb_high_clamp["applied_guardband_mhz"] == 600 and gb_high_clamp["recommended_p0_offset_mhz"] == 2400

    # 3. Verify Guardrail 2: Zero-stretch horizontal UV plateau (delta = target_mhz - base_mhz for v >= cap_mv)
    uv_curve = build_safe_vf_curve(base_points, offset_mhz=330.0, cap_mv=995.0)
    uv_target = uv_curve["uv_target_mhz"]
    assert uv_target is not None
    for idx, (v_mv, b_mhz) in enumerate(base_points):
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
            assert res_mhz >= uv_curve["resulting_mhz"][idx - 1] - 0.1, "Non-monotonic VF cliff!"

    # 4. Verify Guardrail 3: Partial-load 3D boost ceiling clamp (fracture_mhz - 90 MHz across >= 1015 mV)
    fracture_mhz = 3330.0
    expected_ceiling = fracture_mhz - 90.0  # 3240.0 MHz
    capped = build_safe_vf_curve(base_points, offset_mhz=360.0, fracture_mhz=fracture_mhz)
    assert capped["effective_ceiling_mhz"] == expected_ceiling
    high_v_checked = 0
    for idx, (v_mv, b_mhz) in enumerate(base_points):
        res_mhz = capped["resulting_mhz"][idx]
        assert res_mhz <= expected_ceiling + 0.05, f"Overshoot at {v_mv}mV: {res_mhz} > {expected_ceiling}"
        if v_mv >= 1015.0 and (b_mhz + 360.0) >= expected_ceiling:
            high_v_checked += 1
            assert abs(res_mhz - expected_ceiling) <= 0.05, f"Ceiling mismatch at {v_mv}mV: {res_mhz}"
    assert high_v_checked >= 15, "Insufficient >= 1015 mV bins verified"

    # 5. Verify NVAPI ClockBoostTable 9248-byte binary offsets & mask round-trip
    assert CLOCK_BOOST_FIRST_DELTA_OFFSET + CLOCK_BOOST_MEM_P0_INDEX * CLOCK_BOOST_ENTRY_STRIDE == 4768
    assert CLOCK_BOOST_FIRST_DELTA_OFFSET + CLOCK_BOOST_MEM_P2_INDEX * CLOCK_BOOST_ENTRY_STRIDE == 4804
    mask_32b = bytes(range(1, 33))
    packed = pack_clock_boost_table(
        bytes(CLOCK_BOOST_TABLE_SIZE),
        mask_32b,
        capped["deltas_khz"],
        mem_p0_khz=2_400_000,
        mem_p2_khz=2_400_000,
    )
    unpacked = unpack_clock_boost_table(packed)
    assert unpacked["header"] == nvapi_struct_version(1, CLOCK_BOOST_TABLE_SIZE)
    assert unpacked["mask_hex"] == mask_32b.hex()
    assert unpacked["core_khz"] == capped["deltas_khz"]
    assert unpacked["mem_p0_khz"] == 2_400_000
    assert unpacked["mem_p2_khz"] == 2_400_000

    # 6. Verify inline PTX kernel string assembly offline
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

    # 7. Verify NVAPI FanCoolers Info (0xFB85B01E / 1580B), Status (0x35AED5E8 / 1704B),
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

    # Reject unsafe < 25% manual duty override without allow_low_fan
    try:
        pack_fan_coolers_control(bytes(ctrl_tmpl), mode="manual", duty_pct=10)
        raise AssertionError("pack_fan_coolers_control failed to block <25% manual duty")
    except ValueError as exc:
        assert "thermal safety floor" in str(exc)

    # Pack manual 72% software duty -> unpack -> restore-fan-auto back to VBIOS firmware control
    packed_manual = pack_fan_coolers_control(bytes(ctrl_tmpl), mode="manual", duty_pct=72)
    dec_manual = unpack_fan_coolers_control(packed_manual)
    assert dec_manual["all_auto_vbios"] is False
    assert all(c["level_pct"] == 72 and c["control_mode"] == FAN_CONTROL_MODE_MANUAL for c in dec_manual["coolers"])

    packed_auto = pack_fan_coolers_control(packed_manual, mode="auto")
    dec_auto = unpack_fan_coolers_control(packed_auto)
    assert dec_auto["all_auto_vbios"] is True
    assert all(c["level_pct"] == 0 and c["control_mode"] == FAN_CONTROL_MODE_AUTO for c in dec_auto["coolers"])

    print(
        json.dumps(
            {
                "self_test": "PASSED",
                "hardware_writes": 0,
                "verified": [
                    "p2_to_p0_vram_guardband_400_600_mhz",
                    "zero_stretch_horizontal_uv_plateau",
                    "partial_load_3d_ceiling_fracture_minus_90_mhz",
                    "clock_boost_table_9248b_offsets_88_4768_4804",
                    "inline_ptx_kernels_init_copy_shader",
                    "nvapi_fan_coolers_1580b_1704b_1452b_and_restore_auto",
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
        prog="gpu_nvidia_oc.py",
        description="SiliconForge NVIDIA GeForce NVAPI 127-point VF-curve & PTX watchdog tuning CLI.",
    )
    p.add_argument("--self-test", action="store_true", help="Run 100%% offline math/struct/PTX unit tests (0 HW writes).")
    p.add_argument("--worker", action="store_true", help="Internal isolated nvcuda.dll PTX stress worker.")
    p.add_argument("--worker-mode", choices=["full", "vram", "core"], default="full", help=argparse.SUPPRESS)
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

    p_bak = sub.add_parser("backup", help="Capture mandatory stock NVAPI ClockBoostTable/voltage/power JSON backup.")
    p_bak.add_argument("--gpu-index", type=int, default=0)
    p_bak.add_argument("--out", default=str(DEFAULT_BACKUP_PATH), help="Output JSON backup path.")
    p_bak.add_argument("--defaults-cfg", help="Optional path to MSI Afterburner VEN_10DE*.cfg for 127 base VF points.")
    p_bak.add_argument("--force", action="store_true", help="Overwrite an existing backup JSON.")

    p_res = sub.add_parser("restore", help="Immediately restore stock NVAPI clocks, voltage boost, and power limit.")
    p_res.add_argument("--gpu-index", type=int, default=0)
    p_res.add_argument("--backup", default=str(DEFAULT_BACKUP_PATH), help="Path to stock NVAPI JSON backup.")
    p_res.add_argument(
        "--restore-fan-auto",
        action="store_true",
        help="Also restore GPU fan coolers back to VBIOS firmware auto control (FanCoolersSetControl 0xA58971A5).",
    )

    p_fan = sub.add_parser(
        "fan-control",
        help="Read or set NVAPI FanCoolers control (0x814B209F / 0xA58971A5: VBIOS firmware auto or manual duty %%).",
    )
    p_fan.add_argument("--gpu-index", type=int, default=0)
    p_fan.add_argument("--mode", choices=["auto", "manual"], help="Control mode: 'auto' (VBIOS) or 'manual' (software %%).")
    p_fan.add_argument("--duty-pct", type=int, help="Manual fan duty percentage (25..100; implies --mode manual).")
    p_fan.add_argument("--allow-low-fan", action="store_true", help="Override 25%% minimum manual fan duty floor.")
    p_fan.add_argument("--dry-run", action="store_true", help="Preview packed FanCoolersControl state with 0 HW writes.")

    p_rfa = sub.add_parser(
        "restore-fan-auto",
        help="Restore all GPU fan coolers back to VBIOS hardware/firmware automatic control (0xA58971A5).",
    )
    p_rfa.add_argument("--gpu-index", type=int, default=0)
    p_rfa.add_argument("--dry-run", action="store_true", help="Preview VBIOS auto restore state with 0 HW writes.")

    p_app = sub.add_parser("apply-vf", help="Build and apply a physics-guarded 127-point VF curve + VRAM offset.")
    p_app.add_argument("--gpu-index", type=int, default=0)
    p_app.add_argument("--backup", default=str(DEFAULT_BACKUP_PATH), help="Mandatory stock backup JSON.")
    p_app.add_argument("--defaults-cfg", help="Path to MSI Afterburner VEN_10DE*.cfg [Defaults].VFCurve.")
    p_app.add_argument("--offset-mhz", type=float, required=True, help="Core clock offset in MHz.")
    p_app.add_argument("--cap-mv", type=float, help="Horizontal UV plateau cap voltage in mV (e.g. 995).")
    p_app.add_argument("--fracture-mhz", type=float, help="Observed CUDA fracture MHz (clamps >=1015 mV to fracture - 90).")
    p_app.add_argument("--ceiling-mhz", type=float, help="Explicit max frequency ceiling MHz across upper VF bins.")
    p_app.add_argument("--mem-offset-mhz", type=int, default=0, help="Direct P0 VRAM offset in MHz.")
    p_app.add_argument("--cuda-p2-max-mhz", type=int, help="CUDA P2 ceiling MHz (auto-applies -400..-600 MHz P0 guardband).")
    p_app.add_argument("--p0-guardband-mhz", type=int, default=500, help="P2->P0 VRAM backoff MHz (clamped 400..600).")
    p_app.add_argument("--power-limit-pct", type=float, help="Power limit percentage (e.g. 105.0).")
    p_app.add_argument("--dry-run", action="store_true", help="Compute and print VF curve JSON without touching hardware.")

    p_ben = sub.add_parser("bench", help="Run watchdog-supervised inline PTX VRAM + SM golden-hash + dI/dt slam test.")
    p_ben.add_argument("--gpu-index", type=int, default=0)
    p_ben.add_argument("--backup", default=str(DEFAULT_BACKUP_PATH), help="Stock backup JSON for instant TDR rollback.")
    p_ben.add_argument("--vram-gib", type=float, default=2.5, help="Per-buffer VRAM test allocation in GiB.")
    p_ben.add_argument("--vram-passes", type=int, default=24, help="Number of 128-bit SplitMix copy/verify passes.")
    p_ben.add_argument("--sustained-sec", type=float, default=4.0, help="Sustained FP32+SFU+INT32 duration in seconds.")
    p_ben.add_argument("--transient-sec", type=float, default=5.0, help="dI/dt transient slam duration in seconds.")
    p_ben.add_argument("--timeout", type=int, default=35, help="Watchdog timeout in seconds (clamped 25..45).")

    p_sv = sub.add_parser("sweep-vram", help="Watchdog-guarded GDDR6X/GDDR7 sweep with ECC regression & P2->P0 guardband.")
    p_sv.add_argument("--gpu-index", type=int, default=0)
    p_sv.add_argument("--backup", default=str(DEFAULT_BACKUP_PATH), help="Mandatory stock backup JSON.")
    p_sv.add_argument("--steps", default="0,500,1000,1500,2000,2250,2500,2750,3000", help="Comma-separated MHz steps.")
    p_sv.add_argument("--guardband-mhz", type=int, default=500, help="P2->P0 automatic backoff MHz (clamped 400..600).")
    p_sv.add_argument("--vram-gib", type=float, default=2.5)
    p_sv.add_argument("--vram-passes", type=int, default=28)
    p_sv.add_argument("--timeout", type=int, default=28, help="Per-step watchdog timeout in seconds (clamped 25..45).")
    p_sv.add_argument("--max-power-limit", action="store_true", default=True)
    p_sv.add_argument("--out", help="Optional JSON report path.")

    p_sc = sub.add_parser("sweep-core", help="Watchdog-guarded coarse-to-fine core sweep + calibrated 3D ceiling curve.")
    p_sc.add_argument("--gpu-index", type=int, default=0)
    p_sc.add_argument("--backup", default=str(DEFAULT_BACKUP_PATH), help="Mandatory stock backup JSON.")
    p_sc.add_argument("--defaults-cfg", help="Path to MSI Afterburner VEN_10DE*.cfg [Defaults].VFCurve.")
    p_sc.add_argument("--start-mhz", type=int, default=120, help="Starting core offset MHz.")
    p_sc.add_argument("--max-mhz", type=int, default=450, help="Maximum coarse core offset MHz.")
    p_sc.add_argument("--mem-offset-mhz", type=int, default=0, help="Validated P0-safe VRAM offset MHz during sweep.")
    p_sc.add_argument("--cap-mv", type=float, help="Optional horizontal UV plateau voltage cap in mV.")
    p_sc.add_argument("--sustained-sec", type=float, default=4.0)
    p_sc.add_argument("--transient-sec", type=float, default=5.0)
    p_sc.add_argument("--timeout", type=int, default=30, help="Per-step watchdog timeout in seconds (clamped 25..45).")
    p_sc.add_argument("--max-power-limit", action="store_true", default=True)
    p_sc.add_argument("--out", help="Optional JSON report path.")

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
        "backup": cmd_backup,
        "restore": cmd_restore,
        "fan-control": cmd_fan_control,
        "restore-fan-auto": cmd_restore_fan_auto,
        "apply-vf": cmd_apply_vf,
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
