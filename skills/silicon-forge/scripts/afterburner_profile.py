#!/usr/bin/env python3
"""
SiliconForge MSI Afterburner Binary Profile, VF-Curve & Fan-Curve Bridge.

Zero-external-dependency Python 3 CLI implementing:
  - Exact blank-line-free, order-preserving latin1 CRLF parser & serializer for
    MSI Afterburner VEN_*.cfg and MSIAfterburner.cfg files (never inserting
    ConfigParser blank lines that break Afterburner section parsing), backed by
    sibling .tmp + os.fsync + os.replace atomic writes and real r+b ACL pre-flight.
  - Multi-adapter discrete GPU .cfg discovery & ranking (hard-excluding VEN_0000 /
    DEV_0000 placeholders and ranking discrete GPUs with [Defaults].VFCurve ahead
    of 126-byte AMD Raphael VEN_1002 iGPU stubs), plus VEN_0000 [Startup] sync on
    --promote-startup.
  - Inspect 127- and 128-point curves; generate only known 127-point layouts.
  - Binary codecs for 3224-byte VFCurve (<3I header 0x00020000, 127, 0 + 127*<3f
    triples + zero padding = 6448 uppercase hex chars) with Guardrail 4
    (--workload-mode raster|dx12-tensor, 795->975 mV proportional mid-knee ramp,
    fracture - 200 MHz Tensor ceiling, and strict 127-point monotonicity) and
    256-byte SwAutoFanControlCurve (<3I header 0x00010000, N, 0 + N*<2f pairs).
  - Thermal-blindness detection & prevention (blocking SwAutoFanControl=1 from
    coexisting with HwPollPeriod > 5000 / 60000 ms, disabled -GPU temperature in
    Sources=, or FanSync=0).
  - Non-elevated staging (--stage-dir) and live two-step resident IPC apply
    (apply-live: /s via MSIAfterburner Scheduled Task + 1.5 s settle + -Profile<N>
    IPC without -q when resident software fan control is active).
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any

sys.dont_write_bytecode = True

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from gpu_nvidia_oc import build_safe_vf_curve, normalize_workload_mode  # noqa: E402


VF_CURVE_BYTES = 3224
VF_CURVE_HEX_LEN = VF_CURVE_BYTES * 2
VF_CURVE_VERSION = 0x00020000
VF_CURVE_POINTS = 127
AB_CURVE_SENTINEL_CLK_BOOST = "-502296"

FAN_CURVE_BYTES = 256
FAN_CURVE_HEX_LEN = FAN_CURVE_BYTES * 2
FAN_CURVE_VERSION = 0x00010000

DEFAULT_AB_DIR = pathlib.Path(r"C:\Program Files (x86)\MSI Afterburner")
DEFAULT_AB_EXE = DEFAULT_AB_DIR / "MSIAfterburner.exe"
DEFAULT_PROFILES_DIR = DEFAULT_AB_DIR / "Profiles"
ALLOWED_STAGING_SLOTS = ("Profile3", "Profile4")
KNOWN_AB_TASK_NAMES = ("MSIAfterburner", "SiliconForge_Afterburner")

VENDOR_PREFIX_MAP = {
    "auto": "VEN_",
    "nvidia": "VEN_10DE",
    "amd": "VEN_1002",
    "intel": "VEN_8086",
}


# ============================================================================
# Blank-Line-Free, Order-Preserving latin1 CRLF INI Parser & Serializer
# ============================================================================
SectionList = list[tuple[str, list[list[str]]]]


def parse_raw_ini(txt: str) -> SectionList:
    """Parses MSI Afterburner .cfg text while preserving exact section and key order."""
    sections: SectionList = []
    cur_name: str | None = None
    cur_items: list[list[str]] = []
    for raw_line in txt.splitlines():
        s = raw_line.strip()
        if not s:
            continue
        if s.startswith("[") and s.endswith("]"):
            if cur_name is not None:
                sections.append((cur_name, cur_items))
            cur_name = s[1:-1]
            cur_items = []
        elif "=" in raw_line and cur_name is not None:
            k, v = raw_line.split("=", 1)
            cur_items.append([k, v])
    if cur_name is not None:
        sections.append((cur_name, cur_items))
    return sections


def serialize_raw_ini(sections: SectionList) -> str:
    """Serializes sections with strict CRLF endings and zero blank lines."""
    lines: list[str] = []
    for name, items in sections:
        lines.append(f"[{name}]")
        for k, v in items:
            lines.append(f"{k}={v}")
    return "\r\n".join(lines) + "\r\n"


def get_sec_dict(sections: SectionList, sec_name: str) -> dict[str, str]:
    for name, items in sections:
        if name == sec_name:
            return {k: v for k, v in items}
    raise KeyError(f"Section [{sec_name}] not found")


def has_section(sections: SectionList, sec_name: str) -> bool:
    return any(name == sec_name for name, _ in sections)


def set_sec_dict(sections: SectionList, sec_name: str, updates: dict[str, str], create: bool = True) -> None:
    for name, items in sections:
        if name == sec_name:
            idx_map = {k: i for i, (k, _) in enumerate(items)}
            for k, v in updates.items():
                if k in idx_map:
                    items[idx_map[k]][1] = str(v)
                else:
                    items.append([k, str(v)])
            return
    if not create:
        raise KeyError(f"Section [{sec_name}] not found")
    sections.append((sec_name, [[k, str(v)] for k, v in updates.items()]))


# ============================================================================
# Binary Hex Codecs: 3224B VFCurve & 256B SwAutoFanControlCurve
# ============================================================================
def decode_vf_curve_hex(hex_str: str) -> dict[str, Any]:
    clean = hex_str.strip()
    raw = bytes.fromhex(clean)
    if len(raw) != VF_CURVE_BYTES:
        raise ValueError(f"VFCurve must decode to {VF_CURVE_BYTES} bytes, got {len(raw)}")
    ver, count, pad = struct.unpack_from("<3I", raw, 0)
    if ver != VF_CURVE_VERSION or count not in (VF_CURVE_POINTS, 128):
        raise ValueError(f"Invalid VFCurve header: ver=0x{ver:08X}, count={count}")
    points: list[tuple[float, float, float]] = []
    for i in range(count):
        v_mv, base_mhz, delta_mhz = struct.unpack_from("<3f", raw, 12 + i * 12)
        points.append((float(v_mv), float(base_mhz), float(delta_mhz)))
    tail_is_zero = not any(raw[12 + count * 12 :])
    return {
        "version": ver,
        "count": count,
        "pad": pad,
        "points": points,
        "tail_is_zero": tail_is_zero,
        "inspect_only": count != VF_CURVE_POINTS or pad != 0 or not tail_is_zero,
    }


def _writable_curve(hex_str: str) -> dict[str, Any]:
    decoded = decode_vf_curve_hex(hex_str)
    if decoded["inspect_only"]:
        raise ValueError("Read-only VFCurve: writing requires 127 points and zero reserved bytes")
    return decoded


def _check_curve_targets(sections: SectionList, targets: tuple[str, ...]) -> None:
    for name, items in sections:
        if name in targets:
            for key, value in items:
                if key == "VFCurve" and value:
                    _writable_curve(value)


def encode_vf_curve_hex(points: list[tuple[float, float, float]]) -> str:
    if len(points) != VF_CURVE_POINTS:
        raise ValueError(f"VFCurve requires {VF_CURVE_POINTS} points, got {len(points)}")
    buf = bytearray(VF_CURVE_BYTES)
    struct.pack_into("<3I", buf, 0, VF_CURVE_VERSION, VF_CURVE_POINTS, 0)
    for i, (v_mv, base_mhz, delta_mhz) in enumerate(points):
        struct.pack_into("<3f", buf, 12 + i * 12, float(v_mv), float(base_mhz), float(delta_mhz))
    return bytes(buf).hex().upper()


def build_shaped_vf_curve_from_defaults(
    defaults_hex: str,
    offset_mhz: float,
    cap_mv: float | None = None,
    fracture_mhz: float | None = None,
    ceiling_mhz: float | None = None,
    entry_offset_mhz: float | None = None,
    ramp_end_mv: float = 975.0,
    workload_mode: str = "raster",
) -> tuple[str, bool, dict[str, Any]]:
    """
    Derives a 3224B VFCurve hex string from [Defaults].VFCurve using the shared
    gpu_nvidia_oc.build_safe_vf_curve physics engine (1 kHz round(..., 3) parity):
      - Idle guard (< 770 mV -> 0.0 MHz) & smooth entry ramp (770..795 mV).
      - Guardrail 4 proportional mid-knee ramp (795 -> ramp_end_mv, default 975 mV)
        for DX12 + DLSS 4 Transformer Tensor + Async Compute workloads.
      - Zero-stretch horizontal UV plateau (delta = target_mhz - base_mhz for v >= cap_mv).
      - Partial-load 3D boost ceiling clamp (fracture - 90 MHz raster; fracture - 200 MHz
        dx12-tensor) and strict 127-point F(V_i) >= F(V_{i-1}) monotonicity.
    Returns (vf_hex, is_non_uniform_curve, metadata).
    """
    decoded = _writable_curve(defaults_hex)
    pts = decoded["points"]
    mode = normalize_workload_mode(workload_mode)

    is_shaped = (
        (cap_mv is not None)
        or (fracture_mhz is not None)
        or (ceiling_mhz is not None)
        or (entry_offset_mhz is not None)
        or (mode == "dx12-tensor")
    )
    if not is_shaped:
        rounded_off = round(int(round(float(offset_mhz) * 1000.0)) / 1000.0, 3)
        uniform_pts = [(v, b, rounded_off) for v, b, _ in pts]
        return (
            encode_vf_curve_hex(uniform_pts),
            False,
            {"mode": "uniform", "workload_mode": mode, "offset_mhz": rounded_off},
        )

    base_points = [(v, b) for v, b, _ in pts]
    curve = build_safe_vf_curve(
        base_points=base_points,
        offset_mhz=float(offset_mhz),
        cap_mv=cap_mv,
        fracture_mhz=fracture_mhz,
        ceiling_mhz=ceiling_mhz,
        entry_offset_mhz=entry_offset_mhz,
        ramp_end_mv=ramp_end_mv,
        workload_mode=mode,
    )
    out_pts = [
        (pts[i][0], pts[i][1], float(curve["deltas_mhz"][i]))
        for i in range(VF_CURVE_POINTS)
    ]
    return (
        encode_vf_curve_hex(out_pts),
        True,
        {
            "mode": "shaped_curve",
            "workload_mode": curve["workload_mode"],
            "offset_mhz": curve["offset_mhz"],
            "entry_offset_mhz": curve["entry_offset_mhz"],
            "ramp_end_mv": curve["ramp_end_mv"],
            "applied_ceiling_guardband_mhz": curve["applied_ceiling_guardband_mhz"],
            "cap_mv": curve["cap_mv"],
            "uv_target_mhz": curve["uv_target_mhz"],
            "effective_ceiling_mhz": curve["effective_ceiling_mhz"],
            "monotonic_non_decreasing": curve["monotonic_non_decreasing"],
        },
    )


def encode_fan_curve_hex(nodes: list[tuple[float, float]]) -> str:
    """Encodes MSI Afterburner 256-byte SwAutoFanControlCurve hex blob (version 0x00010000)."""
    if not (2 <= len(nodes) <= 10):
        raise ValueError("Fan curve must contain between 2 and 10 (temp_c, speed_pct) nodes.")
    buf = bytearray(FAN_CURVE_BYTES)
    struct.pack_into("<3I", buf, 0, FAN_CURVE_VERSION, len(nodes), 0)
    prev_t = -100.0
    for i, (temp_c, speed_pct) in enumerate(nodes):
        if temp_c <= prev_t:
            raise ValueError(f"Fan curve temperatures must be strictly increasing (got {temp_c} after {prev_t})")
        if not (0.0 <= speed_pct <= 100.0):
            raise ValueError(f"Fan speed percentage out of [0, 100] range: {speed_pct}")
        prev_t = temp_c
        struct.pack_into("<2f", buf, 12 + i * 8, float(temp_c), float(speed_pct))
    return bytes(buf).hex().upper()


def decode_fan_curve_hex(hex_str: str) -> dict[str, Any]:
    raw = bytes.fromhex(hex_str.strip())
    if len(raw) != FAN_CURVE_BYTES:
        raise ValueError(f"SwAutoFanControlCurve must decode to {FAN_CURVE_BYTES} bytes, got {len(raw)}")
    ver, count, pad = struct.unpack_from("<3I", raw, 0)
    if ver != FAN_CURVE_VERSION or count > 30:
        raise ValueError(f"Invalid fan curve header: ver=0x{ver:08X}, count={count}")
    nodes: list[tuple[float, float]] = []
    for i in range(count):
        t_c, spd = struct.unpack_from("<2f", raw, 12 + i * 8)
        nodes.append((round(float(t_c), 2), round(float(spd), 2)))
    return {"version": ver, "count": count, "pad": pad, "nodes": nodes}


def parse_fan_nodes_spec(spec: str) -> list[tuple[float, float]]:
    """Parses '35:42,55:72,68:100' into [(35.0, 42.0), (55.0, 72.0), (68.0, 100.0)]."""
    nodes: list[tuple[float, float]] = []
    for tok in spec.split(","):
        tok = tok.strip()
        if not tok:
            continue
        if ":" not in tok:
            raise ValueError(f"Invalid fan node '{tok}'; expected 'temp_c:speed_pct'")
        t_s, p_s = tok.split(":", 1)
        nodes.append((float(t_s), float(p_s)))
    return nodes


# ============================================================================
# Thermal-Blindness Fan Health & Zero-DPC Sensor Strip
# ============================================================================
GPU_TEMP_SOURCE_RE = re.compile(r"^GPU\d*\s+temperature(?:\s+\d+)?$", re.IGNORECASE)


def parse_sources_tokens(sources_val: str) -> tuple[list[str], list[str]]:
    """Returns (enabled_sensor_names, disabled_sensor_names) from MSIAfterburner.cfg Sources=."""
    enabled: list[str] = []
    disabled: list[str] = []
    for raw_tok in sources_val.split(","):
        tok = raw_tok.strip()
        if not tok:
            continue
        clean = tok.lstrip("+-").strip()
        if tok.startswith("-"):
            disabled.append(clean)
        else:
            enabled.append(clean)
    return enabled, disabled


def ensure_gpu_temp_enabled_in_sources(sources_val: str) -> tuple[str, bool]:
    """
    Ensures '+GPU temperature' is active inside Sources= without stripping other sensors
    (used when software fan control is enabled even with --no-strip-sensor-polling).
    """
    if not sources_val.strip():
        return "+GPU temperature", True
    out_tokens: list[str] = []
    found_gpu_temp = False
    changed = False
    for raw_tok in sources_val.split(","):
        tok = raw_tok.strip()
        if not tok:
            continue
        base_name = tok.lstrip("+-").strip()
        if GPU_TEMP_SOURCE_RE.match(base_name):
            found_gpu_temp = True
            new_tok = f"+{base_name}"
            if tok != new_tok:
                changed = True
            out_tokens.append(new_tok)
        else:
            out_tokens.append(tok)
    if not found_gpu_temp:
        out_tokens.insert(0, "+GPU temperature")
        changed = True
    return ",".join(out_tokens), changed


def inspect_global_fan_health(g_secs: SectionList) -> dict[str, Any]:
    """
    Audits MSIAfterburner.cfg [Settings] for the Thermal-Blindness Fan Trap:
      - SwAutoFanControl=1 coexisting with HwPollPeriod > 5000 ms (60000 ms trap) or > 2000 ms
      - SwAutoFanControl=1 coexisting with disabled '-GPU temperature' in Sources=
      - SwAutoFanControl=1 coexisting with FanSync=0
    """
    g_set = get_sec_dict(g_secs, "Settings") if has_section(g_secs, "Settings") else {}
    sw_fan = g_set.get("SwAutoFanControl")
    poll_raw = g_set.get("HwPollPeriod")
    fan_sync = g_set.get("FanSync")
    hyst = g_set.get("SwAutoFanControlHysteresis")
    has_sources_key = "Sources" in g_set
    sources_raw = g_set.get("Sources", "")
    enabled_sources, disabled_sources = parse_sources_tokens(sources_raw) if has_sources_key else ([], [])
    gpu_temp_enabled = (
        any(GPU_TEMP_SOURCE_RE.match(s) for s in enabled_sources) if has_sources_key else True
    )

    try:
        poll_ms = int(poll_raw) if poll_raw is not None else 1000
    except ValueError:
        poll_ms = 1000

    warnings: list[str] = []
    thermal_blindness_trap = False
    if sw_fan == "1":
        if poll_ms > 5000:
            thermal_blindness_trap = True
            warnings.append(
                f"CRITICAL: SwAutoFanControl=1 with HwPollPeriod={poll_ms}ms (> 5000ms thermal-blindness trap) "
                "locks GPU fans at static idle duty and blinds software fan control to rapid 3D/Tensor heating."
            )
        elif poll_ms > 2000:
            thermal_blindness_trap = True
            warnings.append(
                f"WARN: SwAutoFanControl=1 with HwPollPeriod={poll_ms}ms (> 2000ms ceiling); clamp to 1000..2000ms."
            )
        if has_sources_key and not gpu_temp_enabled:
            thermal_blindness_trap = True
            warnings.append(
                "CRITICAL: SwAutoFanControl=1 while GPU temperature is disabled (-GPU temperature) in Sources= "
                "completely blinds SwAutoFanControlCurve."
            )
        if fan_sync == "0" or (fan_sync is not None and fan_sync != "1"):
            thermal_blindness_trap = True
            warnings.append(
                f"WARN: SwAutoFanControl=1 with FanSync={fan_sync!r} (expected FanSync=1 for dual-controller cards)."
            )

    curve_hex = g_set.get("SwAutoFanControlCurve", "")
    decoded_nodes = None
    if len(curve_hex.strip()) == FAN_CURVE_HEX_LEN:
        try:
            decoded_nodes = decode_fan_curve_hex(curve_hex)["nodes"]
        except Exception:
            decoded_nodes = None

    return {
        "SwAutoFanControl": sw_fan,
        "SwAutoFanControlFlags": g_set.get("SwAutoFanControlFlags"),
        "SwAutoFanControlPeriod": g_set.get("SwAutoFanControlPeriod"),
        "SwAutoFanControlHysteresis": hyst,
        "FanSync": fan_sync,
        "HwPollPeriod": poll_raw,
        "StartMinimized": g_set.get("StartMinimized"),
        "StartWithWindows": g_set.get("StartWithWindows"),
        "enabled_sources": enabled_sources,
        "disabled_sources_count": len(disabled_sources),
        "gpu_temp_source_enabled": gpu_temp_enabled,
        "thermal_blindness_trap": thermal_blindness_trap,
        "health_warnings": warnings,
        "decoded_curve": decoded_nodes,
    }


def prevent_thermal_blindness_fan_trap(
    g_secs: SectionList,
    sw_fan_active: bool = False,
    target_poll_ms: int = 2000,
) -> dict[str, Any]:
    """
    Prevents and remediates the Thermal-Blindness Fan Trap whenever SwAutoFanControl=1
    is active (or being enabled): enforces HwPollPeriod in 1000..2000 ms, active
    '+GPU temperature' in Sources=, and FanSync=1.
    """
    g_set = get_sec_dict(g_secs, "Settings") if has_section(g_secs, "Settings") else {}
    effective_sw_fan = sw_fan_active or (g_set.get("SwAutoFanControl") == "1")
    if not effective_sw_fan:
        return {"enforced": False, "remediated_fields": []}

    remediated: list[str] = []
    updates: dict[str, str] = {}

    poll_raw = g_set.get("HwPollPeriod")
    try:
        cur_poll = int(poll_raw) if poll_raw is not None else 0
    except ValueError:
        cur_poll = 0
    safe_cap = max(1000, min(2000, int(target_poll_ms)))
    if cur_poll <= 0 or cur_poll > 2000:
        updates["HwPollPeriod"] = str(safe_cap)
        remediated.append(f"HwPollPeriod:{poll_raw}->{safe_cap}")

    if g_set.get("FanSync") != "1":
        updates["FanSync"] = "1"
        remediated.append(f"FanSync:{g_set.get('FanSync')}->1")

    if not g_set.get("SwAutoFanControlHysteresis"):
        updates["SwAutoFanControlHysteresis"] = "2"

    if "Sources" in g_set:
        fixed_sources, changed = ensure_gpu_temp_enabled_in_sources(g_set["Sources"])
        if changed:
            updates["Sources"] = fixed_sources
            remediated.append("Sources:+GPU temperature")

    if updates:
        set_sec_dict(g_secs, "Settings", updates, create=True)

    for sec_name, items in g_secs:
        if sec_name.startswith("Source "):
            src_label = sec_name[len("Source ") :].strip()
            if GPU_TEMP_SOURCE_RE.match(src_label):
                # Keep GPU temperature source section intact
                _ = items

    return {"enforced": True, "remediated_fields": remediated}


def demote_non_gpu_temp_sources(sources_val: str, preserve_gpu_temp: bool = True) -> tuple[str, dict[str, Any]]:
    """Demotes non-GPU-temperature entries in MSIAfterburner.cfg Sources= to '-' while keeping '+GPU temperature'."""
    if not sources_val.strip():
        if preserve_gpu_temp:
            return "+GPU temperature", {
                "preserved_sources": ["GPU temperature"],
                "demoted_count": 0,
                "total_sources": 1,
            }
        return sources_val, {"preserved_sources": [], "demoted_count": 0, "total_sources": 0}
    out_tokens: list[str] = []
    preserved: list[str] = []
    demoted_count = 0
    for raw_tok in sources_val.split(","):
        tok = raw_tok.strip()
        if not tok:
            continue
        was_disabled = tok.startswith("-")
        base_name = tok.lstrip("+-").strip()
        if preserve_gpu_temp and GPU_TEMP_SOURCE_RE.match(base_name):
            out_tokens.append(f"+{base_name}")
            preserved.append(base_name)
        else:
            out_tokens.append(f"-{base_name}")
            if not was_disabled:
                demoted_count += 1
    if preserve_gpu_temp and not preserved:
        out_tokens.insert(0, "+GPU temperature")
        preserved.append("GPU temperature")
    return ",".join(out_tokens), {
        "preserved_sources": preserved,
        "demoted_count": demoted_count,
        "total_sources": len(out_tokens),
    }


def apply_zero_dpc_sensor_strip(
    g_secs: SectionList,
    preserve_gpu_temp: bool = True,
) -> dict[str, Any]:
    """
    Applies the complete zero-DPC resident (/s) sensor strip to MSIAfterburner.cfg:
      - HwPollPeriod=2000, StartMinimized=1, UnlockVoltageMonitoring=0 (preserving UnlockVoltageControl)
      - NormalizedTotalPowerMonitoring=0 (in [NVAPIHAL] and [Settings])
      - Demotes non-GPU Sources= polling entries while keeping '+GPU temperature' for SwAutoFanControlCurve
      - Enforces FanSync=1 & thermal-blindness safeguards whenever SwAutoFanControl=1
      - Clears ShowInOSD/ShowInLCD/ShowInTray on demoted [Source ...] sections.
    """
    settings_dict = get_sec_dict(g_secs, "Settings") if has_section(g_secs, "Settings") else {}
    s_updates: dict[str, str] = {
        "HwPollPeriod": "2000",
        "StartMinimized": "1",
        "UnlockVoltageMonitoring": "0",
        "NormalizedTotalPowerMonitoring": "0",
    }
    sources_meta = {"preserved_sources": [], "demoted_count": 0, "total_sources": 0}
    if "Sources" in settings_dict or settings_dict.get("SwAutoFanControl") == "1":
        new_sources, sources_meta = demote_non_gpu_temp_sources(
            settings_dict.get("Sources", ""), preserve_gpu_temp=preserve_gpu_temp
        )
        s_updates["Sources"] = new_sources

    set_sec_dict(g_secs, "Settings", s_updates, create=True)
    set_sec_dict(g_secs, "NVAPIHAL", {"NormalizedTotalPowerMonitoring": "0"}, create=True)
    thermal_guard = prevent_thermal_blindness_fan_trap(g_secs, target_poll_ms=2000)

    osd_cleared = 0
    for sec_name, items in g_secs:
        if sec_name.startswith("Source "):
            src_label = sec_name[len("Source ") :].strip()
            if preserve_gpu_temp and GPU_TEMP_SOURCE_RE.match(src_label):
                continue
            for pair in items:
                if pair[0] in ("ShowInOSD", "ShowInLCD", "ShowInTray") and pair[1] != "0":
                    pair[1] = "0"
                    osd_cleared += 1

    return {
        "hw_poll_period_ms": 2000,
        "start_minimized": 1,
        "normalized_total_power_monitoring": 0,
        "unlock_voltage_monitoring": 0,
        "sources_strip": sources_meta,
        "thermal_blindness_guard": thermal_guard,
        "osd_tray_lcd_flags_cleared": osd_cleared,
    }


# ============================================================================
# Atomic File I/O, Real r+b ACL Pre-Flight, Multi-GPU Ranking & Process Control
# ============================================================================
def ensure_bak_file(path: pathlib.Path) -> pathlib.Path | None:
    """Creates an immutable .bak copy before modifying an existing Afterburner .cfg."""
    if not path.exists():
        return None
    bak = path.with_suffix(path.suffix + ".bak")
    if not bak.exists():
        shutil.copy2(path, bak)
    return bak


def probe_writable_target(target_dir: pathlib.Path, existing_files: list[pathlib.Path]) -> None:
    """
    Tests real NTFS ACL write permissions via open('r+b') and sibling temp-file creation.
    Never uses os.access(W_OK), which falsely returns True for non-elevated tokens on
    'C:\\Program Files (x86)\\MSI Afterburner\\Profiles'.
    """
    target_dir.mkdir(parents=True, exist_ok=True)
    for fp in existing_files:
        if fp.exists():
            try:
                with fp.open("r+b"):
                    pass
            except PermissionError as exc:
                raise PermissionError(
                    f"Write access denied on '{fp}' (NTFS ACL requires Administrator elevation). "
                    "Re-run from an elevated shell or pass '--stage-dir <dir>' for non-admin staging."
                ) from exc

    probe_path: pathlib.Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=str(target_dir),
            prefix=".sf_acl_probe_",
            suffix=".tmp",
            delete=False,
        ) as fh:
            probe_path = pathlib.Path(fh.name)
            fh.write(b"ok")
            fh.flush()
            os.fsync(fh.fileno())
    except PermissionError as exc:
        raise PermissionError(
            f"Directory write access denied in '{target_dir}' (NTFS ACL requires Administrator elevation). "
            "Re-run from an elevated shell or pass '--stage-dir <dir>' for non-admin staging."
        ) from exc
    finally:
        if probe_path is not None and probe_path.exists():
            try:
                probe_path.unlink()
            except OSError:
                pass


def write_latin1_crlf_atomic(path: pathlib.Path, content: str) -> None:
    """
    Atomically writes exact CRLF bytes in latin1 via a sibling .tmp file + os.fsync +
    os.replace, preventing 0-byte truncation on crash or permission error.
    """
    raw_bytes = content.encode("latin1")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: pathlib.Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = pathlib.Path(fh.name)
            fh.write(raw_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp_path), str(path))
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def is_process_elevated() -> bool:
    if sys.platform != "win32":
        return True
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def is_afterburner_running() -> bool:
    if sys.platform != "win32":
        return False
    proc = subprocess.run(
        ["tasklist", "/FI", "IMAGENAME eq MSIAfterburner.exe", "/NH"],
        capture_output=True,
        text=True,
        check=False,
    )
    return "msiafterburner.exe" in (proc.stdout or "").lower()


def detect_existing_ab_task(preferred_name: str | None = None) -> str | None:
    """Checks Windows Task Scheduler (read-only) for MSIAfterburner or SiliconForge_Afterburner."""
    if sys.platform != "win32":
        return None
    candidates: list[str] = []
    if preferred_name:
        candidates.append(preferred_name)
    for kn in KNOWN_AB_TASK_NAMES:
        if kn not in candidates:
            candidates.append(kn)
    for tname in candidates:
        proc = subprocess.run(
            ["schtasks", "/Query", "/TN", tname],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            return tname
    return None


def stop_afterburner_if_running(max_wait_sec: float = 5.0) -> bool:
    """
    Ends running Afterburner Scheduled Tasks and terminates MSIAfterburner.exe,
    polling until process exit + handle settle so tray exit cannot clobber .cfg writes.
    """
    if sys.platform != "win32" or not is_afterburner_running():
        return False
    for tname in KNOWN_AB_TASK_NAMES:
        subprocess.run(["schtasks", "/End", "/TN", tname], capture_output=True, text=True, check=False)
    subprocess.run(
        ["taskkill", "/F", "/IM", "MSIAfterburner.exe"],
        capture_output=True,
        text=True,
        check=False,
    )
    deadline = time.monotonic() + max(0.5, float(max_wait_sec))
    while time.monotonic() < deadline:
        if not is_afterburner_running():
            time.sleep(0.4)
            return True
        time.sleep(0.2)
    return True


def _resolve_vendor_prefix(vendor: str) -> str:
    v = (vendor or "auto").strip()
    low = v.lower()
    if low in VENDOR_PREFIX_MAP:
        return VENDOR_PREFIX_MAP[low]
    up = v.upper()
    if up.startswith("VEN_"):
        return up
    raise ValueError(f"Unsupported vendor selector: {vendor!r} (expected auto, nvidia, amd, or intel)")


def rank_gpu_cfg_candidates(profiles_dir: pathlib.Path, vendor: str = "auto") -> list[dict[str, Any]]:
    """
    Discovers and deterministically scores hardware VEN_*.cfg files:
      - Hard-excludes VEN_0000 / DEV_0000 placeholders and *.bak* backups.
      - Ranks discrete GPU profiles containing [Defaults].VFCurve and full [Defaults] +
        [Profile1..5] sections ahead of 126-byte integrated iGPU stubs (such as AMD
        Raphael VEN_1002&DEV_164E sorting alphabetically before NVIDIA VEN_10DE).
    """
    if not profiles_dir.exists():
        raise FileNotFoundError(f"MSI Afterburner Profiles directory not found: {profiles_dir}")
    prefix = _resolve_vendor_prefix(vendor)

    ranked: list[dict[str, Any]] = []
    for p in sorted(profiles_dir.glob(f"{prefix}*.cfg")):
        uname = p.name.upper()
        if ".BAK" in uname or uname.startswith("VEN_0000") or "DEV_0000" in uname:
            continue
        sz = p.stat().st_size
        has_defaults_vf = False
        has_defaults_sec = False
        profile_slot_count = 0
        try:
            secs = parse_raw_ini(p.read_text(encoding="latin1"))
            if has_section(secs, "Defaults"):
                d_sec = get_sec_dict(secs, "Defaults")
                has_defaults_vf = len(d_sec.get("VFCurve", "").strip()) == VF_CURVE_HEX_LEN
                has_defaults_sec = bool(
                    has_defaults_vf or d_sec.get("CoreClkBoost", "").strip() or d_sec.get("PowerLimit", "").strip()
                )
            profile_slot_count = sum(1 for i in range(1, 6) if has_section(secs, f"Profile{i}"))
        except Exception:
            pass

        m_bus = re.search(r"&BUS_(\d+)&", uname)
        bus_num = int(m_bus.group(1)) if m_bus else -1
        is_full_dgpu_profile = has_defaults_sec and profile_slot_count >= 1 and sz >= 1024
        is_discrete_bus = 1 <= bus_num <= 99  # Root BUS_0 & AM5 internal NBIO BUS_100+ iGPU deprioritized
        has_bus_tag = "&BUS_" in uname

        score = (
            1 if has_defaults_vf else 0,
            1 if is_full_dgpu_profile else 0,
            1 if is_discrete_bus else 0,
            1 if has_bus_tag else 0,
            sz,
        )
        ranked.append(
            {
                "path": p,
                "name": p.name,
                "size_bytes": sz,
                "bus_number": bus_num if bus_num >= 0 else None,
                "has_defaults_vf_curve": has_defaults_vf,
                "has_defaults_section": has_defaults_sec,
                "profile_slot_count": profile_slot_count,
                "score": score,
            }
        )

    ranked.sort(key=lambda item: item["score"], reverse=True)
    return ranked


def discover_gpu_cfg(profiles_dir: pathlib.Path, vendor: str = "auto") -> pathlib.Path:
    ranked = rank_gpu_cfg_candidates(profiles_dir, vendor=vendor)
    if not ranked:
        prefix = _resolve_vendor_prefix(vendor)
        raise FileNotFoundError(
            f"No discrete/valid {prefix}*.cfg hardware profile found in {profiles_dir} "
            "(VEN_0000/DEV_0000 placeholders excluded)."
        )
    return ranked[0]["path"]


def discover_ven_0000_placeholder_cfgs(profiles_dir: pathlib.Path) -> list[pathlib.Path]:
    if not profiles_dir.exists():
        return []
    return [
        p
        for p in sorted(profiles_dir.glob("VEN_0000*.cfg"))
        if ".bak" not in p.name.lower()
    ]


# ============================================================================
# Persistence, Zero-DPC vs Resident /s Strategy & Live Two-Step IPC Apply
# ============================================================================
def build_apply_strategy(
    ab_exe: pathlib.Path,
    slot: str,
    software_fan_curve_active: bool,
    task_name: str = "SiliconForge_Afterburner",
) -> dict[str, Any]:
    """
    Reconciles MSI Afterburner's two persistence modes:
      1. Zero-DPC Apply-and-Exit (-Profile3 -q):
         Used when VBIOS auto fan control is sufficient. Programs GPU VF/VRAM/Power
         registers at logon and exits immediately (0 background sensor polling DPCs).
      2. Stripped-Sensor Resident Mode (/s + -Profile<N> IPC when unpromoted):
         Mandatory when SwAutoFanControlCurve is active (exiting Afterburner causes
         NVIDIA/AMD drivers to drop software fan overrides back to VBIOS Zero-RPM).
         Runs detached via Windows Task Scheduler with HwPollPeriod=2000 ms.
    """
    exe_str = str(ab_exe)
    if not software_fan_curve_active:
        cli_args = f"-{slot} -q"
        mode = "zero_dpc_apply_and_exit"
        rationale = (
            "VBIOS hardware fan curve active: Afterburner applies VF/VRAM/PowerLimit registers "
            "and exits (-q), eliminating all resident IOMap/SMBus sensor polling DPC spikes."
        )
    else:
        cli_args = "/s"
        mode = "stripped_sensor_resident_fan_daemon"
        rationale = (
            "Software SwAutoFanControlCurve active: Afterburner must stay resident (/s) via a "
            "detached Scheduled Task to retain fan override control (HwPollPeriod=2000ms, "
            "+GPU temperature preserved, non-GPU sensor polling stripped). Note: /s loads "
            "[Startup] on cold logon; use 'afterburner_profile.py apply-live --slot "
            f"{slot} --resident-fan' to apply an unpromoted staged slot over IPC without -q."
        )

    xml_body = (
        '<?xml version="1.0" encoding="UTF-16"?>\r\n'
        '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\r\n'
        "  <Triggers>\r\n"
        "    <LogonTrigger><Enabled>true</Enabled></LogonTrigger>\r\n"
        "  </Triggers>\r\n"
        "  <Principals>\r\n"
        '    <Principal id="Author">\r\n'
        "      <RunLevel>HighestAvailable</RunLevel>\r\n"
        "      <LogonType>InteractiveToken</LogonType>\r\n"
        "    </Principal>\r\n"
        "  </Principals>\r\n"
        "  <Settings>\r\n"
        "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n"
        "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n"
        "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n"
        "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n"
        "    <Priority>7</Priority>\r\n"
        "  </Settings>\r\n"
        '  <Actions Context="Author">\r\n'
        "    <Exec>\r\n"
        f"      <Command>{exe_str}</Command>\r\n"
        f"      <Arguments>{cli_args}</Arguments>\r\n"
        "    </Exec>\r\n"
        "  </Actions>\r\n"
        "</Task>\r\n"
    )
    return {
        "mode": mode,
        "task_name": task_name,
        "slot": slot,
        "software_fan_curve_active": software_fan_curve_active,
        "command": exe_str,
        "arguments": cli_args,
        "ipc_slot_apply_cmd": f'"{exe_str}" -{slot}' if software_fan_curve_active else f'"{exe_str}" -{slot} -q',
        "schtasks_register_cmd": f'schtasks /Create /TN "{task_name}" /XML "<task_xml_path>" /F',
        "schtasks_run_detached_cmd": f'schtasks /Run /TN "{task_name}"',
        "rationale": rationale,
        "task_xml": xml_body,
    }


def build_live_apply_plan(
    ab_exe: pathlib.Path,
    slot_name: str,
    resident_fan: bool,
    existing_task: str | None,
    already_running: bool,
    is_elevated: bool,
    settle_sec: float = 1.5,
) -> dict[str, Any]:
    """
    Constructs the deterministic two-step live Afterburner apply plan:
      - Resident fan active:
          Step 1: Start /s via existing Scheduled Task (schtasks /Run) when available
                  (especially when un-elevated) or direct detached '/s' process.
          Step 2: Wait settle_sec (1.5 s) and dispatch '-Profile<N>' IPC (strictly
                  WITHOUT '-q' so the resident fan daemon stays alive!).
      - VBIOS auto fan:
          Single step: 'MSIAfterburner.exe -Profile<N> -q' (apply and quit).
    """
    exe_str = str(ab_exe)
    steps: list[dict[str, Any]] = []
    if not resident_fan:
        steps.append(
            {
                "action": "apply_and_quit",
                "argv": [exe_str, f"-{slot_name}", "-q"],
                "uses_quit_flag": True,
            }
        )
    else:
        if not already_running:
            if existing_task and (not is_elevated or existing_task in KNOWN_AB_TASK_NAMES):
                steps.append(
                    {
                        "action": "start_resident_via_schtasks",
                        "task_name": existing_task,
                        "argv": ["schtasks", "/Run", "/TN", existing_task],
                        "uses_quit_flag": False,
                    }
                )
            else:
                steps.append(
                    {
                        "action": "start_resident_direct",
                        "argv": [exe_str, "/s"],
                        "uses_quit_flag": False,
                    }
                )
        steps.append(
            {
                "action": "wait_ipc_settle",
                "seconds": round(float(settle_sec), 2),
            }
        )
        steps.append(
            {
                "action": "dispatch_profile_ipc_no_quit",
                "argv": [exe_str, f"-{slot_name}"],
                "uses_quit_flag": False,
            }
        )

    return {
        "slot": slot_name,
        "resident_fan": resident_fan,
        "ab_exe": exe_str,
        "detected_scheduled_task": existing_task,
        "was_already_running": already_running,
        "is_elevated": is_elevated,
        "settle_sec": round(float(settle_sec), 2),
        "steps": steps,
    }


# ============================================================================
# CLI Subcommands
# ============================================================================
def normalize_slot_name(slot_raw: str) -> str:
    s = str(slot_raw).strip()
    if s in ("1", "2", "3", "4", "5"):
        return f"Profile{s}"
    if s.lower() == "startup":
        return "Startup"
    if s.lower().startswith("profile") and s[7:] in ("1", "2", "3", "4", "5"):
        return f"Profile{s[7:]}"
    return s


def cmd_inspect(args: argparse.Namespace) -> int:
    profiles_dir = pathlib.Path(args.profiles_dir)
    ranked = rank_gpu_cfg_candidates(profiles_dir, vendor=args.vendor) if profiles_dir.exists() and not args.cfg else []
    cfg_path = pathlib.Path(args.cfg) if args.cfg else discover_gpu_cfg(profiles_dir, vendor=args.vendor)
    txt = cfg_path.read_text(encoding="latin1")
    sections = parse_raw_ini(txt)

    checkpoint_indices = (0, 51, 55, 64, 76, 81, 84, 90, 95, 126, 127)
    report_secs: dict[str, Any] = {}
    for sec_name, items in sections:
        sec_info: dict[str, Any] = {}
        for k, v in items:
            if k == "VFCurve" and v:
                dec = decode_vf_curve_hex(v)
                pts = dec["points"]
                summary_pts = {
                    f"pt_{idx}": {
                        "v_mv": round(pts[idx][0], 1),
                        "base_mhz": round(pts[idx][1], 1),
                        "delta_mhz": round(pts[idx][2], 1),
                    }
                    for idx in checkpoint_indices if idx < len(pts)
                }
                sec_info["VFCurve_summary"] = {
                    "count": dec["count"],
                    "inspect_only": dec["inspect_only"],
                    "tail_is_zero": dec["tail_is_zero"],
                    **summary_pts,
                }
            else:
                sec_info[k] = v
        report_secs[sec_name] = sec_info

    ven_0000_cfgs = discover_ven_0000_placeholder_cfgs(profiles_dir)
    ven_0000_diverged = False
    if ven_0000_cfgs and has_section(sections, "Startup"):
        primary_startup = get_sec_dict(sections, "Startup")
        for v0 in ven_0000_cfgs:
            try:
                v0_secs = parse_raw_ini(v0.read_text(encoding="latin1"))
                if has_section(v0_secs, "Startup"):
                    v0_startup = get_sec_dict(v0_secs, "Startup")
                    for cmp_key in ("CoreClkBoost", "MemClkBoost", "PowerLimit", "CoreVoltageBoost"):
                        if cmp_key in primary_startup and v0_startup.get(cmp_key) != primary_startup.get(cmp_key):
                            ven_0000_diverged = True
                            break
            except Exception:
                pass

    global_cfg = profiles_dir / "MSIAfterburner.cfg"
    fan_summary: dict[str, Any] | None = None
    if global_cfg.exists():
        g_secs = parse_raw_ini(global_cfg.read_text(encoding="latin1"))
        if has_section(g_secs, "Settings"):
            fan_summary = inspect_global_fan_health(g_secs)

    discovered_summary = [
        {
            "name": r["name"],
            "path": str(r["path"]),
            "size_bytes": r["size_bytes"],
            "bus_number": r["bus_number"],
            "has_defaults_vf_curve": r["has_defaults_vf_curve"],
            "profile_slot_count": r["profile_slot_count"],
            "selected": r["path"] == cfg_path,
        }
        for r in ranked
    ]

    print(
        json.dumps(
            {
                "ok": True,
                "vendor_filter": args.vendor,
                "gpu_cfg_path": str(cfg_path),
                "discovered_gpu_cfgs": discovered_summary,
                "ven_0000_placeholders": [str(p) for p in ven_0000_cfgs],
                "ven_0000_startup_diverged": ven_0000_diverged,
                "sections": report_secs,
                "global_fan_settings": fan_summary,
            },
            indent=2,
        )
    )
    return 0


def cmd_unlock_buttons(args: argparse.Namespace) -> int:
    profiles_dir = pathlib.Path(args.profiles_dir)
    target_dir = pathlib.Path(args.stage_dir) if args.stage_dir else profiles_dir
    is_staged = args.stage_dir is not None

    slots = [int(s.strip()) for s in args.slots.split(",") if s.strip()]
    for s in slots:
        if not (1 <= s <= 5):
            raise ValueError(f"Profile slot must be 1..5, got {s}")

    global_src = profiles_dir / "MSIAfterburner.cfg"
    global_dst = target_dir / "MSIAfterburner.cfg"
    target_files = [target_dir / f"Profile{s}.cfg" for s in slots]
    if global_src.exists():
        target_files.append(global_dst)

    if not args.dry_run:
        probe_writable_target(target_dir, [] if is_staged else target_files)
        if not is_staged:
            stop_afterburner_if_running()

    actions: list[dict[str, Any]] = []
    for s in slots:
        slot_cfg = target_dir / f"Profile{s}.cfg"
        payload = "[Settings]\r\nProfileContents=1\r\n"
        bak = None
        if not args.dry_run:
            if not is_staged:
                bak = ensure_bak_file(slot_cfg)
            write_latin1_crlf_atomic(slot_cfg, payload)
        actions.append(
            {
                "slot": f"Profile{s}",
                "path": str(slot_cfg),
                "backup": str(bak) if bak else None,
                "written": not args.dry_run,
            }
        )

    global_updated = False
    if global_src.exists():
        g_secs = parse_raw_ini(global_src.read_text(encoding="latin1"))
        if has_section(g_secs, "Settings"):
            set_sec_dict(g_secs, "Settings", {"LockProfiles": "0"})
            if not args.dry_run:
                if not is_staged:
                    ensure_bak_file(global_dst)
                write_latin1_crlf_atomic(global_dst, serialize_raw_ini(g_secs))
            global_updated = True

    print(
        json.dumps(
            {
                "ok": True,
                "dry_run": args.dry_run,
                "staged_dir": str(target_dir) if is_staged else None,
                "slots": actions,
                "unlocked_global": global_updated,
            },
            indent=2,
        )
    )
    return 0


def cmd_write_profile(args: argparse.Namespace) -> int:
    slot_name = normalize_slot_name(args.slot)
    if slot_name not in ALLOWED_STAGING_SLOTS and not args.allow_any_slot:
        raise ValueError(
            f"Safety gate: staging is restricted to {ALLOWED_STAGING_SLOTS} (got '{slot_name}'). "
            "Existing user slots Profile1/Profile2/Profile5 are protected."
        )

    profiles_dir = pathlib.Path(args.profiles_dir)
    target_dir = pathlib.Path(args.stage_dir) if args.stage_dir else profiles_dir
    is_staged = args.stage_dir is not None

    src_cfg_path = pathlib.Path(args.cfg) if args.cfg else discover_gpu_cfg(profiles_dir, vendor=args.vendor)
    dst_cfg_path = (target_dir / src_cfg_path.name) if is_staged else src_cfg_path

    txt = src_cfg_path.read_text(encoding="latin1")
    sections = parse_raw_ini(txt)

    # Defaults can be absent or a different layout from the destination slot.
    targets = (slot_name, "Startup") if args.promote_startup else (slot_name,)
    _check_curve_targets(sections, targets)
    mem_khz = int(round(args.mem_offset_mhz * 1000.0))
    core_khz = int(round(args.offset_mhz * 1000.0))
    w_mode = normalize_workload_mode(args.workload_mode)

    has_defaults_vf = has_section(sections, "Defaults") and bool(get_sec_dict(sections, "Defaults").get("VFCurve"))
    vf_meta: dict[str, Any] = {"mode": "slider_only", "workload_mode": w_mode, "offset_mhz": args.offset_mhz}
    vf_hex = ""
    core_boost_str = str(core_khz)

    requires_curve_shaping = (
        args.cap_mv is not None
        or args.fracture_mhz is not None
        or args.ceiling_mhz is not None
        or args.entry_offset_mhz is not None
        or w_mode == "dx12-tensor"
    )
    if has_defaults_vf:
        defaults_vf = get_sec_dict(sections, "Defaults")["VFCurve"]
        vf_hex, is_shaped, vf_meta = build_shaped_vf_curve_from_defaults(
            defaults_vf,
            offset_mhz=args.offset_mhz,
            cap_mv=args.cap_mv,
            fracture_mhz=args.fracture_mhz,
            ceiling_mhz=args.ceiling_mhz,
            entry_offset_mhz=args.entry_offset_mhz,
            ramp_end_mv=args.ramp_end_mv,
            workload_mode=w_mode,
        )
        core_boost_str = AB_CURVE_SENTINEL_CLK_BOOST if is_shaped else str(core_khz)
    elif requires_curve_shaping:
        raise RuntimeError(f"Cannot shape 127-point VFCurve: [Defaults].VFCurve missing in {src_cfg_path}")

    fan_nodes = parse_fan_nodes_spec(args.fan_curve) if args.fan_curve else None
    idle_fan_pct = str(int(round(fan_nodes[0][1]))) if fan_nodes else str(args.fan_speed_pct)

    slot_dict: dict[str, str] = {
        "Format": "2",
        "CoreVoltageBoost": "0",
        "PowerLimit": str(int(round(args.power_limit_pct))),
        "CoreClkBoost": core_boost_str,
        "MemClkBoost": str(mem_khz),
        "FanMode": "1",
        "FanSpeed": idle_fan_pct,
        "FanMode2": "1" if fan_nodes else "",
        "FanSpeed2": idle_fan_pct if fan_nodes else "",
    }
    if vf_hex:
        slot_dict["VFCurve"] = vf_hex

    set_sec_dict(sections, slot_name, slot_dict, create=True)
    if args.promote_startup:
        set_sec_dict(sections, "Startup", dict(slot_dict), create=True)

    serialized_gpu = serialize_raw_ini(sections)

    # Sync VEN_0000 placeholder [Startup] when --promote-startup is active
    ven_0000_updates: list[tuple[pathlib.Path, pathlib.Path, str]] = []
    if args.promote_startup:
        for v0_src in discover_ven_0000_placeholder_cfgs(profiles_dir):
            v0_secs = parse_raw_ini(v0_src.read_text(encoding="latin1"))
            _check_curve_targets(v0_secs, ("Startup",))
            set_sec_dict(v0_secs, "Startup", dict(slot_dict), create=True)
            v0_dst = (target_dir / v0_src.name) if is_staged else v0_src
            ven_0000_updates.append((v0_src, v0_dst, serialize_raw_ini(v0_secs)))

    fan_hex = encode_fan_curve_hex(fan_nodes) if fan_nodes else None
    global_src = profiles_dir / "MSIAfterburner.cfg"
    global_dst = (target_dir / "MSIAfterburner.cfg") if is_staged else global_src
    serialized_global: str | None = None
    strip_summary: dict[str, Any] | None = None
    thermal_guard_summary: dict[str, Any] | None = None
    effective_sw_fan = bool(fan_nodes)

    if global_src.exists():
        g_secs = parse_raw_ini(global_src.read_text(encoding="latin1"))
        g_set_initial = get_sec_dict(g_secs, "Settings") if has_section(g_secs, "Settings") else {}
        if g_set_initial.get("SwAutoFanControl") == "1":
            effective_sw_fan = True

        mutated_global = False
        if fan_hex:
            g_updates = {
                "SwAutoFanControl": "1",
                "SwAutoFanControlFlags": "00000005h",
                "SwAutoFanControlPeriod": "2000",
                "SwAutoFanControlHysteresis": "2",
                "SwAutoFanControlCurve": fan_hex,
                "SwAutoFanControlCurve2": fan_hex,
                "FanSync": "1",
                "StartMinimized": "1",
            }
            if args.promote_startup:
                g_updates["StartWithWindows"] = "1"
            set_sec_dict(g_secs, "Settings", g_updates, create=True)
            mutated_global = True

        if args.strip_sensor_polling:
            strip_summary = apply_zero_dpc_sensor_strip(g_secs, preserve_gpu_temp=True)
            thermal_guard_summary = strip_summary["thermal_blindness_guard"]
            mutated_global = True
        elif effective_sw_fan:
            # Always prevent thermal-blindness trap even when --no-strip-sensor-polling is passed
            thermal_guard_summary = prevent_thermal_blindness_fan_trap(
                g_secs, sw_fan_active=bool(fan_hex), target_poll_ms=2000
            )
            if thermal_guard_summary["remediated_fields"]:
                mutated_global = True

        if mutated_global:
            serialized_global = serialize_raw_ini(g_secs)

    slot_btn_dst = target_dir / f"{slot_name}.cfg"
    gpu_bak: pathlib.Path | None = None
    global_bak: pathlib.Path | None = None
    synced_ven_0000_paths: list[str] = []

    if is_staged:
        # Staged writes have no backup. Do not silently replace another profile or
        # allow --stage-dir to alias the live directory and bypass the backup path.
        targets_on_disk = [dst_cfg_path, slot_btn_dst, *(dest for _, dest, _ in ven_0000_updates)]
        if serialized_global is not None:
            targets_on_disk.append(global_dst)
        for dest in targets_on_disk:
            if dest.exists() or dest.is_symlink():
                raise FileExistsError(f"Stage target already exists: {dest}. Use a fresh --stage-dir.")

    if not args.dry_run:
        probe_targets = [dst_cfg_path, slot_btn_dst]
        if serialized_global is not None:
            probe_targets.append(global_dst)
        for _v0_s, v0_d, _v0_txt in ven_0000_updates:
            probe_targets.append(v0_d)

        # Pre-flight real r+b open test BEFORE stopping Afterburner!
        probe_writable_target(target_dir, [] if is_staged else probe_targets)
        if not is_staged:
            stop_afterburner_if_running()
            gpu_bak = ensure_bak_file(dst_cfg_path)
        write_latin1_crlf_atomic(dst_cfg_path, serialized_gpu)

        if not is_staged:
            ensure_bak_file(slot_btn_dst)
        write_latin1_crlf_atomic(slot_btn_dst, "[Settings]\r\nProfileContents=1\r\n")

        if serialized_global is not None:
            if not is_staged:
                global_bak = ensure_bak_file(global_dst)
            write_latin1_crlf_atomic(global_dst, serialized_global)

        for _v0_s, v0_d, v0_txt in ven_0000_updates:
            if not is_staged:
                ensure_bak_file(v0_d)
            write_latin1_crlf_atomic(v0_d, v0_txt)
            synced_ven_0000_paths.append(str(v0_d))
    else:
        synced_ven_0000_paths = [str(v0_d) for _v0_s, v0_d, _v0_txt in ven_0000_updates]

    detected_task = detect_existing_ab_task() or "SiliconForge_Afterburner"
    strategy = build_apply_strategy(
        ab_exe=pathlib.Path(args.ab_exe),
        slot=slot_name,
        software_fan_curve_active=effective_sw_fan,
        task_name=detected_task,
    )

    print(
        json.dumps(
            {
                "ok": True,
                "dry_run": args.dry_run,
                "staged_dir": str(target_dir) if is_staged else None,
                "source_gpu_cfg_path": str(src_cfg_path),
                "gpu_cfg_path": str(dst_cfg_path),
                "gpu_backup_path": str(gpu_bak) if gpu_bak else None,
                "global_backup_path": str(global_bak) if global_bak else None,
                "synced_ven_0000_startup_paths": synced_ven_0000_paths,
                "staged_slot": slot_name,
                "promoted_to_startup": bool(args.promote_startup),
                "vf_curve": vf_meta,
                "mem_offset_mhz": args.mem_offset_mhz,
                "power_limit_pct": int(round(args.power_limit_pct)),
                "fan_curve_nodes": fan_nodes,
                "sensor_strip": strip_summary,
                "thermal_blindness_guard": thermal_guard_summary,
                "persistence_strategy": {
                    "mode": strategy["mode"],
                    "task_name": strategy["task_name"],
                    "cli": f'"{strategy["command"]}" {strategy["arguments"]}',
                    "live_ipc_apply": f'python scripts/afterburner_profile.py apply-live --slot {slot_name}'
                    + (" --resident-fan --json" if effective_sw_fan else " --json"),
                    "rationale": strategy["rationale"],
                },
            },
            indent=2,
        )
    )
    return 0


def cmd_strip_sensor_polling(args: argparse.Namespace) -> int:
    profiles_dir = pathlib.Path(args.profiles_dir)
    src_global = pathlib.Path(args.global_cfg) if args.global_cfg else (profiles_dir / "MSIAfterburner.cfg")
    if not src_global.exists():
        raise FileNotFoundError(f"MSIAfterburner.cfg not found: {src_global}")

    is_staged = args.stage_dir is not None
    target_dir = pathlib.Path(args.stage_dir) if is_staged else src_global.parent
    dst_global = (target_dir / src_global.name) if is_staged else src_global

    g_secs = parse_raw_ini(src_global.read_text(encoding="latin1"))
    strip_summary = apply_zero_dpc_sensor_strip(g_secs, preserve_gpu_temp=True)
    serialized = serialize_raw_ini(g_secs)

    global_bak: pathlib.Path | None = None
    if not args.dry_run:
        probe_writable_target(target_dir, [] if is_staged else [dst_global])
        if not is_staged:
            stop_afterburner_if_running()
            global_bak = ensure_bak_file(dst_global)
        write_latin1_crlf_atomic(dst_global, serialized)

    print(
        json.dumps(
            {
                "ok": True,
                "dry_run": args.dry_run,
                "staged_dir": str(target_dir) if is_staged else None,
                "global_cfg_path": str(dst_global),
                "global_backup_path": str(global_bak) if global_bak else None,
                "sensor_strip": strip_summary,
            },
            indent=2,
        )
    )
    return 0


def cmd_generate_apply_task(args: argparse.Namespace) -> int:
    slot_name = normalize_slot_name(args.slot)
    if slot_name not in ("Profile1", "Profile2", "Profile3", "Profile4", "Profile5"):
        raise ValueError(f"Unsupported profile slot: {args.slot}")
    sw_fan = args.fan_mode == "software-curve"
    strat = build_apply_strategy(
        ab_exe=pathlib.Path(args.ab_exe),
        slot=slot_name,
        software_fan_curve_active=sw_fan,
        task_name=args.task_name,
    )
    if args.out_xml:
        out_p = pathlib.Path(args.out_xml)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(strat["task_xml"], encoding="utf-16")
        strat["written_xml_path"] = str(out_p.resolve())
    print(json.dumps(strat, indent=2))
    return 0


def cmd_apply_live(args: argparse.Namespace) -> int:
    slot_name = normalize_slot_name(args.slot)
    if slot_name not in ("Profile1", "Profile2", "Profile3", "Profile4", "Profile5"):
        raise ValueError(f"Unsupported profile slot: {args.slot}")

    ab_exe = pathlib.Path(args.ab_exe)
    profiles_dir = pathlib.Path(args.profiles_dir)

    if args.resident_fan is not None:
        use_resident_fan = bool(args.resident_fan)
    elif args.fan_mode == "software-curve":
        use_resident_fan = True
    elif args.fan_mode == "vbios-auto":
        use_resident_fan = False
    else:
        use_resident_fan = False
        global_cfg = profiles_dir / "MSIAfterburner.cfg"
        if global_cfg.exists():
            try:
                g_secs = parse_raw_ini(global_cfg.read_text(encoding="latin1"))
                if has_section(g_secs, "Settings"):
                    use_resident_fan = get_sec_dict(g_secs, "Settings").get("SwAutoFanControl") == "1"
            except Exception:
                use_resident_fan = False

    existing_task = detect_existing_ab_task(args.task_name)
    running_now = is_afterburner_running()
    elevated_now = is_process_elevated()
    plan = build_live_apply_plan(
        ab_exe=ab_exe,
        slot_name=slot_name,
        resident_fan=use_resident_fan,
        existing_task=existing_task,
        already_running=running_now,
        is_elevated=elevated_now,
        settle_sec=args.settle_sec,
    )

    if args.dry_run:
        print(json.dumps({"ok": True, "dry_run": True, "executed": False, "plan": plan}, indent=2))
        return 0

    if not ab_exe.exists():
        raise FileNotFoundError(f"MSIAfterburner.exe not found at '{ab_exe}'")

    step_results: list[dict[str, Any]] = []
    for st in plan["steps"]:
        act = st["action"]
        if act == "wait_ipc_settle":
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and not is_afterburner_running():
                time.sleep(0.2)
            time.sleep(max(0.1, float(st["seconds"])))
            step_results.append({"action": act, "settled_sec": st["seconds"], "daemon_running": is_afterburner_running()})
        elif act == "start_resident_via_schtasks":
            proc = subprocess.run(st["argv"], capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                raise RuntimeError(f"schtasks /Run failed (rc={proc.returncode}): {(proc.stderr or proc.stdout).strip()}")
            step_results.append({"action": act, "rc": proc.returncode, "task_name": st["task_name"]})
        elif act == "start_resident_direct":
            creation_flags = 0
            if sys.platform == "win32":
                creation_flags = getattr(subprocess, "DETACHED_PROCESS", 0x00000008) | getattr(
                    subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200
                )
            try:
                p_det = subprocess.Popen(st["argv"], creationflags=creation_flags, close_fds=True)
            except OSError as exc:
                if getattr(exc, "winerror", None) == 740:
                    raise PermissionError(
                        "Launching MSIAfterburner.exe /s directly requires Administrator elevation (WinError 740) "
                        "when no 'MSIAfterburner' Scheduled Task is registered."
                    ) from exc
                raise
            step_results.append({"action": act, "pid": p_det.pid})
        elif act in ("dispatch_profile_ipc_no_quit", "apply_and_quit"):
            try:
                proc = subprocess.run(st["argv"], capture_output=True, text=True, timeout=15, check=False)
            except OSError as exc:
                if getattr(exc, "winerror", None) == 740:
                    raise PermissionError(
                        f"Dispatching '{' '.join(st['argv'])}' requires Administrator elevation (WinError 740) "
                        "due to MSIAfterburner.exe UAC manifest."
                    ) from exc
                raise
            step_results.append({"action": act, "rc": proc.returncode, "uses_quit_flag": st["uses_quit_flag"]})

    print(
        json.dumps(
            {
                "ok": True,
                "dry_run": False,
                "executed": True,
                "plan": plan,
                "step_results": step_results,
                "daemon_running_after": is_afterburner_running(),
                "verify_hint": f"python scripts/gpu_nvidia_oc.py read-vf --verify-slot {slot_name} --json",
            },
            indent=2,
        )
    )
    return 0


# ============================================================================
# 100% In-Memory / Ephemeral-TempDir Offline Self-Test (--self-test)
# ============================================================================
def run_self_test() -> int:
    # 1. Build synthetic 127-point [Defaults].VFCurve (3224 bytes = 6448 hex chars)
    synth_pts: list[tuple[float, float, float]] = []
    for i in range(VF_CURVE_POINTS):
        v_mv = round(450.0 + i * ((1240.0 - 450.0) / 126.0), 2)
        if v_mv < 750.0:
            b_mhz = 420.0
        elif v_mv <= 1015.0:
            b_mhz = round(1400.0 + ((v_mv - 750.0) / 265.0) * 1532.0, 2)
        else:
            b_mhz = round(2932.0 + ((v_mv - 1015.0) / 225.0) * 248.0, 2)
        synth_pts.append((v_mv, b_mhz, 0.0))
    def_hex = encode_vf_curve_hex(synth_pts)
    assert len(def_hex) == VF_CURVE_HEX_LEN == 6448

    # 2. Construct raw MSI Afterburner latin1 CRLF .cfg and test exact blank-line-free round-trip
    raw_cfg = (
        "[Startup]\r\n"
        "Format=2\r\n"
        "PowerLimit=100\r\n"
        "CoreClkBoost=0\r\n"
        f"VFCurve={def_hex}\r\n"
        "MemClkBoost=0\r\n"
        "CoreVoltageBoost=100\r\n"
        "[Defaults]\r\n"
        "Format=2\r\n"
        "PowerLimit=100\r\n"
        "CoreClkBoost=0\r\n"
        f"VFCurve={def_hex}\r\n"
        "MemClkBoost=0\r\n"
        "[Profile3]\r\n"
        "Format=2\r\n"
        "CoreClkBoost=\r\n"
        "VFCurve=\r\n"
        "[Profile4]\r\n"
        "Format=2\r\n"
        "CoreClkBoost=\r\n"
        "VFCurve=\r\n"
    )
    secs = parse_raw_ini(raw_cfg)
    round_trip = serialize_raw_ini(secs)
    assert round_trip == raw_cfg, "Blank-line-free CRLF round-trip mismatch!"
    assert "\r\n\r\n" not in round_trip, "Blank line injected into .cfg!"
    assert round_trip.encode("latin1").decode("latin1") == round_trip

    # 3. Shape Profile3 (raster ceiling), Profile3 DX12-Tensor (795->975 mV ramp + fracture-200), & Profile4 (UV plateau)
    vf_p3, shaped_p3, meta_p3 = build_shaped_vf_curve_from_defaults(
        def_hex, offset_mhz=330.0, fracture_mhz=3330.0, workload_mode="raster"
    )
    assert shaped_p3 and len(vf_p3) == VF_CURVE_HEX_LEN
    assert meta_p3["effective_ceiling_mhz"] == 3240.0 and meta_p3["monotonic_non_decreasing"] is True
    dec_p3 = decode_vf_curve_hex(vf_p3)
    assert dec_p3["tail_is_zero"]
    for idx, (v_mv, b_mhz, d_mhz) in enumerate(dec_p3["points"]):
        if v_mv < 770.0:
            assert d_mhz == 0.0
        assert (b_mhz + d_mhz) <= 3240.05
        if idx > 0:
            prev_v, prev_b, prev_d = dec_p3["points"][idx - 1]
            _ = prev_v
            assert (b_mhz + d_mhz) + 0.01 >= (prev_b + prev_d)

    vf_tensor, shaped_tensor, meta_tensor = build_shaped_vf_curve_from_defaults(
        def_hex, offset_mhz=225.0, fracture_mhz=3320.0, workload_mode="dx12-tensor"
    )
    assert shaped_tensor and meta_tensor["workload_mode"] == "dx12-tensor"
    assert meta_tensor["entry_offset_mhz"] == 135.0
    assert meta_tensor["effective_ceiling_mhz"] == 3120.0
    assert meta_tensor["monotonic_non_decreasing"] is True
    dec_tensor = decode_vf_curve_hex(vf_tensor)
    for idx, (v_mv, b_mhz, d_mhz) in enumerate(dec_tensor["points"]):
        if 795.0 <= v_mv < 975.0:
            exp_d = 135.0 + 90.0 * ((v_mv - 795.0) / 180.0)
            assert abs(d_mhz - exp_d) <= 0.05 or abs((b_mhz + d_mhz) - 3120.0) <= 0.05
        if idx > 0:
            _, pb, pd = dec_tensor["points"][idx - 1]
            assert (b_mhz + d_mhz) + 0.005 >= (pb + pd)

    vf_p4, shaped_p4, meta_p4 = build_shaped_vf_curve_from_defaults(
        def_hex, offset_mhz=300.0, cap_mv=995.0, fracture_mhz=3330.0
    )
    assert shaped_p4 and len(vf_p4) == VF_CURVE_HEX_LEN
    dec_p4 = decode_vf_curve_hex(vf_p4)
    uv_t = meta_p4["uv_target_mhz"]
    for v_mv, b_mhz, d_mhz in dec_p4["points"]:
        if v_mv >= 995.0:
            assert abs((b_mhz + d_mhz) - uv_t) <= 0.05

    # 4. Verify 256-byte (512 hex chars) SwAutoFanControlCurve round-trip
    nodes = parse_fan_nodes_spec("35:42,55:72,68:100")
    fan_hex = encode_fan_curve_hex(nodes)
    assert len(fan_hex) == FAN_CURVE_HEX_LEN == 512
    dec_fan = decode_fan_curve_hex(fan_hex)
    assert dec_fan["count"] == 3 and dec_fan["nodes"] == [(35.0, 42.0), (55.0, 72.0), (68.0, 100.0)]

    # 5. Verify zero-DPC (-q) vs stripped-sensor resident (/s + no-quit -Profile3 IPC) plans
    s_q = build_apply_strategy(DEFAULT_AB_EXE, "Profile3", software_fan_curve_active=False)
    s_s = build_apply_strategy(DEFAULT_AB_EXE, "Profile3", software_fan_curve_active=True)
    assert s_q["arguments"] == "-Profile3 -q" and s_q["mode"] == "zero_dpc_apply_and_exit"
    assert s_s["arguments"] == "/s" and s_s["mode"] == "stripped_sensor_resident_fan_daemon"

    plan_res = build_live_apply_plan(
        ab_exe=DEFAULT_AB_EXE,
        slot_name="Profile3",
        resident_fan=True,
        existing_task="MSIAfterburner",
        already_running=False,
        is_elevated=False,
        settle_sec=1.5,
    )
    assert plan_res["steps"][0]["action"] == "start_resident_via_schtasks"
    assert plan_res["steps"][0]["argv"] == ["schtasks", "/Run", "/TN", "MSIAfterburner"]
    assert plan_res["steps"][1] == {"action": "wait_ipc_settle", "seconds": 1.5}
    assert plan_res["steps"][2]["argv"] == [str(DEFAULT_AB_EXE), "-Profile3"]
    assert "-q" not in plan_res["steps"][2]["argv"]

    plan_vbios = build_live_apply_plan(
        ab_exe=DEFAULT_AB_EXE,
        slot_name="Profile3",
        resident_fan=False,
        existing_task=None,
        already_running=False,
        is_elevated=True,
    )
    assert plan_vbios["steps"] == [
        {"action": "apply_and_quit", "argv": [str(DEFAULT_AB_EXE), "-Profile3", "-q"], "uses_quit_flag": True}
    ]

    # 6. Verify discover_gpu_cfg VEN_0000 exclusion + VEN_10DE dGPU ranking over VEN_1002 126B Raphael iGPU stub,
    #    Thermal-Blindness detection & remediation, VEN_0000 [Startup] sync, and non-admin --stage-dir atomic writes
    blind_global_cfg = (
        "[Settings]\r\n"
        "StartMinimized=0\r\n"
        "SwAutoFanControl=1\r\n"
        "FanSync=0\r\n"
        "HwPollPeriod=60000\r\n"
        "UnlockVoltageControl=1\r\n"
        "UnlockVoltageMonitoring=1\r\n"
        "Sources=-GPU temperature,+GPU usage,+Core clock,+Power,+CPU1 temperature,-CPU2 temperature,RAM usage,Framerate\r\n"
        "[NVAPIHAL]\r\n"
        "NormalizedTotalPowerMonitoring=1\r\n"
        "[Source GPU temperature]\r\n"
        "ShowInOSD=0\r\n"
        "ShowInTray=1\r\n"
        "[Source CPU1 temperature]\r\n"
        "ShowInOSD=1\r\n"
        "ShowInLCD=1\r\n"
        "ShowInTray=1\r\n"
    )
    with tempfile.TemporaryDirectory(prefix="sf_ab_test_") as tmp:
        pdir = pathlib.Path(tmp) / "Profiles"
        sdir = pathlib.Path(tmp) / "Staged"
        pdir.mkdir(parents=True, exist_ok=True)

        ven0_cfg = pdir / "VEN_0000&DEV_0000&SUBSYS_00000000&REV_00&BUS_0&DEV_0&FN_0.cfg"
        igpu_cfg = pdir / "VEN_1002&DEV_164E&SUBSYS_88771043&REV_C9&BUS_107&DEV_0&FN_0.cfg"
        dgpu_cfg = pdir / "VEN_10DE&DEV_2C02&SUBSYS_F3221569&REV_A1&BUS_1&DEV_0&FN_0.cfg"
        glob_cfg = pdir / "MSIAfterburner.cfg"

        write_latin1_crlf_atomic(ven0_cfg, "[Startup]\r\nFormat=2\r\nCoreClkBoost=330000\r\nFanSpeed=30\r\n")
        write_latin1_crlf_atomic(igpu_cfg, "[Startup]\r\nFormat=2\r\n[Defaults]\r\nFormat=2\r\n")
        write_latin1_crlf_atomic(dgpu_cfg, raw_cfg)
        write_latin1_crlf_atomic(glob_cfg, blind_global_cfg)

        # Must pick VEN_10DE dGPU despite VEN_0000 < VEN_1002 < VEN_10DE alphabetical order!
        chosen = discover_gpu_cfg(pdir, vendor="auto")
        assert chosen == dgpu_cfg, f"Expected dGPU {dgpu_cfg}, got {chosen}"
        assert discover_gpu_cfg(pdir, vendor="nvidia") == dgpu_cfg

        # Inspect thermal-blindness detector on HwPollPeriod=60000 + -GPU temperature + FanSync=0
        g_blind_secs = parse_raw_ini(glob_cfg.read_text(encoding="latin1"))
        health_before = inspect_global_fan_health(g_blind_secs)
        assert health_before["thermal_blindness_trap"] is True
        assert health_before["gpu_temp_source_enabled"] is False
        assert len(health_before["health_warnings"]) == 3

        # Verify --no-strip-sensor-polling STILL prevents thermal blindness when SwAutoFanControl=1!
        g_nostrip_secs = parse_raw_ini(blind_global_cfg)
        guard_res = prevent_thermal_blindness_fan_trap(g_nostrip_secs, sw_fan_active=True, target_poll_ms=2000)
        assert guard_res["enforced"] is True and len(guard_res["remediated_fields"]) == 3
        health_after_guard = inspect_global_fan_health(g_nostrip_secs)
        assert health_after_guard["thermal_blindness_trap"] is False
        assert health_after_guard["gpu_temp_source_enabled"] is True
        assert health_after_guard["HwPollPeriod"] == "2000"
        assert health_after_guard["FanSync"] == "1"

        # Verify --stage-dir write-profile with --workload-mode dx12-tensor & --promote-startup
        # leaves live pdir untouched while writing atomic files + synced VEN_0000 into sdir
        orig_dgpu_bytes = dgpu_cfg.read_bytes()
        orig_ven0_bytes = ven0_cfg.read_bytes()
        orig_glob_bytes = glob_cfg.read_bytes()

        parser = build_parser()
        w_args = parser.parse_args(
            [
                "write-profile",
                "--profiles-dir",
                str(pdir),
                "--stage-dir",
                str(sdir),
                "--slot",
                "3",
                "--offset-mhz",
                "225",
                "--fracture-mhz",
                "3320",
                "--workload-mode",
                "dx12-tensor",
                "--mem-offset-mhz",
                "2000",
                "--power-limit-pct",
                "105",
                "--fan-curve",
                "35:42,55:72,68:100",
                "--promote-startup",
                "--json",
            ]
        )
        from io import StringIO
        from contextlib import redirect_stdout

        # A full 128th point is not padding. Preserve opaque trailer bytes by refusing writes.
        extended = bytearray.fromhex(def_hex)
        struct.pack_into("<I", extended, 4, 128)
        struct.pack_into("<3f", extended, 12 + 127 * 12, 1250.0, 3200.0, 1.0)
        assert decode_vf_curve_hex(extended.hex())["tail_is_zero"]
        clean_128 = extended.hex()
        extended[-1] = 1
        write_latin1_crlf_atomic(dgpu_cfg, raw_cfg.replace(def_hex, extended.hex()))
        buf_out = StringIO()
        with redirect_stdout(buf_out):
            assert cmd_inspect(parser.parse_args(["inspect", "--profiles-dir", str(pdir)])) == 0
        summary = json.loads(buf_out.getvalue())["sections"]["Defaults"]["VFCurve_summary"]
        assert summary["count"] == 128 and summary["pt_127"]["delta_mhz"] == 1.0
        assert summary["inspect_only"] and not summary["tail_is_zero"]
        opaque = bytearray.fromhex(def_hex)
        opaque[-1] = 1
        start, defaults = raw_cfg.split("[Defaults]")
        for fixture in (
            start + "[Defaults]" + defaults.replace(def_hex, clean_128),
            raw_cfg.replace(def_hex, clean_128, 1),
            raw_cfg.replace("VFCurve=\r", f"VFCurve={extended.hex()}\r", 1),
            raw_cfg.replace(def_hex, opaque.hex(), 1),
        ):
            write_latin1_crlf_atomic(dgpu_cfg, fixture)
            try:
                cmd_write_profile(w_args)
            except ValueError as exc:
                assert "Read-only VFCurve" in str(exc)
            else:
                raise AssertionError("Must not stage an unsupported curve")
            assert not sdir.exists() and dgpu_cfg.read_bytes() == fixture.encode("latin1")
        dgpu_cfg.write_bytes(orig_dgpu_bytes)
        sdir.mkdir()
        for occupied in (sdir / dgpu_cfg.name, sdir / ven0_cfg.name):
            occupied.write_bytes(extended)
            try:
                cmd_write_profile(w_args)
            except FileExistsError as exc:
                assert "Stage target" in str(exc)
            else:
                raise AssertionError("Staging overwrote a profile")
            assert list(sdir.iterdir()) == [occupied] and occupied.read_bytes() == extended
            occupied.unlink()

        buf_out = StringIO()
        with redirect_stdout(buf_out):
            rc_w = cmd_write_profile(w_args)
        assert rc_w == 0
        # Source directory untouched!
        assert dgpu_cfg.read_bytes() == orig_dgpu_bytes
        assert ven0_cfg.read_bytes() == orig_ven0_bytes
        assert glob_cfg.read_bytes() == orig_glob_bytes

        # Staged directory contains byte-clean dGPU, VEN_0000 [Startup] sync, Profile3.cfg, and healed MSIAfterburner.cfg
        staged_dgpu_secs = parse_raw_ini((sdir / dgpu_cfg.name).read_text(encoding="latin1"))
        staged_ven0_secs = parse_raw_ini((sdir / ven0_cfg.name).read_text(encoding="latin1"))
        staged_glob_secs = parse_raw_ini((sdir / "MSIAfterburner.cfg").read_text(encoding="latin1"))
        assert get_sec_dict(staged_dgpu_secs, "Profile3")["CoreClkBoost"] == AB_CURVE_SENTINEL_CLK_BOOST
        assert get_sec_dict(staged_dgpu_secs, "Startup")["MemClkBoost"] == "2000000"
        assert get_sec_dict(staged_ven0_secs, "Startup")["CoreClkBoost"] == AB_CURVE_SENTINEL_CLK_BOOST
        assert get_sec_dict(staged_ven0_secs, "Startup")["MemClkBoost"] == "2000000"
        staged_health = inspect_global_fan_health(staged_glob_secs)
        assert staged_health["thermal_blindness_trap"] is False
        assert staged_health["HwPollPeriod"] == "2000"
        assert staged_health["FanSync"] == "1"
        assert staged_health["gpu_temp_source_enabled"] is True

        # Verify full zero-DPC strip + .bak backup creation on isolated temp file
        tmp_cfg = pathlib.Path(tmp) / "MSIAfterburner_direct.cfg"
        write_latin1_crlf_atomic(tmp_cfg, blind_global_cfg)
        bak_p = ensure_bak_file(tmp_cfg)
        assert bak_p is not None and bak_p.is_file()
        assert bak_p.read_bytes() == blind_global_cfg.encode("latin1")

        g_secs = parse_raw_ini(tmp_cfg.read_text(encoding="latin1"))
        strip_info = apply_zero_dpc_sensor_strip(g_secs, preserve_gpu_temp=True)
        stripped_txt = serialize_raw_ini(g_secs)
        assert "\r\n\r\n" not in stripped_txt
        write_latin1_crlf_atomic(tmp_cfg, stripped_txt)

        re_secs = parse_raw_ini(tmp_cfg.read_text(encoding="latin1"))
        re_set = get_sec_dict(re_secs, "Settings")
        re_nv = get_sec_dict(re_secs, "NVAPIHAL")
        re_cpu1 = get_sec_dict(re_secs, "Source CPU1 temperature")
        re_gput = get_sec_dict(re_secs, "Source GPU temperature")

        assert re_set["HwPollPeriod"] == "2000"
        assert re_set["FanSync"] == "1"
        assert re_set["StartMinimized"] == "1"
        assert re_set["UnlockVoltageControl"] == "1"
        assert re_set["UnlockVoltageMonitoring"] == "0"
        assert re_set["NormalizedTotalPowerMonitoring"] == "0"
        assert re_nv["NormalizedTotalPowerMonitoring"] == "0"
        assert (
            re_set["Sources"]
            == "+GPU temperature,-GPU usage,-Core clock,-Power,-CPU1 temperature,-CPU2 temperature,-RAM usage,-Framerate"
        )
        assert strip_info["sources_strip"]["preserved_sources"] == ["GPU temperature"]
        assert strip_info["sources_strip"]["demoted_count"] == 6
        assert re_cpu1["ShowInOSD"] == "0" and re_cpu1["ShowInLCD"] == "0" and re_cpu1["ShowInTray"] == "0"
        assert re_gput["ShowInTray"] == "1"

    # 7. Verify universal --json flag acceptance across all subcommands
    cli_parser = build_parser()
    for sample_argv in (
        ["inspect", "--vendor", "nvidia", "--json"],
        ["unlock-buttons", "--dry-run", "--json"],
        ["write-profile", "--offset-mhz", "225", "--workload-mode", "dx12-tensor", "--dry-run", "--json"],
        ["strip-sensor-polling", "--dry-run", "--json"],
        ["generate-apply-task", "--slot", "3", "--json"],
        ["apply-live", "--slot", "3", "--resident-fan", "--dry-run", "--json"],
    ):
        parsed = cli_parser.parse_args(sample_argv)
        assert parsed.json is True

    print(
        json.dumps(
            {
                "self_test": "PASSED",
                "file_mutations": 0,
                "verified": [
                    "latin1_crlf_blank_line_free_atomic_replace_round_trip",
                    "discover_gpu_cfg_ven_0000_exclusion_and_ven_10de_over_ven_1002_igpu_ranking",
                    "vf_curve_3224b_guardrail4_dx12_tensor_795_975mv_monotonic_parity",
                    "fan_curve_256b_512hex_and_thermal_blindness_60000ms_prevention",
                    "stage_dir_non_admin_staging_and_ven_0000_startup_sync",
                    "apply_live_two_step_schtasks_resident_s_and_ipc_no_quit",
                    "full_zero_dpc_sensor_strip_and_universal_json_cli",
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
        prog="afterburner_profile.py",
        description="SiliconForge MSI Afterburner VEN_*.cfg, Guardrail-4 VF & fan-curve serializer with staging & IPC apply.",
    )
    p.add_argument("--self-test", action="store_true", help="Run offline latin1 CRLF + 3224B VF + 256B fan + dGPU ranking tests.")
    p.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")
    sub = p.add_subparsers(dest="subcommand")

    p_ins = sub.add_parser("inspect", help="Read-only inspection of VEN_*.cfg VFCurve slots and MSIAfterburner.cfg fan health.")
    p_ins.add_argument("--profiles-dir", default=str(DEFAULT_PROFILES_DIR))
    p_ins.add_argument("--vendor", choices=["auto", "nvidia", "amd", "intel"], default="auto", help="Preferred discrete GPU vendor.")
    p_ins.add_argument("--cfg", help="Explicit path to VEN_*.cfg hardware profile.")
    p_ins.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")

    p_unl = sub.add_parser("unlock-buttons", help="Enable Profile3/Profile4 UI slot buttons via ProfileContents=1.")
    p_unl.add_argument("--profiles-dir", default=str(DEFAULT_PROFILES_DIR))
    p_unl.add_argument("--stage-dir", help="Optional staging output directory for non-admin preparation.")
    p_unl.add_argument("--slots", default="3,4", help="Comma-separated slot numbers to unlock (default: 3,4).")
    p_unl.add_argument("--dry-run", action="store_true")
    p_unl.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")

    p_wr = sub.add_parser("write-profile", help="Stage a physics-guarded OC/UV profile into Profile3 or Profile4.")
    p_wr.add_argument("--profiles-dir", default=str(DEFAULT_PROFILES_DIR))
    p_wr.add_argument("--stage-dir", help="Optional non-admin staging directory (reads live Profiles, writes atomically to stage-dir).")
    p_wr.add_argument("--ab-exe", default=str(DEFAULT_AB_EXE))
    p_wr.add_argument("--vendor", choices=["auto", "nvidia", "amd", "intel"], default="auto", help="Preferred discrete GPU vendor.")
    p_wr.add_argument("--cfg", help="Explicit path to VEN_*.cfg hardware profile.")
    p_wr.add_argument("--slot", default="Profile3", help="Staging slot: Profile3 (Max Perf) or Profile4 (Quiet UV).")
    p_wr.add_argument("--allow-any-slot", action="store_true", help="Override Profile3/Profile4 slot lock.")
    p_wr.add_argument("--promote-startup", action="store_true", help="Also copy validated settings into [Startup] (and sync VEN_0000).")
    p_wr.add_argument("--offset-mhz", type=float, required=True, help="Peak core clock offset in MHz (>= ramp_end_mv).")
    p_wr.add_argument(
        "--workload-mode",
        choices=["raster", "dx12-tensor", "standard"],
        default="raster",
        help="Workload physics profile: 'raster' (fracture-90 MHz) or 'dx12-tensor' (795->975 mV ramp + fracture-200 MHz).",
    )
    p_wr.add_argument("--entry-offset-mhz", type=float, help="795 mV knee entry offset MHz (default: 60%% of offset in dx12-tensor).")
    p_wr.add_argument("--ramp-end-mv", type=float, default=975.0, help="Mid-knee proportional ramp apex mV (default: 975.0).")
    p_wr.add_argument("--cap-mv", type=float, help="Horizontal UV plateau cap voltage in mV.")
    p_wr.add_argument("--fracture-mhz", type=float, help="Observed CUDA fracture MHz (sets ceiling = fracture - 90/200).")
    p_wr.add_argument("--ceiling-mhz", type=float, help="Explicit upper-bin frequency ceiling MHz.")
    p_wr.add_argument("--mem-offset-mhz", type=float, default=0.0, help="VRAM clock offset in MHz.")
    p_wr.add_argument("--power-limit-pct", type=float, default=100.0, help="Power limit percentage (e.g. 105).")
    p_wr.add_argument("--fan-speed-pct", type=int, default=30, help="Baseline FanSpeed percentage when VBIOS auto is used.")
    p_wr.add_argument("--fan-curve", help="Optional 3-node software fan curve, e.g. '35:42,55:72,68:100'.")
    p_wr.add_argument(
        "--strip-sensor-polling",
        dest="strip_sensor_polling",
        action="store_true",
        default=True,
        help="Apply full zero-DPC sensor strip (HwPollPeriod=2000, StartMinimized=1, NormalizedTotalPowerMonitoring=0, UnlockVoltageMonitoring=0, non-GPU Sources= demotion).",
    )
    p_wr.add_argument(
        "--no-strip-sensor-polling",
        dest="strip_sensor_polling",
        action="store_false",
        help="Skip demoting non-GPU sensors (still enforces thermal-blindness protection if SwAutoFanControl=1).",
    )
    p_wr.add_argument("--dry-run", action="store_true", help="Validate and summarize without modifying .cfg files.")
    p_wr.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")

    p_str = sub.add_parser(
        "strip-sensor-polling",
        help="Perform standalone zero-DPC sensor strip on MSIAfterburner.cfg (preserving +GPU temperature + .bak backup).",
    )
    p_str.add_argument("--profiles-dir", default=str(DEFAULT_PROFILES_DIR))
    p_str.add_argument("--stage-dir", help="Optional non-admin staging directory for stripped MSIAfterburner.cfg.")
    p_str.add_argument("--global-cfg", help="Explicit path to Profiles\\MSIAfterburner.cfg.")
    p_str.add_argument("--dry-run", action="store_true", help="Preview sensor-strip summary without modifying disk.")
    p_str.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")

    p_tsk = sub.add_parser("generate-apply-task", help="Generate zero-DPC (-q) or resident fan (/s) Scheduled Task XML.")
    p_tsk.add_argument("--ab-exe", default=str(DEFAULT_AB_EXE))
    p_tsk.add_argument("--slot", default="Profile3", help="Profile slot name or number (e.g. Profile3 or 3).")
    p_tsk.add_argument("--fan-mode", choices=["vbios-auto", "software-curve"], default="vbios-auto")
    p_tsk.add_argument("--task-name", default="SiliconForge_Afterburner")
    p_tsk.add_argument("--out-xml", help="Optional output path for UTF-16 Task Scheduler XML.")
    p_tsk.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")

    p_liv = sub.add_parser(
        "apply-live",
        help="Ensure resident /s daemon (via MSIAfterburner Scheduled Task or direct) + 1.5s settle + -Profile<N> IPC apply.",
    )
    p_liv.add_argument("--ab-exe", default=str(DEFAULT_AB_EXE))
    p_liv.add_argument("--profiles-dir", default=str(DEFAULT_PROFILES_DIR))
    p_liv.add_argument("--slot", default="Profile3", help="Profile slot name or number (e.g. 3 or Profile3).")
    p_liv.add_argument(
        "--resident-fan",
        dest="resident_fan",
        action="store_true",
        default=None,
        help="Keep resident /s fan daemon alive and dispatch -Profile<N> over IPC without -q.",
    )
    p_liv.add_argument(
        "--no-resident-fan",
        dest="resident_fan",
        action="store_false",
        help="Apply registers and exit immediately via -Profile<N> -q (VBIOS hardware auto fans).",
    )
    p_liv.add_argument(
        "--fan-mode",
        choices=["auto-detect", "vbios-auto", "software-curve"],
        default="auto-detect",
        help="Fan mode when --resident-fan is not explicitly specified (default: auto-detect from MSIAfterburner.cfg).",
    )
    p_liv.add_argument("--task-name", help="Optional Scheduled Task name override (auto-detects MSIAfterburner first).")
    p_liv.add_argument("--settle-sec", type=float, default=1.5, help="Seconds to wait after /s startup before -Profile<N> IPC.")
    p_liv.add_argument("--dry-run", action="store_true", help="Print execution plan JSON without spawning processes.")
    p_liv.add_argument("--json", action="store_true", default=True, help="Output structured JSON.")

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    dispatch = {
        "inspect": cmd_inspect,
        "unlock-buttons": cmd_unlock_buttons,
        "write-profile": cmd_write_profile,
        "strip-sensor-polling": cmd_strip_sensor_polling,
        "generate-apply-task": cmd_generate_apply_task,
        "apply-live": cmd_apply_live,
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
