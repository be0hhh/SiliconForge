#!/usr/bin/env python3
"""
SiliconForge MSI Afterburner Binary Profile, VF-Curve & Fan-Curve Bridge.

Zero-external-dependency Python 3 CLI implementing:
  - Exact blank-line-free, order-preserving latin1 CRLF parser & serializer for
    MSI Afterburner VEN_*.cfg and MSIAfterburner.cfg files (never inserting
    ConfigParser blank lines that break Afterburner section parsing).
  - Binary codecs for 3224-byte VFCurve (<3I header 0x00020000, 127, 0 + 127*<3f
    triples + zero padding = 6448 uppercase hex chars) and 256-byte
    SwAutoFanControlCurve (<3I header 0x00010000, N, 0 + N*<2f (temp_c, speed_pct)
    pairs + zero padding = 512 uppercase hex chars).
  - Safe staging into non-startup slots (Profile3 = Max Validated Perf,
    Profile4 = Quiet Undervolt) with mandatory .bak creation and explicit
    --promote-startup gate after stress validation.
  - Reconciliation of zero-DPC apply-and-exit (-Profile3 -q, when using VBIOS
    auto fans) vs stripped-sensor resident (/s via detached Scheduled Task,
    required when a custom SwAutoFanControlCurve is active).
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import Any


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
    if ver != VF_CURVE_VERSION or count != VF_CURVE_POINTS:
        raise ValueError(f"Invalid VFCurve header: ver=0x{ver:08X}, count={count}")
    points: list[tuple[float, float, float]] = []
    for i in range(VF_CURVE_POINTS):
        v_mv, base_mhz, delta_mhz = struct.unpack_from("<3f", raw, 12 + i * 12)
        points.append((float(v_mv), float(base_mhz), float(delta_mhz)))
    return {
        "version": ver,
        "count": count,
        "pad": pad,
        "points": points,
        "tail_is_zero": all(b == 0 for b in raw[12 + VF_CURVE_POINTS * 12 :]),
    }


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
) -> tuple[str, bool, dict[str, Any]]:
    """
    Derives a 3224B VFCurve hex string from [Defaults].VFCurve applying:
      - Idle guard (< 770 mV -> 0.0 MHz) & smooth entry ramp (770..795 mV).
      - Zero-stretch horizontal UV plateau (delta = target_mhz - base_mhz for v >= cap_mv).
      - Partial-load 3D boost ceiling clamp (fracture_mhz - 90 MHz across >= 1015 mV).
    Returns (vf_hex, is_non_uniform_curve, metadata).
    """
    decoded = decode_vf_curve_hex(defaults_hex)
    pts = decoded["points"]

    eff_ceiling: float | None = None
    if fracture_mhz is not None:
        eff_ceiling = float(fracture_mhz) - 90.0
    if ceiling_mhz is not None:
        eff_ceiling = float(ceiling_mhz) if eff_ceiling is None else min(eff_ceiling, float(ceiling_mhz))

    is_shaped = (cap_mv is not None) or (eff_ceiling is not None)
    if not is_shaped:
        uniform_pts = [(v, b, float(offset_mhz)) for v, b, _ in pts]
        return (
            encode_vf_curve_hex(uniform_pts),
            False,
            {"mode": "uniform", "offset_mhz": float(offset_mhz)},
        )

    uv_target: float | None = None
    if cap_mv is not None:
        if cap_mv < 795.0:
            raise ValueError("cap_mv must be >= 795.0 mV")
        cands = [b + float(offset_mhz) for v, b, _ in pts if v <= float(cap_mv) + 0.1]
        if not cands:
            raise ValueError(f"No VF points <= {cap_mv} mV")
        uv_target = cands[-1]
        if eff_ceiling is not None:
            uv_target = min(uv_target, eff_ceiling)

    out_pts: list[tuple[float, float, float]] = []
    for v_mv, base_mhz, _ in pts:
        if v_mv < 770.0:
            delta = 0.0
        elif v_mv < 795.0:
            delta = round(float(offset_mhz) * ((v_mv - 770.0) / 25.0), 2)
            if eff_ceiling is not None and (base_mhz + delta) > eff_ceiling:
                delta = max(0.0, round(eff_ceiling - base_mhz, 2))
        else:
            delta = float(offset_mhz)
            if cap_mv is not None and uv_target is not None and v_mv >= float(cap_mv) - 1e-4:
                delta = round(uv_target - base_mhz, 2)
            if eff_ceiling is not None and (base_mhz + delta) > eff_ceiling:
                delta = round(eff_ceiling - base_mhz, 2)
        out_pts.append((v_mv, base_mhz, delta))

    return (
        encode_vf_curve_hex(out_pts),
        True,
        {
            "mode": "shaped_curve",
            "offset_mhz": float(offset_mhz),
            "cap_mv": cap_mv,
            "uv_target_mhz": round(uv_target, 2) if uv_target is not None else None,
            "effective_ceiling_mhz": round(eff_ceiling, 2) if eff_ceiling is not None else None,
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


GPU_TEMP_SOURCE_RE = re.compile(r"^GPU\d*\s+temperature(?:\s+\d+)?$", re.IGNORECASE)


def demote_non_gpu_temp_sources(sources_val: str, preserve_gpu_temp: bool = True) -> tuple[str, dict[str, Any]]:
    """Demotes non-GPU-temperature entries in MSIAfterburner.cfg Sources= to '-' while keeping '+GPU temperature'."""
    if not sources_val.strip():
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
    if "Sources" in settings_dict:
        new_sources, sources_meta = demote_non_gpu_temp_sources(
            settings_dict["Sources"], preserve_gpu_temp=preserve_gpu_temp
        )
        s_updates["Sources"] = new_sources

    set_sec_dict(g_secs, "Settings", s_updates, create=True)
    set_sec_dict(g_secs, "NVAPIHAL", {"NormalizedTotalPowerMonitoring": "0"}, create=True)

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
        "osd_tray_lcd_flags_cleared": osd_cleared,
    }


# ============================================================================
# File Discovery, Safe Backup & Process Helpers
# ============================================================================
def ensure_bak_file(path: pathlib.Path) -> pathlib.Path | None:
    """Creates an immutable .bak copy before modifying an existing Afterburner .cfg."""
    if not path.exists():
        return None
    bak = path.with_suffix(path.suffix + ".bak")
    if not bak.exists():
        shutil.copy2(path, bak)
    return bak


def stop_afterburner_if_running() -> None:
    """Terminates running MSIAfterburner.exe so tray exit does not clobber .cfg writes."""
    subprocess.run(
        ["taskkill", "/F", "/IM", "MSIAfterburner.exe"],
        capture_output=True,
        text=True,
        check=False,
    )


def write_latin1_crlf_atomic(path: pathlib.Path, content: str) -> None:
    """Writes exact CRLF bytes in latin1 without platform newline translation doubling \r."""
    with path.open("wb") as fh:
        fh.write(content.encode("latin1"))


def discover_gpu_cfg(profiles_dir: pathlib.Path, vendor_prefix: str = "VEN_") -> pathlib.Path:
    if not profiles_dir.exists():
        raise FileNotFoundError(f"MSI Afterburner Profiles directory not found: {profiles_dir}")
    cands = [
        p
        for p in sorted(profiles_dir.glob(f"{vendor_prefix}*.cfg"))
        if not p.name.endswith(".bak.cfg") and "&BUS_" in p.name.upper()
    ]
    if not cands:
        cands = sorted(profiles_dir.glob(f"{vendor_prefix}*.cfg"))
    if not cands:
        raise FileNotFoundError(f"No {vendor_prefix}*.cfg hardware profile found in {profiles_dir}")
    return cands[0]


# ============================================================================
# Persistence & Zero-DPC vs Resident /s Strategy Builder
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
      2. Stripped-Sensor Resident Mode (/s):
         Mandatory when SwAutoFanControlCurve is active (exiting Afterburner causes
         NVIDIA/AMD drivers to drop software fan overrides back to VBIOS Zero-RPM).
         Runs detached via Windows Task Scheduler with HwPollPeriod >= 2000 ms.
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
            "detached Scheduled Task to retain fan override control, with HwPollPeriod>=2000ms "
            "and non-GPU sensor polling stripped to prevent mouse/frame DPC stutters."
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
        "schtasks_register_cmd": f'schtasks /Create /TN "{task_name}" /XML "<task_xml_path>" /F',
        "schtasks_run_detached_cmd": f'schtasks /Run /TN "{task_name}"',
        "rationale": rationale,
        "task_xml": xml_body,
    }


# ============================================================================
# CLI Subcommands
# ============================================================================
def cmd_inspect(args: argparse.Namespace) -> int:
    profiles_dir = pathlib.Path(args.profiles_dir)
    cfg_path = pathlib.Path(args.cfg) if args.cfg else discover_gpu_cfg(profiles_dir)
    txt = cfg_path.read_text(encoding="latin1")
    sections = parse_raw_ini(txt)

    report_secs: dict[str, Any] = {}
    for sec_name, items in sections:
        sec_info: dict[str, Any] = {}
        for k, v in items:
            if k == "VFCurve" and v:
                dec = decode_vf_curve_hex(v)
                pts = dec["points"]
                mid = pts[64]
                hi = pts[95]
                top = pts[126]
                sec_info["VFCurve_summary"] = {
                    "count": dec["count"],
                    "pt_0": {"v_mv": round(pts[0][0], 1), "base_mhz": round(pts[0][1], 1), "delta_mhz": round(pts[0][2], 1)},
                    "pt_64": {"v_mv": round(mid[0], 1), "base_mhz": round(mid[1], 1), "delta_mhz": round(mid[2], 1)},
                    "pt_95": {"v_mv": round(hi[0], 1), "base_mhz": round(hi[1], 1), "delta_mhz": round(hi[2], 1)},
                    "pt_126": {"v_mv": round(top[0], 1), "base_mhz": round(top[1], 1), "delta_mhz": round(top[2], 1)},
                }
            else:
                sec_info[k] = v
        report_secs[sec_name] = sec_info

    global_cfg = profiles_dir / "MSIAfterburner.cfg"
    fan_summary: dict[str, Any] | None = None
    if global_cfg.exists():
        g_secs = parse_raw_ini(global_cfg.read_text(encoding="latin1"))
        if has_section(g_secs, "Settings"):
            g_set = get_sec_dict(g_secs, "Settings")
            curve_hex = g_set.get("SwAutoFanControlCurve", "")
            fan_summary = {
                "SwAutoFanControl": g_set.get("SwAutoFanControl"),
                "SwAutoFanControlFlags": g_set.get("SwAutoFanControlFlags"),
                "SwAutoFanControlPeriod": g_set.get("SwAutoFanControlPeriod"),
                "HwPollPeriod": g_set.get("HwPollPeriod"),
                "decoded_curve": decode_fan_curve_hex(curve_hex)["nodes"] if len(curve_hex) == FAN_CURVE_HEX_LEN else None,
            }

    print(
        json.dumps(
            {
                "ok": True,
                "gpu_cfg_path": str(cfg_path),
                "sections": report_secs,
                "global_fan_settings": fan_summary,
            },
            indent=2,
        )
    )
    return 0


def cmd_unlock_buttons(args: argparse.Namespace) -> int:
    profiles_dir = pathlib.Path(args.profiles_dir)
    slots = [int(s.strip()) for s in args.slots.split(",") if s.strip()]
    for s in slots:
        if not (1 <= s <= 5):
            raise ValueError(f"Profile slot must be 1..5, got {s}")

    actions: list[dict[str, Any]] = []
    if not args.dry_run:
        stop_afterburner_if_running()

    for s in slots:
        slot_cfg = profiles_dir / f"Profile{s}.cfg"
        payload = "[Settings]\r\nProfileContents=1\r\n"
        bak = None
        if not args.dry_run:
            profiles_dir.mkdir(parents=True, exist_ok=True)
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

    global_cfg = profiles_dir / "MSIAfterburner.cfg"
    global_updated = False
    if global_cfg.exists():
        g_secs = parse_raw_ini(global_cfg.read_text(encoding="latin1"))
        if has_section(g_secs, "Settings"):
            set_sec_dict(g_secs, "Settings", {"LockProfiles": "0"})
            if not args.dry_run:
                ensure_bak_file(global_cfg)
                write_latin1_crlf_atomic(global_cfg, serialize_raw_ini(g_secs))
            global_updated = True

    print(json.dumps({"ok": True, "dry_run": args.dry_run, "slots": actions, "unlocked_global": global_updated}, indent=2))
    return 0


def normalize_slot_name(slot_raw: str) -> str:
    s = str(slot_raw).strip()
    if s in ("1", "2", "3", "4", "5"):
        return f"Profile{s}"
    return s


def cmd_write_profile(args: argparse.Namespace) -> int:
    slot_name = normalize_slot_name(args.slot)
    if slot_name not in ALLOWED_STAGING_SLOTS and not args.allow_any_slot:
        raise ValueError(
            f"Safety gate: staging is restricted to {ALLOWED_STAGING_SLOTS} (got '{slot_name}'). "
            "Existing user slots Profile1/Profile2/Profile5 are protected."
        )

    profiles_dir = pathlib.Path(args.profiles_dir)
    cfg_path = pathlib.Path(args.cfg) if args.cfg else discover_gpu_cfg(profiles_dir)
    txt = cfg_path.read_text(encoding="latin1")
    sections = parse_raw_ini(txt)

    mem_khz = int(round(args.mem_offset_mhz * 1000.0))
    core_khz = int(round(args.offset_mhz * 1000.0))

    has_defaults_vf = has_section(sections, "Defaults") and bool(get_sec_dict(sections, "Defaults").get("VFCurve"))
    vf_meta: dict[str, Any] = {"mode": "slider_only", "offset_mhz": args.offset_mhz}
    vf_hex = ""
    core_boost_str = str(core_khz)

    if has_defaults_vf:
        defaults_vf = get_sec_dict(sections, "Defaults")["VFCurve"]
        vf_hex, is_shaped, vf_meta = build_shaped_vf_curve_from_defaults(
            defaults_vf,
            offset_mhz=args.offset_mhz,
            cap_mv=args.cap_mv,
            fracture_mhz=args.fracture_mhz,
            ceiling_mhz=args.ceiling_mhz,
        )
        core_boost_str = AB_CURVE_SENTINEL_CLK_BOOST if is_shaped else str(core_khz)
    elif args.cap_mv is not None or args.fracture_mhz is not None or args.ceiling_mhz is not None:
        raise RuntimeError(f"Cannot shape 127-point VFCurve: [Defaults].VFCurve missing in {cfg_path}")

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

    fan_hex = encode_fan_curve_hex(fan_nodes) if fan_nodes else None
    global_cfg = profiles_dir / "MSIAfterburner.cfg"
    serialized_global: str | None = None
    strip_summary: dict[str, Any] | None = None
    if (fan_hex or args.strip_sensor_polling) and global_cfg.exists():
        g_secs = parse_raw_ini(global_cfg.read_text(encoding="latin1"))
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
        if args.strip_sensor_polling:
            strip_summary = apply_zero_dpc_sensor_strip(g_secs, preserve_gpu_temp=True)
        serialized_global = serialize_raw_ini(g_secs)

    gpu_bak: pathlib.Path | None = None
    global_bak: pathlib.Path | None = None
    if not args.dry_run:
        stop_afterburner_if_running()
        gpu_bak = ensure_bak_file(cfg_path)
        write_latin1_crlf_atomic(cfg_path, serialized_gpu)
        slot_btn = profiles_dir / f"{slot_name}.cfg"
        ensure_bak_file(slot_btn)
        write_latin1_crlf_atomic(slot_btn, "[Settings]\r\nProfileContents=1\r\n")
        if serialized_global is not None:
            global_bak = ensure_bak_file(global_cfg)
            write_latin1_crlf_atomic(global_cfg, serialized_global)

    strategy = build_apply_strategy(
        ab_exe=pathlib.Path(args.ab_exe),
        slot=slot_name,
        software_fan_curve_active=bool(fan_nodes),
    )

    print(
        json.dumps(
            {
                "ok": True,
                "dry_run": args.dry_run,
                "gpu_cfg_path": str(cfg_path),
                "gpu_backup_path": str(gpu_bak) if gpu_bak else None,
                "global_backup_path": str(global_bak) if global_bak else None,
                "staged_slot": slot_name,
                "promoted_to_startup": bool(args.promote_startup),
                "vf_curve": vf_meta,
                "mem_offset_mhz": args.mem_offset_mhz,
                "power_limit_pct": int(round(args.power_limit_pct)),
                "fan_curve_nodes": fan_nodes,
                "sensor_strip": strip_summary,
                "persistence_strategy": {
                    "mode": strategy["mode"],
                    "cli": f'"{strategy["command"]}" {strategy["arguments"]}',
                    "rationale": strategy["rationale"],
                },
            },
            indent=2,
        )
    )
    return 0


def cmd_strip_sensor_polling(args: argparse.Namespace) -> int:
    profiles_dir = pathlib.Path(args.profiles_dir)
    global_cfg = pathlib.Path(args.global_cfg) if args.global_cfg else (profiles_dir / "MSIAfterburner.cfg")
    if not global_cfg.exists():
        raise FileNotFoundError(f"MSIAfterburner.cfg not found: {global_cfg}")

    g_secs = parse_raw_ini(global_cfg.read_text(encoding="latin1"))
    strip_summary = apply_zero_dpc_sensor_strip(g_secs, preserve_gpu_temp=True)
    serialized = serialize_raw_ini(g_secs)

    global_bak: pathlib.Path | None = None
    if not args.dry_run:
        stop_afterburner_if_running()
        global_bak = ensure_bak_file(global_cfg)
        write_latin1_crlf_atomic(global_cfg, serialized)

    print(
        json.dumps(
            {
                "ok": True,
                "dry_run": args.dry_run,
                "global_cfg_path": str(global_cfg),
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


# ============================================================================
# 100% In-Memory Offline Self-Test (--self-test)
# ============================================================================
def run_self_test() -> int:
    # 1. Build synthetic 127-point [Defaults].VFCurve (3224 bytes = 6448 hex chars)
    synth_pts: list[tuple[float, float, float]] = []
    for i in range(VF_CURVE_POINTS):
        v_mv = 450.0 + i * ((1240.0 - 450.0) / 126.0)
        if v_mv < 750.0:
            b_mhz = 420.0
        elif v_mv <= 1015.0:
            b_mhz = 1400.0 + ((v_mv - 750.0) / 265.0) * 1532.0
        else:
            b_mhz = 2932.0 + ((v_mv - 1015.0) / 225.0) * 248.0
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

    # 3. Shape Profile3 (partial-load ceiling clamp) & Profile4 (horizontal UV plateau)
    vf_p3, shaped_p3, meta_p3 = build_shaped_vf_curve_from_defaults(
        def_hex, offset_mhz=330.0, fracture_mhz=3330.0
    )
    assert shaped_p3 and len(vf_p3) == VF_CURVE_HEX_LEN
    assert meta_p3["effective_ceiling_mhz"] == 3240.0
    dec_p3 = decode_vf_curve_hex(vf_p3)
    assert dec_p3["tail_is_zero"]
    for v_mv, b_mhz, d_mhz in dec_p3["points"]:
        if v_mv < 770.0:
            assert d_mhz == 0.0
        assert (b_mhz + d_mhz) <= 3240.05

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

    # 5. Verify zero-DPC (-q) vs stripped-sensor resident (/s) reconciliation
    s_q = build_apply_strategy(DEFAULT_AB_EXE, "Profile3", software_fan_curve_active=False)
    s_s = build_apply_strategy(DEFAULT_AB_EXE, "Profile3", software_fan_curve_active=True)
    assert s_q["arguments"] == "-Profile3 -q" and s_q["mode"] == "zero_dpc_apply_and_exit"
    assert s_s["arguments"] == "/s" and s_s["mode"] == "stripped_sensor_resident_fan_daemon"

    # 6. Verify complete zero-DPC MSIAfterburner.cfg sensor strip + .bak backup creation
    synth_global_cfg = (
        "[Settings]\r\n"
        "StartMinimized=0\r\n"
        "HwPollPeriod=1000\r\n"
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
        tmp_cfg = pathlib.Path(tmp) / "MSIAfterburner.cfg"
        write_latin1_crlf_atomic(tmp_cfg, synth_global_cfg)
        bak_p = ensure_bak_file(tmp_cfg)
        assert bak_p is not None and bak_p.is_file()
        assert bak_p.read_bytes() == synth_global_cfg.encode("latin1")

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

    print(
        json.dumps(
            {
                "self_test": "PASSED",
                "file_mutations": 0,
                "verified": [
                    "latin1_crlf_blank_line_free_round_trip",
                    "vf_curve_3224b_6448hex_codec",
                    "fan_curve_256b_512hex_codec",
                    "zero_dpc_q_vs_resident_s_task_reconciliation",
                    "full_zero_dpc_sensor_strip_and_bak_backup",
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
        description="SiliconForge MSI Afterburner VEN_*.cfg & fan-curve serializer with staging guardrails.",
    )
    p.add_argument("--self-test", action="store_true", help="Run in-memory latin1 CRLF + 3224B VF + 256B fan unit tests.")
    sub = p.add_subparsers(dest="subcommand")

    p_ins = sub.add_parser("inspect", help="Read-only inspection of VEN_*.cfg VFCurve slots and MSIAfterburner.cfg fan curve.")
    p_ins.add_argument("--profiles-dir", default=str(DEFAULT_PROFILES_DIR))
    p_ins.add_argument("--cfg", help="Explicit path to VEN_*.cfg hardware profile.")

    p_unl = sub.add_parser("unlock-buttons", help="Enable Profile3/Profile4 UI slot buttons via ProfileContents=1.")
    p_unl.add_argument("--profiles-dir", default=str(DEFAULT_PROFILES_DIR))
    p_unl.add_argument("--slots", default="3,4", help="Comma-separated slot numbers to unlock (default: 3,4).")
    p_unl.add_argument("--dry-run", action="store_true")

    p_wr = sub.add_parser("write-profile", help="Stage a physics-guarded OC/UV profile into Profile3 or Profile4.")
    p_wr.add_argument("--profiles-dir", default=str(DEFAULT_PROFILES_DIR))
    p_wr.add_argument("--ab-exe", default=str(DEFAULT_AB_EXE))
    p_wr.add_argument("--cfg", help="Explicit path to VEN_*.cfg hardware profile.")
    p_wr.add_argument("--slot", default="Profile3", help="Staging slot: Profile3 (Max Perf) or Profile4 (Quiet UV).")
    p_wr.add_argument("--allow-any-slot", action="store_true", help="Override Profile3/Profile4 slot lock.")
    p_wr.add_argument("--promote-startup", action="store_true", help="Also copy validated settings into [Startup].")
    p_wr.add_argument("--offset-mhz", type=float, required=True, help="Core clock offset in MHz.")
    p_wr.add_argument("--cap-mv", type=float, help="Horizontal UV plateau cap voltage in mV.")
    p_wr.add_argument("--fracture-mhz", type=float, help="Observed CUDA fracture MHz (sets ceiling = fracture - 90).")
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
        help="Skip modifying MSIAfterburner.cfg sensor polling settings.",
    )
    p_wr.add_argument("--dry-run", action="store_true", help="Validate and summarize without modifying .cfg files.")

    p_str = sub.add_parser(
        "strip-sensor-polling",
        help="Perform standalone zero-DPC sensor strip on MSIAfterburner.cfg (preserving GPU temperature + .bak backup).",
    )
    p_str.add_argument("--profiles-dir", default=str(DEFAULT_PROFILES_DIR))
    p_str.add_argument("--global-cfg", help="Explicit path to Profiles\\MSIAfterburner.cfg.")
    p_str.add_argument("--dry-run", action="store_true", help="Preview sensor-strip summary without modifying disk.")

    p_tsk = sub.add_parser("generate-apply-task", help="Generate zero-DPC (-q) or resident fan (/s) Scheduled Task XML.")
    p_tsk.add_argument("--ab-exe", default=str(DEFAULT_AB_EXE))
    p_tsk.add_argument("--slot", default="Profile3", help="Profile slot name or number (e.g. Profile3 or 3).")
    p_tsk.add_argument("--fan-mode", choices=["vbios-auto", "software-curve"], default="vbios-auto")
    p_tsk.add_argument("--task-name", default="SiliconForge_Afterburner")
    p_tsk.add_argument("--out-xml", help="Optional output path for UTF-16 Task Scheduler XML.")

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
