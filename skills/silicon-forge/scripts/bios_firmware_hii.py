#!/usr/bin/env python3
"""SiliconForge Universal UEFI Firmware (.CAP / .ROM / .BIO) DXE & HII/IFR Extractor.

Zero-C-dependency Python 3 stdlib CLI for AMI Aptio V and UEFI PI firmware images:
- Unpacks LZMA_CUSTOM_DECOMPRESS (ee4e5898-3914-4259-9d6e-dc7bd79403cf) Guided Sections
  and nested Firmware Volumes (_FVH / FFSv2).
- extract-dxe: Extracts target PE32+ DXE drivers (Setup, ProfileData, MSI/Gigabyte/ASRock
  profile handlers, or custom regex) with a JSON manifest (GUID, UI name, path, SHA-256)
  ready for REA MCP (`open_binary`) reverse engineering.
- extract-hii / search-hii: Pure-Python UEFI HII String (0x04) & Forms IFR (0x02) parser
  emitting FormSets, hierarchical menu breadcrumbs, VarStore names/GUIDs, QuestionIds,
  byte offsets/widths, Numeric min/max/step bounds, and OneOf option enums.
"""

from __future__ import annotations

import os
import sys

# Enforce zero bytecode emission before importing stdlib modules.
sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

import argparse
import hashlib
import json
import lzma
import pathlib
import re
import struct
import tempfile
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple


LZMA_CUSTOM_GUID_LE = uuid.UUID("ee4e5898-3914-4259-9d6e-dc7bd79403cf").bytes_le
OCMR_GUID_LE = uuid.UUID("a3a3b874-7636-4182-ba1e-f52c584494e3").bytes_le

DEFAULT_DXE_UI_KEYWORDS = (
    "setup",
    "profile",
    "cmo",
    "ocprofile",
    "ocmr",
    "tweaker",
    "amitse",
    "tse",
    "cbs",
    "aod",
    "pbs",
    "cpusetup",
    "sasetup",
    "pchsetup",
)

DEFAULT_DXE_BODY_MARKERS = (
    b"$ProfileData",
    b"$ProfileDataBMC$",
    b".OCB",
    b"OcProfile",
    b"VARSTORE_OCMR_SETTINGS",
    b"Save Overclocking Profile",
    b"Load Overclocking Profile",
)

KNOWN_TARGET_GUIDS = {
    "845b5427-97d9-4959-8bb2-8b364fe0ad4f": "ASUS_ProfileData_DXE",
    "899407d7-99fe-43d8-9a21-79ec328cac21": "AMI_Main_Setup_DXE",
    "2848a12f-3f86-47c7-81d8-d3fd47b205b2": "AMD_CBS_RPL_DXE",
    "442ba91e-b0a8-499f-94f7-2e922c9aae0d": "AMD_AOD_RPL_DXE",
    "bbb77cb9-762d-436c-ac40-8ee4901c3446": "AMD_PBS_DXE",
}

APU_VARSTORE_REGEX = re.compile(r"(phx|stx|krk|phoenix|strix|kraken)", re.I)

VENDOR_BIOS_SEARCH_HOTKEYS = {
    "asus": "F9 (ASUS UEFI Search)",
    "msi": "Ctrl+F (MSI Click BIOS Search)",
    "gigabyte": "Alt+F / Search Tab (Gigabyte UEFI Search)",
    "asrock": "F4 (ASRock UEFI Search)",
    "auto": "ASUS: F9 | MSI: Ctrl+F | Gigabyte: Alt+F | ASRock: F4",
}

# Canonical 11-VarStore HII IFR VarStore <-> ASUS $ProfileData(<STRUCT>) .CMO section mapping
# plus short CLI aliases (OCMR, CBS, AOD, PBS, Setup).
HII_TO_CMO_VARSTORE_MAP: Dict[str, str] = {
    "Setup": "SETUP_DATA",
    "VARSTORE_OCMR_SETTINGS_NAME": "VARSTORE_OCMR_SETTINGS",
    "AmdSetupRPL": "CBS_CONFIG",
    "AodSetupRpl": "AOD_CONFIG_RPL",
    "AMD_PBS_SETUP": "AMD_PBS_SETUP_OPTION",
    "AsusQFanSetupData": "ASUS_QFAN_SETUP_DATA",
    "SetupLedData": "SETUP_LED_DATA",
    "UsbSupport": "USB_SUPPORT_SETUP",
    "NetworkStackVar": "NETWORK_STACK",
    "AsusHwmSetupOneof": "ASUS_HWM_SETUP_ONEOF",
    "AMITSESETUP": "AMITSESETUP",
}

VARSTORE_ALIAS_TO_CMO_MAP: Dict[str, str] = {
    **HII_TO_CMO_VARSTORE_MAP,
    "OCMR": "VARSTORE_OCMR_SETTINGS",
    "CBS": "CBS_CONFIG",
    "AOD": "AOD_CONFIG_RPL",
    "PBS": "AMD_PBS_SETUP_OPTION",
    "SETUP_DATA": "SETUP_DATA",
    "VARSTORE_OCMR_SETTINGS": "VARSTORE_OCMR_SETTINGS",
    "CBS_CONFIG": "CBS_CONFIG",
    "AOD_CONFIG_RPL": "AOD_CONFIG_RPL",
    "AMD_PBS_SETUP_OPTION": "AMD_PBS_SETUP_OPTION",
    "ASUS_QFAN_SETUP_DATA": "ASUS_QFAN_SETUP_DATA",
    "SETUP_LED_DATA": "SETUP_LED_DATA",
    "USB_SUPPORT_SETUP": "USB_SUPPORT_SETUP",
    "NETWORK_STACK": "NETWORK_STACK",
    "ASUS_HWM_SETUP_ONEOF": "ASUS_HWM_SETUP_ONEOF",
}

CMO_TO_HII_VARSTORE_MAP: Dict[str, str] = {
    cmo_sec: hii_vs for hii_vs, cmo_sec in HII_TO_CMO_VARSTORE_MAP.items()
}

_VARSTORE_ALIAS_LOWER_MAP: Dict[str, str] = {
    k.lower(): v for k, v in VARSTORE_ALIAS_TO_CMO_MAP.items()
}

_ARRAY_REPEAT_TOKEN_RE = re.compile(
    r"(?:\b(Core|CCD|UsbEmu|Port|P-?State|Rank|DIMM|Channel|Root\s*Port|GPP\s*Port|Fan\s*Step|Mass\s*Storage\s*Device)"
    r"(\s*#?\s*)(\d+)\b|\b([PR])([0-3])\b)",
    re.I,
)


def resolve_cmo_varstore_name(name: Optional[str]) -> Optional[str]:
    """Resolve an HII VarStore name (including CamelCase) or short alias (OCMR/CBS/AOD) to canonical .CMO section."""
    if not name:
        return None
    s = str(name).strip()
    if not s:
        return None
    if s in VARSTORE_ALIAS_TO_CMO_MAP:
        return VARSTORE_ALIAS_TO_CMO_MAP[s]
    return _VARSTORE_ALIAS_LOWER_MAP.get(s.lower())


def resolve_hii_varstore_name(name: Optional[str]) -> Optional[str]:
    """Resolve a .CMO section name or short alias back to its primary HII IFR VarStore name."""
    cmo = resolve_cmo_varstore_name(name)
    if cmo and cmo in CMO_TO_HII_VARSTORE_MAP:
        return CMO_TO_HII_VARSTORE_MAP[cmo]
    return None


def _normalize_prompt_key(prompt: str) -> str:
    return " ".join((prompt or "").strip().lower().split())


def parse_asus_settings_txt(raw_bytes: bytes) -> Dict[str, Any]:
    """
    Decode ASUS Ctrl+F2 `1_setting.txt` (UTF-16LE FF FE BOM or UTF-8) into structured
    prompt -> current option label mappings for runtime CPU-generation visibility checks.
    """
    if not raw_bytes:
        return {"timestamp": None, "line_count": 0, "entry_count": 0, "entries": [], "by_prompt_norm": {}}
    if raw_bytes.startswith(b"\xff\xfe"):
        txt = raw_bytes[2:].decode("utf-16-le", errors="replace")
    elif raw_bytes.startswith(b"\xfe\xff"):
        txt = raw_bytes[2:].decode("utf-16-be", errors="replace")
    elif b"\x00" in raw_bytes[:64]:
        txt = raw_bytes.decode("utf-16-le", errors="replace")
    else:
        txt = raw_bytes.decode("utf-8", errors="replace")
    txt = txt.lstrip("\ufeff").replace("\x00", "")

    timestamp: Optional[str] = None
    entries: List[Dict[str, str]] = []
    by_norm: Dict[str, List[str]] = {}
    non_empty_lines = 0

    for raw_ln in txt.splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        non_empty_lines += 1
        if timestamp is None and re.match(r"^\[\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}\]$", ln):
            timestamp = ln.strip("[]")
            continue
        m = re.match(r"^(.*?)\s*\[([^\]]*)\]\s*$", ln)
        if m and m.group(1).strip():
            p_txt = m.group(1).strip()
            v_txt = m.group(2).strip()
            entries.append({"prompt": p_txt, "current_label": v_txt})
            by_norm.setdefault(_normalize_prompt_key(p_txt), []).append(v_txt)

    return {
        "timestamp": timestamp,
        "line_count": non_empty_lines,
        "entry_count": len(entries),
        "entries": entries,
        "by_prompt_norm": by_norm,
    }


def _build_array_compaction_template(prompt: str, breadcrumb: str = "") -> Optional[str]:
    """Return normalized array-family key if `prompt` belongs to a multi-index hardware array, else None."""
    if not _ARRAY_REPEAT_TOKEN_RE.search(prompt or ""):
        return None

    def _sub(m: re.Match[str]) -> str:
        if m.group(1) is not None:
            return f"{m.group(1).lower()}{m.group(2)}<N>"
        return f"{m.group(4).upper()}<N>"

    norm_p = _ARRAY_REPEAT_TOKEN_RE.sub(_sub, prompt or "")
    norm_b = _ARRAY_REPEAT_TOKEN_RE.sub(_sub, breadcrumb or "")
    return f"{_normalize_prompt_key(norm_b)}||{_normalize_prompt_key(norm_p)}"


def compact_repeated_questions(
    items: List[Dict[str, Any]],
    keep_head: int = 2,
) -> List[Dict[str, Any]]:
    """
    Collapse repetitive multi-core (Core 2..63), P-state/Rank (P2..P3 / R2..R3),
    USB emulation (UsbEmu3..32), and chipset port (Port 3..20) entries while preserving
    the first `keep_head` (default 2) concrete representatives and 100% of unique schemas.
    """
    seen_counts: Dict[Tuple[str, str, str], int] = {}
    last_kept: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    out: List[Dict[str, Any]] = []

    for item in items:
        tmpl = _build_array_compaction_template(
            str(item.get("prompt") or item.get("field") or ""),
            str(item.get("breadcrumb") or ""),
        )
        if tmpl is None:
            out.append(item)
            continue
        vs_key = str(item.get("cmo_section") or item.get("varstore") or "")
        op_key = str(item.get("op") or item.get("type") or "")
        g_key = (vs_key, op_key, tmpl)
        cnt = seen_counts.get(g_key, 0) + 1
        seen_counts[g_key] = cnt
        if cnt <= keep_head:
            cloned = dict(item)
            last_kept[g_key] = cloned
            out.append(cloned)
        else:
            rep = last_kept[g_key]
            rep["compacted_extra_repeats"] = int(rep.get("compacted_extra_repeats", 0)) + 1
    return out


# ---------------------------------------------------------------------------
# 1. LZMA Guided Section & _FVH / FFSv2 Unpacking
# ---------------------------------------------------------------------------

def _decompress_lzma_stream(buf: bytes) -> Optional[bytes]:
    if len(buf) < 14:
        return None
    for fmt in (lzma.FORMAT_ALONE, lzma.FORMAT_AUTO):
        try:
            return lzma.decompress(buf, format=fmt)
        except lzma.LZMAError:
            try:
                dec = lzma.LZMADecompressor(format=fmt)
                out = dec.decompress(buf)
                if dec.eof and len(out) > 0:
                    return out
            except lzma.LZMAError:
                continue
    return None


def unpack_lzma_guided_sections(blob: bytes) -> List[Dict[str, Any]]:
    """Scan binary image for UEFI LZMA_CUSTOM_DECOMPRESS guided FFSv2 sections."""
    results: List[Dict[str, Any]] = []
    pos = 0
    while True:
        hit = blob.find(LZMA_CUSTOM_GUID_LE, pos)
        if hit == -1:
            break
        pos = hit + 1
        for hdr_off in (4, 8):
            sec_start = hit - hdr_off
            if sec_start < 0 or hit + 20 > len(blob):
                continue
            sec_type = blob[sec_start + (3 if hdr_off == 4 else 7)]
            if sec_type != 0x02:  # EFI_SECTION_GUID_DEFINED
                continue
            data_off = struct.unpack_from("<H", blob, hit + 16)[0]
            if hdr_off == 4:
                sec_size = struct.unpack_from("<I", blob, sec_start)[0] & 0xFFFFFF
                if sec_size == 0xFFFFFF:
                    continue
            else:
                if (struct.unpack_from("<I", blob, sec_start)[0] & 0xFFFFFF) != 0xFFFFFF:
                    continue
                sec_size = struct.unpack_from("<I", blob, sec_start + 4)[0]
            if data_off < hdr_off + 20 or sec_size <= data_off or sec_start + sec_size > len(blob):
                continue
            lzma_payload = blob[sec_start + data_off : sec_start + sec_size]
            dec = _decompress_lzma_stream(lzma_payload)
            if dec:
                results.append(
                    {
                        "offset": sec_start,
                        "compressed_size": len(lzma_payload),
                        "decompressed_size": len(dec),
                        "data": dec,
                    }
                )
                break
    return results


def _parse_ffs_sections(f_body: bytes) -> Dict[str, Any]:
    """Walk 4-byte-aligned EFI_COMMON_SECTION_HEADER entries inside an FFS file body."""
    ui_name = ""
    pe_bytes: Optional[bytes] = None
    pe_type = ""
    nested_fvs: List[bytes] = []
    nested_lzma: List[bytes] = []

    s_off = 0
    n = len(f_body)
    while s_off + 4 <= n:
        s_off = (s_off + 3) & ~3
        if s_off + 4 > n:
            break
        s_size = f_body[s_off] | (f_body[s_off + 1] << 8) | (f_body[s_off + 2] << 16)
        s_type = f_body[s_off + 3]
        hdr_sz = 4
        if s_size == 0xFFFFFF:
            if s_off + 8 > n:
                break
            s_size = struct.unpack_from("<I", f_body, s_off + 4)[0]
            hdr_sz = 8
        if s_size < hdr_sz or s_off + s_size > n:
            break
        sec_data = f_body[s_off + hdr_sz : s_off + s_size]
        if s_type == 0x15:  # EFI_SECTION_USER_INTERFACE
            ui_name = sec_data.decode("utf-16le", errors="ignore").split("\x00")[0].strip()
        elif s_type == 0x10 and pe_bytes is None:  # EFI_SECTION_PE32
            pe_bytes = sec_data
            pe_type = "PE32+"
        elif s_type == 0x12 and pe_bytes is None:  # EFI_SECTION_TE
            pe_bytes = sec_data
            pe_type = "TE"
        elif s_type == 0x17:  # EFI_SECTION_FIRMWARE_VOLUME_IMAGE
            nested_fvs.append(sec_data)
        elif s_type == 0x02 and len(sec_data) > 20 and sec_data[:16] == LZMA_CUSTOM_GUID_LE:
            data_off = struct.unpack_from("<H", sec_data, 16)[0]
            rel_off = max(20, data_off - hdr_sz)
            dec = _decompress_lzma_stream(sec_data[rel_off:])
            if dec:
                nested_lzma.append(dec)
        s_off += s_size

    return {
        "ui_name": ui_name,
        "pe_bytes": pe_bytes,
        "pe_type": pe_type,
        "nested_fvs": nested_fvs,
        "nested_lzma": nested_lzma,
    }


def walk_firmware_volumes(image_bytes: bytes) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Unpack all outer, LZMA-compressed, and nested _FVH Firmware Volumes and enumerate FFSv2 modules."""
    queue: List[Tuple[str, bytes]] = [("outer_image", image_bytes)]
    lzma_top = unpack_lzma_guided_sections(image_bytes)
    for idx, lz in enumerate(lzma_top):
        queue.append((f"lzma_fv_{idx}@0x{lz['offset']:X}", lz["data"]))

    seen_fv_hashes: Set[str] = set()
    modules: List[Dict[str, Any]] = []
    fv_count = 0

    while queue:
        src_label, blob = queue.pop(0)
        search_pos = 0
        while True:
            fvh_pos = blob.find(b"_FVH", search_pos)
            if fvh_pos == -1:
                break
            search_pos = fvh_pos + 4
            fv_start = fvh_pos - 40
            if fv_start < 0 or fv_start + 56 > len(blob):
                continue
            fv_len = struct.unpack_from("<Q", blob, fv_start + 32)[0]
            hdr_len = struct.unpack_from("<H", blob, fv_start + 48)[0]
            if hdr_len < 56 or fv_len <= hdr_len or fv_len > 128 * 1024 * 1024:
                continue
            fv_end = min(len(blob), fv_start + fv_len)
            fv_slice = blob[fv_start:fv_end]
            fv_hash = hashlib.sha256(fv_slice).hexdigest()
            if fv_hash in seen_fv_hashes:
                continue
            seen_fv_hashes.add(fv_hash)
            fv_count += 1

            off = fv_start + hdr_len
            while off + 24 <= fv_end:
                off = (off + 7) & ~7
                if off + 24 > fv_end:
                    break
                hdr = blob[off : off + 24]
                if hdr == b"\xff" * 24 or hdr == b"\x00" * 24:
                    break
                f_guid = str(uuid.UUID(bytes_le=hdr[:16]))
                f_type = hdr[18]
                f_attr = hdr[19]
                f_size = hdr[20] | (hdr[21] << 8) | (hdr[22] << 16)
                ffs_hdr_sz = 24
                if f_size == 0xFFFFFF and (f_attr & 0x01):
                    if off + 32 > fv_end:
                        break
                    f_size = struct.unpack_from("<Q", blob, off + 24)[0]
                    ffs_hdr_sz = 32
                if f_size < ffs_hdr_sz or off + f_size > fv_end:
                    break
                if f_type != 0xF0:  # Skip FFS pad files (0xF0)
                    f_body = blob[off + ffs_hdr_sz : off + f_size]
                    sec_info = _parse_ffs_sections(f_body)
                    for nfv_i, nfv in enumerate(sec_info["nested_fvs"]):
                        queue.append((f"{src_label}/nested_fv_{f_guid[:8]}_{nfv_i}", nfv))
                    for nlz_i, nlz in enumerate(sec_info["nested_lzma"]):
                        queue.append((f"{src_label}/nested_lzma_{f_guid[:8]}_{nlz_i}", nlz))
                    modules.append(
                        {
                            "fv_source": src_label,
                            "fv_offset": f"0x{off - fv_start:X}",
                            "guid": f_guid,
                            "ffs_type": f_type,
                            "ffs_size": f_size,
                            "ui_name": sec_info["ui_name"],
                            "pe_bytes": sec_info["pe_bytes"],
                            "pe_type": sec_info["pe_type"],
                            "raw_body": f_body,
                        }
                    )
                off += f_size

    stats = {
        "image_bytes": len(image_bytes),
        "image_sha256": hashlib.sha256(image_bytes).hexdigest(),
        "top_lzma_sections": len(lzma_top),
        "firmware_volumes_parsed": fv_count,
        "ffs_modules_parsed": len(modules),
    }
    return modules, stats


# ---------------------------------------------------------------------------
# 2. Pure-Python HII String Package (0x04) & Forms IFR Package (0x02) Parser
# ---------------------------------------------------------------------------

def parse_hii_string_package(pkg: bytes) -> Dict[int, str]:
    """Decode UEFI HII String Package (EFI_HII_PACKAGE_STRINGS, type 0x04) for English locales."""
    if len(pkg) < 48 or (pkg[3] & 0x7F) != 0x04:
        return {}
    str_info_off = struct.unpack_from("<I", pkg, 8)[0]
    if str_info_off < 46 or str_info_off >= len(pkg):
        return {}
    lang = pkg[46:str_info_off].split(b"\x00")[0].decode("ascii", errors="ignore")
    if not lang.lower().startswith("en"):
        return {}

    strings: Dict[int, str] = {0: ""}
    str_id = 1
    pos = str_info_off
    n = len(pkg)
    while pos < n:
        bt = pkg[pos]
        if bt == 0x00:  # EFI_HII_SIBT_END
            break
        elif bt == 0x10:  # SCSU
            end = pkg.find(b"\x00", pos + 1)
            if end == -1:
                break
            strings[str_id] = pkg[pos + 1 : end].decode("latin1")
            str_id += 1
            pos = end + 1
        elif bt == 0x11:  # SCSU_FONT
            end = pkg.find(b"\x00", pos + 2)
            if end == -1:
                break
            strings[str_id] = pkg[pos + 2 : end].decode("latin1")
            str_id += 1
            pos = end + 1
        elif bt == 0x12:  # SCSU_COUNT
            if pos + 2 > n:
                break
            cnt = pkg[pos + 1]
            pos += 2
            for _ in range(cnt):
                end = pkg.find(b"\x00", pos)
                if end == -1:
                    pos = n
                    break
                strings[str_id] = pkg[pos:end].decode("latin1")
                str_id += 1
                pos = end + 1
        elif bt == 0x14:  # UCS2
            p = pos + 1
            while p + 1 < n and (pkg[p] != 0 or pkg[p + 1] != 0):
                p += 2
            strings[str_id] = pkg[pos + 1 : p].decode("utf-16le", errors="replace")
            str_id += 1
            pos = p + 2
        elif bt == 0x15:  # UCS2_FONT
            p = pos + 2
            while p + 1 < n and (pkg[p] != 0 or pkg[p + 1] != 0):
                p += 2
            strings[str_id] = pkg[pos + 2 : p].decode("utf-16le", errors="replace")
            str_id += 1
            pos = p + 2
        elif bt == 0x16:  # UCS2_COUNT
            if pos + 2 > n:
                break
            cnt = pkg[pos + 1]
            p = pos + 2
            for _ in range(cnt):
                sp = p
                while p + 1 < n and (pkg[p] != 0 or pkg[p + 1] != 0):
                    p += 2
                strings[str_id] = pkg[sp:p].decode("utf-16le", errors="replace")
                str_id += 1
                p += 2
            pos = p
        elif bt == 0x20:  # DUPLICATE
            if pos + 3 > n:
                break
            dup_id = struct.unpack_from("<H", pkg, pos + 1)[0]
            strings[str_id] = strings.get(dup_id, "")
            str_id += 1
            pos += 3
        elif bt == 0x21:  # SKIP2
            if pos + 3 > n:
                break
            str_id += struct.unpack_from("<H", pkg, pos + 1)[0]
            pos += 3
        elif bt == 0x22:  # SKIP1
            if pos + 2 > n:
                break
            str_id += pkg[pos + 1]
            pos += 2
        elif bt == 0x30:  # EXT1
            if pos + 3 > n or pkg[pos + 2] == 0:
                break
            pos += pkg[pos + 2]
        elif bt == 0x31:  # EXT2
            if pos + 4 > n:
                break
            step = struct.unpack_from("<H", pkg, pos + 2)[0]
            if step == 0:
                break
            pos += step
        elif bt == 0x32:  # EXT4
            if pos + 6 > n:
                break
            step = struct.unpack_from("<I", pkg, pos + 2)[0]
            if step == 0:
                break
            pos += step
        else:
            break
    return strings


def _extract_best_en_strings(f_body: bytes) -> Dict[int, str]:
    """Select the largest English HII String Package inside an FFS module."""
    best: Dict[int, str] = {}
    for needle in (b"en-US\x00", b"en\x00"):
        p = 0
        while True:
            idx = f_body.find(needle, p)
            if idx == -1:
                break
            p = idx + len(needle)
            pkg_start = idx - 46
            if pkg_start >= 0 and (f_body[pkg_start + 3] & 0x7F) == 0x04:
                pkg_len = (
                    f_body[pkg_start]
                    | (f_body[pkg_start + 1] << 8)
                    | (f_body[pkg_start + 2] << 16)
                )
                if 48 <= pkg_len <= len(f_body) - pkg_start:
                    s = parse_hii_string_package(f_body[pkg_start : pkg_start + pkg_len])
                    if len(s) > len(best):
                        best = s
        if best:
            break
    return best


def _is_ascii_ident_bytes(b: bytes) -> bool:
    return bool(b) and all((65 <= c <= 90) or (97 <= c <= 122) or (48 <= c <= 57) or c == 95 for c in b)


def parse_hii_ifr_package(
    pkg: bytes,
    strings: Dict[int, str],
    ffs_guid: str = "",
    ui_name: str = "",
) -> Dict[str, Any]:
    """Decode UEFI HII Forms IFR Package (type 0x02) with scope-stack breadcrumbs."""
    pos = 4
    n = len(pkg)
    formset_guid = ""
    formset_title = ""
    formset_help = ""
    varstores: Dict[int, Dict[str, Any]] = {}
    form_titles: Dict[int, str] = {}
    form_parents: Dict[int, Tuple[int, str]] = {}
    form_ref_links: Dict[int, List[Tuple[int, str, bool]]] = {}

    scope_stack: List[Tuple[int, Any]] = []
    questions: List[Dict[str, Any]] = []

    def _active_form_id() -> int:
        for op_c, payload in reversed(scope_stack):
            if op_c in (0x01, 0x5D):
                return payload
        return 0

    def _active_question() -> Optional[Dict[str, Any]]:
        for op_c, payload in reversed(scope_stack):
            if op_c in (0x05, 0x06, 0x07, 0x1C):
                return payload
        return None

    def _suppress_depth() -> int:
        return sum(1 for op_c, _ in scope_stack if op_c == 0x0A)

    def _s(sid: int) -> str:
        return strings.get(sid, f"STR_{sid}").replace("\r", " ").replace("\n", " ").strip()

    while pos + 2 <= n:
        op = pkg[pos]
        raw_len = pkg[pos + 1]
        length = raw_len & 0x7F
        scope = (raw_len >> 7) & 1
        if length < 2 or pos + length > n:
            break
        body = pkg[pos : pos + length]
        pushed_obj: Any = None

        if op == 0x0E and length >= 22:  # EFI_IFR_FORM_SET
            formset_guid = str(uuid.UUID(bytes_le=body[2:18]))
            fs_tid, fs_hid = struct.unpack_from("<HH", body, 18)
            formset_title = _s(fs_tid)
            formset_help = _s(fs_hid)
            pushed_obj = formset_title

        elif op in (0x01, 0x5D) and length >= 6:  # EFI_IFR_FORM / EFI_IFR_FORM_MAP
            fid, tid = struct.unpack_from("<HH", body, 2)
            form_titles[fid] = _s(tid) or f"Form_{fid}"
            pushed_obj = fid

        elif op == 0x0F and length >= 15:  # EFI_IFR_REF (submenu Goto link)
            prompt_id = struct.unpack_from("<H", body, 2)[0]
            target_fid = struct.unpack_from("<H", body, 13)[0]
            cur_fid = _active_form_id()
            ref_suppressed = _suppress_depth() > 0
            if target_fid != cur_fid:
                ref_lbl = _s(prompt_id)
                form_ref_links.setdefault(target_fid, []).append((cur_fid, ref_lbl, ref_suppressed))
                if target_fid not in form_parents or (not ref_suppressed and all(s for _, _, s in form_ref_links[target_fid][:-1])):
                    form_parents[target_fid] = (cur_fid, ref_lbl)

        elif op == 0x24 and length >= 23:  # EFI_IFR_VARSTORE
            vs_guid = str(uuid.UUID(bytes_le=body[2:18]))
            vs_id, vs_sz = struct.unpack_from("<HH", body, 18)
            vs_name = body[22:].split(b"\x00")[0].decode("ascii", errors="ignore")
            varstores[vs_id] = {
                "id": vs_id,
                "name": vs_name,
                "cmo_section": resolve_cmo_varstore_name(vs_name),
                "guid": vs_guid,
                "size": vs_sz,
            }

        elif op == 0x26 and length >= 25:  # EFI_IFR_VARSTORE_EFI
            vs_id = struct.unpack_from("<H", body, 2)[0]
            vs_guid = str(uuid.UUID(bytes_le=body[4:20]))
            # Distinguish UEFI 2.3.1+ (Size @+24, Name @+26) vs legacy UEFI 2.1 (Name @+24)
            if length >= 27 and (not _is_ascii_ident_bytes(body[24:26]) or b"\x00" in body[24:26]):
                vs_sz = struct.unpack_from("<H", body, 24)[0]
                vs_name = body[26:].split(b"\x00")[0].decode("ascii", errors="ignore")
            else:
                vs_sz = 0
                vs_name = body[24:].split(b"\x00")[0].decode("ascii", errors="ignore")
            eff_vs_name = vs_name or f"EFI_{vs_id}"
            varstores[vs_id] = {
                "id": vs_id,
                "name": eff_vs_name,
                "cmo_section": resolve_cmo_varstore_name(eff_vs_name),
                "guid": vs_guid,
                "size": vs_sz,
            }

        elif op in (0x05, 0x06, 0x07, 0x1C) and length >= 13:
            prompt_id, help_id, q_id, vs_id, var_off, q_flags = struct.unpack_from("<HHHHHB", body, 2)
            vs_meta = varstores.get(vs_id, {"name": f"VS_{vs_id}", "cmo_section": None, "guid": "", "size": 0})
            op_name = {0x05: "OneOf", 0x06: "CheckBox", 0x07: "Numeric", 0x1C: "String"}[op]
            width = 1
            min_v: Optional[int] = None
            max_v: Optional[int] = None
            step_v: Optional[int] = None

            min_chars_v: Optional[int] = None
            max_chars_v: Optional[int] = None

            if op in (0x05, 0x07) and length >= 14:
                flags = body[13]
                sz_code = flags & 0x03
                width = {0: 1, 1: 2, 2: 4, 3: 8}[sz_code]
                if op == 0x07:
                    fmt = {0: "<BBB", 1: "<HHH", 2: "<III", 3: "<QQQ"}[sz_code]
                    if length >= 14 + struct.calcsize(fmt):
                        min_v, max_v, step_v = struct.unpack_from(fmt, body, 14)
            elif op == 0x1C and length >= 16:
                min_chars = body[13]
                max_chars = body[14]
                min_v = min_chars
                max_v = max_chars
                min_chars_v = min_chars
                max_chars_v = max_chars
                # AMI/EDK2 VFR emits max_chars=20 (or 19) for 40-byte UINT16 String[20] buffers.
                if max_chars in (0, 19, 20):
                    width = 40
                else:
                    width = (max_chars + 1) * 2

            direct_sup = _suppress_depth() > 0
            q_entry: Dict[str, Any] = {
                "op": op_name,
                "prompt": _s(prompt_id),
                "help": _s(help_id)[:240],
                "question_id": q_id,
                "question_id_hex": f"0x{q_id:04X}",
                "form_id": _active_form_id(),
                "varstore_id": vs_id,
                "varstore": vs_meta["name"],
                "cmo_section": vs_meta.get("cmo_section") or resolve_cmo_varstore_name(vs_meta["name"]),
                "varstore_guid": vs_meta["guid"],
                "varstore_size": vs_meta["size"],
                "offset": var_off,
                "offset_hex": f"0x{var_off:04X}",
                "width": width,
                "question_flags": q_flags,
                "direct_suppressed": direct_sup,
                "parent_form_suppressed": False,
                "suppressed": direct_sup,
                "min": min_v,
                "max": max_v,
                "step": step_v,
                "options": [],
                "ffs_guid": ffs_guid,
                "module_ui": ui_name,
                "formset_guid": formset_guid,
                "formset_title": formset_title,
            }
            if max_chars_v is not None:
                q_entry["min_chars"] = min_chars_v
                q_entry["max_chars"] = max_chars_v
            questions.append(q_entry)
            pushed_obj = q_entry

        elif op == 0x09 and length >= 7:  # EFI_IFR_ONE_OF_OPTION
            cur_q = _active_question()
            if cur_q is not None:
                opt_sid, opt_flags, opt_type = struct.unpack_from("<HBB", body, 2)
                val: Optional[int] = None
                if opt_type == 0 and length >= 7:
                    val = body[6]
                elif opt_type == 1 and length >= 8:
                    val = struct.unpack_from("<H", body, 6)[0]
                elif opt_type == 2 and length >= 10:
                    val = struct.unpack_from("<I", body, 6)[0]
                elif opt_type == 3 and length >= 14:
                    val = struct.unpack_from("<Q", body, 6)[0]
                cur_q["options"].append(
                    {
                        "label": _s(opt_sid),
                        "value": val,
                        "is_default": bool(opt_flags & 0x10),
                    }
                )

        if scope:
            scope_stack.append((op, pushed_obj))
        elif op == 0x29 and scope_stack:  # EFI_IFR_END
            scope_stack.pop()

        pos += length

    # Build hierarchical breadcrumb for each FormId
    def _build_breadcrumb(fid: int) -> str:
        chain: List[str] = []
        visited: Set[int] = set()
        cur = fid
        while cur and cur not in visited:
            visited.add(cur)
            title = form_titles.get(cur, "")
            if title:
                chain.append(title)
            if cur in form_parents:
                parent_id, ref_lbl = form_parents[cur]
                if not title and ref_lbl:
                    chain.append(ref_lbl)
                cur = parent_id
            else:
                break
        chain.reverse()
        if formset_title and (not chain or chain[0] != formset_title):
            chain.insert(0, formset_title)
        return " > ".join(p for p in chain if p)

    form_suppressed_cache: Dict[int, bool] = {}

    def _is_form_parent_suppressed(fid: int, trail: Optional[Set[int]] = None) -> bool:
        if fid in form_suppressed_cache:
            return form_suppressed_cache[fid]
        links = form_ref_links.get(fid)
        if not links:
            form_suppressed_cache[fid] = False
            return False
        seen = set(trail) if trail else set()
        if fid in seen:
            return False
        seen.add(fid)
        all_sup = all(
            edge_sup or _is_form_parent_suppressed(parent_id, seen)
            for parent_id, _, edge_sup in links
        )
        form_suppressed_cache[fid] = all_sup
        return all_sup

    # Cross-check EFI_IFR_STRING widths against adjacent VarStore offsets & total VarStore size
    offsets_by_vs: Dict[int, List[int]] = {}
    for q in questions:
        offsets_by_vs.setdefault(q["varstore_id"], []).append(q["offset"])
    sorted_offsets_by_vs = {vid: sorted(set(offs)) for vid, offs in offsets_by_vs.items()}

    for q in questions:
        fid = q["form_id"]
        q["form_title"] = form_titles.get(fid, "")
        q["breadcrumb"] = _build_breadcrumb(fid)
        parent_sup = _is_form_parent_suppressed(fid)
        q["parent_form_suppressed"] = parent_sup
        q["suppressed"] = bool(q["direct_suppressed"] or parent_sup)
        if q["op"] == "String":
            mc = q.get("max_chars") or 0
            if mc > 0:
                raw_array_bytes = mc * 2
                vs_offs = sorted_offsets_by_vs.get(q["varstore_id"], [])
                next_offs = [o for o in vs_offs if o > q["offset"]]
                if next_offs and raw_array_bytes <= (next_offs[0] - q["offset"]) < q["width"]:
                    q["width"] = raw_array_bytes
                elif q["varstore_size"] and (q["offset"] + q["width"]) > q["varstore_size"] >= (q["offset"] + raw_array_bytes):
                    q["width"] = raw_array_bytes
        del q["varstore_id"]

    return {
        "ffs_guid": ffs_guid,
        "module_ui": ui_name,
        "formset_guid": formset_guid,
        "formset_title": formset_title,
        "formset_help": formset_help,
        "varstores": list(varstores.values()),
        "form_count": len(form_titles),
        "questions": questions,
    }


def extract_hii_database(
    image_bytes: bytes,
    filter_apu: bool = False,
    active_varstores: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """Extract all English HII String + IFR FormSet packages across unpacked firmware modules."""
    modules, fw_stats = walk_firmware_volumes(image_bytes)
    formsets: List[Dict[str, Any]] = []
    all_questions: List[Dict[str, Any]] = []

    for mod in modules:
        f_body: bytes = mod["raw_body"]
        if b"en-US\x00" not in f_body and b"en\x00" not in f_body:
            continue
        en_strings = _extract_best_en_strings(f_body)
        if not en_strings:
            continue

        fp = 0
        nb = len(f_body)
        while fp + 8 < nb:
            if (f_body[fp + 3] & 0x7F) == 0x02 and f_body[fp + 4] == 0x0E and (f_body[fp + 5] & 0x80):
                pkg_len = f_body[fp] | (f_body[fp + 1] << 8) | (f_body[fp + 2] << 16)
                if 16 < pkg_len <= nb - fp:
                    fs_parsed = parse_hii_ifr_package(
                        f_body[fp : fp + pkg_len],
                        en_strings,
                        ffs_guid=mod["guid"],
                        ui_name=mod["ui_name"],
                    )
                    qs = fs_parsed["questions"]
                    if filter_apu:
                        qs = [
                            q
                            for q in qs
                            if not APU_VARSTORE_REGEX.search(q["varstore"])
                            and not APU_VARSTORE_REGEX.search(q["formset_title"])
                        ]
                    if active_varstores:
                        resolved_active_cmo = {
                            c for c in (resolve_cmo_varstore_name(v) for v in active_varstores) if c
                        }
                        lower_active = {v.lower() for v in active_varstores}
                        qs = [
                            q
                            for q in qs
                            if q["varstore"] in active_varstores
                            or q["varstore"].lower() in lower_active
                            or (q.get("cmo_section") and q["cmo_section"] in resolved_active_cmo)
                        ]
                    if qs:
                        fs_summary = dict(fs_parsed)
                        fs_summary["string_count"] = len(en_strings)
                        fs_summary["question_count"] = len(qs)
                        del fs_summary["questions"]
                        formsets.append(fs_summary)
                        all_questions.extend(qs)
                    fp += pkg_len
                    continue
            fp += 1

    return {
        "firmware_stats": fw_stats,
        "filter_apu": filter_apu,
        "varstore_cmo_map": dict(HII_TO_CMO_VARSTORE_MAP),
        "formset_count": len(formsets),
        "question_count": len(all_questions),
        "formsets": formsets,
        "questions": all_questions,
    }


# ---------------------------------------------------------------------------
# 3. DXE PE32+ Extractor for REA MCP (`open_binary`)
# ---------------------------------------------------------------------------

def _count_asus_0x68_descriptors(pe_bytes: bytes) -> int:
    cnt = 0
    pos = 0
    while True:
        idx = pe_bytes.find(OCMR_GUID_LE, pos)
        if idx == -1:
            break
        pos = idx + 1
        ent = idx - 12
        if 0 <= ent and ent + 0x68 <= len(pe_bytes):
            vals = struct.unpack_from("<26I", pe_bytes, ent)
            if vals[16] in (1, 2, 4, 8) and vals[19] > 0 and vals[20] > 0 and 0 < vals[14] <= 0x20000:
                cnt += 1
    return cnt


def _sanitize_filename(s: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("_")
    return cleaned[:48] or "module"


def extract_target_dxe_modules(
    image_bytes: bytes,
    out_dir: pathlib.Path,
    pattern: Optional[str] = None,
    all_pe: bool = False,
    source_path_str: str = "<memory>",
) -> Dict[str, Any]:
    """Extract target PE32+/TE DXE modules and write dxe_manifest.json for REA MCP analysis."""
    modules, fw_stats = walk_firmware_volumes(image_bytes)
    out_dir_res = out_dir.resolve()
    out_dir_res.mkdir(parents=True, exist_ok=True)

    user_re = re.compile(pattern, re.I) if pattern else None
    extracted: List[Dict[str, Any]] = []
    seen_pe_hashes: Set[str] = set()

    for mod in modules:
        pe_bytes: Optional[bytes] = mod["pe_bytes"]
        if not pe_bytes:
            continue
        f_body: bytes = mod["raw_body"]
        ui_name: str = mod["ui_name"]
        f_guid: str = mod["guid"]

        matched_reasons: List[str] = []
        if all_pe:
            matched_reasons.append("all_pe")
        if user_re is not None:
            if (
                user_re.search(ui_name)
                or user_re.search(f_guid)
                or user_re.search(f_body.decode("latin1", errors="ignore"))
            ):
                matched_reasons.append(f"regex:{pattern}")
        else:
            if f_guid in KNOWN_TARGET_GUIDS:
                matched_reasons.append(f"known_guid:{KNOWN_TARGET_GUIDS[f_guid]}")
            ui_low = ui_name.lower()
            for kw in DEFAULT_DXE_UI_KEYWORDS:
                if kw in ui_low:
                    matched_reasons.append(f"ui:{kw}")
                    break
            for marker in DEFAULT_DXE_BODY_MARKERS:
                if marker in f_body:
                    matched_reasons.append(f"marker:{marker.decode('ascii', 'ignore')}")

        if not matched_reasons:
            continue

        pe_sha = hashlib.sha256(pe_bytes).hexdigest()
        if pe_sha in seen_pe_hashes:
            continue
        seen_pe_hashes.add(pe_sha)

        label = _sanitize_filename(ui_name or KNOWN_TARGET_GUIDS.get(f_guid, f_guid))
        ext = ".te" if mod["pe_type"] == "TE" else ".efi"
        fname = f"{len(extracted):02d}_{label}_{f_guid[:8]}{ext}"
        pe_path = out_dir_res / fname
        pe_path.write_bytes(pe_bytes)

        has_strings = (b"en-US\x00" in f_body) or (b"en\x00" in f_body)
        has_forms = False
        if has_strings:
            # Quick check for Forms package header (type 0x02 + FormSet 0x0E)
            for idx_b in range(len(f_body) - 6):
                if (f_body[idx_b + 3] & 0x7F) == 0x02 and f_body[idx_b + 4] == 0x0E and (f_body[idx_b + 5] & 0x80):
                    has_forms = True
                    break

        asus_desc_cnt = _count_asus_0x68_descriptors(pe_bytes)
        extracted.append(
            {
                "index": len(extracted),
                "guid": f_guid,
                "known_role": KNOWN_TARGET_GUIDS.get(f_guid),
                "ui_name": ui_name,
                "fv_source": mod["fv_source"],
                "ffs_type": f"0x{mod['ffs_type']:02X}",
                "image_type": mod["pe_type"],
                "pe32_path": str(pe_path),
                "pe32_size": len(pe_bytes),
                "sha256": pe_sha,
                "has_hii_strings": has_strings,
                "has_hii_forms": has_forms,
                "asus_0x68_descriptors_count": asus_desc_cnt,
                "matched_reasons": matched_reasons,
                "rea_mcp_workflow": [
                    f"open_binary(path={str(pe_path)!r})",
                    "search_strings (e.g. '$ProfileData', '.OCB', 'Profile', 'CRC', 'Checksum')",
                    "find_xrefs_to_name -> procedure_pseudo_code -> trace_native_values -> close_binary",
                ],
            }
        )

    manifest = {
        "source_image": source_path_str,
        "firmware_stats": fw_stats,
        "out_dir": str(out_dir_res),
        "extracted_count": len(extracted),
        "modules": extracted,
    }
    manifest_path = out_dir_res / "dxe_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    manifest["manifest_path"] = str(manifest_path)
    return manifest


# ---------------------------------------------------------------------------
# 4. HII Search Engine (`search-hii`)
# ---------------------------------------------------------------------------

def search_hii_questions(
    hii_db: Dict[str, Any],
    query: Optional[str] = None,
    varstore: Optional[str] = None,
    offset: Optional[int] = None,
    form: Optional[str] = None,
    filter_apu: bool = False,
    visible_only: bool = False,
    limit: int = 50,
    settings_txt_data: Optional[Dict[str, Any]] = None,
    present_in_settings_txt: bool = False,
    compact_arrays: bool = False,
) -> List[Dict[str, Any]]:
    q_re = re.compile(query, re.I) if query else None
    vs_re = re.compile(varstore, re.I) if varstore else None
    vs_target_cmo = resolve_cmo_varstore_name(varstore) if varstore else None
    fm_re = re.compile(form, re.I) if form else None
    by_prompt_norm = (
        settings_txt_data.get("by_prompt_norm", {}) if isinstance(settings_txt_data, dict) else {}
    )

    hits: List[Dict[str, Any]] = []
    for raw_item in hii_db.get("questions", []):
        if visible_only and raw_item.get("suppressed"):
            continue
        raw_vs = str(raw_item.get("varstore", ""))
        cmo_sec = raw_item.get("cmo_section") or resolve_cmo_varstore_name(raw_vs)
        if filter_apu and (
            APU_VARSTORE_REGEX.search(raw_vs)
            or APU_VARSTORE_REGEX.search(str(raw_item.get("formset_title", "")))
        ):
            continue
        if offset is not None and raw_item.get("offset") != offset:
            continue
        if vs_re:
            vs_match = bool(vs_re.search(raw_vs)) or bool(cmo_sec and vs_re.search(str(cmo_sec)))
            if not vs_match and vs_target_cmo and cmo_sec == vs_target_cmo:
                vs_match = True
            if not vs_match:
                continue
        if fm_re and not fm_re.search(str(raw_item.get("breadcrumb", ""))):
            continue
        if q_re:
            opt_text = " ".join(o.get("label", "") for o in raw_item.get("options", []))
            haystack = " | ".join(
                [
                    str(raw_item.get("prompt", "")),
                    str(raw_item.get("help", "")),
                    str(raw_item.get("breadcrumb", "")),
                    raw_vs,
                    str(cmo_sec or ""),
                    opt_text,
                ]
            )
            if not q_re.search(haystack):
                continue

        item = dict(raw_item)
        item["cmo_section"] = cmo_sec
        if settings_txt_data is not None:
            p_norm = _normalize_prompt_key(str(item.get("prompt", "")))
            in_txt = p_norm in by_prompt_norm
            item["in_settings_txt"] = in_txt
            if in_txt:
                item["settings_txt_labels"] = by_prompt_norm[p_norm]
            if present_in_settings_txt and not in_txt:
                continue

        hits.append(item)
        if not compact_arrays and limit > 0 and len(hits) >= limit:
            break

    if compact_arrays:
        hits = compact_repeated_questions(hits)
        if limit > 0:
            hits = hits[:limit]
    return hits


# ---------------------------------------------------------------------------
# 5. Synthetic Mini-Firmware Self-Test (--self-test)
# ---------------------------------------------------------------------------

def _build_synthetic_cap_image() -> bytes:
    """Build a synthetic AMI Aptio V .CAP containing LZMA Guided Section -> _FVH -> FFSv2 + PE32+ + HII/IFR."""

    def _ffs_sec(sec_type: int, payload: bytes) -> bytes:
        sz = 4 + len(payload)
        hdr = bytes([sz & 0xFF, (sz >> 8) & 0xFF, (sz >> 16) & 0xFF, sec_type])
        raw = hdr + payload
        pad = (4 - (len(raw) % 4)) % 4
        return raw + (b"\x00" * pad)

    def _ffs_file(guid_str: str, f_type: int, sections_blob: bytes) -> bytes:
        sz = 24 + len(sections_blob)
        hdr = bytearray(24)
        hdr[0:16] = uuid.UUID(guid_str).bytes_le
        hdr[18] = f_type
        hdr[20] = sz & 0xFF
        hdr[21] = (sz >> 8) & 0xFF
        hdr[22] = (sz >> 16) & 0xFF
        hdr[23] = 0xAA
        raw = bytes(hdr) + sections_blob
        pad = (8 - (len(raw) % 8)) % 8
        return raw + (b"\xff" * pad)

    # Minimal PE32+ stub with MZ..PE\0\0 and a synthetic 0x68-byte OCMR descriptor
    pe_stub = bytearray(0x200)
    pe_stub[0:2] = b"MZ"
    struct.pack_into("<I", pe_stub, 0x3C, 0x80)
    pe_stub[0x80:0x84] = b"PE\x00\x00"
    desc_off = 0x100
    vals_26 = [0] * 26
    vals_26[2] = 0x2F76  # QuestionId
    vals_26[10] = 0x1552  # str_off
    vals_26[12] = 0x0632  # val_off
    vals_26[14] = 10418  # vs_size
    vals_26[16] = 2  # width
    vals_26[17:23] = [130000, 62500, 500, 100000, 1, 1]
    struct.pack_into("<26I", pe_stub, desc_off, *vals_26)
    pe_stub[desc_off + 12 : desc_off + 28] = OCMR_GUID_LE

    # Synthetic HII String Package (type 0x04, "en-US\x00")
    # IDs: 1="Extreme Tweaker", 2="Tweaker Help", 3="DRAM Timing Control",
    # 4="UCLK DIV1 MODE", 5="Force 1:1 MCLK=UCLK", 6="Auto", 7="UCLK=MEMCLK",
    # 8="VDDSOC Voltage", 9="VSOC Override", 10="APU Phoenix Dummy"
    sibt = bytearray()
    str_list = [
        "Extreme Tweaker",
        "Tweaker Help",
        "DRAM Timing Control",
        "UCLK DIV1 MODE",
        "Force 1:1 MCLK=UCLK",
        "Auto",
        "UCLK=MEMCLK",
        "VDDSOC Voltage",
        "VSOC Override",
        "APU Phoenix Dummy",
        "Curve Shaper",
        "Curve Shaper Min Freq Mag",
    ]
    sibt.append(0x16)  # UCS2_COUNT
    sibt.append(len(str_list))
    for s in str_list:
        sibt.extend(s.encode("utf-16le") + b"\x00\x00")
    sibt.extend(b"\x20" + struct.pack("<H", 6))  # ID 13 = DUPLICATE of 6 ("Auto")
    sibt.append(0x00)  # SIBT_END

    lang_bytes = b"en-US\x00"
    str_info_off = 46 + len(lang_bytes)
    str_pkg_len = str_info_off + len(sibt)
    str_pkg = bytearray(str_info_off)
    str_pkg[0:3] = bytes([str_pkg_len & 0xFF, (str_pkg_len >> 8) & 0xFF, (str_pkg_len >> 16) & 0xFF])
    str_pkg[3] = 0x04
    struct.pack_into("<II", str_pkg, 4, str_info_off, str_info_off)
    str_pkg[46 : 46 + len(lang_bytes)] = lang_bytes
    str_pkg.extend(sibt)

    # Synthetic HII Forms IFR Package (type 0x02)
    def _ifr_op(op: int, body_after_hdr: bytes, scope: bool = False) -> bytes:
        ln = 2 + len(body_after_hdr)
        return bytes([op, ln | (0x80 if scope else 0x00)]) + body_after_hdr

    ifr_ops = bytearray()
    fs_guid = uuid.UUID("99999999-1111-2222-3333-444444444444").bytes_le
    ifr_ops.extend(_ifr_op(0x0E, fs_guid + struct.pack("<HHB", 1, 2, 1), scope=True))
    # VarStore 1: VARSTORE_OCMR_SETTINGS_NAME (10418 B)
    ifr_ops.extend(
        _ifr_op(
            0x24,
            OCMR_GUID_LE + struct.pack("<HH", 1, 10418) + b"VARSTORE_OCMR_SETTINGS_NAME\x00",
        )
    )
    # VarStore 2: AmdSetupPHX (APU varstore to verify --filter-apu)
    apu_guid = uuid.UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").bytes_le
    ifr_ops.extend(_ifr_op(0x24, apu_guid + struct.pack("<HH", 2, 512) + b"AmdSetupPHX\x00"))

    # Root Form 1 ("Extreme Tweaker") with Ref -> Form 2 ("DRAM Timing Control")
    ifr_ops.extend(_ifr_op(0x01, struct.pack("<HH", 1, 1), scope=True))
    ifr_ops.extend(_ifr_op(0x0F, struct.pack("<HHHHHBH", 3, 2, 0x100, 0, 0, 0, 2)))
    # Visible String[20] textbox for VDDSOC @ 0x1552 (max_chars=20 -> must report 40B, NOT 42B!) + Suppressed Numeric @ 0x0632
    ifr_ops.extend(_ifr_op(0x1C, struct.pack("<HHHHHBBBB", 8, 9, 0x2F76, 1, 0x1552, 4, 0, 20, 0)))
    ifr_ops.extend(_ifr_op(0x0A, b"", scope=True))  # SuppressIf
    ifr_ops.extend(
        _ifr_op(0x07, struct.pack("<HHHHHBBHHH", 8, 9, 0x2F77, 1, 0x0632, 0, 1, 0, 270, 1))
    )
    # Platform-gated Ref -> Form 306 ("Curve Shaper", suppressed on Zen 4)
    ifr_ops.extend(_ifr_op(0x0F, struct.pack("<HHHHHBH", 11, 2, 0x132, 0, 0, 0, 306)))
    ifr_ops.extend(_ifr_op(0x29, b""))  # End SuppressIf
    ifr_ops.extend(_ifr_op(0x29, b""))  # End Form 1

    # Child Form 2 ("DRAM Timing Control") with OneOf UCLK DIV1 MODE @ 0x072F
    ifr_ops.extend(_ifr_op(0x01, struct.pack("<HH", 2, 3), scope=True))
    ifr_ops.extend(_ifr_op(0x05, struct.pack("<HHHHHBB", 4, 5, 0x3050, 1, 0x072F, 4, 0), scope=True))
    ifr_ops.extend(_ifr_op(0x09, struct.pack("<HBBB", 6, 0x10, 0, 255)))  # Auto=255 (default)
    ifr_ops.extend(_ifr_op(0x09, struct.pack("<HBBB", 7, 0x00, 0, 1)))  # UCLK=MEMCLK=1
    ifr_ops.extend(_ifr_op(0x29, b""))  # End OneOf
    # APU CheckBox item on AmdSetupPHX
    ifr_ops.extend(_ifr_op(0x06, struct.pack("<HHHHHBB", 10, 2, 0x4001, 2, 0x0010, 0, 0)))
    ifr_ops.extend(_ifr_op(0x29, b""))  # End Form 2

    # Platform-hidden Child Form 306 ("Curve Shaper") whose internal Numeric lacks direct SuppressIf
    ifr_ops.extend(_ifr_op(0x01, struct.pack("<HH", 306, 11), scope=True))
    ifr_ops.extend(_ifr_op(0x07, struct.pack("<HHHHHBBHHH", 12, 2, 0x3306, 1, 0x0900, 0, 1, 0, 30, 1)))
    ifr_ops.extend(_ifr_op(0x29, b""))  # End Form 306

    ifr_ops.extend(_ifr_op(0x29, b""))  # End FormSet

    ifr_pkg_len = 4 + len(ifr_ops)
    ifr_pkg = bytes([ifr_pkg_len & 0xFF, (ifr_pkg_len >> 8) & 0xFF, (ifr_pkg_len >> 16) & 0xFF, 0x02]) + bytes(
        ifr_ops
    )

    # Module 1: ProfileData DXE (845b5427-...)
    prof_pe = bytes(pe_stub[:0x90]) + b"$ProfileData\x00$ProfileDataBMC$\x00"
    ffs_prof = _ffs_file(
        "845b5427-97d9-4959-8bb2-8b364fe0ad4f",
        0x07,
        _ffs_sec(0x15, "ProfileData\x00".encode("utf-16le")) + _ffs_sec(0x10, prof_pe),
    )

    # Module 2: Setup DXE (899407d7-...) with PE32+ + HII String + IFR packages
    raw_hii_sec = _ffs_sec(0x19, bytes(str_pkg) + ifr_pkg)
    ffs_setup = _ffs_file(
        "899407d7-99fe-43d8-9a21-79ec328cac21",
        0x07,
        _ffs_sec(0x15, "Setup\x00".encode("utf-16le")) + _ffs_sec(0x10, bytes(pe_stub)) + raw_hii_sec,
    )

    # Wrap both FFS files inside a valid _FVH Firmware Volume
    fv_hdr_len = 0x48
    fv_body = ffs_prof + ffs_setup + (b"\xff" * 64)
    fv_total_len = fv_hdr_len + len(fv_body)
    fv_hdr = bytearray(fv_hdr_len)
    fv_hdr[16:32] = uuid.UUID("8c8ce578-8a3d-4f1c-9935-896185c32dd3").bytes_le  # FFSv2 GUID
    struct.pack_into("<Q", fv_hdr, 32, fv_total_len)
    fv_hdr[40:44] = b"_FVH"
    struct.pack_into("<H", fv_hdr, 48, fv_hdr_len)
    fv_image = bytes(fv_hdr) + fv_body

    # Compress FV with LZMA_ALONE and wrap in an FFSv2 Guided Section (0x02) inside a .CAP prefix
    lzma_comp = lzma.compress(fv_image, format=lzma.FORMAT_ALONE)
    data_off = 24
    sec_sz = data_off + len(lzma_comp)
    guided_hdr = bytearray(data_off)
    guided_hdr[0:3] = bytes([sec_sz & 0xFF, (sec_sz >> 8) & 0xFF, (sec_sz >> 16) & 0xFF])
    guided_hdr[3] = 0x02  # EFI_SECTION_GUID_DEFINED
    guided_hdr[4:20] = LZMA_CUSTOM_GUID_LE
    struct.pack_into("<HH", guided_hdr, 20, data_off, 0x0001)

    cap_prefix = b"APTIO_SYNTHETIC_CAPSULE_HEADER\x00" + (b"\x00" * 64)
    return cap_prefix + bytes(guided_hdr) + lzma_comp


# Experimental *inspection only*. These are observed container offsets, not
# offsets that may be used for writes. Other MSI layouts need separate evidence.
_OCB_HEADER = struct.Struct("<5s12sII")
_OCB_RECORD = struct.Struct("<IH")
_OCB_TAIL_BYTES = 256
_OCB_FOOTER_BYTES = 106
_OCB_MAX_SIZE = 1 << 20


def parse_msi_ocb(blob: bytes) -> Tuple[str, Dict[int, bytes]]:
    """Recognize the bounded MOS/OCI envelope; never assume a valid import."""
    footer = len(blob) - _OCB_FOOTER_BYTES
    end = footer - _OCB_TAIL_BYTES
    if end < _OCB_HEADER.size or len(blob) > _OCB_MAX_SIZE:
        raise ValueError("Unsupported OCB size")
    magic, version, check, count = _OCB_HEADER.unpack_from(blob)
    if magic != b"$MOS$" or not re.fullmatch(rb"E[A-Z0-9]{7}\.[A-Z0-9]{3}", version):
        raise ValueError("Unsupported MSI MOS header")
    if not blob.startswith(b"$OCI$\0" + version.replace(b".", b"\0") + b"\0", footer):
        raise ValueError("OCB footer or firmware identity mismatch")
    # Observed additive invariant, not a signature or a vendor-specified CRC.
    if (sum(blob[:17]) + check + sum(blob[21:])) & 0xFFFFFFFF:
        raise ValueError("Unsupported or damaged OCB: additive check failed")
    if not 1 <= count <= min(4096, (end - _OCB_HEADER.size) // _OCB_RECORD.size):
        raise ValueError("Invalid OCB record count")
    records: Dict[int, bytes] = {}
    pos = _OCB_HEADER.size
    for _ in range(count):
        if pos + _OCB_RECORD.size > end:
            raise ValueError("Truncated OCB record header")
        key, length = _OCB_RECORD.unpack_from(blob, pos)
        pos += _OCB_RECORD.size
        if key in records or pos + length > end:
            raise ValueError("Duplicate or truncated OCB record")
        records[key] = blob[pos:pos + length]
        pos += length
    if pos != end or not records.get(0):
        raise ValueError("Unrecognized OCB layout")
    return version.decode("ascii"), records


def ocb_candidates(records: Dict[int, bytes], questions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    # Restrict output to enumerated OC choices; skip strings, passwords, security
    # state, raw records and other identifiers. Keep duplicate menu entries separate.
    stores = {"Setup": 0, "AOD_SETUP": 120, "AmdSetup": 122}
    prompts = {"A-XMP", "FCLK Frequency", "UCLK DIV1 MODE", "DRAM Frequency", "PBO Limits",
               "Precision Boost Overdrive", "CPU Boost Clock Override", "Curve Optimizer", "SVM Mode", "IOMMU"}
    candidates = []
    for q in questions:
        key = stores.get(q["varstore"])
        if key is None or q["op"] != "OneOf" or q["prompt"].strip() not in prompts:
            continue
        data = records.get(key, b"")
        off, width = q["offset"], q["width"]
        if (not data or len(data) != q["varstore_size"] or width not in (1, 2, 4, 8)
                or off < 0 or off + width > len(data)):
            continue
        value = int.from_bytes(data[off:off + width], "little")
        labels = {opt["label"] for opt in q["options"] if opt["value"] == value and opt["label"]}
        if len(labels) != 1:
            continue
        candidates.append({"record": key, "offset": off, "store": q["varstore"], "prompt": q["prompt"],
                           "label": labels.pop(), "path": q.get("breadcrumb"), "conditional": q.get("suppressed")})
    return candidates


def inspect_msi_ocb(blob: bytes, firmware: Optional[bytes] = None) -> Dict[str, Any]:
    version, records = parse_msi_ocb(blob)
    result = {"firmware_id": version, "record_count": len(records), "read_only": True,
              "warning": "Experimental layout. Candidates are not active settings or proof of importability."}
    if firmware is not None:
        markers = set(re.findall(rb"[$]MSESGN[$](E[A-Z0-9]{7}\.[A-Z0-9]{3})(?![A-Z0-9])", firmware))
        if markers != {version.encode("ascii")}:
            raise ValueError("Missing, ambiguous or mismatched MSI firmware identifier")
        result["candidates"] = ocb_candidates(records, extract_hii_database(firmware)["questions"])
    return result


def cmd_inspect_msi(args: argparse.Namespace) -> int:
    try:
        with pathlib.Path(args.profile).open("rb") as f:
            blob = f.read(_OCB_MAX_SIZE + 1)
        firmware = None
        if args.firmware:
            with pathlib.Path(args.firmware).open("rb") as f:
                firmware = f.read((64 << 20) + 1)
            if len(firmware) > 64 << 20:
                raise ValueError("Expected an extracted firmware image up to 64 MiB")
        print(json.dumps(inspect_msi_ocb(blob, firmware), indent=2))
        return 0
    except (ValueError, OSError, struct.error) as exc:
        print(json.dumps({"error": str(exc) if isinstance(exc, ValueError) else "Unable to read MSI inputs"}), file=sys.stderr)
        return 1


def _test_msi_ocb_reader() -> None:
    def fixture(record_bytes: bytes, count: int = 1) -> bytes:
        header = _OCB_HEADER.pack(b"$MOS$", b"E0000AAA.000", 0, count)
        footer = b"$OCI$\0E0000AAA\x00000\0".ljust(106, b"\0")
        sample = bytearray(header + record_bytes + bytes(256) + footer)
        struct.pack_into("<I", sample, 17, (-sum(sample)) & 0xFFFFFFFF)
        return bytes(sample)

    r = _OCB_RECORD.pack(0, 2) + b"\x01\x00"
    blob = fixture(r)
    assert inspect_msi_ocb(blob)["record_count"] == 1
    _, records = parse_msi_ocb(blob)
    question = dict(varstore="Setup", op="OneOf", prompt="A-XMP", varstore_size=2, offset=0, width=1,
                    options=[{"label": "Fixture", "value": 1}])
    assert ocb_candidates(records, [question])[0]["label"] == "Fixture"
    for change in ({"offset": 2}, {"varstore_size": 3}, {"op": "String"}, {"prompt": "Secure Boot"},
                   {"options": []}, {"options": question["options"] + [{"label": "Conflict", "value": 1}]}):
        assert not ocb_candidates(records, [{**question, **change}])
    for bad in (blob[:-1], blob[:26] + b"X" + blob[27:], fixture(r + r, 2), fixture(r[:-1]),
                fixture(r, 2), fixture(r + b"X"), fixture(r, 0), blob.replace(b"$OCI$", b"$BAD$")):
        try:
            parse_msi_ocb(bad)
        except ValueError:
            continue
        raise AssertionError("Invalid MSI profile accepted")
    matched = inspect_msi_ocb(blob, b"$MSESGN$E0000AAA.000\0" + _build_synthetic_cap_image())
    assert matched["read_only"] is True and matched["candidates"] == []
    for bad_fw in (b"$MSESGN$E0000AAA.001", b"$MSESGN$E0000AAA.000X", b"$MSESGN$E0000AAA.000\0$MSESGN$E0000AAA.001"):
        try:
            inspect_msi_ocb(blob, bad_fw)
        except ValueError:
            continue
        raise AssertionError("Mismatched or ambiguous firmware accepted")


def run_self_test() -> int:
    # 0) Verify canonical 11-VarStore CamelCase <-> .CMO section & short alias mapping
    expected_aliases = {
        "SetupLedData": "SETUP_LED_DATA",
        "AMD_PBS_SETUP": "AMD_PBS_SETUP_OPTION",
        "AsusQFanSetupData": "ASUS_QFAN_SETUP_DATA",
        "UsbSupport": "USB_SUPPORT_SETUP",
        "NetworkStackVar": "NETWORK_STACK",
        "AsusHwmSetupOneof": "ASUS_HWM_SETUP_ONEOF",
        "VARSTORE_OCMR_SETTINGS_NAME": "VARSTORE_OCMR_SETTINGS",
        "AmdSetupRPL": "CBS_CONFIG",
        "AodSetupRpl": "AOD_CONFIG_RPL",
        "AMITSESETUP": "AMITSESETUP",
        "OCMR": "VARSTORE_OCMR_SETTINGS",
        "CBS": "CBS_CONFIG",
        "AOD": "AOD_CONFIG_RPL",
        "Setup": "SETUP_DATA",
    }
    for alias_k, exp_cmo in expected_aliases.items():
        got_cmo = resolve_cmo_varstore_name(alias_k)
        assert got_cmo == exp_cmo, f"Alias {alias_k!r} resolved to {got_cmo!r}, expected {exp_cmo!r}"
        assert resolve_cmo_varstore_name(alias_k.lower()) == exp_cmo

    assert resolve_hii_varstore_name("SETUP_LED_DATA") == "SetupLedData"
    assert resolve_hii_varstore_name("AMD_PBS_SETUP_OPTION") == "AMD_PBS_SETUP"
    assert resolve_hii_varstore_name("OCMR") == "VARSTORE_OCMR_SETTINGS_NAME"

    cap_bytes = _build_synthetic_cap_image()

    with tempfile.TemporaryDirectory(prefix="sf_hii_test_") as tmp:
        tmp_dir = pathlib.Path(tmp)
        cap_path = tmp_dir / "SYNTHETIC.CAP"
        dxe_dir = tmp_dir / "dxe_out"
        hii_json_path = tmp_dir / "hii_db.json"
        settings_txt_path = tmp_dir / "1_setting.txt"
        cap_path.write_bytes(cap_bytes)

        # Synthetic UTF-16LE (FF FE BOM) ASUS 1_setting.txt (excludes Zen 5 Curve Shaper on Zen 4)
        utf16_lines = (
            "[2026/12/13 10:07:34]\r\n"
            "UCLK DIV1 MODE [UCLK=MEMCLK]\r\n"
            "VDDSOC Voltage [1.20000]\r\n"
        )
        settings_txt_path.write_bytes(b"\xff\xfe" + utf16_lines.encode("utf-16-le"))
        parsed_st = parse_asus_settings_txt(settings_txt_path.read_bytes())
        assert parsed_st["entry_count"] == 2
        assert parsed_st["by_prompt_norm"]["uclk div1 mode"] == ["UCLK=MEMCLK"]

        # 1) Test extract-dxe (and CLI --json acceptance across all subcommands)
        manifest = extract_target_dxe_modules(cap_bytes, dxe_dir, source_path_str=str(cap_path))
        assert manifest["extracted_count"] == 2, f"Expected 2 DXEs, got {manifest['extracted_count']}"
        by_ui = {m["ui_name"]: m for m in manifest["modules"]}
        assert "ProfileData" in by_ui and "Setup" in by_ui
        assert pathlib.Path(by_ui["ProfileData"]["pe32_path"]).is_file()
        assert by_ui["Setup"]["asus_0x68_descriptors_count"] == 1

        p_chk = build_arg_parser()
        ns_msi = p_chk.parse_args(["inspect-msi", str(cap_path), "--json"])
        assert ns_msi.json is True
        ns_dxe = p_chk.parse_args(["extract-dxe", str(cap_path), "-o", str(dxe_dir), "--json"])
        assert ns_dxe.json is True
        ns_hii = p_chk.parse_args(["extract-hii", str(cap_path), "-o", str(hii_json_path), "--json"])
        assert ns_hii.json is True
        ns_src = p_chk.parse_args(
            ["search-hii", str(cap_path), "-q", "UCLK", "--varstore", "OCMR", "--setting-txt", str(settings_txt_path), "--compact-arrays", "--json"]
        )
        assert ns_src.json is True and ns_src.compact_arrays is True

        # 2) Test extract-hii (without and with --filter-apu)
        db_all = extract_hii_database(cap_bytes, filter_apu=False)
        assert db_all["question_count"] == 5, f"Expected 5 questions, got {db_all['question_count']}"
        assert db_all["varstore_cmo_map"]["SetupLedData"] == "SETUP_LED_DATA"

        db_filtered = extract_hii_database(cap_bytes, filter_apu=True)
        assert db_filtered["question_count"] == 4, "APU AmdSetupPHX filter failed"

        # 3) Test search-hii breadcrumb, cmo_section alias lookup, options, suppressed Numeric & String[20]
        uclk_hits = search_hii_questions(
            db_filtered,
            query="UCLK DIV1",
            varstore="OCMR",
            settings_txt_data=parsed_st,
        )
        assert len(uclk_hits) == 1
        uh = uclk_hits[0]
        assert uh["cmo_section"] == "VARSTORE_OCMR_SETTINGS"
        assert uh["in_settings_txt"] is True
        assert uh["breadcrumb"] == "Extreme Tweaker > DRAM Timing Control"
        assert uh["offset"] == 0x072F and uh["width"] == 1
        assert uh["suppressed"] is False and uh["parent_form_suppressed"] is False
        assert [o["value"] for o in uh["options"]] == [255, 1]

        vsoc_all = search_hii_questions(db_filtered, query="VDDSOC", visible_only=False)
        assert len(vsoc_all) == 2
        vsoc_vis = search_hii_questions(db_filtered, query="VDDSOC", visible_only=True)
        assert len(vsoc_vis) == 1 and vsoc_vis[0]["op"] == "String"
        assert vsoc_vis[0]["max_chars"] == 20 and vsoc_vis[0]["width"] == 40, (
            f"EFI_IFR_STRING max_chars=20 must report 40B, got {vsoc_vis[0]['width']}B"
        )
        vsoc_sup = [x for x in vsoc_all if x["suppressed"]]
        assert len(vsoc_sup) == 1 and vsoc_sup[0]["op"] == "Numeric" and vsoc_sup[0]["max"] == 270

        # 4) Test SuppressIf propagation & 1_setting.txt runtime suppression on child Form 306 ("Curve Shaper")
        cs_all = search_hii_questions(
            db_filtered,
            query="Curve Shaper",
            visible_only=False,
            settings_txt_data=parsed_st,
        )
        assert len(cs_all) == 1
        cs_q = cs_all[0]
        assert cs_q["form_id"] == 306
        assert cs_q["breadcrumb"] == "Extreme Tweaker > Curve Shaper"
        assert cs_q["direct_suppressed"] is False
        assert cs_q["parent_form_suppressed"] is True
        assert cs_q["suppressed"] is True, "Parent SuppressIf on EFI_IFR_REF failed to propagate to Form 306"
        assert cs_q["in_settings_txt"] is False
        cs_vis = search_hii_questions(db_filtered, query="Curve Shaper", visible_only=True)
        assert len(cs_vis) == 0, "Platform-hidden Form 306 leaked through visible_only=True"

        # 5) Test --compact-arrays collapsing Core 2..5 while keeping Core 0..1 + unique questions
        synth_repeats = [
            {"varstore": "AmdSetupRPL", "cmo_section": "CBS_CONFIG", "op": "OneOf", "breadcrumb": "PBO > CO", "prompt": f"Core {i} Curve Optimizer Sign"}
            for i in range(6)
        ] + [
            {"varstore": "SetupLedData", "cmo_section": "SETUP_LED_DATA", "op": "OneOf", "breadcrumb": "Onboard", "prompt": "Q-Code LED Function"}
        ]
        compacted = compact_repeated_questions(synth_repeats)
        assert len(compacted) == 3, f"Expected 2 Core reps + 1 unique LED item, got {len(compacted)}"
        assert compacted[1]["compacted_extra_repeats"] == 4

    print(
        json.dumps(
            {
                "self_test": "PASSED",
                "lzma_fv_unpack": True,
                "ffsv2_dxe_extracted": 2,
                "hii_strings_decoded": True,
                "ifr_breadcrumbs_verified": True,
                "efi_ifr_string_40b_verified": True,
                "suppress_if_ref_propagation_verified": True,
                "apu_formset_filter_verified": True,
                "varstore_camelcase_cmo_aliases_verified": True,
                "utf16le_settings_txt_and_compact_arrays_verified": True,
            },
            indent=2,
        )
    )
    return 0


# ---------------------------------------------------------------------------
# 6. CLI Entrypoint
# ---------------------------------------------------------------------------

def _resolve_path(pos_val: Optional[str], opt_val: Optional[str], flag_name: str) -> pathlib.Path:
    chosen = opt_val or pos_val
    if not chosen:
        raise SystemExit(f"Error: missing required path ({flag_name})")
    p = pathlib.Path(chosen)
    if not p.is_file():
        raise SystemExit(f"Error: file not found: {p}")
    return p


def cmd_extract_dxe(args: argparse.Namespace) -> int:
    img_path = _resolve_path(args.image_pos, args.image, "--image")
    out_dir = pathlib.Path(args.out_dir)
    manifest = extract_target_dxe_modules(
        image_bytes=img_path.read_bytes(),
        out_dir=out_dir,
        pattern=args.pattern,
        all_pe=args.all_pe,
        source_path_str=str(img_path.resolve()),
    )
    if args.json:
        print(json.dumps(manifest, indent=2))
    else:
        st = manifest["firmware_stats"]
        print(
            f"Firmware: {img_path.name} ({st['image_bytes']}B, LZMA={st['top_lzma_sections']}, "
            f"FVs={st['firmware_volumes_parsed']}, FFS={st['ffs_modules_parsed']})"
        )
        print(f"Extracted {manifest['extracted_count']} PE32+/TE DXE module(s) -> {manifest['out_dir']}")
        for m in manifest["modules"]:
            print(
                f"  [{m['index']:02d}] {m['ui_name'] or '<no-ui>':<22} GUID={m['guid']} "
                f"({m['pe32_size']}B, 0x68_tbl={m['asus_0x68_descriptors_count']}) -> {m['pe32_path']}"
            )
        print(f"Manifest ready for REA MCP (`open_binary`): {manifest['manifest_path']}")
    return 0


def cmd_extract_hii(args: argparse.Namespace) -> int:
    img_path = _resolve_path(args.image_pos, args.image, "--image")
    active_vs = (
        {x.strip() for x in args.active_varstores.split(",") if x.strip()}
        if args.active_varstores
        else None
    )
    db = extract_hii_database(
        image_bytes=img_path.read_bytes(),
        filter_apu=args.filter_apu,
        active_varstores=active_vs,
    )
    db["source_image"] = str(img_path.resolve())

    if args.output:
        out_p = pathlib.Path(args.output).resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(db, indent=2, ensure_ascii=False), encoding="utf-8")
        summary = {
            "source_image": db["source_image"],
            "output_json": str(out_p),
            "firmware_stats": db["firmware_stats"],
            "formset_count": db["formset_count"],
            "question_count": db["question_count"],
            "varstores": sorted({q["varstore"] for q in db["questions"]}),
            "varstore_cmo_map": dict(HII_TO_CMO_VARSTORE_MAP),
        }
        if args.json:
            print(json.dumps(summary, indent=2))
        else:
            print(
                f"Extracted {db['question_count']} IFR questions across {db['formset_count']} FormSet(s) "
                f"-> {out_p}"
            )
            print(f"VarStores ({len(summary['varstores'])}): {', '.join(summary['varstores'])}")
    else:
        print(json.dumps(db, indent=2, ensure_ascii=False))
    return 0


def cmd_search_hii(args: argparse.Namespace) -> int:
    src_path = _resolve_path(args.source_pos, args.input, "--input")
    if src_path.suffix.lower() == ".json":
        db = json.loads(src_path.read_text(encoding="utf-8"))
        if isinstance(db, list):
            db = {"questions": db}
    else:
        db = extract_hii_database(src_path.read_bytes(), filter_apu=args.filter_apu)

    settings_txt_data: Optional[Dict[str, Any]] = None
    if args.setting_txt:
        st_path = pathlib.Path(args.setting_txt)
        if not st_path.is_file():
            raise SystemExit(f"Error: file not found: {st_path}")
        settings_txt_data = parse_asus_settings_txt(st_path.read_bytes())

    off_val = int(args.offset, 0) if args.offset is not None else None
    hits = search_hii_questions(
        hii_db=db,
        query=args.query,
        varstore=args.varstore,
        offset=off_val,
        form=args.form,
        filter_apu=args.filter_apu,
        visible_only=args.visible_only,
        limit=args.limit,
        settings_txt_data=settings_txt_data,
        present_in_settings_txt=args.present_in_settings_txt,
        compact_arrays=args.compact_arrays,
    )
    hotkey = VENDOR_BIOS_SEARCH_HOTKEYS[args.vendor]
    payload: Dict[str, Any] = {
        "source": str(src_path.resolve()),
        "bios_search_hotkey": hotkey,
        "varstore_cmo_map": dict(HII_TO_CMO_VARSTORE_MAP),
        "match_count": len(hits),
        "matches": hits,
    }
    if settings_txt_data is not None:
        payload["settings_txt_entries"] = settings_txt_data["entry_count"]

    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"HII/IFR Search Matches: {len(hits)} (In-BIOS Search Hotkey: {hotkey})")
        for h in hits:
            sup_tag = " [SUPPRESSED]" if h.get("suppressed") else ""
            vis_tag = ""
            if "in_settings_txt" in h:
                vis_tag = " [1_setting:YES]" if h["in_settings_txt"] else " [1_setting:NO]"
            rep_tag = (
                f" [+{h['compacted_extra_repeats']} repeats]"
                if h.get("compacted_extra_repeats")
                else ""
            )
            cmo_tag = f"->{h['cmo_section']}" if h.get("cmo_section") and h["cmo_section"] != h["varstore"] else ""
            rng = ""
            if h["op"] == "Numeric" and h["min"] is not None:
                rng = f" range=[{h['min']}..{h['max']} step={h['step']}]"
            elif h["options"]:
                opts = ", ".join(f"{o['label']}={o['value']}" for o in h["options"][:8])
                if len(h["options"]) > 8:
                    opts += ", ..."
                rng = f" options=({opts})"
            print(
                f"  - [{h['varstore']}{cmo_tag}@{h['offset_hex']} w={h['width']}B qid={h['question_id_hex']}] "
                f"{h['op']}{sup_tag}{vis_tag}{rep_tag}: {h['prompt']!r}"
            )
            print(f"    Menu Path : {h.get('breadcrumb') or h.get('form_title')}")
            if rng:
                print(f"    Encoding  :{rng}")
            if h.get("help"):
                print(f"    Help      : {h['help'][:140]}")
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bios_firmware_hii.py",
        description=(
            "SiliconForge Universal UEFI (.CAP/.ROM/.BIO) LZMA Firmware Volume, PE32+ DXE, "
            "and HII/IFR JSON Extractor (companion to REA MCP, v1.0.4)."
        ),
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run offline synthetic LZMA FV + FFSv2 + PE32+ + HII/IFR unit test and exit 0.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Output structured JSON.",
    )
    sub = parser.add_subparsers(dest="subcommand")

    msi = sub.add_parser("inspect-msi", help="Inspect a recognized MSI OCB envelope, without writing a profile.")
    msi.add_argument("profile", help="Local, unmodified OCB export")
    msi.add_argument("--firmware", help="Optional matching trusted raw firmware image for candidate HII options")
    msi.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output (default)")

    p_dxe = sub.add_parser(
        "extract-dxe",
        help="Extract PE32+ DXE drivers (Setup, ProfileData, vendor OC profile loaders) for REA MCP.",
    )
    p_dxe.add_argument("image_pos", nargs="?", help="Path to .CAP / .ROM / .BIO firmware image.")
    p_dxe.add_argument("-i", "--image", "--firmware", dest="image", help="Path to .CAP / .ROM / .BIO firmware image.")
    p_dxe.add_argument(
        "-o",
        "--out-dir",
        "--out",
        dest="out_dir",
        default="scratch_extract/dxe",
        help="Target scratch folder for extracted .efi files and dxe_manifest.json.",
    )
    p_dxe.add_argument("--pattern", help="Custom regex filter over UI name, GUID, or module strings.")
    p_dxe.add_argument("--all-pe", action="store_true", help="Extract every PE32+/TE module in the image.")
    p_dxe.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Print JSON manifest to stdout.")

    p_hii = sub.add_parser(
        "extract-hii",
        help="Extract English HII String (0x04) & IFR Forms (0x02) packages into structured JSON.",
    )
    p_hii.add_argument("image_pos", nargs="?", help="Path to .CAP / .ROM / .BIO firmware image.")
    p_hii.add_argument("-i", "--image", "--firmware", dest="image", help="Path to .CAP / .ROM / .BIO firmware image.")
    p_hii.add_argument("-o", "--output", "--out", dest="output", help="Path to output JSON file (stdout if omitted).")
    p_hii.add_argument(
        "--filter-apu",
        action="store_true",
        help="Exclude non-desktop APU FormSets/VarStores (PHX/STX/KRK) on desktop AM5 images.",
    )
    p_hii.add_argument("--active-varstores", help="Comma-separated list of VarStore names or aliases to retain.")
    p_hii.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Print JSON summary when --output is set.")

    p_src = sub.add_parser(
        "search-hii",
        help="Search extracted HII JSON or a .CAP/.ROM/.BIO image for exact BIOS menu breadcrumbs & offsets.",
    )
    p_src.add_argument("source_pos", nargs="?", help="Path to HII JSON or .CAP / .ROM / .BIO firmware image.")
    p_src.add_argument(
        "-i",
        "--input",
        "--hii",
        "--firmware",
        dest="input",
        help="Path to HII JSON or .CAP / .ROM / .BIO firmware image.",
    )
    p_src.add_argument("-q", "--query", help="Regex or substring query matching prompt, help, menu, or options.")
    p_src.add_argument("--varstore", help="Filter by HII VarStore, .CMO section, or short alias (OCMR/CBS/AOD/Setup).")
    p_src.add_argument("--offset", help="Filter by exact VarOffset (int or hex e.g. 0x072F).")
    p_src.add_argument("--form", help="Filter by menu breadcrumb regex/substring.")
    p_src.add_argument(
        "--vendor",
        choices=("auto", "asus", "msi", "gigabyte", "asrock"),
        default="auto",
        help="Board vendor for in-BIOS search hotkey guidance.",
    )
    p_src.add_argument(
        "--setting-txt",
        "--settings-txt",
        dest="setting_txt",
        help="Optional ASUS Ctrl+F2 1_setting.txt (UTF-16LE/UTF-8) for runtime CPU-generation visibility checks.",
    )
    p_src.add_argument(
        "--present-in-settings-txt",
        action="store_true",
        help="Retain only questions actively present in --setting-txt.",
    )
    p_src.add_argument(
        "--compact-arrays",
        action="store_true",
        help="Collapse repetitive multi-core (Core 2..63), P-state/Rank, USB emulation, and port array entries.",
    )
    p_src.add_argument("--filter-apu", action="store_true", help="Filter out APU (PHX/STX/KRK) items.")
    p_src.add_argument("--visible-only", action="store_true", help="Hide SuppressIf hidden backing items.")
    p_src.add_argument("--limit", type=int, default=50, help="Max results to return (0 = unlimited).")
    p_src.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Output structured JSON.")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.self_test:
        _test_msi_ocb_reader()
        return run_self_test()
    if args.subcommand == "inspect-msi":
        return cmd_inspect_msi(args)
    if args.subcommand == "extract-dxe":
        return cmd_extract_dxe(args)
    if args.subcommand == "extract-hii":
        return cmd_extract_hii(args)
    if args.subcommand == "search-hii":
        return cmd_search_hii(args)
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
