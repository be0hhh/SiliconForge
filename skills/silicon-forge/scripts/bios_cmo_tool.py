#!/usr/bin/env python3
"""SiliconForge Offline ASUS UEFI .CMO / .CMOS Profile Inspector, Verifier & Patcher.

Zero-C-dependency Python 3 stdlib CLI implementing:
- Standard UEFI PI EFI_STANDARD_COMPRESSION (PBIT=4, 8 KiB window) EfiDecompress
  and Kraft-exact Canonical Huffman EfiCompress with mandatory byte-identity round-trip.
- Single-slot .CMO and multi-slot .CMOS ($ProfileDataBMC$) container parsing.
- 72-byte $ProfileData v4 header decoding (board model @0x0F, BIOS build token @0x38).
- Embedded #pragma pack(1) C typedef struct schema parser and 100% section size verifier.
- Setup.efi 0x68-byte OCMR numeric textbox descriptor scanner and 0x22240 dual-field math.
- Declarative JSON patch engine enforcing all 11 Fail-Closed BIOS Safety Gates (including
  Gate 11 AM5 Pre-Watchdog Early-PMU POST-Brick & SPD5118 M-Die/A-Die Ambiguity protection)
  plus `quarantine-usb` post-brick USB profile quarantine.
"""

from __future__ import annotations

import os
import sys

# Enforce zero bytecode emission before importing stdlib or sibling modules.
sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

import argparse
import hashlib
import heapq
import json
import pathlib
import re
import struct
import subprocess
import tempfile
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# ---------------------------------------------------------------------------
# 1. Standard UEFI PI EFI_STANDARD_COMPRESSION (PBIT=4) & Tiano (PBIT=5)
# ---------------------------------------------------------------------------

class EfiDecompressor:
    """Pure-Python EDK2 EfiDecompress (tiano=False, PBIT=4) / TianoDecompress (tiano=True, PBIT=5)."""

    def __init__(self, data: bytes, tiano: bool = False) -> None:
        if len(data) < 8:
            raise ValueError(f"Compressed buffer too short ({len(data)} < 8 bytes)")
        self.comp_size, self.orig_size = struct.unpack_from("<II", data, 0)
        if self.comp_size > len(data) - 8:
            raise ValueError(
                f"Header comp_size ({self.comp_size}) exceeds payload ({len(data) - 8})"
            )
        if self.orig_size > 64 * 1024 * 1024:
            raise ValueError(f"Unreasonable orig_size ({self.orig_size} bytes)")
        self.src = data[8 : 8 + self.comp_size]
        self.src_idx = 0
        self.bit_buf = 0
        self.sub_bit_buf = 0
        self.bit_count = 0

        self.WNDBIT = 19 if tiano else 13
        self.WNDSIZ = 1 << self.WNDBIT
        self.MAXMATCH = 256
        self.THRESHOLD = 3
        self.CODE_BIT = 16
        self.NC = 255 + self.MAXMATCH + 2 - self.THRESHOLD  # 510
        self.CBIT = 9
        self.NP = self.WNDBIT + 1
        self.PBIT = 5 if tiano else 4
        self.NT = self.CODE_BIT + 3  # 19
        self.TBIT = 5
        self.NPT = max(self.NT, self.NP)

        self.left = [0] * (2 * self.NC - 1)
        self.right = [0] * (2 * self.NC - 1)
        self.c_len = [0] * self.NC
        self.pt_len = [0] * self.NPT
        self.c_table = [0] * 4096
        self.pt_table = [0] * 256
        self.block_size = 0

        self._fill_buf(32)

    def _fill_buf(self, n: int) -> None:
        self.bit_buf = (self.bit_buf << n) & 0xFFFFFFFF
        while n > self.bit_count:
            n -= self.bit_count
            self.bit_buf = (self.bit_buf | ((self.sub_bit_buf << n) & 0xFFFFFFFF)) & 0xFFFFFFFF
            if self.src_idx < len(self.src):
                self.sub_bit_buf = self.src[self.src_idx]
                self.src_idx += 1
            else:
                self.sub_bit_buf = 0
            self.bit_count = 8
        self.bit_count -= n
        self.bit_buf = (self.bit_buf | (self.sub_bit_buf >> self.bit_count)) & 0xFFFFFFFF

    def _get_bits(self, n: int) -> int:
        if n == 0:
            return 0
        x = self.bit_buf >> (32 - n)
        self._fill_buf(n)
        return x

    def _make_table(self, nchar: int, bitlen: List[int], tablebits: int, table: List[int]) -> None:
        count = [0] * 17
        weight = [0] * 17
        start = [0] * 18

        for i in range(nchar):
            if bitlen[i] > 16:
                raise ValueError(f"Code length {bitlen[i]} > 16")
            count[bitlen[i]] += 1

        start[1] = 0
        for i in range(1, 17):
            start[i + 1] = (start[i] + (count[i] << (16 - i))) & 0xFFFF
        if start[17] != 0:
            raise ValueError(f"Invalid Canonical Huffman table (Kraft sum start[17]={start[17]})")

        jutbits = 16 - tablebits
        for i in range(1, tablebits + 1):
            start[i] >>= jutbits
            weight[i] = 1 << (tablebits - i)
        for i in range(tablebits + 1, 17):
            weight[i] = 1 << (16 - i)

        i = start[tablebits + 1] >> jutbits
        if i != 0:
            k = 1 << tablebits
            while i != k:
                table[i] = 0
                i += 1

        avail = nchar
        mask = 1 << (15 - tablebits)

        for ch in range(nchar):
            length = bitlen[ch]
            if length == 0:
                continue
            nextcode = start[length] + weight[length]
            if length <= tablebits:
                if nextcode > (1 << tablebits):
                    raise ValueError("Huffman table entry overflow")
                for idx in range(start[length], nextcode):
                    table[idx] = ch
            else:
                k = start[length]
                p_arr = table
                p_idx = k >> jutbits
                idx_rem = length - tablebits
                while idx_rem != 0:
                    if p_arr[p_idx] == 0:
                        self.right[avail] = 0
                        self.left[avail] = 0
                        p_arr[p_idx] = avail
                        avail += 1
                    next_node = p_arr[p_idx]
                    p_arr = self.right if (k & mask) else self.left
                    p_idx = next_node
                    k = (k << 1) & 0xFFFF
                    idx_rem -= 1
                p_arr[p_idx] = ch
            start[length] = nextcode

    def _read_pt_len(self, nn: int, nbit: int, i_special: int) -> None:
        n = self._get_bits(nbit)
        if n == 0:
            c = self._get_bits(nbit)
            for i in range(nn):
                self.pt_len[i] = 0
            for i in range(256):
                self.pt_table[i] = c
        else:
            i = 0
            while i < n:
                if i >= self.NPT:
                    raise ValueError("NPT table overflow")
                c = self.bit_buf >> (32 - 3)
                if c == 7:
                    mask = 1 << (32 - 4)
                    while mask & self.bit_buf:
                        mask >>= 1
                        c += 1
                self._fill_buf(3 if c < 7 else c - 3)
                self.pt_len[i] = c
                i += 1
                if i == i_special:
                    c2 = self._get_bits(2)
                    while c2 > 0:
                        if i >= self.NPT:
                            raise ValueError("NPT zero-run overflow")
                        self.pt_len[i] = 0
                        i += 1
                        c2 -= 1
            while i < nn:
                self.pt_len[i] = 0
                i += 1
            self._make_table(nn, self.pt_len, 8, self.pt_table)

    def _read_c_len(self) -> None:
        n = self._get_bits(self.CBIT)
        if n == 0:
            c = self._get_bits(self.CBIT)
            for i in range(self.NC):
                self.c_len[i] = 0
            for i in range(4096):
                self.c_table[i] = c
        else:
            i = 0
            while i < n:
                c = self.pt_table[self.bit_buf >> (32 - 8)]
                if c >= self.NT:
                    mask = 1 << (32 - 9)
                    while c >= self.NT:
                        c = self.right[c] if (self.bit_buf & mask) else self.left[c]
                        mask >>= 1
                self._fill_buf(self.pt_len[c])
                if c <= 2:
                    if c == 0:
                        run = 1
                    elif c == 1:
                        run = self._get_bits(4) + 3
                    else:
                        run = self._get_bits(self.CBIT) + 20
                    while run > 0:
                        if i >= self.NC:
                            raise ValueError("NC zero-run overflow")
                        self.c_len[i] = 0
                        i += 1
                        run -= 1
                else:
                    if i >= self.NC:
                        raise ValueError("NC symbol overflow")
                    self.c_len[i] = c - 2
                    i += 1
            while i < self.NC:
                self.c_len[i] = 0
                i += 1
            self._make_table(self.NC, self.c_len, 12, self.c_table)

    def _decode_c(self) -> int:
        if self.block_size == 0:
            self.block_size = self._get_bits(16)
            if self.block_size == 0:
                raise ValueError("Encountered zero-length Huffman block before orig_size")
            self._read_pt_len(self.NT, self.TBIT, 3)
            self._read_c_len()
            self._read_pt_len(self.NP, self.PBIT, -1)
        self.block_size -= 1
        j = self.c_table[self.bit_buf >> (32 - 12)]
        if j >= self.NC:
            mask = 1 << (32 - 13)
            while j >= self.NC:
                j = self.right[j] if (self.bit_buf & mask) else self.left[j]
                mask >>= 1
        self._fill_buf(self.c_len[j])
        return j

    def _decode_p(self) -> int:
        j = self.pt_table[self.bit_buf >> (32 - 8)]
        if j >= self.NP:
            mask = 1 << (32 - 9)
            while j >= self.NP:
                j = self.right[j] if (self.bit_buf & mask) else self.left[j]
                mask >>= 1
        self._fill_buf(self.pt_len[j])
        if j != 0:
            j = (1 << (j - 1)) + self._get_bits(j - 1)
        return j

    def decompress(self) -> bytes:
        if self.orig_size == 0:
            return b""
        dst = bytearray(self.orig_size)
        dst_idx = 0
        while dst_idx < self.orig_size:
            c = self._decode_c()
            if c <= 255:
                dst[dst_idx] = c
                dst_idx += 1
            else:
                bytes_remain = c - (256 - self.THRESHOLD)
                data_idx = dst_idx - self._decode_p() - 1
                for _ in range(bytes_remain):
                    if dst_idx >= self.orig_size:
                        break
                    dst[dst_idx] = dst[data_idx] if data_idx >= 0 else 0
                    dst_idx += 1
                    data_idx += 1
        return bytes(dst)


def efi_decompress(data: bytes, tiano: bool = False) -> bytes:
    return EfiDecompressor(data, tiano=tiano).decompress()


class _BitWriter:
    def __init__(self) -> None:
        self.buf = bytearray()
        self.bit_acc = 0
        self.bit_cnt = 0

    def put_bits(self, n: int, val: int) -> None:
        if n == 0:
            return
        val &= (1 << n) - 1
        self.bit_acc = (self.bit_acc << n) | val
        self.bit_cnt += n
        while self.bit_cnt >= 8:
            self.bit_cnt -= 8
            self.buf.append((self.bit_acc >> self.bit_cnt) & 0xFF)
            self.bit_acc &= (1 << self.bit_cnt) - 1

    def finish(self) -> bytes:
        if self.bit_cnt > 0:
            self.buf.append((self.bit_acc << (8 - self.bit_cnt)) & 0xFF)
            self.bit_acc = 0
            self.bit_cnt = 0
        return bytes(self.buf)


def _build_canonical_huffman(
    freqs: List[int], max_bits: int = 16
) -> Tuple[List[int], List[int], int, int]:
    """Build length-limited Canonical Huffman codes satisfying exact Kraft equality."""
    n = len(freqs)
    nonzero = [(f, i) for i, f in enumerate(freqs) if f > 0]
    bitlen = [0] * n
    codes = [0] * n
    if len(nonzero) == 0:
        return bitlen, codes, 0, 0
    if len(nonzero) == 1:
        return bitlen, codes, 1, nonzero[0][1]

    heap: List[Tuple[int, int, Any]] = []
    uid = 0
    for f, sym in nonzero:
        heapq.heappush(heap, (f, uid, sym))
        uid += 1
    while len(heap) > 1:
        f1, _, n1 = heapq.heappop(heap)
        f2, _, n2 = heapq.heappop(heap)
        heapq.heappush(heap, (f1 + f2, uid, (n1, n2)))
        uid += 1

    depths: Dict[int, int] = {}

    def _walk(node: Any, depth: int) -> None:
        if isinstance(node, int):
            depths[node] = depth
        else:
            _walk(node[0], depth + 1)
            _walk(node[1], depth + 1)

    _walk(heap[0][2], 0)
    for sym, d in depths.items():
        bitlen[sym] = min(d, max_bits)

    # Enforce exact Kraft equality: sum(1 << (max_bits - L)) == (1 << max_bits)
    target = 1 << max_bits
    kraft = sum(1 << (max_bits - bitlen[s]) for _, s in nonzero)
    if kraft != target:
        syms_asc = [s for _, s in sorted(nonzero)]
        while kraft > target:
            candidates = [s for s in syms_asc if 0 < bitlen[s] < max_bits]
            s_pick = max(candidates, key=lambda s: bitlen[s])
            old_l = bitlen[s_pick]
            bitlen[s_pick] = old_l + 1
            kraft -= 1 << (max_bits - 1 - old_l)
        while kraft < target:
            diff = target - kraft
            promoted = False
            for s in reversed(syms_asc):
                cur_l = bitlen[s]
                if cur_l > 1:
                    delta = 1 << (max_bits - cur_l)
                    if delta <= diff:
                        bitlen[s] = cur_l - 1
                        kraft += delta
                        promoted = True
                        break
            if not promoted:
                break
        if kraft != target:
            raise RuntimeError(f"Failed to converge Kraft equality: {kraft} != {target}")

    count = [0] * (max_bits + 1)
    for length in bitlen:
        if length > 0:
            count[length] += 1
    start = [0] * (max_bits + 2)
    for i in range(1, max_bits + 1):
        start[i + 1] = start[i] + (count[i] << (max_bits - i))
    if start[max_bits + 1] != target:
        raise RuntimeError(f"Canonical Huffman table mismatch: {start[max_bits + 1]} != {target}")

    cur = list(start)
    for ch in range(n):
        length = bitlen[ch]
        if length > 0:
            codes[ch] = cur[length] >> (max_bits - length)
            cur[length] += 1 << (max_bits - length)

    return bitlen, codes, len(nonzero), -1


def efi_compress(data: bytes, verify_roundtrip: bool = True) -> bytes:
    """Compress bytes using standard UEFI PI EFI_STANDARD_COMPRESSION (PBIT=4, 8 KiB window)."""
    if not data:
        return struct.pack("<II", 0, 0)

    WNDBIT = 13
    WNDSIZ = 1 << WNDBIT  # 8192
    MAXMATCH = 256
    THRESHOLD = 3
    NC = 255 + MAXMATCH + 2 - THRESHOLD  # 510
    CBIT = 9
    NP = WNDBIT + 1  # 14
    PBIT = 4
    NT = 16 + 3  # 19
    TBIT = 5

    n = len(data)
    head: Dict[bytes, int] = {}
    prev = [-1] * n
    tokens: List[Tuple[int, int, int, int]] = []

    def _add_pos(pos: int) -> None:
        if pos + 3 <= n:
            key = data[pos : pos + 3]
            prev[pos] = head.get(key, -1)
            head[key] = pos

    i = 0
    while i < n:
        best_len = 0
        best_dist = 0
        if i + 3 <= n:
            key = data[i : i + 3]
            cand = head.get(key, -1)
            min_pos = max(0, i - WNDSIZ)
            max_l = min(MAXMATCH, n - i)
            chain = 0
            while cand >= min_pos and chain < 96:
                if data[cand + best_len] == data[i + best_len]:
                    match_l = 0
                    while match_l < max_l and data[cand + match_l] == data[i + match_l]:
                        match_l += 1
                    if match_l > best_len:
                        best_len = match_l
                        best_dist = i - cand - 1
                        if best_len == max_l:
                            break
                cand = prev[cand]
                chain += 1

        if best_len >= THRESHOLD:
            c = best_len + (256 - THRESHOLD)
            if best_dist == 0:
                pslot, pe_bits, pe_val = 0, 0, 0
            else:
                pslot = best_dist.bit_length()
                pe_bits = pslot - 1
                pe_val = best_dist & ((1 << pe_bits) - 1)
            tokens.append((c, pslot, pe_bits, pe_val))
            for k in range(best_len):
                _add_pos(i + k)
            i += best_len
        else:
            tokens.append((data[i], -1, 0, 0))
            _add_pos(i)
            i += 1

    bw = _BitWriter()

    def _write_pt_len(
        pt_len: List[int], nn: int, nbit: int, i_special: int, nz_cnt: int, sole_sym: int
    ) -> None:
        if nz_cnt == 0:
            bw.put_bits(nbit, 0)
            bw.put_bits(nbit, 0)
            return
        if nz_cnt == 1:
            bw.put_bits(nbit, 0)
            bw.put_bits(nbit, sole_sym)
            return
        last = nn
        while last > 0 and pt_len[last - 1] == 0:
            last -= 1
        bw.put_bits(nbit, last)
        idx = 0
        while idx < last:
            c = pt_len[idx]
            if c < 7:
                bw.put_bits(3, c)
            else:
                bw.put_bits(c - 3, (1 << (c - 3)) - 2)
            idx += 1
            if idx == i_special:
                z = 0
                while idx < last and z < 3 and pt_len[idx] == 0:
                    idx += 1
                    z += 1
                bw.put_bits(2, z)

    BLK = 8192
    for b_start in range(0, len(tokens), BLK):
        blk = tokens[b_start : b_start + BLK]
        bw.put_bits(16, len(blk))

        c_freq = [0] * NC
        p_freq = [0] * NP
        for c, pslot, _, _ in blk:
            c_freq[c] += 1
            if pslot >= 0:
                p_freq[pslot] += 1

        c_len, c_code, c_nz, c_sole = _build_canonical_huffman(c_freq, 16)
        p_len, p_code, p_nz, p_sole = _build_canonical_huffman(p_freq, 16)

        t_items: List[Tuple[int, int, int]] = []
        c_last = NC
        while c_last > 0 and c_len[c_last - 1] == 0:
            c_last -= 1
        t_freq = [0] * NT
        if c_nz > 1:
            idx = 0
            while idx < c_last:
                if c_len[idx] == 0:
                    z = 0
                    while idx + z < c_last and c_len[idx + z] == 0:
                        z += 1
                    idx += z
                    while z > 0:
                        if z <= 2:
                            t_items.append((0, 0, 0))
                            t_freq[0] += 1
                            z -= 1
                        elif z <= 18:
                            t_items.append((1, 4, z - 3))
                            t_freq[1] += 1
                            z = 0
                        elif z == 19:
                            # Split z == 19 gap into 1 + 18
                            t_items.append((0, 0, 0))
                            t_freq[0] += 1
                            t_items.append((1, 4, 15))
                            t_freq[1] += 1
                            z = 0
                        else:
                            take = min(z, 20 + 511)
                            t_items.append((2, CBIT, take - 20))
                            t_freq[2] += 1
                            z -= take
                else:
                    sym = c_len[idx] + 2
                    t_items.append((sym, 0, 0))
                    t_freq[sym] += 1
                    idx += 1

        t_len, t_code, t_nz, t_sole = _build_canonical_huffman(t_freq, 16)

        _write_pt_len(t_len, NT, TBIT, 3, t_nz, t_sole)
        if c_nz == 0:
            bw.put_bits(CBIT, 0)
            bw.put_bits(CBIT, 0)
        elif c_nz == 1:
            bw.put_bits(CBIT, 0)
            bw.put_bits(CBIT, c_sole)
        else:
            bw.put_bits(CBIT, c_last)
            for sym, ebits, eval_ in t_items:
                if t_len[sym] > 0:
                    bw.put_bits(t_len[sym], t_code[sym])
                if ebits > 0:
                    bw.put_bits(ebits, eval_)

        _write_pt_len(p_len, NP, PBIT, -1, p_nz, p_sole)

        for c, pslot, pe_bits, pe_val in blk:
            if c_len[c] > 0:
                bw.put_bits(c_len[c], c_code[c])
            if pslot >= 0:
                if p_len[pslot] > 0:
                    bw.put_bits(p_len[pslot], p_code[pslot])
                if pe_bits > 0:
                    bw.put_bits(pe_bits, pe_val)

    comp_payload = bw.finish()
    out = struct.pack("<II", len(comp_payload), len(data)) + comp_payload
    if verify_roundtrip:
        rt = efi_decompress(out, tiano=False)
        if rt != data:
            raise RuntimeError("EfiCompress internal byte-identity round-trip check failed")
    return out


# ---------------------------------------------------------------------------
# 2. .CMOS ($ProfileDataBMC$) & .CMO ($ProfileData) Parsing
# ---------------------------------------------------------------------------

CMOS_BMC_MAGIC = b"$ProfileDataBMC$"
PROFILE_MAGIC = b"$ProfileData"

BASE_TYPE_SIZES: Dict[str, int] = {
    "UINT8": 1,
    "BOOLEAN": 1,
    "BOOL": 1,
    "INT8": 1,
    "CHAR8": 1,
    "CHAR": 1,
    "BYTE": 1,
    "UINT16": 2,
    "INT16": 2,
    "CHAR16": 2,
    "WORD": 2,
    "SHORT": 2,
    "UINT32": 4,
    "INT32": 4,
    "DWORD": 4,
    "UINT64": 8,
    "INT64": 8,
    "QWORD": 8,
    "EFI_GUID": 16,
}

SECTION_RE = re.compile(r"(\$ProfileData\(([^)]+)\)\r?\n)(.*?)(\$End)", re.S)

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

APU_VARSTORE_REGEX = re.compile(r"(phx|stx|krk|phoenix|strix|kraken)", re.I)

_ARRAY_REPEAT_TOKEN_RE = re.compile(
    r"(?:\b(Core|CCD|UsbEmu|Port|P-?State|Rank|DIMM|Channel|Root\s*Port|GPP\s*Port|Fan\s*Step|Mass\s*Storage\s*Device)"
    r"(\s*#?\s*)(\d+)\b|\b([PR])([0-3])\b|\[\s*(\d+)\s*\])",
    re.I,
)

# Real Setup.efi 0x68-byte descriptor for VARSTORE_OCMR_SETTINGS.MemOverclockFailCnt:
# step_1based starting at min=0 -> "Auto"=0, "0"=1, "1"=2, "2"=3 + String="2".
OCMR_MEM_OVERCLOCK_FAIL_CNT_FORMULA: Dict[str, int] = {
    "min": 0,
    "max": 10,
    "step": 1,
    "scale": 1,
    "base2": 1,
    "step2": 1,
}


def resolve_cmo_varstore_name(
    name: Optional[str],
    available_sections: Optional[Dict[str, Dict[str, Any]]] = None,
    varstore_size: Optional[int] = None,
) -> Optional[str]:
    """Resolve an HII VarStore name (including CamelCase) or short alias to canonical .CMO section."""
    if name:
        s = str(name).strip()
        if available_sections and s in available_sections:
            return s
        if s in VARSTORE_ALIAS_TO_CMO_MAP:
            cand = VARSTORE_ALIAS_TO_CMO_MAP[s]
            if available_sections is None or cand in available_sections:
                return cand
        low = s.lower()
        if low in _VARSTORE_ALIAS_LOWER_MAP:
            cand = _VARSTORE_ALIAS_LOWER_MAP[low]
            if available_sections is None or cand in available_sections:
                return cand
        if available_sections:
            for sec_k in available_sections:
                if sec_k.lower() == low:
                    return sec_k
    if available_sections and varstore_size and varstore_size > 0:
        size_hits = [
            sec_k
            for sec_k, sec_v in available_sections.items()
            if sec_v.get("actual_size") == varstore_size
        ]
        if len(size_hits) == 1:
            return size_hits[0]
    return None


def _normalize_prompt_key(text: str) -> str:
    return " ".join((text or "").strip().lower().split())


def parse_asus_settings_txt(raw_bytes: bytes) -> Dict[str, Any]:
    """Decode ASUS Ctrl+F2 `1_setting.txt` (UTF-16LE FF FE BOM or UTF-8) into prompt -> label entries."""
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


def parse_cmos_container(raw: bytes) -> List[Dict[str, Any]]:
    """Parse multi-slot .CMOS ($ProfileDataBMC$) outer directory."""
    if len(raw) < 0x34 or raw[:16] != CMOS_BMC_MAGIC:
        raise ValueError("Not a $ProfileDataBMC$ (.CMOS) container")
    count = struct.unpack_from("<I", raw, 0x30)[0]
    if count == 0 or count > 64 or 0x34 + count * 0x28 > len(raw):
        raise ValueError(f"Invalid .CMOS slot count: {count}")
    slots: List[Dict[str, Any]] = []
    for idx in range(count):
        ent_off = 0x34 + idx * 0x28
        p_off, p_size = struct.unpack_from("<II", raw, ent_off)
        name_raw = raw[ent_off + 8 : ent_off + 40]
        name = name_raw.split(b"\x00")[0].decode("ascii", errors="replace")
        if p_off + p_size > len(raw) or p_size < 8:
            raise ValueError(f"Slot {idx} ({name!r}) out of bounds: off=0x{p_off:X}, size=0x{p_size:X}")
        slots.append(
            {
                "index": idx,
                "name": name,
                "offset": p_off,
                "size": p_size,
                "cmo_bytes": raw[p_off : p_off + p_size],
            }
        )
    return slots


def build_cmos_container(
    slots: List[Tuple[str, bytes]], version_tag: bytes = b"\x01\x00\x29\x04\x01\x01"
) -> bytes:
    """Build a multi-slot $ProfileDataBMC$ (.CMOS) binary container."""
    if len(version_tag) != 6:
        raise ValueError("version_tag must be 6 bytes")
    hdr = bytearray(0x34 + len(slots) * 0x28)
    hdr[0:16] = CMOS_BMC_MAGIC
    hdr[0x10:0x16] = version_tag
    struct.pack_into("<I", hdr, 0x30, len(slots))
    cur_off = len(hdr)
    payloads = bytearray()
    for idx, (name, cmo_bytes) in enumerate(slots):
        ent_off = 0x34 + idx * 0x28
        struct.pack_into("<II", hdr, ent_off, cur_off, len(cmo_bytes))
        enc_name = name.encode("ascii")[:31]
        hdr[ent_off + 8 : ent_off + 8 + len(enc_name)] = enc_name
        payloads.extend(cmo_bytes)
        cur_off += len(cmo_bytes)
    return bytes(hdr) + bytes(payloads)


def select_cmo_stream(raw: bytes, slot: Optional[str] = None) -> Tuple[bytes, str]:
    """Return (cmo_compressed_bytes, source_label) from either .CMO or .CMOS."""
    if raw[:16] == CMOS_BMC_MAGIC:
        slots = parse_cmos_container(raw)
        if slot is not None:
            for s in slots:
                if s["name"] == slot or str(s["index"]) == str(slot):
                    return s["cmo_bytes"], f"CMOS[slot={s['index']}:{s['name']}]"
            avail = ", ".join(f"{s['index']}:{s['name']!r}" for s in slots)
            raise ValueError(f"Slot {slot!r} not found in .CMOS container (available: {avail})")
        for s in slots:
            if s["name"].lower() == "current":
                return s["cmo_bytes"], f"CMOS[slot={s['index']}:{s['name']}]"
        s_last = slots[-1]
        return s_last["cmo_bytes"], f"CMOS[slot={s_last['index']}:{s_last['name']}]"
    return raw, "CMO"


def parse_profile_header(dec: bytes) -> Dict[str, Any]:
    """Parse the $ProfileData binary header (v4 72-byte or legacy v<4 65-byte)."""
    if not isinstance(dec, (bytes, bytearray, memoryview)):
        raise TypeError(
            f"parse_profile_header() expected decompressed bytes/bytearray, got {type(dec).__name__}"
        )
    dec = bytes(dec)
    if len(dec) < 0x48 or dec[:12] != PROFILE_MAGIC:
        raise ValueError("Decompressed payload does not start with '$ProfileData' magic")
    fmt_ver = dec[0x0C]
    tag_hex = dec[0x0D:0x0F].hex().upper()
    board = dec[0x0F:0x2D].split(b"\x00")[0].decode("ascii", errors="replace")
    if fmt_ver >= 4:
        uncomp_size = struct.unpack_from("<Q", dec, 0x30)[0]
        build_token = dec[0x38:0x40].hex().upper()
        status_flag = dec[0x40]
        header_len = 0x48
    else:
        uncomp_size = len(dec)
        build_token = dec[0x31:0x39].hex().upper()
        status_flag = dec[0x39]
        header_len = 0x41
    return {
        "magic": "$ProfileData",
        "format_version": fmt_ver,
        "header_len": header_len,
        "tag_hex": tag_hex,
        "board_name": board,
        "declared_uncompressed_size": uncomp_size,
        "actual_uncompressed_size": len(dec),
        "build_token": build_token,
        "status_flag": status_flag,
    }


def parse_packed_c_schema(schema_txt: str) -> Tuple[Dict[str, Dict[str, Any]], List[str]]:
    """Parse embedded #pragma pack(1) C typedef struct definitions in declaration order."""
    macros: Dict[str, int] = {}
    for dm in re.finditer(r"^\s*#define\s+([A-Za-z_][A-Za-z0-9_]*)\s+(\d+|0x[0-9A-Fa-f]+)\b", schema_txt, re.M):
        macros[dm.group(1)] = int(dm.group(2), 0)

    cleaned = re.sub(r"/\*.*?\*/", "", schema_txt, flags=re.S)
    struct_defs: Dict[str, Dict[str, Any]] = {}
    unparsed: List[str] = []

    for sm in re.finditer(
        r"typedef\s+struct\s*(?:[A-Za-z0-9_]*)\s*\{([^}]*)\}\s*([A-Za-z0-9_]+)\s*;",
        cleaned,
        re.S,
    ):
        body, sname = sm.group(1), sm.group(2)
        fields_list: List[Dict[str, Any]] = []
        fields_map: Dict[str, Dict[str, Any]] = {}
        off = 0
        for raw_line in body.splitlines():
            line = re.sub(r"//.*", "", raw_line).strip()
            if not line or line.startswith("#"):
                continue
            for stmt in line.split(";"):
                stmt = stmt.strip()
                if not stmt:
                    continue
                fm = re.match(
                    r"^([A-Za-z_][A-Za-z0-9_]*)\s+([A-Za-z_][A-Za-z0-9_]*)"
                    r"(?:\[([A-Za-z0-9_]+)\])?(?:\[([A-Za-z0-9_]+)\])?(?:\[([A-Za-z0-9_]+)\])?$",
                    stmt,
                )
                if not fm:
                    unparsed.append(f"{sname}: {stmt}")
                    continue
                t_name = fm.group(1)
                f_name = fm.group(2)
                dims: List[int] = []
                dim_ok = True
                for d_tok in (fm.group(3), fm.group(4), fm.group(5)):
                    if d_tok is not None:
                        if d_tok in macros:
                            dims.append(macros[d_tok])
                        else:
                            try:
                                dims.append(int(d_tok, 0))
                            except ValueError:
                                unparsed.append(f"{sname}.{f_name}: unresolved bound {d_tok!r}")
                                dim_ok = False
                if not dim_ok:
                    continue
                cnt = 1
                for d_val in dims:
                    cnt *= d_val
                base_sz = BASE_TYPE_SIZES.get(t_name)
                if base_sz is None:
                    if t_name in struct_defs:
                        base_sz = struct_defs[t_name]["size"]
                    else:
                        unparsed.append(f"{sname}.{f_name}: unknown type {t_name!r}")
                        continue
                total_sz = base_sz * cnt
                f_info = {
                    "name": f_name,
                    "offset": off,
                    "size": total_sz,
                    "type": t_name,
                    "count": cnt,
                    "elem_size": base_sz,
                    "dims": dims,
                }
                fields_list.append(f_info)
                fields_map[f_name] = f_info
                off += total_sz
        struct_defs[sname] = {
            "size": off,
            "fields": fields_map,
            "fields_ordered": fields_list,
        }
    return struct_defs, unparsed


def format_hex_like_template(raw_bytes: bytes, template_str: str) -> str:
    """Re-serialize hex section bytes preserving exact (strlen(line)+1)/3 line tokenization."""
    hex_tokens = [f"{b:02X}" for b in raw_bytes]
    out_chars: List[str] = []
    tok_idx = 0
    i = 0
    n = len(template_str)
    hex_digits = set("0123456789ABCDEFabcdef")
    while i < n:
        ch = template_str[i]
        if ch in hex_digits:
            if i + 1 >= n or template_str[i + 1] not in hex_digits:
                raise ValueError(f"Odd hex digit alignment in section template at char {i}")
            if tok_idx >= len(hex_tokens):
                raise ValueError("Template contains more hex byte tokens than section buffer")
            out_chars.append(hex_tokens[tok_idx])
            tok_idx += 1
            i += 2
        else:
            out_chars.append(ch)
            i += 1
    if tok_idx != len(hex_tokens):
        raise ValueError(f"Template token count mismatch: emitted {tok_idx} != {len(hex_tokens)}")
    return "".join(out_chars)


def _coerce_cmo_decompressed_stream(
    raw_or_tuple: Any,
    slot: Optional[str] = None,
    allow_path: bool = False,
) -> Tuple[bytes, str, Optional[bytes]]:
    """Resolve raw/compressed/decompressed .CMO/.CMOS bytes or select_cmo_stream() tuple into (dec_bytes, label, comp_bytes)."""
    src_label = "CMO"
    if allow_path and isinstance(raw_or_tuple, (str, os.PathLike)):
        p = pathlib.Path(raw_or_tuple)
        raw_b = p.read_bytes()
        src_label = p.name
    elif (
        isinstance(raw_or_tuple, tuple)
        and len(raw_or_tuple) == 2
        and isinstance(raw_or_tuple[0], (bytes, bytearray, memoryview))
    ):
        raw_b = bytes(raw_or_tuple[0])
        src_label = str(raw_or_tuple[1])
    elif isinstance(raw_or_tuple, (bytes, bytearray, memoryview)):
        raw_b = bytes(raw_or_tuple)
    else:
        expected = "path, bytes/bytearray, or (bytes, label) tuple" if allow_path else "bytes/bytearray or (bytes, label) tuple"
        raise TypeError(f"Expected {expected} from select_cmo_stream(), got {type(raw_or_tuple).__name__}")

    if raw_b[:16] == CMOS_BMC_MAGIC:
        cmo_comp, cmos_lbl = select_cmo_stream(raw_b, slot=slot)
        dec_b = efi_decompress(cmo_comp, tiano=False)
        return dec_b, cmos_lbl, cmo_comp

    if raw_b[:12] == PROFILE_MAGIC:
        return raw_b, src_label, None

    if len(raw_b) >= 8:
        comp_sz, orig_sz = struct.unpack_from("<II", raw_b, 0)
        if 0 < comp_sz <= len(raw_b) - 8 and 0x48 <= orig_sz <= 64 * 1024 * 1024:
            dec_b = efi_decompress(raw_b, tiano=False)
            return dec_b, src_label, raw_b

    return raw_b, src_label, None


def parse_decompressed_cmo(
    dec: Union[bytes, bytearray, memoryview, Tuple[bytes, str]],
    slot: Optional[str] = None,
) -> Dict[str, Any]:
    """Decode header, C schema, and $ProfileData(...) hex sections (transparently decompresses .CMO/.CMOS or select_cmo_stream() tuples)."""
    dec_b, src_label, comp_b = _coerce_cmo_decompressed_stream(dec, slot=slot, allow_path=False)
    hdr = parse_profile_header(dec_b)
    hdr_len = hdr["header_len"]
    txt = dec_b[hdr_len:].decode("ascii")
    first_sec = txt.find("$ProfileData(")
    if first_sec == -1:
        raise ValueError("No $ProfileData(<STRUCT>) sections found in payload")
    schema_txt = txt[:first_sec]
    struct_defs, unparsed = parse_packed_c_schema(schema_txt)

    matches = list(SECTION_RE.finditer(txt))
    if not matches:
        raise ValueError("Failed to match $ProfileData(<STRUCT>)...$End blocks")

    sections: Dict[str, Dict[str, Any]] = {}
    section_order: List[str] = []
    for m in matches:
        sname = m.group(2)
        tmpl = m.group(3)
        raw_sec = bytes.fromhex(tmpl)
        calc_sz = struct_defs[sname]["size"] if sname in struct_defs else None
        sec_buf = bytearray(raw_sec)
        sections[sname] = {
            "name": sname,
            "bytes": sec_buf,
            "data": sec_buf,
            "template": tmpl,
            "actual_size": len(raw_sec),
            "schema_size": calc_sz,
            "size_match": (calc_sz == len(raw_sec)),
        }
        section_order.append(sname)

    return {
        "source_label": src_label,
        "compressed_stream": comp_b,
        "decompressed_bytes": dec_b,
        "header": hdr,
        "header_bytes": dec_b[:hdr_len],
        "body_text": txt,
        "matches": matches,
        "struct_defs": struct_defs,
        "unparsed_schema_items": unparsed,
        "sections": sections,
        "section_order": section_order,
    }


def load_cmo_profile(
    source: Union[str, os.PathLike, bytes, bytearray, memoryview, Tuple[bytes, str]],
    slot: Optional[str] = None,
) -> Dict[str, Any]:
    """Convenience loader accepting a .CMO/.CMOS file path, raw/compressed/decompressed bytes, or select_cmo_stream() tuple."""
    dec_b, src_label, comp_b = _coerce_cmo_decompressed_stream(source, slot=slot, allow_path=True)
    parsed = parse_decompressed_cmo(dec_b)
    parsed["source_label"] = src_label
    parsed["compressed_stream"] = comp_b
    return parsed


def rebuild_decompressed_cmo(parsed: Dict[str, Any]) -> bytes:
    """Re-serialize parsed .CMO back to uncompressed bytes using original section templates."""
    txt_orig: str = parsed["body_text"]
    matches = parsed["matches"]
    sections = parsed["sections"]
    out_parts: List[str] = []
    last_end = 0
    for m in matches:
        out_parts.append(txt_orig[last_end : m.start()])
        prefix, sname, _, suffix = m.group(1), m.group(2), m.group(3), m.group(4)
        sec_entry = sections[sname]
        out_parts.append(
            prefix + format_hex_like_template(bytes(sec_entry["bytes"]), sec_entry["template"]) + suffix
        )
        last_end = m.end()
    out_parts.append(txt_orig[last_end:])
    return parsed["header_bytes"] + "".join(out_parts).encode("ascii")


# ---------------------------------------------------------------------------
# 3. Setup.efi 0x68-Byte Descriptor Scanner & 0x22240 Dual-Field Math
# ---------------------------------------------------------------------------

OCMR_DEFAULT_GUID = "a3a3b874-7636-4182-ba1e-f52c584494e3"


def scan_setup_efi_descriptors(
    setup_pe: bytes,
    varstore_guid: str = OCMR_DEFAULT_GUID,
    expected_vs_size: Optional[int] = None,
) -> Dict[str, Any]:
    """Scan Setup.efi PE32+ image for ASUS 0x68-byte (26 x uint32) numeric textbox descriptors."""
    guid_le = uuid.UUID(varstore_guid).bytes_le
    descriptors: List[Dict[str, Any]] = []
    pos = 0
    while True:
        idx = setup_pe.find(guid_le, pos)
        if idx == -1:
            break
        pos = idx + 1
        entry_start = idx - 12
        if entry_start < 0 or entry_start + 0x68 > len(setup_pe):
            continue
        vals = struct.unpack_from("<26I", setup_pe, entry_start)
        qid = vals[2]
        str_off = vals[10]
        val_off = vals[12]
        vs_size = vals[14]
        width = vals[16]
        vmax, vmin, vstep, vscale, base2, step2 = vals[17:23]
        if expected_vs_size is not None and vs_size != expected_vs_size:
            continue
        if width not in (1, 2, 4, 8) or vstep == 0 or vscale == 0 or vs_size == 0 or vs_size > 0x20000:
            continue
        if str_off >= vs_size or val_off + width > vs_size or vmax < vmin:
            continue
        descriptors.append(
            {
                "file_offset": f"0x{entry_start:X}",
                "question_id": qid,
                "question_id_hex": f"0x{qid:04X}",
                "str_offset": str_off,
                "str_offset_hex": f"0x{str_off:04X}",
                "val_offset": val_off,
                "val_offset_hex": f"0x{val_off:04X}",
                "vs_size": vs_size,
                "width": width,
                "min": vmin,
                "max": vmax,
                "step": vstep,
                "scale": vscale,
                "base2": base2,
                "step2": step2,
                "regime": (
                    "direct"
                    if (base2 == vmin and step2 == vstep)
                    else ("step_1based" if (base2 == 1 and step2 == 1) else "linear_affine")
                ),
            }
        )

    # Optional PE32+ .text RIP-relative LEA scan if MZ/PE header present
    lea_refs: List[str] = []
    if descriptors and len(setup_pe) >= 0x100 and setup_pe[:2] == b"MZ":
        try:
            e_lfanew = struct.unpack_from("<I", setup_pe, 0x3C)[0]
            if e_lfanew + 24 < len(setup_pe) and setup_pe[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
                num_sec = struct.unpack_from("<H", setup_pe, e_lfanew + 6)[0]
                opt_sz = struct.unpack_from("<H", setup_pe, e_lfanew + 20)[0]
                sec_off = e_lfanew + 24 + opt_sz
                pe_secs = []
                for i in range(num_sec):
                    if sec_off + (i + 1) * 40 <= len(setup_pe):
                        nm, vsz, rva, rsz, ptr = struct.unpack_from("<8sIIII", setup_pe, sec_off + i * 40)
                        pe_secs.append((nm.rstrip(b"\x00").decode("ascii", "ignore"), rva, vsz, ptr, rsz))
                first_foff = int(descriptors[0]["file_offset"], 16)
                t0 = first_foff
                while t0 >= 0x68:
                    sc = struct.unpack_from("<I", setup_pe, t0 - 0x68 + 20 * 4)[0]
                    if sc in (1, 10, 100, 1000, 10000, 100000):
                        t0 -= 0x68
                    else:
                        break
                tbl_rva = t0
                for _, rva, _, ptr, rsz in pe_secs:
                    if ptr <= t0 < ptr + rsz:
                        tbl_rva = rva + (t0 - ptr)
                        break
                for sname, rva, _, ptr, rsz in pe_secs:
                    if sname == ".text" and ptr + rsz <= len(setup_pe):
                        code = setup_pe[ptr : ptr + rsz]
                        for ci in range(len(code) - 7):
                            if code[ci] in (0x48, 0x4C) and code[ci + 1] == 0x8D and (code[ci + 2] & 0xC7) == 0x05:
                                disp = struct.unpack_from("<i", code, ci + 3)[0]
                                target = rva + ci + 7 + disp
                                if tbl_rva <= target <= tbl_rva + 0x68:
                                    lea_refs.append(f"0x{rva + ci:X}->0x{target:X}")
        except Exception:
            pass

    return {
        "varstore_guid": varstore_guid,
        "count": len(descriptors),
        "text_lea_refs": lea_refs,
        "descriptors": descriptors,
    }


def encode_asus_dual_textbox(
    human_value: Any,
    formula: Dict[str, int],
    allow_step_snap: bool = False,
) -> Tuple[int, str]:
    """Encode human value into (stored_int, utf16_string) per Setup.efi 0x22240 logic."""
    s_val = str(human_value).strip()
    if s_val.lower().startswith("a"):
        return 0, "Auto"

    vmin = int(formula["min"])
    vmax = int(formula["max"])
    vstep = int(formula["step"])
    vscale = int(formula["scale"])
    base2 = int(formula["base2"])
    step2 = int(formula["step2"])
    if vstep <= 0 or vscale <= 0:
        raise ValueError(f"Invalid formula step/scale: {formula}")

    num_val = float(s_val)
    scaled = int(round(num_val * vscale))
    if scaled < vmin or scaled > vmax:
        raise ValueError(
            f"Value {s_val!r} (scaled={scaled}) outside descriptor range [{vmin}, {vmax}]"
        )
    rem = (scaled - vmin) % vstep
    if rem != 0:
        if not allow_step_snap:
            nearest_idx = int(round((scaled - vmin) / vstep))
            snapped = vmin + nearest_idx * vstep
            hint = snapped / vscale if vscale > 1 else snapped
            raise ValueError(
                f"Value {s_val!r} (scaled={scaled}) is not an exact step multiple of {vstep} "
                f"from min={vmin} (nearest valid DAC step: {hint})"
            )
        nearest_idx = int(round((scaled - vmin) / vstep))
        scaled = vmin + nearest_idx * vstep

    step_idx_1based = ((scaled - vmin) // vstep) + 1
    stored_int = base2 + (step_idx_1based - 1) * step2
    return stored_int, s_val


# ---------------------------------------------------------------------------
# 4. Field Decoding, Diffing & 10-Gate Fail-Closed Patch Engine
# ---------------------------------------------------------------------------

def _parse_int_or_hex(v: Any) -> int:
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        return int(v.strip(), 0)
    raise ValueError(f"Expected int or hex string, got {v!r}")


def _decode_utf16_str(buf: bytes) -> str:
    return buf.decode("utf-16le", errors="ignore").split("\x00")[0]


def _is_string20_field(f_info: Dict[str, Any]) -> bool:
    return (
        f_info["name"].endswith("String")
        and f_info["type"] in ("UINT16", "CHAR16")
        and f_info["size"] == 40
    )


def decode_section_fields(
    sec_bytes: bytes, struct_def: Dict[str, Any], non_zero_only: bool = False
) -> List[Dict[str, Any]]:
    """Decode binary section buffer using its #pragma pack(1) C struct definition."""
    rows: List[Dict[str, Any]] = []
    for f in struct_def["fields_ordered"]:
        off, sz = f["offset"], f["size"]
        raw = sec_bytes[off : off + sz]
        if _is_string20_field(f):
            s = _decode_utf16_str(raw)
            if non_zero_only and not s:
                continue
            val: Any = s
        elif f["count"] == 1 and sz in (1, 2, 4, 8):
            fmt = {1: "<B", 2: "<H", 4: "<I", 8: "<Q"}[sz]
            val = struct.unpack_from(fmt, raw, 0)[0]
            if non_zero_only and val == 0:
                continue
        elif f["elem_size"] in (1, 2, 4) and f["count"] <= 32:
            efmt = {1: "B", 2: "H", 4: "I"}[f["elem_size"]]
            arr = list(struct.unpack(f"<{f['count']}{efmt}", raw))
            if non_zero_only and all(x == 0 for x in arr):
                continue
            val = arr
        else:
            if non_zero_only and all(b == 0 for b in raw):
                continue
            val = raw.hex().upper()
        rows.append(
            {
                "field": f["name"],
                "offset": f"0x{off:04X}",
                "size": sz,
                "type": f["type"],
                "count": f["count"],
                "value": val,
            }
        )
    return rows


def _load_hii_db(hii_source: Union[pathlib.Path, str, Dict[str, Any]]) -> Dict[str, Any]:
    """Load HII JSON database dict (or extract from .CAP/.ROM/.BIO via sibling bios_firmware_hii)."""
    if isinstance(hii_source, dict):
        return hii_source
    p = pathlib.Path(hii_source)
    if not p.is_file():
        raise FileNotFoundError(f"HII database / firmware file not found: {p}")
    if p.suffix.lower() == ".json":
        obj = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(obj, list):
            return {"questions": obj}
        return obj
    scripts_dir = str(pathlib.Path(__file__).resolve().parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import bios_firmware_hii as _bfh  # type: ignore[import-not-found]

    return _bfh.extract_hii_database(p.read_bytes(), filter_apu=True)


def _is_inverted_boolean_options(options: List[Dict[str, Any]]) -> bool:
    """Detect inverted OneOf polarity where 0='Enabled'/'Enable' and 1='Disabled'/'Disable'."""
    by_val: Dict[Any, str] = {
        o.get("value"): _normalize_prompt_key(str(o.get("label", "")))
        for o in options
        if isinstance(o, dict)
    }
    lbl0 = by_val.get(0, "")
    lbl1 = by_val.get(1, "")
    return lbl0 in ("enabled", "enable") and lbl1 in ("disabled", "disable")


def _build_hii_offset_index(
    hii_db: Optional[Dict[str, Any]],
    available_sections: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[Tuple[str, int], List[Dict[str, Any]]]:
    """Index HII questions by (canonical_cmo_section, byte_offset)."""
    idx: Dict[Tuple[str, int], List[Dict[str, Any]]] = {}
    if not isinstance(hii_db, dict):
        return idx
    for q in hii_db.get("questions", []):
        if not isinstance(q, dict):
            continue
        raw_vs = str(q.get("varstore", ""))
        if APU_VARSTORE_REGEX.search(raw_vs) or APU_VARSTORE_REGEX.search(str(q.get("formset_title", ""))):
            continue
        cmo_sec = q.get("cmo_section") or resolve_cmo_varstore_name(
            raw_vs,
            available_sections=available_sections,
            varstore_size=q.get("varstore_size"),
        )
        off = q.get("offset")
        if cmo_sec and isinstance(off, int):
            idx.setdefault((cmo_sec, off), []).append(q)
    return idx


def _resolve_struct_field_at_offset(
    struct_def: Optional[Dict[str, Any]],
    offset: int,
) -> Tuple[str, Optional[Dict[str, Any]], Optional[int]]:
    """Map byte offset inside a C struct to (field_or_elem_name, field_info, elem_index)."""
    if not struct_def:
        return f"off_0x{offset:04X}", None, None
    for f in struct_def.get("fields_ordered", []):
        f_off = int(f["offset"])
        f_sz = int(f["size"])
        if f_off == offset and int(f["count"]) == 1:
            return str(f["name"]), f, None
        if f_off <= offset < (f_off + f_sz):
            esz = max(1, int(f["elem_size"]))
            rel = offset - f_off
            if int(f["count"]) > 1 and (rel % esz) == 0 and not _is_string20_field(f):
                e_idx = rel // esz
                return f"{f['name']}[{e_idx}]", f, e_idx
            if rel == 0:
                return str(f["name"]), f, None
    return f"off_0x{offset:04X}", None, None


def _build_array_compaction_template(label: str, breadcrumb: str = "") -> Optional[str]:
    if not _ARRAY_REPEAT_TOKEN_RE.search(label or ""):
        return None

    def _sub(m: re.Match[str]) -> str:
        if m.group(1) is not None:
            return f"{m.group(1).lower()}{m.group(2)}<N>"
        if m.group(4) is not None:
            return f"{m.group(4).upper()}<N>"
        return "[<N>]"

    norm_l = _ARRAY_REPEAT_TOKEN_RE.sub(_sub, label or "")
    norm_b = _ARRAY_REPEAT_TOKEN_RE.sub(_sub, breadcrumb or "")
    return f"{_normalize_prompt_key(norm_b)}||{_normalize_prompt_key(norm_l)}"


def compact_repeated_catalog_items(
    items: List[Dict[str, Any]],
    keep_head: int = 2,
) -> List[Dict[str, Any]]:
    """Collapse repetitive multi-core, P-state/Rank, USB emulation, and port array rows."""
    seen_counts: Dict[Tuple[str, str, str], int] = {}
    last_kept: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    out: List[Dict[str, Any]] = []

    for item in items:
        primary_lbl = str(item.get("prompt") or item.get("field") or "")
        tmpl = _build_array_compaction_template(primary_lbl, str(item.get("breadcrumb") or ""))
        if tmpl is None and item.get("field"):
            tmpl = _build_array_compaction_template(str(item["field"]), str(item.get("breadcrumb") or ""))
        if tmpl is None:
            out.append(item)
            continue
        vs_key = str(item.get("varstore") or "")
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


def build_profile_catalog(
    parsed: Dict[str, Any],
    hii_db: Optional[Dict[str, Any]] = None,
    settings_txt_data: Optional[Dict[str, Any]] = None,
    varstore_filter: Optional[str] = None,
    visible_only: bool = False,
    compact_arrays: bool = False,
) -> Dict[str, Any]:
    """
    Perform 3-way (.CMO binary + .CAP HII/IFR + UTF-16LE 1_setting.txt) triangulation
    across all $ProfileData(<VARSTORE>) sections (up to all 11 AMI/ASUS VarStores).
    """
    sections = parsed["sections"]
    struct_defs = parsed["struct_defs"]
    by_prompt_norm = (
        settings_txt_data.get("by_prompt_norm", {}) if isinstance(settings_txt_data, dict) else {}
    )
    has_settings_txt = settings_txt_data is not None

    # Resolve optional --varstore filter (supports canonical CMO name, CamelCase HII name, alias, comma list, or regex)
    allowed_secs: Optional[Set[str]] = None
    if varstore_filter:
        tokens = [t.strip() for t in str(varstore_filter).split(",") if t.strip()]
        matched_secs: Set[str] = set()
        for tok in tokens:
            direct = resolve_cmo_varstore_name(tok, available_sections=sections)
            if direct and direct in sections:
                matched_secs.add(direct)
                continue
            vs_re = re.compile(tok, re.I)
            for sn in parsed["section_order"]:
                hii_alias = CMO_TO_HII_VARSTORE_MAP.get(sn, "")
                if vs_re.search(sn) or (hii_alias and vs_re.search(hii_alias)):
                    matched_secs.add(sn)
        allowed_secs = matched_secs

    # Index HII questions per canonical .CMO section
    hii_by_sec: Dict[str, List[Dict[str, Any]]] = {}
    unmapped_hii_varstores: Set[str] = set()
    if isinstance(hii_db, dict):
        seen_q_keys: Set[Tuple[str, int, str, str]] = set()
        for q in hii_db.get("questions", []):
            if not isinstance(q, dict):
                continue
            raw_vs = str(q.get("varstore", ""))
            if APU_VARSTORE_REGEX.search(raw_vs) or APU_VARSTORE_REGEX.search(str(q.get("formset_title", ""))):
                continue
            cmo_sec = q.get("cmo_section") or resolve_cmo_varstore_name(
                raw_vs,
                available_sections=sections,
                varstore_size=q.get("varstore_size"),
            )
            if not cmo_sec or cmo_sec not in sections:
                if raw_vs:
                    unmapped_hii_varstores.add(raw_vs)
                continue
            if visible_only and q.get("suppressed"):
                continue
            off = q.get("offset")
            w = q.get("width")
            prompt = str(q.get("prompt") or "").strip()
            op = str(q.get("op") or "")
            if not prompt or not isinstance(off, int) or not isinstance(w, int) or w <= 0:
                continue
            dedup_k = (cmo_sec, off, prompt, op)
            if dedup_k in seen_q_keys:
                continue
            seen_q_keys.add(dedup_k)
            hii_by_sec.setdefault(cmo_sec, []).append(q)

    varstore_summaries: List[Dict[str, Any]] = []
    catalog_by_varstore: Dict[str, List[Dict[str, Any]]] = {}
    inverted_polarity_hits: List[Dict[str, Any]] = []
    runtime_suppressed_hits: List[Dict[str, Any]] = []
    total_raw_items = 0
    total_emitted_items = 0

    for sec_name in parsed["section_order"]:
        if allowed_secs is not None and sec_name not in allowed_secs:
            continue
        sec_info = sections[sec_name]
        sec_buf = bytes(sec_info["bytes"])
        sdef = struct_defs.get(sec_name)
        fmap = sdef["fields"] if sdef else {}
        hii_qs = hii_by_sec.get(sec_name, [])
        hii_vs_name = CMO_TO_HII_VARSTORE_MAP.get(sec_name)

        rows: List[Dict[str, Any]] = []
        if hii_qs:
            for q in hii_qs:
                off = int(q["offset"])
                w = int(q["width"])
                if off < 0 or off + w > len(sec_buf):
                    continue
                if not hii_vs_name and q.get("varstore"):
                    hii_vs_name = str(q["varstore"])
                op = str(q.get("op") or "")
                prompt = str(q.get("prompt") or "").strip()
                suppressed = bool(q.get("suppressed", False))
                c_field, f_meta, _ = _resolve_struct_field_at_offset(sdef, off)
                opts = [o for o in (q.get("options") or []) if isinstance(o, dict)]
                opt_map = {o.get("value"): str(o.get("label", "")) for o in opts}
                inv_bool = _is_inverted_boolean_options(opts)

                if op == "String" or (f_meta is not None and _is_string20_field(f_meta)):
                    s_cur = _decode_utf16_str(sec_buf[off : off + min(w, len(sec_buf) - off)])
                    cur_val: Any = s_cur
                    cur_lbl: Optional[str] = s_cur
                    disp_val = repr(s_cur)
                else:
                    raw_int = int.from_bytes(sec_buf[off : off + min(w, 8)], "little")
                    cur_val = raw_int
                    if raw_int in opt_map:
                        cur_lbl = opt_map[raw_int]
                        disp_val = f"{cur_lbl} ({raw_int})"
                    elif op == "CheckBox" and raw_int in (0, 1):
                        cur_lbl = "Enabled" if raw_int == 1 else "Disabled"
                        disp_val = f"{cur_lbl} ({raw_int})"
                    else:
                        cur_lbl = None
                        disp_val = str(raw_int)

                base_field_name = c_field.split("[", 1)[0]
                has_companion_str20 = bool(
                    fmap and _find_companion_string_field(fmap, base_field_name)
                )

                row: Dict[str, Any] = {
                    "varstore": sec_name,
                    "hii_varstore": str(q.get("varstore") or hii_vs_name or ""),
                    "offset": f"0x{off:04X}",
                    "offset_int": off,
                    "width": w,
                    "field": c_field,
                    "op": op,
                    "prompt": prompt,
                    "current_value": cur_val,
                    "current_option_label": cur_lbl,
                    "display_value": disp_val,
                    "suppressed": suppressed,
                    "inverted_boolean_polarity": inv_bool,
                    "breadcrumb": str(q.get("breadcrumb") or ""),
                }
                if opts:
                    row["options"] = [
                        {"label": str(o.get("label", "")), "value": o.get("value")}
                        for o in opts
                    ]
                if op == "Numeric" and q.get("min") is not None:
                    row["numeric_bounds"] = {
                        "min": q.get("min"),
                        "max": q.get("max"),
                        "step": q.get("step"),
                    }
                if q.get("help"):
                    row["help"] = str(q["help"]).strip()[:220]

                if has_settings_txt:
                    p_norm = _normalize_prompt_key(prompt)
                    in_txt = p_norm in by_prompt_norm
                    row["in_setting_txt"] = in_txt
                    if in_txt:
                        row["setting_txt_labels"] = by_prompt_norm[p_norm]
                        row["runtime_status"] = "active_on_host_cpu"
                        row["runtime_cpu_suppressed"] = False
                    elif suppressed and op == "Numeric" and has_companion_str20:
                        row["runtime_status"] = "suppressed_dual_textbox_backing_int"
                        row["runtime_cpu_suppressed"] = False
                    else:
                        row["runtime_status"] = "runtime_cpu_or_platform_suppressed"
                        row["runtime_cpu_suppressed"] = True
                        runtime_suppressed_hits.append(
                            {
                                "varstore": sec_name,
                                "hii_varstore": row["hii_varstore"],
                                "offset": row["offset"],
                                "field": c_field,
                                "prompt": prompt,
                                "suppressed_in_ifr": suppressed,
                            }
                        )

                if inv_bool:
                    inverted_polarity_hits.append(
                        {
                            "varstore": sec_name,
                            "offset": row["offset"],
                            "field": c_field,
                            "prompt": prompt,
                            "options": row.get("options", []),
                        }
                    )
                rows.append(row)
        elif sdef:
            # Standalone .CMO + C-struct decode fallback when --hii is omitted
            for dec_row in decode_section_fields(sec_buf, sdef, non_zero_only=False):
                rows.append(
                    {
                        "varstore": sec_name,
                        "hii_varstore": hii_vs_name,
                        "offset": dec_row["offset"],
                        "offset_int": int(dec_row["offset"], 16),
                        "width": dec_row["size"],
                        "field": dec_row["field"],
                        "type": dec_row["type"],
                        "count": dec_row["count"],
                        "current_value": dec_row["value"],
                        "display_value": repr(dec_row["value"]),
                    }
                )

        raw_cnt = len(rows)
        total_raw_items += raw_cnt
        if compact_arrays:
            rows = compact_repeated_catalog_items(rows)
        total_emitted_items += len(rows)
        catalog_by_varstore[sec_name] = rows

        vis_cnt = sum(1 for r in rows if not r.get("suppressed", False))
        act_txt_cnt = sum(1 for r in rows if r.get("in_setting_txt") is True) if has_settings_txt else None
        sup_cpu_cnt = sum(1 for r in rows if r.get("runtime_cpu_suppressed") is True) if has_settings_txt else None
        varstore_summaries.append(
            {
                "varstore": sec_name,
                "hii_varstore": hii_vs_name,
                "actual_bytes": sec_info["actual_size"],
                "schema_bytes": sec_info["schema_size"],
                "size_match": sec_info["size_match"],
                "hii_triangulated": bool(hii_qs),
                "raw_item_count": raw_cnt,
                "item_count": len(rows),
                "visible_count": vis_cnt,
                "active_in_setting_txt_count": act_txt_cnt,
                "runtime_cpu_suppressed_count": sup_cpu_cnt,
            }
        )

    return {
        "status": "ok",
        "source": parsed["source_label"],
        "board_name": parsed["header"]["board_name"],
        "build_token": parsed["header"]["build_token"],
        "format_version": parsed["header"]["format_version"],
        "triangulation": {
            "cmo_binary_and_c_schema": True,
            "hii_ifr_database": hii_db is not None,
            "setting_txt_runtime_visibility": has_settings_txt,
            "compact_arrays": compact_arrays,
        },
        "varstore_cmo_map": dict(HII_TO_CMO_VARSTORE_MAP),
        "setting_txt_summary": (
            {
                "timestamp": settings_txt_data.get("timestamp"),
                "line_count": settings_txt_data.get("line_count"),
                "entry_count": settings_txt_data.get("entry_count"),
            }
            if isinstance(settings_txt_data, dict)
            else None
        ),
        "varstore_count": len(varstore_summaries),
        "raw_item_count": total_raw_items,
        "item_count": total_emitted_items,
        "inverted_polarity_count": len(inverted_polarity_hits),
        "inverted_polarity_fields": inverted_polarity_hits,
        "runtime_cpu_suppressed_count": len(runtime_suppressed_hits) if has_settings_txt else None,
        "runtime_cpu_suppressed_items": runtime_suppressed_hits[:60] if has_settings_txt else None,
        "unmapped_hii_varstores": sorted(unmapped_hii_varstores),
        "varstores": varstore_summaries,
        "catalog": catalog_by_varstore,
    }


def diff_parsed_profiles(
    parsed_a: Dict[str, Any],
    parsed_b: Dict[str, Any],
    hii_db: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Compute field-level diff across all $ProfileData sections between two profiles."""
    hii_idx = _build_hii_offset_index(hii_db, available_sections=parsed_a["sections"]) if hii_db else {}
    diffs: List[Dict[str, Any]] = []
    all_secs = list(dict.fromkeys(parsed_a["section_order"] + parsed_b["section_order"]))
    for sname in all_secs:
        sa = parsed_a["sections"].get(sname)
        sb = parsed_b["sections"].get(sname)
        if sa is None or sb is None:
            diffs.append({"varstore": sname, "status": "missing_in_one_profile"})
            continue
        ba = bytes(sa["bytes"])
        bb = bytes(sb["bytes"])
        if ba == bb:
            continue
        sdef = parsed_a["struct_defs"].get(sname)
        if sdef and len(ba) == len(bb) == sdef["size"]:
            rows_a = {r["field"]: r for r in decode_section_fields(ba, sdef, non_zero_only=False)}
            rows_b = {r["field"]: r for r in decode_section_fields(bb, sdef, non_zero_only=False)}
            for f in sdef["fields_ordered"]:
                fn = f["name"]
                if rows_a[fn]["value"] != rows_b[fn]["value"]:
                    entry: Dict[str, Any] = {
                        "varstore": sname,
                        "offset": rows_a[fn]["offset"],
                        "size": rows_a[fn]["size"],
                        "type": rows_a[fn]["type"],
                        "field": fn,
                        "old": rows_a[fn]["value"],
                        "new": rows_b[fn]["value"],
                    }
                    qs = hii_idx.get((sname, int(f["offset"])), [])
                    for q in qs:
                        opts = {o.get("value"): o.get("label") for o in (q.get("options") or []) if isinstance(o, dict)}
                        if opts:
                            entry["prompt"] = q.get("prompt")
                            if rows_a[fn]["value"] in opts:
                                entry["old_option_label"] = opts[rows_a[fn]["value"]]
                            if rows_b[fn]["value"] in opts:
                                entry["new_option_label"] = opts[rows_b[fn]["value"]]
                            if _is_inverted_boolean_options(q.get("options") or []):
                                entry["inverted_boolean_polarity"] = True
                            break
                    diffs.append(entry)
        else:
            for idx in range(min(len(ba), len(bb))):
                if ba[idx] != bb[idx]:
                    diffs.append(
                        {
                            "varstore": sname,
                            "offset": f"0x{idx:04X}",
                            "size": 1,
                            "type": "RAW_BYTE",
                            "field": f"byte_{idx:04X}",
                            "old": ba[idx],
                            "new": bb[idx],
                        }
                    )
    return {
        "header_a": parsed_a["header"],
        "header_b": parsed_b["header"],
        "changed_count": len(diffs),
        "changes": diffs,
    }


REFCLK_SENSITIVE_PATTERNS = (
    "eclk",
    "bclk",
    "clkspreadspectrum",
    "clockspreadspectrum",
    "nativeaspm",
    "cpupcieaspm",
    "pcieaspm",
    "postdelay",
)

VIRT_TPM_PATTERNS = (
    "svmmode",
    "cpusvm",
    "vmx",
    "intelvmx",
    "vtd",
    "ftpm",
    "tpmdevice",
    "securitydevicesupport",
    "secureboot",
)


def _find_companion_string_field(
    fields_map: Dict[str, Dict[str, Any]], val_field: str
) -> Optional[str]:
    for cand in (f"{val_field}String", f"{val_field}_String"):
        if cand in fields_map and _is_string20_field(fields_map[cand]):
            return cand
    return None


def _find_companion_value_field(
    fields_map: Dict[str, Dict[str, Any]], str_field: str
) -> Optional[str]:
    for suffix in ("_String", "String"):
        if str_field.endswith(suffix):
            stem = str_field[: -len(suffix)]
            if stem in fields_map:
                return stem
    return None


CLASS2_UMC_SUBTIMING_STEMS = {
    "tref",
    "trefi",
    "trfc",
    "trfc1",
    "trfc2",
    "trfcsb",
    "tccd",
    "tccd_l",
    "tccdl",
    "tccd_l_wr",
    "tccdl_wr",
    "tccd_l_wr2",
    "tccdl_wr2",
    "trdrdscl",
    "twrwrscl",
    "trdrdsc_l",
    "twrwrsc_l",
    "trdrdsd",
    "trdrddd",
    "twrwrsd",
    "twrwrdd",
    "trdrdsc",
    "twrwrsc",
    "trrd",
    "trrds",
    "trrdl",
    "trrd_s",
    "trrd_l",
    "tfaw",
    "twtr",
    "twtrs",
    "twtrl",
    "twtr_s",
    "twtr_l",
    "trtp",
    "twr",
    "trdwr",
    "twrrd",
    "trc",
}


def _normalize_timing_stem(field_name: str) -> str:
    s = field_name.strip()
    for prefix in ("CbsCmnMemTiming", "AodMemTiming", "CbsCmnMem", "AodMem"):
        if s.startswith(prefix) and len(s) > len(prefix):
            s = s[len(prefix) :]
            break
    for suffix in ("_String", "String", "CtrlDdr", "CtlDdr", "Ddr", "Ctrl", "Ctl"):
        if s.endswith(suffix) and len(s) > len(suffix):
            s = s[: -len(suffix)]
            break
    return s.rstrip("_").lower()


def _find_companion_ctrl_field(
    fields_map: Dict[str, Dict[str, Any]], val_field: str
) -> Optional[str]:
    if val_field.endswith(("CtrlDdr", "CtlDdr", "Ctrl", "Ctl")):
        return None
    cands: List[str] = []
    if val_field.endswith("Ddr") and len(val_field) > 3:
        stem = val_field[:-3]
        cands.extend([f"{stem}CtrlDdr", f"{stem}CtlDdr"])
    cands.extend([f"{val_field}Ctrl", f"{val_field}Ctl"])
    for cand in cands:
        if cand in fields_map and fields_map[cand]["size"] == 1:
            return cand
    return None


def _find_companion_ctrl_target_field(
    fields_map: Dict[str, Dict[str, Any]], ctrl_field: str
) -> Optional[str]:
    for suffix, repl in (("CtrlDdr", "Ddr"), ("CtlDdr", "Ddr"), ("Ctrl", ""), ("Ctl", "")):
        if ctrl_field.endswith(suffix) and len(ctrl_field) > len(suffix):
            cand = ctrl_field[: -len(suffix)] + repl
            if cand in fields_map:
                return cand
    return None


def _read_effective_mem_fail_count(
    parsed: Dict[str, Any], spec: Dict[str, Any]
) -> Tuple[bool, Optional[int]]:
    """Inspect MemOverClockFailCnt / MemOverClockFailCount across VarStores (or explicit spec key)."""
    for sec_name in ("VARSTORE_OCMR_SETTINGS", "CBS_CONFIG", "AOD_CONFIG_RPL"):
        if sec_name not in parsed["sections"]:
            continue
        sec_buf = bytes(parsed["sections"][sec_name]["bytes"])
        fmap = parsed["struct_defs"][sec_name]["fields"]
        for fn, finfo in fmap.items():
            low = fn.lower()
            if ("memoverclockfail" in low or "memocfail" in low) and not _is_string20_field(finfo):
                comp_s = _find_companion_string_field(fmap, fn)
                if comp_s:
                    sinfo = fmap[comp_s]
                    s_val = _decode_utf16_str(sec_buf[sinfo["offset"] : sinfo["offset"] + 40]).strip()
                    if s_val:
                        if s_val.lower().startswith("a"):
                            return True, None
                        try:
                            return True, int(float(s_val))
                        except ValueError:
                            return True, None
                sz = finfo["elem_size"]
                if sz in (1, 2, 4):
                    fmt = {1: "<B", 2: "<H", 4: "<I"}[sz]
                    ival = struct.unpack_from(fmt, sec_buf, finfo["offset"])[0]
                    if ival in (0, (1 << (sz * 8)) - 1):
                        return True, None
                    if sec_name == "VARSTORE_OCMR_SETTINGS":
                        # OCMR MemOverclockFailCnt uses Setup.efi 0x68 step_1based (min=0, base2=1, step2=1):
                        # 0=Auto, 1=human "0", 2=human "1", 3=human "2", ...
                        return True, ival - 1
                    return True, ival
    if "mem_overclock_fail_count" in spec:
        raw_fc = spec["mem_overclock_fail_count"]
        if raw_fc is None or str(raw_fc).strip().lower().startswith("a"):
            return True, None
        return True, int(raw_fc)
    return False, None


def quarantine_usb_profile(
    target_path: pathlib.Path,
    mode: str = "rename",
    force: bool = False,
    dry_run: bool = False,
    flush_volume_cache: bool = True,
) -> Dict[str, Any]:
    """Quarantine (rename to .quarantined_bad or delete) a failed .CMO/.CMOS profile and flush OS/USB buffers."""
    resolved = target_path.resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"Target profile not found: {resolved}")

    name_low = resolved.name.lower()
    if not name_low.endswith((".cmo", ".cmos")):
        raise ValueError(
            f"Refusing to quarantine non-.CMO/.CMOS file {resolved.name!r} (pass a .CMO or .CMOS path)"
        )

    protected_tokens = ("stock", "backup", "orig", "default", "123.cmo")
    if not force and any(tok in name_low for tok in protected_tokens):
        raise ValueError(
            f"Safety lock: {resolved.name!r} looks like a protected stock backup profile "
            "(pass --force only if you intentionally want to quarantine it)"
        )

    if mode not in ("rename", "delete"):
        raise ValueError(f"Unsupported quarantine mode: {mode!r}")

    quarantined_path = resolved.with_name(resolved.name + ".quarantined_bad")
    orig_size = resolved.stat().st_size
    orig_sha = hashlib.sha256(resolved.read_bytes()).hexdigest()
    fsync_ok = False
    vol_flushed = False

    if not dry_run:
        with open(resolved, "r+b") as fh:
            fh.flush()
            os.fsync(fh.fileno())
            fsync_ok = True

        if mode == "rename":
            if quarantined_path.exists():
                idx = 1
                while True:
                    cand = resolved.with_name(f"{resolved.name}.quarantined_bad.{idx}")
                    if not cand.exists():
                        quarantined_path = cand
                        break
                    idx += 1
            os.replace(resolved, quarantined_path)
            with open(quarantined_path, "r+b") as qfh:
                qfh.flush()
                os.fsync(qfh.fileno())
        else:
            resolved.unlink()

        drive = resolved.drive
        if flush_volume_cache and sys.platform == "win32" and len(drive) == 2 and drive[1] == ":":
            letter = drive[0].upper()
            if letter.isalpha():
                try:
                    proc = subprocess.run(
                        [
                            "powershell",
                            "-NoProfile",
                            "-NonInteractive",
                            "-Command",
                            f"Write-VolumeCache -DriveLetter {letter} -ErrorAction Stop",
                        ],
                        capture_output=True,
                        text=True,
                        timeout=5,
                        check=False,
                    )
                    vol_flushed = proc.returncode == 0
                except Exception:
                    vol_flushed = False

    return {
        "status": "ok",
        "dry_run": dry_run,
        "mode": mode,
        "original_path": str(resolved),
        "quarantined_path": str(quarantined_path) if mode == "rename" else None,
        "bytes": orig_size,
        "sha256": orig_sha,
        "fsync_flushed": fsync_ok,
        "volume_cache_flushed": vol_flushed,
    }


def _infer_voltage_rail(field_name: str, explicit_rail: Optional[str]) -> Optional[str]:
    if explicit_rail:
        return explicit_rail.upper()
    low = field_name.lower()
    if "vddsoc" in low or "socvoltage" in low or "cpusoc" in low:
        return "VSOC"
    if "vddio" in low or "mcvoltage" in low:
        return "VDDIO"
    if "vddp" in low:
        return "VDDP"
    if "dramvdd" in low or "memvdd" in low:
        return "DRAM_VDD"
    return None


def apply_patch_spec(
    input_path: pathlib.Path,
    output_path: Optional[pathlib.Path],
    spec: Dict[str, Any],
    slot: Optional[str] = None,
    setup_efi_path: Optional[pathlib.Path] = None,
    hii_path: Optional[Union[pathlib.Path, Dict[str, Any]]] = None,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Execute declarative JSON patch spec across all 11 Fail-Closed Safety Gates."""
    gates: List[Dict[str, Any]] = []

    def _pass_gate(num: int, name: str, detail: str) -> None:
        gates.append({"gate": num, "name": name, "passed": True, "detail": detail})

    # --- Gate 1: Immutable Stock Backup & Output Path Isolation ---
    in_resolved = input_path.resolve()
    if not in_resolved.is_file():
        raise ValueError(f"[Gate 1] Input file does not exist: {in_resolved}")
    if not dry_run:
        if output_path is None:
            raise ValueError("[Gate 1] --output path is required unless --dry-run is active")
        out_resolved = output_path.resolve()
        if out_resolved == in_resolved:
            raise ValueError(
                f"[Gate 1 FAIL] Refusing to overwrite stock input profile {in_resolved}"
            )
        if out_resolved.exists() and not bool(spec.get("allow_overwrite_output", False)):
            raise ValueError(
                f"[Gate 1 FAIL] Output file already exists ({out_resolved}); "
                "choose a new filename (e.g. TUNED.CMO) to preserve rollback history"
            )
        _pass_gate(1, "Immutable Stock & Output Isolation", f"{in_resolved.name} -> {out_resolved.name}")
    else:
        _pass_gate(1, "Immutable Stock & Output Isolation", f"Dry-run on {in_resolved.name} (0 disk writes)")

    parsed = load_cmo_profile(in_resolved, slot=slot)
    src_label = parsed["source_label"]
    orig_dec = parsed["decompressed_bytes"]
    hdr = parsed["header"]

    # --- Gate 2: $ProfileData v4 Header & BIOS Build-Token Provenance ---
    if hdr["format_version"] != 4:
        raise ValueError(
            f"[Gate 2 FAIL] Unsupported $ProfileData format_version={hdr['format_version']} "
            "(requires v4 72-byte header; fall back to Tier 2 REA/HII workflow)"
        )
    if hdr["declared_uncompressed_size"] != hdr["actual_uncompressed_size"]:
        raise ValueError(
            f"[Gate 2 FAIL] Header size {hdr['declared_uncompressed_size']} != {hdr['actual_uncompressed_size']}"
        )
    if hdr["status_flag"] not in (0x00, 0xFF):
        raise ValueError(f"[Gate 2 FAIL] Invalid header status_flag=0x{hdr['status_flag']:02X}")

    exp_token = spec.get("expected_build_token")
    if not exp_token:
        raise ValueError(
            "[Gate 2 FAIL] Patch spec must declare 'expected_build_token' (8-byte hex from @0x38..0x3F)"
        )
    if str(exp_token).strip().upper() != hdr["build_token"]:
        raise ValueError(
            f"[Gate 2 FAIL] BIOS build-token mismatch: profile={hdr['build_token']} != "
            f"spec={str(exp_token).strip().upper()}"
        )
    exp_board = spec.get("expected_board")
    if exp_board and str(exp_board).strip() != hdr["board_name"]:
        raise ValueError(
            f"[Gate 2 FAIL] Board mismatch: profile={hdr['board_name']!r} != spec={exp_board!r}"
        )
    _pass_gate(
        2,
        "v4 Header & Build-Token Provenance",
        f"board={hdr['board_name']} token={hdr['build_token']}",
    )

    # --- Gate 3: 100% #pragma pack(1) Struct-to-Binary Size Match ---
    if parsed["unparsed_schema_items"]:
        raise ValueError(
            f"[Gate 3 FAIL] Unparsed C schema lines: {parsed['unparsed_schema_items'][:5]}"
        )
    mismatched_secs = [
        f"{sn}(actual={s['actual_size']},schema={s['schema_size']})"
        for sn, s in parsed["sections"].items()
        if not s["size_match"]
    ]
    if mismatched_secs:
        raise ValueError(
            f"[Gate 3 FAIL] Struct-to-binary size mismatch in sections: {', '.join(mismatched_secs)}"
        )
    _pass_gate(
        3,
        "100% Packed Schema Size Equality",
        f"All {len(parsed['sections'])} sections matched C typedef struct sizes to the exact byte",
    )

    # --- Gate 4: Pass-1 Unmodified Template & EfiCompress Byte-Identity Round-Trip ---
    pass1_dec = rebuild_decompressed_cmo(parsed)
    if pass1_dec != orig_dec:
        raise ValueError(
            "[Gate 4 FAIL] Pass-1 unmodified format_hex_like_template() failed byte-identity check"
        )
    pass1_comp = efi_compress(orig_dec, verify_roundtrip=True)
    if efi_decompress(pass1_comp, tiano=False) != orig_dec:
        raise ValueError("[Gate 4 FAIL] Unmodified EfiCompress -> EfiDecompress round-trip failed")
    _pass_gate(
        4,
        "Pass-1 Template & Compression Byte Identity",
        f"Unmodified {len(orig_dec)}B template + EfiCompress round-trip 100% identical",
    )

    # Optional Setup.efi 0x68-byte descriptor map & HII OneOf option-label index for Gate 6/8 verification
    setup_desc_by_val_off: Dict[int, Dict[str, Any]] = {}
    if setup_efi_path is not None:
        ocmr_sz = parsed["sections"].get("VARSTORE_OCMR_SETTINGS", {}).get("actual_size")
        scan_res = scan_setup_efi_descriptors(setup_efi_path.read_bytes(), expected_vs_size=ocmr_sz)
        for d in scan_res["descriptors"]:
            setup_desc_by_val_off[d["val_offset"]] = d

    loaded_hii_db: Optional[Dict[str, Any]] = _load_hii_db(hii_path) if hii_path is not None else None
    hii_offset_idx = _build_hii_offset_index(loaded_hii_db, available_sections=parsed["sections"])
    hii_labels_verified = 0

    # --- Gate 5: Pre-Flight Split-Disk Refclk & Virtualization/TPM Guardrails ---
    pcie_refclk_locked = bool(spec.get("pcie_refclk_locked", True))
    preserve_virt = bool(spec.get("preserve_virtualization", True))
    cpu_is_x3d = bool(spec.get("cpu_is_x3d", True))

    patches: List[Dict[str, Any]] = spec.get("patches", [])
    if not isinstance(patches, list) or not patches:
        raise ValueError("Patch spec 'patches' must be a non-empty list")

    for idx_p, p in enumerate(patches):
        fname_chk = str(p.get("field", "")) + "_" + str(p.get("str_field", ""))
        low_chk = fname_chk.lower()
        if pcie_refclk_locked and any(pat in low_chk for pat in REFCLK_SENSITIVE_PATTERNS):
            raise ValueError(
                f"[Gate 5 FAIL] Patch #{idx_p} ({fname_chk}) touches PCIe/BCLK/eCLK/ASPM while "
                "pcie_refclk_locked=true (prevents split-disk 0xc000000f NVMe link drop)"
            )
        if preserve_virt and any(pat in low_chk for pat in VIRT_TPM_PATTERNS):
            target_v = p.get("value", p.get("human_value"))
            if target_v in (0, "0", "Disabled", "Disable", False):
                raise ValueError(
                    f"[Gate 5 FAIL] Patch #{idx_p} ({fname_chk}) attempts to disable SVM/VMX/fTPM/SecureBoot "
                    "while preserve_virtualization=true"
                )
    _pass_gate(
        5,
        "Pre-Flight Split-Disk Refclk & Workload Guardrails",
        f"pcie_refclk_locked={pcie_refclk_locked}, preserve_virtualization={preserve_virt}",
    )

    # --- Gates 6, 7, 8: 4-Tuple Pre-Conditions, Voltage Caps & Atomic Dual-Field Updates ---
    applied_log: List[Dict[str, Any]] = []
    touched_fields_by_sec: Dict[str, set] = {}

    def _check_voltage_cap(rail: Optional[str], volts: float, label: str) -> None:
        if rail == "VSOC":
            cap = 1.30000 if cpu_is_x3d else 1.35000
            if volts > cap + 1e-9:
                raise ValueError(
                    f"[Gate 7 FAIL] {label}: VSOC={volts:.5f}V exceeds hard ceiling "
                    f"{cap:.5f}V ({'X3D' if cpu_is_x3d else 'AM5'} limit)"
                )
            if volts < 0.80000:
                raise ValueError(f"[Gate 7 FAIL] {label}: VSOC={volts:.5f}V dangerously low (<0.80V)")
        elif rail == "VDDIO":
            cap = float(spec.get("max_vddio_v", 1.45000))
            if volts > cap + 1e-9:
                raise ValueError(f"[Gate 7 FAIL] {label}: VDDIO={volts:.5f}V exceeds ceiling {cap:.5f}V")
        elif rail == "VDDP":
            cap = float(spec.get("max_vddp_v", 1.15000))
            if volts > cap + 1e-9:
                raise ValueError(f"[Gate 7 FAIL] {label}: VDDP={volts:.5f}V exceeds ceiling {cap:.5f}V")
        elif rail == "DRAM_VDD":
            cap = float(spec.get("max_dram_vdd_v", 1.45000))
            if volts > cap + 1e-9:
                raise ValueError(f"[Gate 7 FAIL] {label}: DRAM_VDD={volts:.5f}V exceeds ceiling {cap:.5f}V")

    for idx_p, p in enumerate(patches):
        raw_sec_name = str(p["varstore"])
        sec_name = (
            raw_sec_name
            if raw_sec_name in parsed["sections"]
            else (resolve_cmo_varstore_name(raw_sec_name, available_sections=parsed["sections"]) or raw_sec_name)
        )
        if sec_name not in parsed["sections"]:
            raise ValueError(f"[Gate 6 FAIL] Patch #{idx_p}: unknown varstore {raw_sec_name!r}")
        sec_buf: bytearray = parsed["sections"][sec_name]["bytes"]
        sdef = parsed["struct_defs"][sec_name]
        fmap = sdef["fields"]
        touched = touched_fields_by_sec.setdefault(sec_name, set())

        kind = p.get("kind")
        if kind is None:
            if "str_offset" in p or "human_value" in p:
                kind = "dual_textbox"
            elif "index" in p:
                kind = "array_elem"
            else:
                kind = "int"

        desc = p.get("description", "")

        if kind in ("int", "array_elem"):
            field_name = p["field"]
            if field_name not in fmap:
                raise ValueError(f"[Gate 6 FAIL] {sec_name}.{field_name} not found in C struct schema")
            finfo = fmap[field_name]
            arr_idx = int(p.get("index", 0)) if kind == "array_elem" else 0
            if arr_idx < 0 or arr_idx >= finfo["count"]:
                raise ValueError(
                    f"[Gate 6 FAIL] {sec_name}.{field_name}[{arr_idx}] out of bounds (count={finfo['count']})"
                )
            exp_off = _parse_int_or_hex(p["offset"])
            width = int(p["width"])
            exp_cur = _parse_int_or_hex(p["expected_current"])
            new_val = _parse_int_or_hex(p["value"])

            actual_off = finfo["offset"] + arr_idx * finfo["elem_size"]
            if actual_off != exp_off or finfo["elem_size"] != width:
                raise ValueError(
                    f"[Gate 6 FAIL] Schema mismatch on {sec_name}.{field_name}[{arr_idx}]: "
                    f"schema=(0x{actual_off:04X}, w={finfo['elem_size']}) != "
                    f"spec=(0x{exp_off:04X}, w={width})"
                )
            if width not in (1, 2, 4, 8):
                raise ValueError(f"[Gate 6 FAIL] Invalid integer width={width}")
            max_uint = (1 << (width * 8)) - 1
            if not (0 <= new_val <= max_uint):
                raise ValueError(
                    f"[Gate 6 FAIL] Value {new_val} overflows {width}-byte unsigned field {field_name}"
                )
            if "allowed_values" in p and new_val not in [_parse_int_or_hex(x) for x in p["allowed_values"]]:
                raise ValueError(
                    f"[Gate 6 FAIL] Value {new_val} not in allowed_values for {sec_name}.{field_name}"
                )
            fmt = {1: "<B", 2: "<H", 4: "<I", 8: "<Q"}[width]
            cur_val = struct.unpack_from(fmt, sec_buf, actual_off)[0]
            if cur_val != exp_cur:
                raise ValueError(
                    f"[Gate 6 FAIL] Pre-condition cur mismatch on {sec_name}.{field_name}@0x{actual_off:04X}: "
                    f"current={cur_val} != expected_current={exp_cur}"
                )

            exp_opt_lbl = p.get("expected_option_label")
            resolved_hii_label: Optional[str] = None
            if exp_opt_lbl is not None and loaded_hii_db is None:
                raise ValueError(
                    f"[Gate 6 FAIL] Patch #{idx_p} ({sec_name}.{field_name}) declares "
                    f"expected_option_label={exp_opt_lbl!r}, which requires --hii <hii.json>"
                )
            if loaded_hii_db is not None:
                hii_qs = [
                    q
                    for q in hii_offset_idx.get((sec_name, actual_off), [])
                    if q.get("options") or q.get("op") == "CheckBox"
                ]
                if exp_opt_lbl is not None and not hii_qs:
                    raise ValueError(
                        f"[Gate 6 FAIL] No HII OneOf/CheckBox options found at {sec_name}@0x{actual_off:04X} "
                        f"({field_name}) to verify expected_option_label={exp_opt_lbl!r}"
                    )
                if hii_qs:
                    opt_labels_by_val: Dict[int, List[str]] = {}
                    has_explicit_oneof = False
                    for q in hii_qs:
                        q_opts = [o for o in (q.get("options") or []) if isinstance(o, dict)]
                        if q_opts:
                            has_explicit_oneof = True
                            for o in q_opts:
                                ov = o.get("value")
                                if isinstance(ov, int):
                                    opt_labels_by_val.setdefault(ov, []).append(str(o.get("label", "")))
                        elif q.get("op") == "CheckBox":
                            opt_labels_by_val.setdefault(0, []).append("Disabled")
                            opt_labels_by_val.setdefault(1, []).append("Enabled")
                    cand_labels = opt_labels_by_val.get(new_val, [])
                    if cand_labels:
                        resolved_hii_label = cand_labels[0]
                    valid_summary = ", ".join(
                        f"{lbls[0]}={val}" for val, lbls in opt_labels_by_val.items() if lbls
                    )
                    if exp_opt_lbl is not None:
                        want_norm = _normalize_prompt_key(str(exp_opt_lbl))
                        if not any(_normalize_prompt_key(lbl) == want_norm for lbl in cand_labels):
                            raise ValueError(
                                f"[Gate 6 FAIL] Inverted/mismatched HII option label on "
                                f"{sec_name}.{field_name}@0x{actual_off:04X}: value={new_val} decodes to "
                                f"{cand_labels or '<unlisted>'} != expected_option_label={exp_opt_lbl!r} "
                                f"(valid options: {valid_summary})"
                            )
                        hii_labels_verified += 1
                    elif (
                        has_explicit_oneof
                        and not bool(p.get("allow_unlisted_hii_value", False))
                        and new_val not in opt_labels_by_val
                    ):
                        raise ValueError(
                            f"[Gate 6 FAIL] Value {new_val} is not a valid HII OneOf option on "
                            f"{sec_name}.{field_name}@0x{actual_off:04X} (valid options: {valid_summary})"
                        )

            struct.pack_into(fmt, sec_buf, actual_off, new_val)
            touched.add(field_name)
            log_entry: Dict[str, Any] = {
                "kind": kind,
                "varstore": sec_name,
                "field": f"{field_name}[{arr_idx}]" if kind == "array_elem" else field_name,
                "offset": f"0x{actual_off:04X}",
                "width": width,
                "old": cur_val,
                "new": new_val,
                "description": desc,
            }
            if resolved_hii_label is not None:
                log_entry["hii_option_label"] = resolved_hii_label
            applied_log.append(log_entry)

        elif kind == "string20":
            field_name = p["field"]
            if field_name not in fmap:
                raise ValueError(f"[Gate 6 FAIL] {sec_name}.{field_name} not in schema")
            finfo = fmap[field_name]
            exp_off = _parse_int_or_hex(p["offset"])
            str_bytes = int(p.get("width", 40))
            if finfo["offset"] != exp_off or finfo["size"] != str_bytes or str_bytes != 40:
                raise ValueError(
                    f"[Gate 6 FAIL] String[20] schema mismatch on {sec_name}.{field_name}: "
                    f"schema=(0x{finfo['offset']:04X}, {finfo['size']}B)"
                )
            cur_s = _decode_utf16_str(bytes(sec_buf[exp_off : exp_off + 40]))
            exp_cur_s = str(p["expected_current"])
            if cur_s != exp_cur_s:
                raise ValueError(
                    f"[Gate 6 FAIL] String pre-condition mismatch on {sec_name}.{field_name}: "
                    f"current={cur_s!r} != expected={exp_cur_s!r}"
                )
            new_s = str(p["value"])
            enc = new_s.encode("utf-16le")
            if len(enc) > 38:
                raise ValueError(f"[Gate 8 FAIL] UTF-16LE string {new_s!r} exceeds 38 bytes (19 chars)")
            rail = _infer_voltage_rail(field_name, p.get("rail"))
            if rail and not new_s.lower().startswith("a"):
                _check_voltage_cap(rail, float(new_s), f"{sec_name}.{field_name}")
            sec_buf[exp_off : exp_off + 40] = enc + b"\x00" * (40 - len(enc))
            touched.add(field_name)
            applied_log.append(
                {
                    "kind": "string20",
                    "varstore": sec_name,
                    "field": field_name,
                    "offset": f"0x{exp_off:04X}",
                    "width": 40,
                    "old": cur_s,
                    "new": new_s,
                    "description": desc,
                }
            )

        elif kind == "dual_textbox":
            val_field = p["field"]
            str_field = p.get("str_field") or _find_companion_string_field(fmap, val_field)
            if not str_field or val_field not in fmap or str_field not in fmap:
                raise ValueError(
                    f"[Gate 8 FAIL] Dual-field lookup failed for {sec_name}.{val_field} / {str_field!r}"
                )
            vf_info = fmap[val_field]
            sf_info = fmap[str_field]
            val_off = _parse_int_or_hex(p.get("val_offset", p.get("offset")))
            width = int(p["width"])
            str_off = _parse_int_or_hex(p["str_offset"])
            str_sz = int(p.get("str_bytes", 40))

            if vf_info["offset"] != val_off or vf_info["elem_size"] != width:
                raise ValueError(
                    f"[Gate 6 FAIL] Dual val schema mismatch on {val_field}: "
                    f"schema=(0x{vf_info['offset']:04X}, w={vf_info['elem_size']})"
                )
            if sf_info["offset"] != str_off or sf_info["size"] != 40 or str_sz != 40:
                raise ValueError(
                    f"[Gate 6 FAIL] Dual str schema mismatch on {str_field}: "
                    f"schema=(0x{sf_info['offset']:04X}, {sf_info['size']}B)"
                )

            fmt = {1: "<B", 2: "<H", 4: "<I"}[width]
            cur_int = struct.unpack_from(fmt, sec_buf, val_off)[0]
            cur_str = _decode_utf16_str(bytes(sec_buf[str_off : str_off + 40]))
            exp_int = _parse_int_or_hex(p["expected_current_int"])
            exp_str = str(p["expected_current_str"])
            if cur_int != exp_int:
                raise ValueError(
                    f"[Gate 6 FAIL] {sec_name}.{val_field} current int {cur_int} != expected {exp_int}"
                )
            if cur_str != exp_str:
                raise ValueError(
                    f"[Gate 6 FAIL] {sec_name}.{str_field} current str {cur_str!r} != expected {exp_str!r}"
                )

            formula = p.get("formula")
            if val_off in setup_desc_by_val_off:
                sd = setup_desc_by_val_off[val_off]
                if sd["str_offset"] != str_off or sd["width"] != width:
                    raise ValueError(
                        f"[Gate 8 FAIL] Setup.efi 0x68 descriptor mismatch at val_off=0x{val_off:04X}"
                    )
                efi_formula = {
                    "min": sd["min"],
                    "max": sd["max"],
                    "step": sd["step"],
                    "scale": sd["scale"],
                    "base2": sd["base2"],
                    "step2": sd["step2"],
                }
                if formula is not None:
                    for fk in ("min", "step", "scale", "base2", "step2"):
                        if int(formula[fk]) != efi_formula[fk]:
                            raise ValueError(
                                f"[Gate 8 FAIL] Spec formula {fk}={formula[fk]} != "
                                f"Setup.efi descriptor {fk}={efi_formula[fk]} for {val_field}"
                            )
                else:
                    formula = efi_formula

            if (
                formula is None
                and sec_name == "VARSTORE_OCMR_SETTINGS"
                and val_field.lower() in ("memoverclockfailcnt", "memoverclockfailcount")
            ):
                formula = dict(OCMR_MEM_OVERCLOCK_FAIL_CNT_FORMULA)

            if formula is None:
                raise ValueError(
                    f"[Gate 8 FAIL] Dual-field {val_field} requires 'formula' in spec or --setup-efi"
                )

            human_val = p["human_value"]
            rail = _infer_voltage_rail(val_field, p.get("rail"))
            if rail and not str(human_val).strip().lower().startswith("a"):
                _check_voltage_cap(rail, float(str(human_val).strip()), f"{sec_name}.{val_field}")

            stored_int, stored_str = encode_asus_dual_textbox(
                human_val,
                formula=formula,
                allow_step_snap=bool(p.get("allow_step_snap", False)),
            )
            if "expected_encoded_int" in p:
                exp_enc = _parse_int_or_hex(p["expected_encoded_int"])
                if stored_int != exp_enc:
                    raise ValueError(
                        f"[Gate 8 FAIL] Encoded int {stored_int} != expected_encoded_int {exp_enc} "
                        f"for {val_field}"
                    )
            max_uint = (1 << (width * 8)) - 1
            if not (0 <= stored_int <= max_uint):
                raise ValueError(f"[Gate 8 FAIL] Encoded int {stored_int} overflows width {width}")
            enc_utf16 = stored_str.encode("utf-16le")
            if len(enc_utf16) > 38:
                raise ValueError(f"[Gate 8 FAIL] UTF-16LE string {stored_str!r} > 38 bytes")

            struct.pack_into(fmt, sec_buf, val_off, stored_int)
            sec_buf[str_off : str_off + 40] = enc_utf16 + b"\x00" * (40 - len(enc_utf16))
            touched.add(val_field)
            touched.add(str_field)
            applied_log.append(
                {
                    "kind": "dual_textbox",
                    "varstore": sec_name,
                    "field": val_field,
                    "str_field": str_field,
                    "offset": f"0x{val_off:04X}",
                    "str_offset": f"0x{str_off:04X}",
                    "width": width,
                    "old": {"int": cur_int, "str": cur_str},
                    "new": {"int": stored_int, "str": stored_str},
                    "description": desc,
                }
            )
        else:
            raise ValueError(f"Unsupported patch kind: {kind!r}")

    _pass_gate(
        6,
        "4-Tuple Pre-Patch Schema, Current-Value & HII Option Assertions",
        (
            f"Verified {len(applied_log)} patch items against packed schema offsets, widths & current bytes"
            + (f" (+ {hii_labels_verified} HII option label assertions)" if loaded_hii_db is not None else "")
        ),
    )

    # Gate 8 Orphan / Half-Patched Dual-Field Check + Gate 7 Post-Patch Voltage Sweep
    for sec_name, touched_set in touched_fields_by_sec.items():
        fmap = parsed["struct_defs"][sec_name]["fields"]
        for fn in touched_set:
            comp_s = _find_companion_string_field(fmap, fn)
            if comp_s and comp_s not in touched_set:
                raise ValueError(
                    f"[Gate 8 FAIL] Non-atomic dual-field update: {sec_name}.{fn} was patched "
                    f"without updating companion {comp_s}"
                )
            comp_v = _find_companion_value_field(fmap, fn)
            if comp_v and comp_v not in touched_set:
                raise ValueError(
                    f"[Gate 8 FAIL] Non-atomic dual-field update: {sec_name}.{fn} was patched "
                    f"without updating companion {comp_v}"
                )

    if "VARSTORE_OCMR_SETTINGS" in parsed["sections"]:
        ocmr_buf = bytes(parsed["sections"]["VARSTORE_OCMR_SETTINGS"]["bytes"])
        ocmr_fmap = parsed["struct_defs"]["VARSTORE_OCMR_SETTINGS"]["fields"]
        for fn, finfo in ocmr_fmap.items():
            if _is_string20_field(finfo):
                rail = _infer_voltage_rail(fn, None)
                if rail:
                    s_cur = _decode_utf16_str(ocmr_buf[finfo["offset"] : finfo["offset"] + 40])
                    if s_cur and not s_cur.lower().startswith("a"):
                        try:
                            _check_voltage_cap(rail, float(s_cur), f"PostPatch OCMR.{fn}")
                        except ValueError as exc:
                            if "[Gate 7 FAIL]" in str(exc):
                                raise

    _pass_gate(
        7,
        "Hard Silicon Voltage Ceilings",
        f"VSOC <= {'1.30000V (X3D)' if cpu_is_x3d else '1.35000V'} & rail caps verified",
    )
    _pass_gate(
        8,
        "Atomic Dual-Field Binary + UTF-16LE String[20] Sync",
        "Zero half-patched textbox pairs across all modified VarStores",
    )

    # --- Gate 9: Cross-VarStore Lockstep & Multi-VarStore Sync (MCR == PowerDown, UCLK) ---
    def _read_u8_field(sec: str, fname: str) -> Optional[int]:
        if sec not in parsed["sections"]:
            return None
        fmap = parsed["struct_defs"][sec]["fields"]
        if fname not in fmap or fmap[fname]["size"] != 1:
            return None
        return parsed["sections"][sec]["bytes"][fmap[fname]["offset"]]

    mcr_vals: Dict[str, int] = {}
    for sec, fn in (
        ("VARSTORE_OCMR_SETTINGS", "MemContextRestoreDdr"),
        ("CBS_CONFIG", "CbsCmnMemContextRestoreDdr"),
        ("AOD_CONFIG_RPL", "AodMemContextRestoreDdr"),
    ):
        v = _read_u8_field(sec, fn)
        if v is not None:
            mcr_vals[f"{sec}.{fn}"] = v

    pde_vals: Dict[str, int] = {}
    for sec, fn in (
        ("VARSTORE_OCMR_SETTINGS", "PowerDownEn"),
        ("CBS_CONFIG", "CbsCmnMemCtrllerPowerDownEnDdr"),
        ("AOD_CONFIG_RPL", "AodMemCtrllerPowerDownEnDdr"),
    ):
        v = _read_u8_field(sec, fn)
        if v is not None:
            pde_vals[f"{sec}.{fn}"] = v

    if len(set(mcr_vals.values())) > 1:
        raise ValueError(f"[Gate 9 FAIL] Cross-VarStore MCR desync: {mcr_vals}")
    if len(set(pde_vals.values())) > 1:
        raise ValueError(f"[Gate 9 FAIL] Cross-VarStore PowerDown desync: {pde_vals}")
    if mcr_vals and pde_vals:
        mcr_v = next(iter(mcr_vals.values()))
        pde_v = next(iter(pde_vals.values()))
        if mcr_v != pde_v:
            raise ValueError(
                f"[Gate 9 FAIL] MCR ({mcr_v}) != PowerDown ({pde_v}) lockstep violation "
                "(AM5 cold-boot/training BSOD hazard)"
            )

    uclk_vals: Dict[str, int] = {}
    for sec, fn in (
        ("VARSTORE_OCMR_SETTINGS", "UclkDiv1Mode"),
        ("CBS_CONFIG", "CbsCmnMemUclkDiv1ModeDdr"),
        ("AOD_CONFIG_RPL", "AodUclkDiv1Mode"),
    ):
        v = _read_u8_field(sec, fn)
        if v is not None:
            uclk_vals[f"{sec}.{fn}"] = v
    if len(set(uclk_vals.values())) > 1:
        raise ValueError(f"[Gate 9 FAIL] Cross-VarStore UclkDiv1Mode desync: {uclk_vals}")

    for grp in spec.get("lockstep_groups", []):
        grp_vals: Dict[str, int] = {}
        for item in grp.get("members", []):
            v = _read_u8_field(item["varstore"], item["field"])
            if v is not None:
                grp_vals[f"{item['varstore']}.{item['field']}"] = v
        if len(set(grp_vals.values())) > 1:
            raise ValueError(f"[Gate 9 FAIL] Custom lockstep group {grp.get('name')} desync: {grp_vals}")

    _pass_gate(
        9,
        "Cross-VarStore Lockstep (MCR == PowerDown & UCLK Sync)",
        f"MCR={list(set(mcr_vals.values()))}, PowerDown={list(set(pde_vals.values()))}, UCLK={list(set(uclk_vals.values()))}",
    )

    # --- Gate 11 (Validated Pre-Write): AM5 Pre-Watchdog PMU, SPD M-Die/A-Die, Polarity & Topology Guardrails ---
    confirm_physical_adie = bool(
        spec.get("confirm_physical_adie")
        or spec.get("--confirm-physical-adie")
        or spec.get("confirmed_hynix_adie")
    )
    allow_class1_phy = bool(spec.get("allow_class1_phy_override", False))
    allow_disable_opcache = bool(
        spec.get("allow_disable_opcache_or_streaming", False)
        or spec.get("allow_opcache_streaming_disable", False)
    )
    allow_srat_l3_numa = bool(spec.get("allow_srat_l3_numa", False))
    dram_mts = float(spec.get("dram_mts", 6000.0)) or 6000.0
    mclk_mhz = dram_mts / 2.0
    dram_total_gb = int(spec.get("dram_total_gb", 64))
    dram_dual_rank = bool(spec.get("dram_dual_rank", dram_total_gb >= 48))

    class2_touched: set = set()
    for idx_p, p in enumerate(patches):
        raw_sec_name = str(p["varstore"])
        sec_name = (
            raw_sec_name
            if raw_sec_name in parsed["sections"]
            else (resolve_cmo_varstore_name(raw_sec_name, available_sections=parsed["sections"]) or raw_sec_name)
        )
        fn = str(p["field"])
        low_fn = fn.lower()
        raw_target = p.get("human_value") if "human_value" in p else p.get("value")
        s_target = str(raw_target).strip() if raw_target is not None else ""
        is_auto_str = s_target.lower().startswith("a")
        num_target: Optional[float] = None
        if not is_auto_str and s_target != "":
            try:
                num_target = float(int(s_target, 0)) if s_target.lower().startswith("0x") else float(s_target)
            except ValueError:
                num_target = None

        # 11.0 Inverted CBS Boolean Disable Trap (Opcache Control / Streaming Stores Control: 0=Enabled, 1=Disabled)
        if not allow_disable_opcache and ("opcachectrl" in low_fn or "streamingstoresctrl" in low_fn):
            if num_target == 1.0 or s_target.lower() in ("disabled", "disable"):
                raise ValueError(
                    f"[Gate 11 FAIL] Inverted CBS polarity hazard blocked on {sec_name}.{fn}=1 (Disabled): "
                    "in AMD CBS, 0=Enabled, 1=Disabled, 255=Auto — writing 1 disables Zen OpCache / Streaming Stores "
                    "and severely degrades IPC (use 0 for Enabled, or set allow_disable_opcache_or_streaming=true to override)"
                )

        # 11.0b Harmful X3D Topology Trap (ACPI SRAT L3 Cache As NUMA Domain = Enabled splits socket into 2 NUMA nodes)
        if cpu_is_x3d and not allow_srat_l3_numa and (
            "sratl3" in low_fn or ("acpisrat" in low_fn and "numa" in low_fn)
        ):
            if num_target == 1.0 or s_target.lower() in ("enabled", "enable"):
                raise ValueError(
                    f"[Gate 11 FAIL] Harmful X3D topology override blocked on {sec_name}.{fn}=1 (Enabled): "
                    "ACPI SRAT L3 Cache As NUMA Domain splits a single AM5 socket into 2 OS NUMA nodes, breaking "
                    "Windows 11 game scheduling and amd3dvcacheSvc CCD1 parking (keep Auto/Disabled, or set allow_srat_l3_numa=true to override)"
                )

        # 11.1 Class 1 Pre-Watchdog Early-PMU DDRPHY / ODT / Addressing Overrides
        if not allow_class1_phy:
            if "ardptr" in low_fn or "phyrdl" in low_fn:
                if not (is_auto_str or num_target == 255.0):
                    raise ValueError(
                        f"[Gate 11 FAIL] Class 1 pre-watchdog DDRPHY override blocked on {sec_name}.{fn}: "
                        "manual ARdPtrInitVal / tPHYRDL hangs AM5 PMU training before Mem Over Clock Fail Count arms (Clear CMOS hazard)"
                    )
            if "tweakprofile" in low_fn or "crosshairtweak" in low_fn:
                if not (is_auto_str or num_target in (0.0, 255.0)):
                    raise ValueError(
                        f"[Gate 11 FAIL] Class 1 pre-watchdog ODT/PHY preset blocked on {sec_name}.{fn}: "
                        "Crosshair Tweak overrides hidden ODT/CA/CS tables and hangs DDRPHY training before watchdog arms"
                    )
            if "bankswapmode" in low_fn and (dram_dual_rank or dram_total_gb >= 64):
                if num_target == 2.0 or s_target.lower() == "swap apu":
                    raise ValueError(
                        f"[Gate 11 FAIL] Class 1 pre-watchdog addressing override blocked on {sec_name}.{fn}: "
                        "Bank Swap Mode = Swap APU (2) on >=64 GB Dual-Rank hangs AM5 POST at Q-Code 15 before auto-recovery arms"
                    )

        # 11.2 SPD5118 16Gb M-Die vs A-Die Ambiguity (< 160 ns tRFC floor without physical IC confirmation)
        stem = _normalize_timing_stem(fn)
        if stem in ("trfc", "trfc1", "trfc2", "trfcsb") and num_target is not None and num_target > 0:
            trfc_ns = (num_target * 1000.0) / mclk_mhz
            floor_ns = 160.0 if stem in ("trfc", "trfc1") else (130.0 if stem == "trfc2" else 110.0)
            if trfc_ns < floor_ns - 1e-6 and not confirm_physical_adie:
                raise ValueError(
                    f"[Gate 11 FAIL] SPD5118 16Gb M-die/A-die ambiguity guardrail on {sec_name}.{fn}={int(num_target)} "
                    f"({trfc_ns:.1f} ns @ DDR5-{int(dram_mts)} < {floor_ns:.0f} ns floor): "
                    "pass --confirm-physical-adie only after verifying physical '042...20A' IC sticker "
                    "(SPD5118 DramStepping=0 / 295-160-130ns cannot distinguish 16Gb Hynix M-die from A-die)"
                )

        # 11.3 OCMR (W/A) vs CBS/AOD (mW/mA) PBO Unit-Mismatch Guardrail
        pbo_tokens = ("pptlimit", "tdclimit", "tdcvddlimit", "edclimit", "edcvddlimit", "spptlimit")
        if any(tok in low_fn for tok in pbo_tokens) and num_target is not None and num_target > 0:
            if sec_name in ("CBS_CONFIG", "AOD_CONFIG_RPL") and num_target < 10000.0:
                raise ValueError(
                    f"[Gate 11 FAIL] PBO unit mismatch on {sec_name}.{fn}={int(num_target)}: "
                    f"CBS/AOD PBO limits use mW/mA (not W/A; {int(num_target)} throttles CPU to {num_target / 1000.0:.3f} W/A — "
                    "keep CBS/AOD PBO=0 Auto and drive via OCMR, or scale x1000)"
                )
            if sec_name == "VARSTORE_OCMR_SETTINGS" and num_target >= 2000.0:
                raise ValueError(
                    f"[Gate 11 FAIL] PBO unit mismatch on {sec_name}.{fn}={int(num_target)}: "
                    "OCMR PBO limits use W/A (not mW/mA)"
                )

        # Track Class 2 UMC subtimings (excluding *Ctrl enable bytes and Auto resets)
        if (
            stem in CLASS2_UMC_SUBTIMING_STEMS
            and not fn.endswith(("CtrlDdr", "CtlDdr", "Ctrl", "Ctl"))
            and not is_auto_str
            and num_target not in (None, 0.0)
        ):
            class2_touched.add(f"{sec_name}.{fn}")

    # 11.4 <Timing>Ctrl Manual-Enable Pairing Check across CBS_CONFIG & AOD_CONFIG_RPL
    for sec_name, touched_set in touched_fields_by_sec.items():
        fmap = parsed["struct_defs"][sec_name]["fields"]
        for fn in touched_set:
            ctrl_fn = _find_companion_ctrl_field(fmap, fn)
            if ctrl_fn:
                ctrl_val = _read_u8_field(sec_name, ctrl_fn)
                if ctrl_val != 1:
                    raise ValueError(
                        f"[Gate 11 FAIL] <Timing>Ctrl manual-enable pairing violation: {sec_name}.{fn} was patched "
                        f"while companion {sec_name}.{ctrl_fn}={ctrl_val} (must set {ctrl_fn}=1 Manual, or keep Ctrl=0 Auto and tune via OCMR)"
                    )
            target_fn = _find_companion_ctrl_target_field(fmap, fn)
            if target_fn:
                ctrl_val = _read_u8_field(sec_name, fn)
                if ctrl_val == 1 and target_fn not in touched_set:
                    raise ValueError(
                        f"[Gate 11 FAIL] <Timing>Ctrl manual-enable pairing violation: {sec_name}.{fn}=1 (Manual) "
                        f"enabled without patching companion {sec_name}.{target_fn} (would apply uninitialized placeholder timing)"
                    )

    # 11.5 Require Mem Over Clock Fail Count <= 2 when patching Class 2 UMC subtimings
    has_fc, eff_fc = _read_effective_mem_fail_count(parsed, spec)
    if class2_touched and not bool(spec.get("skip_fail_count_check", False)):
        if has_fc and (eff_fc is None or not (1 <= eff_fc <= 2)):
            raise ValueError(
                f"[Gate 11 FAIL] Patching Class 2 UMC subtimings ({', '.join(sorted(class2_touched))}) "
                f"requires Mem Over Clock Fail Count <= 2 (1 or 2) so AM5 watchdog auto-recovers without Clear CMOS "
                f"(current={eff_fc if eff_fc is not None else 'Auto'})"
            )

    gate11_detail = (
        f"Class1_PHY={'override_allowed' if allow_class1_phy else 'blocked'}, "
        f"physical_adie={confirm_physical_adie}, "
        f"Class2_subtimings={len(class2_touched)}, "
        f"MemFailCnt={eff_fc if eff_fc is not None else ('Auto' if has_fc else 'n/a')}"
    )

    # --- Gate 10: Re-Serialize, EfiCompress & Disk Read-Back SHA-256 Round-Trip ---
    tuned_dec = rebuild_decompressed_cmo(parsed)
    if len(tuned_dec) != len(orig_dec):
        raise ValueError(
            f"[Gate 10 FAIL] Uncompressed size drifted: {len(tuned_dec)} != {len(orig_dec)}"
        )
    if tuned_dec[:0x48] != orig_dec[:0x48]:
        raise ValueError("[Gate 10 FAIL] 72-byte $ProfileData header mutated unexpectedly")

    tuned_comp = efi_compress(tuned_dec, verify_roundtrip=True)
    tuned_dec_sha = hashlib.sha256(tuned_dec).hexdigest()
    tuned_comp_sha = hashlib.sha256(tuned_comp).hexdigest()

    if not dry_run and output_path is not None:
        out_resolved = output_path.resolve()
        out_resolved.parent.mkdir(parents=True, exist_ok=True)
        with open(out_resolved, "wb") as fh:
            fh.write(tuned_comp)
            fh.flush()
            os.fsync(fh.fileno())

        disk_bytes = out_resolved.read_bytes()
        if hashlib.sha256(disk_bytes).hexdigest() != tuned_comp_sha:
            raise RuntimeError("[Gate 10 FAIL] Disk read-back compressed SHA-256 mismatch")
        disk_dec = efi_decompress(disk_bytes, tiano=False)
        if disk_dec != tuned_dec or hashlib.sha256(disk_dec).hexdigest() != tuned_dec_sha:
            raise RuntimeError("[Gate 10 FAIL] Disk read-back decompressed SHA-256 mismatch")
        re_parsed = parse_decompressed_cmo(disk_dec)
        for sn in parsed["section_order"]:
            if bytes(re_parsed["sections"][sn]["bytes"]) != bytes(parsed["sections"][sn]["bytes"]):
                raise RuntimeError(f"[Gate 10 FAIL] Post-write section mismatch in {sn}")
        _pass_gate(
            10,
            "Disk Read-Back Decompression & SHA-256 Verification",
            f"Wrote {len(disk_bytes)}B -> {out_resolved} (SHA256={tuned_comp_sha[:16]})",
        )
    else:
        mem_dec = efi_decompress(tuned_comp, tiano=False)
        if mem_dec != tuned_dec:
            raise RuntimeError("[Gate 10 FAIL] In-memory EfiCompress round-trip mismatch")
        _pass_gate(
            10,
            "In-Memory EfiCompress & SHA-256 Round-Trip (Dry-Run)",
            f"Compressed {len(tuned_comp)}B (SHA256={tuned_comp_sha[:16]}), 0 disk writes",
        )

    _pass_gate(
        11,
        "AM5 Pre-Watchdog PMU, SPD M-Die/A-Die & Unit Guardrails",
        gate11_detail,
    )

    return {
        "status": "ok",
        "dry_run": dry_run,
        "source": src_label,
        "input_path": str(in_resolved),
        "output_path": str(output_path.resolve()) if (output_path and not dry_run) else None,
        "board_name": hdr["board_name"],
        "build_token": hdr["build_token"],
        "uncompressed_bytes": len(tuned_dec),
        "compressed_bytes": len(tuned_comp),
        "compressed_sha256": tuned_comp_sha,
        "decompressed_sha256": tuned_dec_sha,
        "patches_applied": len(applied_log),
        "gates": gates,
        "changes": applied_log,
    }


# ---------------------------------------------------------------------------
# 5. Built-In Synthetic Self-Test Suite (--self-test)
# ---------------------------------------------------------------------------

def _build_synthetic_profile_dec(
    board: str = "ROG-SYNTHETIC-X670E-TEST",
    build_token_hex: str = "000FA60000000000",
) -> bytes:
    schema = (
        "typedef struct {\r\n"
        "  UINT16 SubTimingA;\r\n"
        "  UINT8  SubFlag;\r\n"
        "} NESTED_TIMING;\r\n"
        "\r\n"
        "typedef struct {\r\n"
        "  UINT8  AiOcTuner;\r\n"
        "  UINT32 Bclk1;\r\n"
        "  UINT8  eClkMode;\r\n"
        "  UINT8  ClkSpreadSpectrum;\r\n"
        "  UINT32 AsusPPTLimit;\r\n"
        "  UINT16 VddsocVoltageManual;\r\n"
        "  UINT16 VddioVoltageManual;\r\n"
        "  UINT16 Trcd;\r\n"
        "  UINT16 Trfc1;\r\n"
        "  UINT16 Tref;\r\n"
        "  UINT8  TweakProfile;\r\n"
        "  UINT8  BankSwapModeDdr;\r\n"
        "  UINT8  AodMemTimingARdPtrMp0CtlDdr;\r\n"
        "  UINT8  AodMemTimingARdPtrMp0Ddr;\r\n"
        "  UINT8  MemOverclockFailCnt;\r\n"
        "  UINT8  AiCacheBoost;\r\n"
        "  UINT8  PowerDownEn;\r\n"
        "  UINT8  MemContextRestoreDdr;\r\n"
        "  UINT8  UclkDiv1Mode;\r\n"
        "  UINT8  AodPerCoreCurveOptimizerSign[4];\r\n"
        "  UINT16 AodPerCoreCurveOptimizerMagnitude[4];\r\n"
        "  NESTED_TIMING AutoTiming[2];\r\n"
        "  UINT16 AsusPPTLimitString[20];\r\n"
        "  UINT16 VddsocVoltageManualString[20];\r\n"
        "  UINT16 VddioVoltageManualString[20];\r\n"
        "  UINT16 TrcdString[20];\r\n"
        "  UINT16 Trfc1String[20];\r\n"
        "  UINT16 TrefString[20];\r\n"
        "  UINT16 MemOverclockFailCntString[20];\r\n"
        "} VARSTORE_OCMR_SETTINGS;\r\n"
        "\r\n"
        "typedef struct {\r\n"
        "  UINT8  CbsCmnCpuGlobalCstateCtrl;\r\n"
        "  UINT8  CbsCmnMemCtrllerPowerDownEnDdr;\r\n"
        "  UINT8  CbsCmnMemContextRestoreDdr;\r\n"
        "  UINT8  CbsCmnGnbCppcDynamicPreferredCores;\r\n"
        "  UINT8  CbsCmnMemTimingTrfc1CtrlDdr;\r\n"
        "  UINT16 CbsCmnMemTimingTrfc1Ddr;\r\n"
        "  UINT8  CbsCmnCpuOpcacheCtrl;\r\n"
        "  UINT8  CbsCmnCpuStreamingStoresCtrl;\r\n"
        "  UINT8  CbsCmnDfCmnAcpiSratL3Numa;\r\n"
        "  UINT8  CbsCmnCpuLatencyUnderLoad;\r\n"
        "  UINT8  CbsCmnGnbGfxNbAzalia;\r\n"
        "} CBS_CONFIG;\r\n"
        "\r\n"
        "typedef struct {\r\n"
        "  UINT8  AodMemCtrllerPowerDownEnDdr;\r\n"
        "  UINT8  AodUclkDiv1Mode;\r\n"
        "  UINT32 AodNbioSocketPPTLimit;\r\n"
        "} AOD_CONFIG_RPL;\r\n"
        "\r\n"
        "typedef struct {\r\n"
        "  UINT8  SvmMode;\r\n"
        "  UINT8  NativeAspm;\r\n"
        "  UINT8  HdAudioController;\r\n"
        "  UINT8  OnBoardPXENIC;\r\n"
        "} SETUP_DATA;\r\n"
        "\r\n"
        "typedef struct {\r\n"
        "  UINT8  PbsUnusedGppClocksOff;\r\n"
        "} AMD_PBS_SETUP_OPTION;\r\n"
        "\r\n"
        "typedef struct {\r\n"
        "  UINT8  CpuFanProfile;\r\n"
        "  UINT8  Plc0_1FanProfile;\r\n"
        "} ASUS_QFAN_SETUP_DATA;\r\n"
        "\r\n"
        "typedef struct {\r\n"
        "  UINT8  QCodeLed;\r\n"
        "  UINT8  AuraModeSelectS5;\r\n"
        "} SETUP_LED_DATA;\r\n"
        "\r\n"
        "typedef struct {\r\n"
        "  UINT8  LegacyUsbSupport;\r\n"
        "  UINT8  UsbEmu[4];\r\n"
        "} USB_SUPPORT_SETUP;\r\n"
        "\r\n"
        "typedef struct {\r\n"
        "  UINT8  Enable;\r\n"
        "  UINT8  Ipv4Pxe;\r\n"
        "} NETWORK_STACK;\r\n"
        "\r\n"
        "typedef struct {\r\n"
        "  UINT8  CpuTempMonitor;\r\n"
        "} ASUS_HWM_SETUP_ONEOF;\r\n"
        "\r\n"
        "typedef struct {\r\n"
        "  UINT8  QuietBoot;\r\n"
        "} AMITSESETUP;\r\n\r\n"
    )

    struct_defs, unparsed = parse_packed_c_schema(schema)
    assert not unparsed, f"Synthetic schema parse error: {unparsed}"

    def _put_str20(buf: bytearray, off: int, s: str) -> None:
        enc = s.encode("utf-16le")
        buf[off : off + 40] = enc + b"\x00" * (40 - len(enc))

    ocmr_def = struct_defs["VARSTORE_OCMR_SETTINGS"]
    ocmr = bytearray(ocmr_def["size"])
    f = ocmr_def["fields"]
    ocmr[f["AiOcTuner"]["offset"]] = 11
    struct.pack_into("<I", ocmr, f["Bclk1"]["offset"], 1000000)
    ocmr[f["eClkMode"]["offset"]] = 0
    ocmr[f["ClkSpreadSpectrum"]["offset"]] = 0
    struct.pack_into("<I", ocmr, f["AsusPPTLimit"]["offset"], 0)
    struct.pack_into("<H", ocmr, f["VddsocVoltageManual"]["offset"], 0)
    struct.pack_into("<H", ocmr, f["VddioVoltageManual"]["offset"], 0)
    struct.pack_into("<H", ocmr, f["Trcd"]["offset"], 40)
    struct.pack_into("<H", ocmr, f["Trfc1"]["offset"], 0)
    struct.pack_into("<H", ocmr, f["Tref"]["offset"], 0)
    ocmr[f["TweakProfile"]["offset"]] = 255
    ocmr[f["BankSwapModeDdr"]["offset"]] = 255
    ocmr[f["AodMemTimingARdPtrMp0CtlDdr"]["offset"]] = 255
    ocmr[f["AodMemTimingARdPtrMp0Ddr"]["offset"]] = 0
    ocmr[f["MemOverclockFailCnt"]["offset"]] = 0
    ocmr[f["AiCacheBoost"]["offset"]] = 0
    ocmr[f["PowerDownEn"]["offset"]] = 255
    ocmr[f["MemContextRestoreDdr"]["offset"]] = 255
    ocmr[f["UclkDiv1Mode"]["offset"]] = 255
    _put_str20(ocmr, f["AsusPPTLimitString"]["offset"], "Auto")
    _put_str20(ocmr, f["VddsocVoltageManualString"]["offset"], "Auto")
    _put_str20(ocmr, f["VddioVoltageManualString"]["offset"], "Auto")
    _put_str20(ocmr, f["TrcdString"]["offset"], "40")
    _put_str20(ocmr, f["Trfc1String"]["offset"], "Auto")
    _put_str20(ocmr, f["TrefString"]["offset"], "Auto")
    _put_str20(ocmr, f["MemOverclockFailCntString"]["offset"], "Auto")

    cbs_def = struct_defs["CBS_CONFIG"]
    cbs = bytearray(cbs_def["size"])
    fcbs = cbs_def["fields"]
    cbs[fcbs["CbsCmnCpuGlobalCstateCtrl"]["offset"]] = 3
    cbs[fcbs["CbsCmnMemCtrllerPowerDownEnDdr"]["offset"]] = 255
    cbs[fcbs["CbsCmnMemContextRestoreDdr"]["offset"]] = 255
    cbs[fcbs["CbsCmnGnbCppcDynamicPreferredCores"]["offset"]] = 255
    cbs[fcbs["CbsCmnMemTimingTrfc1CtrlDdr"]["offset"]] = 0
    struct.pack_into("<H", cbs, fcbs["CbsCmnMemTimingTrfc1Ddr"]["offset"], 50)
    cbs[fcbs["CbsCmnCpuOpcacheCtrl"]["offset"]] = 255
    cbs[fcbs["CbsCmnCpuStreamingStoresCtrl"]["offset"]] = 255
    cbs[fcbs["CbsCmnDfCmnAcpiSratL3Numa"]["offset"]] = 255
    cbs[fcbs["CbsCmnCpuLatencyUnderLoad"]["offset"]] = 255
    cbs[fcbs["CbsCmnGnbGfxNbAzalia"]["offset"]] = 15

    aod_def = struct_defs["AOD_CONFIG_RPL"]
    aod = bytearray(aod_def["size"])
    faod = aod_def["fields"]
    aod[faod["AodMemCtrllerPowerDownEnDdr"]["offset"]] = 255
    aod[faod["AodUclkDiv1Mode"]["offset"]] = 255
    struct.pack_into("<I", aod, faod["AodNbioSocketPPTLimit"]["offset"], 0)

    setup = bytearray([1, 2, 1, 1])
    pbs = bytearray([1])
    qfan = bytearray([4, 0])
    led = bytearray([2, 0])
    usb = bytearray([1, 0, 0, 0, 0])
    net = bytearray([0, 0])
    hwm = bytearray([1])
    amitse = bytearray([1])

    def _fmt_sec(name: str, data: bytes) -> str:
        lines = []
        for i in range(0, len(data), 16):
            chunk = data[i : i + 16]
            lines.append(" ".join(f"{b:02X}" for b in chunk) + " ")
        return f"$ProfileData({name})\r\n" + "\r\n".join(lines) + "\r\n$End\r\n"

    body_txt = (
        schema
        + _fmt_sec("VARSTORE_OCMR_SETTINGS", bytes(ocmr))
        + _fmt_sec("CBS_CONFIG", bytes(cbs))
        + _fmt_sec("AOD_CONFIG_RPL", bytes(aod))
        + _fmt_sec("SETUP_DATA", bytes(setup))
        + _fmt_sec("AMD_PBS_SETUP_OPTION", bytes(pbs))
        + _fmt_sec("ASUS_QFAN_SETUP_DATA", bytes(qfan))
        + _fmt_sec("SETUP_LED_DATA", bytes(led))
        + _fmt_sec("USB_SUPPORT_SETUP", bytes(usb))
        + _fmt_sec("NETWORK_STACK", bytes(net))
        + _fmt_sec("ASUS_HWM_SETUP_ONEOF", bytes(hwm))
        + _fmt_sec("AMITSESETUP", bytes(amitse))
    )
    body_bytes = body_txt.encode("ascii")
    total_len = 0x48 + len(body_bytes)

    hdr = bytearray(0x48)
    hdr[0:12] = PROFILE_MAGIC
    hdr[0x0C] = 0x04
    hdr[0x0D:0x0F] = b"\x29\x04"
    enc_board = board.encode("ascii")[:29]
    hdr[0x0F : 0x0F + len(enc_board)] = enc_board
    struct.pack_into("<Q", hdr, 0x30, total_len)
    hdr[0x38:0x40] = bytes.fromhex(build_token_hex)
    hdr[0x40] = 0x00
    return bytes(hdr) + body_bytes


def run_self_test() -> int:
    dec_orig = _build_synthetic_profile_dec()
    comp_cmo = efi_compress(dec_orig, verify_roundtrip=True)
    dec_rt = efi_decompress(comp_cmo, tiano=False)
    assert dec_rt == dec_orig, "EfiCompress -> EfiDecompress lossless round-trip failed"

    # Multi-slot .CMOS container test
    cmos_blob = build_cmos_container([("1", comp_cmo), ("Current", comp_cmo)])
    slots = parse_cmos_container(cmos_blob)
    assert len(slots) == 2 and slots[1]["name"] == "Current"
    sel_bytes, sel_lbl = select_cmo_stream(cmos_blob)
    assert sel_bytes == comp_cmo and "Current" in sel_lbl

    # Test transparent decompression + tuple support + type guard in parse_decompressed_cmo & load_cmo_profile
    parsed = parse_decompressed_cmo(dec_orig)
    parsed_from_comp = parse_decompressed_cmo(comp_cmo)
    parsed_from_tuple = parse_decompressed_cmo(select_cmo_stream(cmos_blob))
    parsed_from_cmos = load_cmo_profile(cmos_blob, slot="1")
    assert parsed_from_comp["header"] == parsed["header"] == parsed_from_tuple["header"] == parsed_from_cmos["header"]
    assert parsed["sections"]["VARSTORE_OCMR_SETTINGS"]["bytes"] is parsed["sections"]["VARSTORE_OCMR_SETTINGS"]["data"]
    try:
        parse_decompressed_cmo(12345)  # type: ignore[arg-type]
        raise AssertionError("parse_decompressed_cmo() failed to raise TypeError on invalid type")
    except TypeError:
        pass

    f_ocmr = parsed["struct_defs"]["VARSTORE_OCMR_SETTINGS"]["fields"]
    f_cbs = parsed["struct_defs"]["CBS_CONFIG"]["fields"]
    f_aod = parsed["struct_defs"]["AOD_CONFIG_RPL"]["fields"]
    assert all(s["size_match"] for s in parsed["sections"].values())
    assert rebuild_decompressed_cmo(parsed) == dec_orig

    with tempfile.TemporaryDirectory(prefix="sf_cmo_test_") as tmp:
        tmp_dir = pathlib.Path(tmp)
        stock_cmo = tmp_dir / "123.CMO"
        tuned_cmo = tmp_dir / "TUNED.CMO"
        stock_cmo.write_bytes(comp_cmo)

        # Build valid JSON patch spec covering direct + 1-based step dual-field & cross-VarStore lockstep
        valid_spec: Dict[str, Any] = {
            "expected_board": "ROG-SYNTHETIC-X670E-TEST",
            "expected_build_token": "000FA60000000000",
            "cpu_is_x3d": True,
            "pcie_refclk_locked": True,
            "preserve_virtualization": True,
            "patches": [
                {
                    "kind": "int",
                    "varstore": "VARSTORE_OCMR_SETTINGS",
                    "field": "AiOcTuner",
                    "offset": f_ocmr["AiOcTuner"]["offset"],
                    "width": 1,
                    "expected_current": 11,
                    "value": 5,
                    "description": "DOCP I",
                },
                {
                    "kind": "dual_textbox",
                    "varstore": "VARSTORE_OCMR_SETTINGS",
                    "field": "AsusPPTLimit",
                    "val_offset": f_ocmr["AsusPPTLimit"]["offset"],
                    "width": 4,
                    "str_field": "AsusPPTLimitString",
                    "str_offset": f_ocmr["AsusPPTLimitString"]["offset"],
                    "expected_current_int": 0,
                    "expected_current_str": "Auto",
                    "human_value": "180",
                    "expected_encoded_int": 181,
                    "formula": {"min": 0, "max": 65535, "step": 1, "scale": 1, "base2": 1, "step2": 1},
                    "description": "PPT Limit = 180W (1-based -> 181)",
                },
                {
                    "kind": "dual_textbox",
                    "varstore": "VARSTORE_OCMR_SETTINGS",
                    "field": "VddsocVoltageManual",
                    "val_offset": f_ocmr["VddsocVoltageManual"]["offset"],
                    "width": 2,
                    "str_field": "VddsocVoltageManualString",
                    "str_offset": f_ocmr["VddsocVoltageManualString"]["offset"],
                    "expected_current_int": 0,
                    "expected_current_str": "Auto",
                    "human_value": "1.20000",
                    "rail": "VSOC",
                    "expected_encoded_int": 116,
                    "formula": {
                        "min": 62500,
                        "max": 130000,
                        "step": 500,
                        "scale": 100000,
                        "base2": 1,
                        "step2": 1,
                    },
                    "description": "VDDSOC = 1.20000V (step 116)",
                },
                {
                    "kind": "dual_textbox",
                    "varstore": "VARSTORE_OCMR_SETTINGS",
                    "field": "VddioVoltageManual",
                    "val_offset": f_ocmr["VddioVoltageManual"]["offset"],
                    "width": 2,
                    "str_field": "VddioVoltageManualString",
                    "str_offset": f_ocmr["VddioVoltageManualString"]["offset"],
                    "expected_current_int": 0,
                    "expected_current_str": "Auto",
                    "human_value": "1.34940",
                    "rail": "VDDIO",
                    "expected_encoded_int": 187,
                    "formula": {
                        "min": 62400,
                        "max": 170040,
                        "step": 390,
                        "scale": 100000,
                        "base2": 1,
                        "step2": 1,
                    },
                    "description": "VDDIO = 1.34940V (3.9mV DAC step 187)",
                },
                {
                    "kind": "dual_textbox",
                    "varstore": "VARSTORE_OCMR_SETTINGS",
                    "field": "Trcd",
                    "val_offset": f_ocmr["Trcd"]["offset"],
                    "width": 2,
                    "str_field": "TrcdString",
                    "str_offset": f_ocmr["TrcdString"]["offset"],
                    "expected_current_int": 40,
                    "expected_current_str": "40",
                    "human_value": "38",
                    "expected_encoded_int": 38,
                    "formula": {"min": 1, "max": 255, "step": 1, "scale": 1, "base2": 1, "step2": 1},
                    "description": "tRCD = 38",
                },
                {
                    "kind": "array_elem",
                    "varstore": "VARSTORE_OCMR_SETTINGS",
                    "field": "AodPerCoreCurveOptimizerSign",
                    "index": 0,
                    "offset": f_ocmr["AodPerCoreCurveOptimizerSign"]["offset"],
                    "width": 1,
                    "expected_current": 0,
                    "value": 1,
                },
                {
                    "kind": "array_elem",
                    "varstore": "VARSTORE_OCMR_SETTINGS",
                    "field": "AodPerCoreCurveOptimizerMagnitude",
                    "index": 0,
                    "offset": f_ocmr["AodPerCoreCurveOptimizerMagnitude"]["offset"],
                    "width": 2,
                    "expected_current": 0,
                    "value": 15,
                },
                {
                    "kind": "int",
                    "varstore": "VARSTORE_OCMR_SETTINGS",
                    "field": "PowerDownEn",
                    "offset": f_ocmr["PowerDownEn"]["offset"],
                    "width": 1,
                    "expected_current": 255,
                    "value": 0,
                },
                {
                    "kind": "int",
                    "varstore": "VARSTORE_OCMR_SETTINGS",
                    "field": "MemContextRestoreDdr",
                    "offset": f_ocmr["MemContextRestoreDdr"]["offset"],
                    "width": 1,
                    "expected_current": 255,
                    "value": 0,
                },
                {
                    "kind": "int",
                    "varstore": "VARSTORE_OCMR_SETTINGS",
                    "field": "UclkDiv1Mode",
                    "offset": f_ocmr["UclkDiv1Mode"]["offset"],
                    "width": 1,
                    "expected_current": 255,
                    "value": 1,
                },
                {
                    "kind": "int",
                    "varstore": "CBS_CONFIG",
                    "field": "CbsCmnMemCtrllerPowerDownEnDdr",
                    "offset": 1,
                    "width": 1,
                    "expected_current": 255,
                    "value": 0,
                },
                {
                    "kind": "int",
                    "varstore": "CBS_CONFIG",
                    "field": "CbsCmnMemContextRestoreDdr",
                    "offset": 2,
                    "width": 1,
                    "expected_current": 255,
                    "value": 0,
                },
                {
                    "kind": "int",
                    "varstore": "AOD_CONFIG_RPL",
                    "field": "AodMemCtrllerPowerDownEnDdr",
                    "offset": 0,
                    "width": 1,
                    "expected_current": 255,
                    "value": 0,
                },
                {
                    "kind": "int",
                    "varstore": "AOD_CONFIG_RPL",
                    "field": "AodUclkDiv1Mode",
                    "offset": 1,
                    "width": 1,
                    "expected_current": 255,
                    "value": 1,
                },
            ],
        }

        # Verify Fail-Closed negative gate assertions:
        # 1) Overwriting stock input must fail Gate 1
        try:
            apply_patch_spec(stock_cmo, stock_cmo, valid_spec)
            raise AssertionError("Gate 1 failed to block overwriting stock input")
        except ValueError as e:
            assert "Gate 1" in str(e)

        # 2) Wrong build token must fail Gate 2
        bad_tok = dict(valid_spec, expected_build_token="DEADBEEF00000000")
        try:
            apply_patch_spec(stock_cmo, None, bad_tok, dry_run=True)
            raise AssertionError("Gate 2 failed to block mismatched build token")
        except ValueError as e:
            assert "Gate 2" in str(e)

        # 3) Mutating eClkMode when pcie_refclk_locked=True must fail Gate 5
        bad_eclk = dict(
            valid_spec,
            patches=[
                {
                    "kind": "int",
                    "varstore": "VARSTORE_OCMR_SETTINGS",
                    "field": "eClkMode",
                    "offset": f_ocmr["eClkMode"]["offset"],
                    "width": 1,
                    "expected_current": 0,
                    "value": 1,
                }
            ],
        )
        try:
            apply_patch_spec(stock_cmo, None, bad_eclk, dry_run=True)
            raise AssertionError("Gate 5 failed to block eClkMode under pcie_refclk_locked")
        except ValueError as e:
            assert "Gate 5" in str(e)

        # 4) X3D VSOC > 1.30000V must fail Gate 7
        bad_vsoc_patch = dict(valid_spec["patches"][2], human_value="1.32500")
        bad_vsoc_patch["formula"] = {
            "min": 62500,
            "max": 140000,
            "step": 500,
            "scale": 100000,
            "base2": 1,
            "step2": 1,
        }
        bad_vsoc = dict(valid_spec, patches=[bad_vsoc_patch])
        try:
            apply_patch_spec(stock_cmo, None, bad_vsoc, dry_run=True)
            raise AssertionError("Gate 7 failed to block VSOC > 1.30V on X3D")
        except ValueError as e:
            assert "Gate 7" in str(e)

        # 5) Half-patching Trcd without TrcdString must fail Gate 8
        bad_half = dict(
            valid_spec,
            patches=[
                {
                    "kind": "int",
                    "varstore": "VARSTORE_OCMR_SETTINGS",
                    "field": "Trcd",
                    "offset": f_ocmr["Trcd"]["offset"],
                    "width": 2,
                    "expected_current": 40,
                    "value": 38,
                }
            ],
        )
        try:
            apply_patch_spec(stock_cmo, None, bad_half, dry_run=True)
            raise AssertionError("Gate 8 failed to block half-patched dual textbox")
        except ValueError as e:
            assert "Gate 8" in str(e)

        # 6) Desynced MCR != PowerDown must fail Gate 9
        bad_lockstep = dict(
            valid_spec,
            patches=[
                p for p in valid_spec["patches"] if p.get("field") not in ("MemContextRestoreDdr", "CbsCmnMemContextRestoreDdr")
            ],
        )
        try:
            apply_patch_spec(stock_cmo, None, bad_lockstep, dry_run=True)
            raise AssertionError("Gate 9 failed to block MCR != PowerDown mismatch")
        except ValueError as e:
            assert "Gate 9" in str(e)

        # 7) Gate 11 negative checks: Class 1 PHY (ARdPtr / Crosshair Tweak / Swap APU),
        #    unconfirmed <160 ns tRFC, PBO mW unit mismatch, <Timing>Ctrl desync, and Class 2 FailCnt > 2
        for g11_label, g11_patches in (
            (
                "Class 1 ARdPtrInitVal override",
                [
                    {
                        "kind": "int",
                        "varstore": "VARSTORE_OCMR_SETTINGS",
                        "field": "AodMemTimingARdPtrMp0CtlDdr",
                        "offset": f_ocmr["AodMemTimingARdPtrMp0CtlDdr"]["offset"],
                        "width": 1,
                        "expected_current": 255,
                        "value": 1,
                    }
                ],
            ),
            (
                "Class 1 Crosshair Tweak Mode 2",
                [
                    {
                        "kind": "int",
                        "varstore": "VARSTORE_OCMR_SETTINGS",
                        "field": "TweakProfile",
                        "offset": f_ocmr["TweakProfile"]["offset"],
                        "width": 1,
                        "expected_current": 255,
                        "value": 2,
                    }
                ],
            ),
            (
                "Class 1 Bank Swap Mode = Swap APU on 64 GB Dual-Rank",
                [
                    {
                        "kind": "int",
                        "varstore": "VARSTORE_OCMR_SETTINGS",
                        "field": "BankSwapModeDdr",
                        "offset": f_ocmr["BankSwapModeDdr"]["offset"],
                        "width": 1,
                        "expected_current": 255,
                        "value": 2,
                    }
                ],
            ),
            (
                "Unconfirmed <160 ns tRFC (420 @ DDR5-6000 = 140 ns)",
                [
                    {
                        "kind": "dual_textbox",
                        "varstore": "VARSTORE_OCMR_SETTINGS",
                        "field": "MemOverclockFailCnt",
                        "val_offset": f_ocmr["MemOverclockFailCnt"]["offset"],
                        "width": 1,
                        "str_field": "MemOverclockFailCntString",
                        "str_offset": f_ocmr["MemOverclockFailCntString"]["offset"],
                        "expected_current_int": 0,
                        "expected_current_str": "Auto",
                        "human_value": "2",
                        "expected_encoded_int": 3,
                        "formula": dict(OCMR_MEM_OVERCLOCK_FAIL_CNT_FORMULA),
                    },
                    {
                        "kind": "dual_textbox",
                        "varstore": "VARSTORE_OCMR_SETTINGS",
                        "field": "Trfc1",
                        "val_offset": f_ocmr["Trfc1"]["offset"],
                        "width": 2,
                        "str_field": "Trfc1String",
                        "str_offset": f_ocmr["Trfc1String"]["offset"],
                        "expected_current_int": 0,
                        "expected_current_str": "Auto",
                        "human_value": "420",
                        "formula": {"min": 1, "max": 4095, "step": 1, "scale": 1, "base2": 1, "step2": 1},
                    },
                ],
            ),
            (
                "Inverted CBS Opcache Control = 1 (Disabled)",
                [
                    {
                        "kind": "int",
                        "varstore": "CBS_CONFIG",
                        "field": "CbsCmnCpuOpcacheCtrl",
                        "offset": f_cbs["CbsCmnCpuOpcacheCtrl"]["offset"],
                        "width": 1,
                        "expected_current": 255,
                        "value": 1,
                    }
                ],
            ),
            (
                "Inverted CBS Streaming Stores Control = 1 (Disabled)",
                [
                    {
                        "kind": "int",
                        "varstore": "CBS_CONFIG",
                        "field": "CbsCmnCpuStreamingStoresCtrl",
                        "offset": f_cbs["CbsCmnCpuStreamingStoresCtrl"]["offset"],
                        "width": 1,
                        "expected_current": 255,
                        "value": 1,
                    }
                ],
            ),
            (
                "Harmful X3D ACPI SRAT L3 Cache As NUMA Domain = 1 (Enabled)",
                [
                    {
                        "kind": "int",
                        "varstore": "CBS_CONFIG",
                        "field": "CbsCmnDfCmnAcpiSratL3Numa",
                        "offset": f_cbs["CbsCmnDfCmnAcpiSratL3Numa"]["offset"],
                        "width": 1,
                        "expected_current": 255,
                        "value": 1,
                    }
                ],
            ),
            (
                "AOD PBO mW unit mismatch (180 instead of 180000 mW)",
                [
                    {
                        "kind": "int",
                        "varstore": "AOD_CONFIG_RPL",
                        "field": "AodNbioSocketPPTLimit",
                        "offset": f_aod["AodNbioSocketPPTLimit"]["offset"],
                        "width": 4,
                        "expected_current": 0,
                        "value": 180,
                    }
                ],
            ),
            (
                "<Timing>Ctrl manual-enable pairing mismatch",
                [
                    {
                        "kind": "int",
                        "varstore": "CBS_CONFIG",
                        "field": "CbsCmnMemTimingTrfc1Ddr",
                        "offset": f_cbs["CbsCmnMemTimingTrfc1Ddr"]["offset"],
                        "width": 2,
                        "expected_current": 50,
                        "value": 500,
                    }
                ],
            ),
            (
                "Class 2 UMC subtiming (tREFI=65535) while MemOverclockFailCnt=Auto",
                [
                    {
                        "kind": "dual_textbox",
                        "varstore": "VARSTORE_OCMR_SETTINGS",
                        "field": "Tref",
                        "val_offset": f_ocmr["Tref"]["offset"],
                        "width": 2,
                        "str_field": "TrefString",
                        "str_offset": f_ocmr["TrefString"]["offset"],
                        "expected_current_int": 0,
                        "expected_current_str": "Auto",
                        "human_value": "65535",
                        "formula": {"min": 1, "max": 65535, "step": 1, "scale": 1, "base2": 1, "step2": 1},
                    }
                ],
            ),
        ):
            bad_g11 = dict(valid_spec, patches=g11_patches)
            try:
                apply_patch_spec(stock_cmo, None, bad_g11, dry_run=True)
                raise AssertionError(f"Gate 11 failed to reject {g11_label}")
            except ValueError as e:
                assert "Gate 11" in str(e), f"Expected Gate 11 error on {g11_label}, got: {e}"

        # Verify MemOverclockFailCnt min=0 step_1based encoding ("Auto"->0, "0"->1, "2"->3+"2")
        assert encode_asus_dual_textbox("Auto", OCMR_MEM_OVERCLOCK_FAIL_CNT_FORMULA) == (0, "Auto")
        assert encode_asus_dual_textbox("0", OCMR_MEM_OVERCLOCK_FAIL_CNT_FORMULA) == (1, "0")
        assert encode_asus_dual_textbox("2", OCMR_MEM_OVERCLOCK_FAIL_CNT_FORMULA) == (3, "2")

        # Verify <160 ns tRFC passes Gate 11 ONLY when confirm_physical_adie=True AND MemOverclockFailCnt <= 2 (stored_int=3)
        adie_ok_spec = dict(
            valid_spec,
            confirm_physical_adie=True,
            patches=[
                {
                    "kind": "dual_textbox",
                    "varstore": "VARSTORE_OCMR_SETTINGS",
                    "field": "MemOverclockFailCnt",
                    "val_offset": f_ocmr["MemOverclockFailCnt"]["offset"],
                    "width": 1,
                    "str_field": "MemOverclockFailCntString",
                    "str_offset": f_ocmr["MemOverclockFailCntString"]["offset"],
                    "expected_current_int": 0,
                    "expected_current_str": "Auto",
                    "human_value": "2",
                    "expected_encoded_int": 3,
                },
                {
                    "kind": "dual_textbox",
                    "varstore": "VARSTORE_OCMR_SETTINGS",
                    "field": "Trfc1",
                    "val_offset": f_ocmr["Trfc1"]["offset"],
                    "width": 2,
                    "str_field": "Trfc1String",
                    "str_offset": f_ocmr["Trfc1String"]["offset"],
                    "expected_current_int": 0,
                    "expected_current_str": "Auto",
                    "human_value": "420",
                    "formula": {"min": 1, "max": 4095, "step": 1, "scale": 1, "base2": 1, "step2": 1},
                },
            ],
        )
        res_adie = apply_patch_spec(stock_cmo, None, adie_ok_spec, dry_run=True)
        assert res_adie["status"] == "ok" and len(res_adie["gates"]) == 11

        # Build synthetic 11-VarStore HII database + UTF-16LE 1_setting.txt to verify 3-way catalog & Gate 6 --hii
        f_qfan = parsed["struct_defs"]["ASUS_QFAN_SETUP_DATA"]["fields"]
        f_led = parsed["struct_defs"]["SETUP_LED_DATA"]["fields"]
        f_usb = parsed["struct_defs"]["USB_SUPPORT_SETUP"]["fields"]
        synth_hii: Dict[str, Any] = {
            "questions": [
                {
                    "varstore": "VARSTORE_OCMR_SETTINGS_NAME",
                    "offset": f_ocmr["AiOcTuner"]["offset"],
                    "width": 1,
                    "op": "OneOf",
                    "prompt": "Ai Overclock Tuner",
                    "suppressed": False,
                    "breadcrumb": "Extreme Tweaker",
                    "options": [{"label": "Auto", "value": 0}, {"label": "DOCP I", "value": 5}, {"label": "DOCP Tweaked", "value": 11}],
                },
                {
                    "varstore": "VARSTORE_OCMR_SETTINGS_NAME",
                    "offset": f_ocmr["AiCacheBoost"]["offset"],
                    "width": 1,
                    "op": "OneOf",
                    "prompt": "AI Cache Boost",
                    "suppressed": False,
                    "breadcrumb": "Extreme Tweaker",
                    "options": [{"label": "Disabled", "value": 0}, {"label": "Enabled", "value": 1}],
                },
                {
                    "varstore": "AmdSetupRPL",
                    "offset": f_cbs["CbsCmnCpuOpcacheCtrl"]["offset"],
                    "width": 1,
                    "op": "OneOf",
                    "prompt": "Opcache Control",
                    "suppressed": False,
                    "breadcrumb": "Advanced > AMD CBS > CPU Common Options",
                    "options": [{"label": "Disabled", "value": 1}, {"label": "Enabled", "value": 0}, {"label": "Auto", "value": 255}],
                },
                {
                    "varstore": "AmdSetupRPL",
                    "offset": f_cbs["CbsCmnCpuStreamingStoresCtrl"]["offset"],
                    "width": 1,
                    "op": "OneOf",
                    "prompt": "Streaming Stores Control",
                    "suppressed": False,
                    "breadcrumb": "Advanced > AMD CBS > CPU Common Options",
                    "options": [{"label": "Disabled", "value": 1}, {"label": "Enabled", "value": 0}, {"label": "Auto", "value": 255}],
                },
                {
                    "varstore": "AmdSetupRPL",
                    "offset": f_cbs["CbsCmnCpuLatencyUnderLoad"]["offset"],
                    "width": 1,
                    "op": "OneOf",
                    "prompt": "Latency Under Load",
                    "suppressed": False,
                    "breadcrumb": "Advanced > AMD CBS > CPU Common Options",
                    "options": [{"label": "Disabled", "value": 0}, {"label": "Enabled", "value": 1}, {"label": "Auto", "value": 255}],
                },
                {
                    "varstore": "AmdSetupRPL",
                    "offset": f_cbs["CbsCmnGnbGfxNbAzalia"]["offset"],
                    "width": 1,
                    "op": "OneOf",
                    "prompt": "NB Azalia",
                    "suppressed": False,
                    "breadcrumb": "Advanced > AMD CBS > NBIO > GFX",
                    "options": [{"label": "Disabled", "value": 0}, {"label": "Enabled", "value": 1}, {"label": "Auto", "value": 15}],
                },
                {
                    "varstore": "AodSetupRpl",
                    "offset": f_aod["AodUclkDiv1Mode"]["offset"],
                    "width": 1,
                    "op": "OneOf",
                    "prompt": "UCLK DIV1 MODE",
                    "suppressed": False,
                    "breadcrumb": "Advanced > AMD Overclocking",
                    "options": [{"label": "Auto", "value": 255}, {"label": "UCLK=MEMCLK", "value": 1}],
                },
                {
                    "varstore": "Setup",
                    "offset": 3,
                    "width": 1,
                    "op": "OneOf",
                    "prompt": "Onboard PCIE LAN PXE ROM",
                    "suppressed": False,
                    "breadcrumb": "Advanced > Onboard Devices Configuration",
                    "options": [{"label": "Disabled", "value": 0}, {"label": "Enabled", "value": 1}],
                },
                {
                    "varstore": "AMD_PBS_SETUP",
                    "offset": 0,
                    "width": 1,
                    "op": "OneOf",
                    "prompt": "Unused GPP Clocks Off",
                    "suppressed": False,
                    "breadcrumb": "Advanced > AMD PBS",
                    "options": [{"label": "Disabled", "value": 0}, {"label": "Enabled", "value": 1}],
                },
                {
                    "varstore": "AsusQFanSetupData",
                    "offset": f_qfan["Plc0_1FanProfile"]["offset"],
                    "width": 1,
                    "op": "OneOf",
                    "prompt": "Plc0_1 Fan Profile",
                    "suppressed": False,
                    "breadcrumb": "Monitor > Q-Fan Configuration",
                    "options": [
                        {"label": "Standard", "value": 0},
                        {"label": "Silent", "value": 1},
                        {"label": "Turbo", "value": 2},
                        {"label": "Manual", "value": 3},
                        {"label": "Full Speed", "value": 4},
                    ],
                },
                {
                    "varstore": "SetupLedData",
                    "offset": f_led["QCodeLed"]["offset"],
                    "width": 1,
                    "op": "OneOf",
                    "prompt": "Q-Code LED Function",
                    "suppressed": False,
                    "breadcrumb": "Advanced > Onboard Devices Configuration > LED lighting",
                    "options": [{"label": "Disabled", "value": 0}, {"label": "POST Code Only", "value": 1}, {"label": "Auto", "value": 2}],
                },
                {
                    "varstore": "NetworkStackVar",
                    "offset": 0,
                    "width": 1,
                    "op": "OneOf",
                    "prompt": "Network Stack",
                    "suppressed": False,
                    "breadcrumb": "Advanced > Network Stack Configuration",
                    "options": [{"label": "Disabled", "value": 0}, {"label": "Enabled", "value": 1}],
                },
                {
                    "varstore": "AsusHwmSetupOneof",
                    "offset": 0,
                    "width": 1,
                    "op": "OneOf",
                    "prompt": "CPU Temperature",
                    "suppressed": False,
                    "breadcrumb": "Monitor",
                    "options": [{"label": "Ignore", "value": 0}, {"label": "Monitor", "value": 1}],
                },
                {
                    "varstore": "AMITSESETUP",
                    "offset": 0,
                    "width": 1,
                    "op": "OneOf",
                    "prompt": "Boot Logo Display",
                    "suppressed": False,
                    "breadcrumb": "Boot",
                    "options": [{"label": "Disabled", "value": 0}, {"label": "Auto", "value": 1}],
                },
            ]
            + [
                {
                    "varstore": "UsbSupport",
                    "offset": f_usb["UsbEmu"]["offset"] + i,
                    "width": 1,
                    "op": "OneOf",
                    "prompt": f"UsbEmu{i + 1}",
                    "suppressed": False,
                    "breadcrumb": "Advanced > USB Configuration",
                    "options": [{"label": "Auto", "value": 0}, {"label": "Floppy", "value": 1}],
                }
                for i in range(4)
            ]
        }
        hii_path = tmp_dir / "hii.json"
        hii_path.write_text(json.dumps(synth_hii), encoding="utf-8")

        # UTF-16LE (FF FE BOM) 1_setting.txt omitting Zen 5-only AI Cache Boost & Latency Under Load
        st_lines = (
            "[2026/12/14 09:00:00]\r\n"
            "Ai Overclock Tuner [DOCP Tweaked]\r\n"
            "Opcache Control [Auto]\r\n"
            "Streaming Stores Control [Auto]\r\n"
            "NB Azalia [Auto]\r\n"
            "UCLK DIV1 MODE [Auto]\r\n"
            "Onboard PCIE LAN PXE ROM [Enabled]\r\n"
            "Unused GPP Clocks Off [Enabled]\r\n"
            "Plc0_1 Fan Profile [Standard]\r\n"
            "Q-Code LED Function [Auto]\r\n"
            "Network Stack [Disabled]\r\n"
            "CPU Temperature [Monitor]\r\n"
            "Boot Logo Display [Auto]\r\n"
            "UsbEmu1 [Auto]\r\n"
            "UsbEmu2 [Auto]\r\n"
            "UsbEmu3 [Auto]\r\n"
            "UsbEmu4 [Auto]\r\n"
        )
        setting_txt_path = tmp_dir / "1_setting.txt"
        setting_txt_path.write_bytes(b"\xff\xfe" + st_lines.encode("utf-16-le"))
        st_parsed = parse_asus_settings_txt(setting_txt_path.read_bytes())

        cat_res = build_profile_catalog(
            parsed=parsed,
            hii_db=synth_hii,
            settings_txt_data=st_parsed,
            compact_arrays=True,
        )
        assert cat_res["varstore_count"] == 11, f"Expected 11 VarStores in catalog, got {cat_res['varstore_count']}"
        assert all(v["hii_triangulated"] for v in cat_res["varstores"]), "All 11 VarStores must triangulate with HII"
        assert cat_res["inverted_polarity_count"] == 2
        sup_prompts = {x["prompt"] for x in (cat_res["runtime_cpu_suppressed_items"] or [])}
        assert sup_prompts == {"AI Cache Boost", "Latency Under Load"}, f"Unexpected suppressed set: {sup_prompts}"
        assert len(cat_res["catalog"]["USB_SUPPORT_SETUP"]) == 2
        assert cat_res["catalog"]["USB_SUPPORT_SETUP"][1]["compacted_extra_repeats"] == 2
        assert cat_res["catalog"]["SETUP_LED_DATA"][0]["current_option_label"] == "Auto"

        # Verify Gate 6 --hii expected_option_label blocks inverted 1="Disabled" when caller expected "Enabled"
        # and blocks non-monotonic Q-Fan 3="Manual" when caller expected "Full Speed" (4)
        bad_hii_opcache = dict(
            valid_spec,
            allow_disable_opcache_or_streaming=True,  # isolate Gate 6 check before Gate 11
            patches=[
                {
                    "kind": "int",
                    "varstore": "CBS_CONFIG",
                    "field": "CbsCmnCpuOpcacheCtrl",
                    "offset": f_cbs["CbsCmnCpuOpcacheCtrl"]["offset"],
                    "width": 1,
                    "expected_current": 255,
                    "value": 1,
                    "expected_option_label": "Enabled",
                }
            ],
        )
        try:
            apply_patch_spec(stock_cmo, None, bad_hii_opcache, hii_path=hii_path, dry_run=True)
            raise AssertionError("Gate 6 --hii failed to catch inverted Opcache Control 1 != Enabled")
        except ValueError as e:
            assert "Gate 6" in str(e) and "expected_option_label" in str(e)

        bad_hii_qfan = dict(
            valid_spec,
            patches=[
                {
                    "kind": "int",
                    "varstore": "AsusQFanSetupData",
                    "field": "Plc0_1FanProfile",
                    "offset": f_qfan["Plc0_1FanProfile"]["offset"],
                    "width": 1,
                    "expected_current": 0,
                    "value": 3,
                    "expected_option_label": "Full Speed",
                }
            ],
        )
        try:
            apply_patch_spec(stock_cmo, None, bad_hii_qfan, hii_path=hii_path, dry_run=True)
            raise AssertionError("Gate 6 --hii failed to catch Q-Fan 3=Manual != Full Speed (4)")
        except ValueError as e:
            assert "Gate 6" in str(e)

        good_hii_spec = dict(
            valid_spec,
            patches=[
                {
                    "kind": "int",
                    "varstore": "CBS_CONFIG",
                    "field": "CbsCmnCpuOpcacheCtrl",
                    "offset": f_cbs["CbsCmnCpuOpcacheCtrl"]["offset"],
                    "width": 1,
                    "expected_current": 255,
                    "value": 0,
                    "expected_option_label": "Enabled",
                },
                {
                    "kind": "int",
                    "varstore": "AsusQFanSetupData",
                    "field": "Plc0_1FanProfile",
                    "offset": f_qfan["Plc0_1FanProfile"]["offset"],
                    "width": 1,
                    "expected_current": 0,
                    "value": 4,
                    "expected_option_label": "Full Speed",
                },
            ],
        )
        res_hii_ok = apply_patch_spec(stock_cmo, None, good_hii_spec, hii_path=hii_path, dry_run=True)
        assert res_hii_ok["status"] == "ok"
        assert res_hii_ok["changes"][0]["hii_option_label"] == "Enabled"
        assert res_hii_ok["changes"][1]["hii_option_label"] == "Full Speed"

        # Verify CLI --json acceptance across all 6 subcommands
        p_cli = build_arg_parser()
        assert p_cli.parse_args(["inspect", str(stock_cmo), "--json"]).json is True
        assert p_cli.parse_args(["verify-schema", str(stock_cmo), "--setting-txt", str(setting_txt_path), "--json"]).json is True
        assert p_cli.parse_args(["catalog", "--input", str(stock_cmo), "--hii", str(hii_path), "--setting-txt", str(setting_txt_path), "--compact-arrays", "--json"]).json is True
        assert p_cli.parse_args(["diff", str(stock_cmo), str(stock_cmo), "--hii", str(hii_path), "--json"]).json is True
        assert p_cli.parse_args(["patch", "-i", str(stock_cmo), "-s", "spec.json", "--hii", str(hii_path), "--dry-run", "--json"]).json is True
        assert p_cli.parse_args(["quarantine-usb", "--path", str(stock_cmo), "--dry-run", "--json"]).json is True

        # Full positive patch & disk read-back round-trip
        res = apply_patch_spec(stock_cmo, tuned_cmo, valid_spec, dry_run=False)
        assert res["status"] == "ok" and len(res["gates"]) == 11
        assert all(g["passed"] for g in res["gates"])

        parsed_tuned = load_cmo_profile(tuned_cmo)
        diff_res = diff_parsed_profiles(parsed, parsed_tuned, hii_db=synth_hii)
        assert diff_res["changed_count"] == 18  # 4 dual-fields (8) + 2 arrays (2) + 8 single ints = 18

        # Test quarantine-usb (protects stock 123.CMO, quarantines experimental TUNED_V2.CMO with fsync)
        try:
            quarantine_usb_profile(stock_cmo, flush_volume_cache=False)
            raise AssertionError("quarantine_usb_profile() failed to protect stock 123.CMO")
        except ValueError as e:
            assert "protected stock backup" in str(e)

        bad_exp = tmp_dir / "TUNED_V2.CMO"
        bad_exp.write_bytes(comp_cmo)
        q_ren = quarantine_usb_profile(bad_exp, mode="rename", flush_volume_cache=False)
        assert not bad_exp.exists() and q_ren["fsync_flushed"] is True
        assert pathlib.Path(q_ren["quarantined_path"]).is_file()

        bad_del = tmp_dir / "TUNED_V3.CMO"
        bad_del.write_bytes(comp_cmo)
        q_del = quarantine_usb_profile(bad_del, mode="delete", flush_volume_cache=False)
        assert not bad_del.exists() and q_del["fsync_flushed"] is True

    print(
        json.dumps(
            {
                "self_test": "PASSED",
                "efi_compress_roundtrip": True,
                "cmos_multi_slot": True,
                "load_cmo_profile_helper": True,
                "packed_schema_100pct": True,
                "catalog_11_varstore_3way_triangulation": True,
                "gates_verified": 11,
                "gate6_hii_option_label_verified": True,
                "gate11_pre_watchdog_and_polarity_guardrails": True,
                "mem_overclock_fail_cnt_min0_step1based_verified": True,
                "quarantine_usb_verified": True,
                "diff_fields_verified": diff_res["changed_count"],
            },
            indent=2,
        )
    )
    return 0


# ---------------------------------------------------------------------------
# 6. CLI Entrypoint
# ---------------------------------------------------------------------------

def _resolve_file_arg(pos_val: Optional[str], opt_val: Optional[str], flag_name: str) -> pathlib.Path:
    chosen = opt_val or pos_val
    if not chosen:
        raise SystemExit(f"Error: missing required file path ({flag_name})")
    return pathlib.Path(chosen)


def cmd_inspect(args: argparse.Namespace) -> int:
    in_path = _resolve_file_arg(args.file, args.input, "--input")
    raw = in_path.read_bytes()

    if args.extract_slot is not None:
        if not args.output:
            raise SystemExit("Error: --extract-slot requires --output <out.CMO>")
        out_p = pathlib.Path(args.output).resolve()
        if out_p == in_path.resolve():
            raise SystemExit("Error: refusing to overwrite input container")
        cmo_b, lbl = select_cmo_stream(raw, slot=args.extract_slot)
        # Verify decompresses cleanly before writing
        _ = efi_decompress(cmo_b, tiano=False)
        out_p.write_bytes(cmo_b)
        print(json.dumps({"extracted": lbl, "output": str(out_p), "bytes": len(cmo_b)}, indent=2))
        return 0

    slot_entries: List[Tuple[str, bytes]] = []
    is_cmos = raw[:16] == CMOS_BMC_MAGIC
    if is_cmos and args.slot is None:
        for s in parse_cmos_container(raw):
            slot_entries.append((f"slot[{s['index']}]:{s['name']}", s["cmo_bytes"]))
    else:
        cmo_b, lbl = select_cmo_stream(raw, slot=args.slot)
        slot_entries.append((lbl, cmo_b))

    reports: List[Dict[str, Any]] = []
    for lbl, cmo_b in slot_entries:
        parsed = parse_decompressed_cmo(cmo_b)
        dec = parsed["decompressed_bytes"]
        if cmo_b[:12] == PROFILE_MAGIC:
            comp_sz, orig_sz = len(cmo_b), len(dec)
        else:
            comp_sz, orig_sz = struct.unpack_from("<II", cmo_b, 0)
        sec_summary = [
            {
                "varstore": sn,
                "actual_bytes": parsed["sections"][sn]["actual_size"],
                "schema_bytes": parsed["sections"][sn]["schema_size"],
                "size_match": parsed["sections"][sn]["size_match"],
            }
            for sn in parsed["section_order"]
        ]
        entry: Dict[str, Any] = {
            "source": lbl,
            "compressed_bytes": len(cmo_b),
            "header_comp_size": comp_sz,
            "header_orig_size": orig_sz,
            "decompressed_sha256": hashlib.sha256(dec).hexdigest(),
            "profile_header": parsed["header"],
            "typedef_struct_count": len(parsed["struct_defs"]),
            "unparsed_schema_items": parsed["unparsed_schema_items"],
            "sections": sec_summary,
        }
        if args.section:
            sn = (
                args.section
                if args.section in parsed["sections"]
                else (resolve_cmo_varstore_name(args.section, available_sections=parsed["sections"]) or args.section)
            )
            if sn not in parsed["sections"]:
                raise SystemExit(f"Error: section {args.section!r} not in profile")
            entry["decoded_section"] = {
                "varstore": sn,
                "fields": decode_section_fields(
                    bytes(parsed["sections"][sn]["bytes"]),
                    parsed["struct_defs"][sn],
                    non_zero_only=args.non_zero,
                ),
            }
        reports.append(entry)

    out_obj: Dict[str, Any] = {
        "file": str(in_path.resolve()),
        "container_type": "CMOS ($ProfileDataBMC$)" if is_cmos else "CMO",
        "profiles": reports,
    }
    if args.setup_efi:
        pe_bytes = pathlib.Path(args.setup_efi).read_bytes()
        ocmr_sz = None
        if reports:
            for s in reports[0]["sections"]:
                if s["varstore"] == "VARSTORE_OCMR_SETTINGS":
                    ocmr_sz = s["actual_bytes"]
        out_obj["setup_efi_descriptors"] = scan_setup_efi_descriptors(
            pe_bytes, varstore_guid=args.ocmr_guid, expected_vs_size=ocmr_sz
        )

    if args.json:
        print(json.dumps(out_obj, indent=2))
    else:
        print(f"File: {out_obj['file']} ({out_obj['container_type']})")
        for rep in reports:
            ph = rep["profile_header"]
            print(
                f"  [{rep['source']}] Board={ph['board_name']} | v{ph['format_version']} | "
                f"BuildToken={ph['build_token']} | Comp={rep['compressed_bytes']}B -> "
                f"Orig={ph['actual_uncompressed_size']}B"
            )
            for s in rep["sections"]:
                mark = "OK" if s["size_match"] else "MISMATCH"
                print(
                    f"    - {s['varstore']:<28} actual={s['actual_bytes']:5d}B "
                    f"schema={str(s['schema_bytes']):>5s}B [{mark}]"
                )
            if "decoded_section" in rep:
                ds = rep["decoded_section"]
                print(f"    Decoded fields for {ds['varstore']} ({len(ds['fields'])} shown):")
                for row in ds["fields"]:
                    print(f"      {row['offset']} ({row['size']:2d}B) {row['field']:<36} = {row['value']!r}")
        if "setup_efi_descriptors" in out_obj:
            sd = out_obj["setup_efi_descriptors"]
            print(f"  Setup.efi 0x68-byte descriptors found: {sd['count']} (LEA refs: {sd['text_lea_refs']})")
    return 0


def cmd_verify_schema(args: argparse.Namespace) -> int:
    in_path = _resolve_file_arg(args.file, args.input, "--input")
    parsed = load_cmo_profile(in_path, slot=args.slot)
    lbl = parsed["source_label"]
    dec = parsed["decompressed_bytes"]
    hdr = parsed["header"]

    errors: List[str] = []
    if hdr["format_version"] != 4:
        errors.append(f"Unsupported $ProfileData format_version={hdr['format_version']} (expected 4)")
    if hdr["declared_uncompressed_size"] != hdr["actual_uncompressed_size"]:
        errors.append("Header declared_uncompressed_size != actual_uncompressed_size")
    if hdr["status_flag"] not in (0x00, 0xFF):
        errors.append(f"Invalid header status_flag=0x{hdr['status_flag']:02X}")
    if args.expected_board and hdr["board_name"] != args.expected_board:
        errors.append(f"Board mismatch: {hdr['board_name']!r} != {args.expected_board!r}")
    if args.expected_build_token and hdr["build_token"] != args.expected_build_token.strip().upper():
        errors.append(f"Build token mismatch: {hdr['build_token']} != {args.expected_build_token}")
    if parsed["unparsed_schema_items"]:
        errors.append(f"Unparsed C schema lines: {len(parsed['unparsed_schema_items'])}")
    for sn in parsed["section_order"]:
        if not parsed["sections"][sn]["size_match"]:
            s = parsed["sections"][sn]
            errors.append(f"Size mismatch on {sn}: actual={s['actual_size']} != schema={s['schema_size']}")

    rebuilt = rebuild_decompressed_cmo(parsed)
    template_exact = rebuilt == dec
    if not template_exact:
        errors.append("Pass-1 format_hex_like_template() failed byte-identity check")

    recomp = efi_compress(dec, verify_roundtrip=False)
    rt_dec = efi_decompress(recomp, tiano=False)
    compress_rt_ok = rt_dec == dec
    if not compress_rt_ok:
        errors.append("EfiCompress -> EfiDecompress lossless round-trip failed")

    txt_line_count = None
    txt_entry_count = None
    if args.settings_txt:
        st_parsed = parse_asus_settings_txt(pathlib.Path(args.settings_txt).read_bytes())
        txt_line_count = st_parsed["line_count"]
        txt_entry_count = st_parsed["entry_count"]

    result = {
        "valid": len(errors) == 0,
        "source": lbl,
        "board_name": hdr["board_name"],
        "build_token": hdr["build_token"],
        "format_version": hdr["format_version"],
        "sections_verified": len(parsed["section_order"]),
        "all_sections_100pct_match": all(s["size_match"] for s in parsed["sections"].values()),
        "template_byte_identical": template_exact,
        "efi_compress_roundtrip_identical": compress_rt_ok,
        "settings_txt_lines": txt_line_count,
        "settings_txt_entries": txt_entry_count,
        "errors": errors,
    }
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        status = "VALID (100% PASS)" if result["valid"] else "FAILED"
        print(
            f"[{status}] {in_path.name} ({lbl}) | Board={hdr['board_name']} | "
            f"Token={hdr['build_token']} | Sections={result['sections_verified']} | "
            f"TemplateRT={template_exact} | EfiCompressRT={compress_rt_ok}"
        )
        for err in errors:
            print(f"  ERROR: {err}", file=sys.stderr)
    return 0 if result["valid"] else 1


def _format_catalog_text(cat_res: Dict[str, Any]) -> str:
    lines = [
        f"=== SiliconForge 3-Way BIOS VarStore Catalog: {cat_res['board_name']} (token={cat_res['build_token']}) ===",
        f"VarStores={cat_res['varstore_count']} | Items={cat_res['item_count']} (raw={cat_res['raw_item_count']}) | "
        f"InvertedPolarity={cat_res['inverted_polarity_count']} | "
        f"RuntimeCpuSuppressed={cat_res['runtime_cpu_suppressed_count']}",
    ]
    for vs in cat_res["varstores"]:
        hii_lbl = f" <-> {vs['hii_varstore']}" if vs.get("hii_varstore") else ""
        lines.append(
            f"  [{vs['varstore']}{hii_lbl}] {vs['actual_bytes']}B | items={vs['item_count']} "
            f"(visible={vs['visible_count']}, in_1_setting={vs['active_in_setting_txt_count']}, "
            f"cpu_suppressed={vs['runtime_cpu_suppressed_count']})"
        )
    for sec_name, rows in cat_res["catalog"].items():
        lines.append(f"\n# {sec_name} ({len(rows)} items)")
        for r in rows:
            sup_t = " [SUPPRESSED]" if r.get("suppressed") else ""
            inv_t = " [INVERTED:0=Enabled,1=Disabled]" if r.get("inverted_boolean_polarity") else ""
            cpu_t = " [CPU_SUPPRESSED]" if r.get("runtime_cpu_suppressed") else ""
            rep_t = f" [+{r['compacted_extra_repeats']} repeats]" if r.get("compacted_extra_repeats") else ""
            lbl = r.get("prompt") or r.get("field")
            lines.append(
                f"  [{r['offset']} w={r['width']} {r['field']}]{sup_t}{inv_t}{cpu_t}{rep_t} "
                f"{lbl} = {r.get('display_value')}"
            )
            if r.get("breadcrumb"):
                lines.append(f"    Menu: {r['breadcrumb']}")
    return "\n".join(lines)


def cmd_catalog(args: argparse.Namespace) -> int:
    in_path = _resolve_file_arg(args.file, args.input, "--input")
    if not in_path.is_file():
        raise SystemExit(f"Error: input profile not found: {in_path}")
    parsed = load_cmo_profile(in_path, slot=args.slot)
    hii_db = _load_hii_db(args.hii) if args.hii else None
    st_data: Optional[Dict[str, Any]] = None
    if args.setting_txt:
        st_path = pathlib.Path(args.setting_txt)
        if not st_path.is_file():
            raise SystemExit(f"Error: 1_setting.txt file not found: {st_path}")
        st_data = parse_asus_settings_txt(st_path.read_bytes())

    cat_res = build_profile_catalog(
        parsed=parsed,
        hii_db=hii_db,
        settings_txt_data=st_data,
        varstore_filter=args.varstore,
        visible_only=args.visible_only,
        compact_arrays=args.compact_arrays,
    )
    cat_res["input_path"] = str(in_path.resolve())

    if args.out:
        out_p = pathlib.Path(args.out).resolve()
        if out_p.is_dir() or (not out_p.suffix and not out_p.exists()):
            out_p.mkdir(parents=True, exist_ok=True)
            json_p = out_p / "catalog.json"
            json_p.write_text(json.dumps(cat_res, indent=2, ensure_ascii=False), encoding="utf-8")
            for sec_name, rows in cat_res["catalog"].items():
                sec_lines = [f"# {sec_name} ({len(rows)} items)"]
                for r in rows:
                    sup_t = " [SUPPRESSED]" if r.get("suppressed") else ""
                    inv_t = " [INVERTED:0=Enabled,1=Disabled]" if r.get("inverted_boolean_polarity") else ""
                    cpu_t = " [CPU_SUPPRESSED]" if r.get("runtime_cpu_suppressed") else ""
                    sec_lines.append(
                        f"[{r['offset']} w={r['width']} {r['field']}]{sup_t}{inv_t}{cpu_t} "
                        f"{r.get('prompt') or r['field']} = {r.get('display_value')}"
                    )
                (out_p / f"inv_{sec_name}.txt").write_text("\n".join(sec_lines) + "\n", encoding="utf-8")
            cat_res["output_dir"] = str(out_p)
            cat_res["output_path"] = str(json_p)
        else:
            out_p.parent.mkdir(parents=True, exist_ok=True)
            if out_p.suffix.lower() in (".txt", ".md") and not args.json:
                out_p.write_text(_format_catalog_text(cat_res) + "\n", encoding="utf-8")
            else:
                out_p.write_text(json.dumps(cat_res, indent=2, ensure_ascii=False), encoding="utf-8")
            cat_res["output_path"] = str(out_p)

    if args.json:
        print(json.dumps(cat_res, indent=2, ensure_ascii=False))
    else:
        print(_format_catalog_text(cat_res))
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    path_a = _resolve_file_arg(args.file_a, args.a, "--a")
    path_b = _resolve_file_arg(args.file_b, args.b, "--b")
    parsed_a = load_cmo_profile(path_a, slot=args.slot_a)
    parsed_b = load_cmo_profile(path_b, slot=args.slot_b)
    hii_db = _load_hii_db(args.hii) if args.hii else None
    res = diff_parsed_profiles(parsed_a, parsed_b, hii_db=hii_db)
    res["source_a"] = f"{path_a.name} ({parsed_a['source_label']})"
    res["source_b"] = f"{path_b.name} ({parsed_b['source_label']})"
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        print(f"Diff: {res['source_a']} -> {res['source_b']} ({res['changed_count']} changed fields)")
        for ch in res["changes"]:
            if "status" in ch:
                print(f"  [{ch['varstore']}] {ch['status']}")
            else:
                lbl_note = ""
                if "old_option_label" in ch or "new_option_label" in ch:
                    lbl_note = f" ({ch.get('old_option_label', '?')} -> {ch.get('new_option_label', '?')})"
                print(
                    f"  [{ch['varstore']}] {ch['offset']} {ch['field']:<38}: "
                    f"{ch['old']!r} -> {ch['new']!r}{lbl_note}"
                )
    return 0


def cmd_patch(args: argparse.Namespace) -> int:
    in_path = _resolve_file_arg(args.file, args.input, "--input")
    spec_path = pathlib.Path(args.spec)
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    if args.pcie_refclk_locked is not None:
        spec["pcie_refclk_locked"] = args.pcie_refclk_locked
    if args.cpu_is_x3d is not None:
        spec["cpu_is_x3d"] = args.cpu_is_x3d
    if args.confirm_physical_adie:
        spec["confirm_physical_adie"] = True
    if args.allow_disable_opcache_or_streaming:
        spec["allow_disable_opcache_or_streaming"] = True
    if args.allow_srat_l3_numa:
        spec["allow_srat_l3_numa"] = True
    out_path = pathlib.Path(args.output) if args.output else None
    setup_p = pathlib.Path(args.setup_efi) if args.setup_efi else None
    hii_p = pathlib.Path(args.hii) if args.hii else None
    try:
        res = apply_patch_spec(
            input_path=in_path,
            output_path=out_path,
            spec=spec,
            slot=args.slot,
            setup_efi_path=setup_p,
            hii_path=hii_p,
            dry_run=args.dry_run,
        )
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        if args.json:
            print(json.dumps({"status": "failed", "error": str(exc)}, indent=2))
        else:
            print(f"FAIL-CLOSED ABORT: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(res, indent=2))
    else:
        mode = "DRY-RUN" if res["dry_run"] else "PATCHED & DISK-VERIFIED"
        print(
            f"[{mode}] {res['board_name']} (token={res['build_token']}) | "
            f"Patches={res['patches_applied']} | Comp={res['compressed_bytes']}B | "
            f"SHA256={res['compressed_sha256'][:16]}"
        )
        for g in res["gates"]:
            print(f"  [Gate {g['gate']:2d} PASS] {g['name']}: {g['detail']}")
        if res["output_path"]:
            print(f"Output written to: {res['output_path']} (stock input untouched)")
    return 0


def cmd_quarantine_usb(args: argparse.Namespace) -> int:
    target = _resolve_file_arg(args.file, args.path, "--path")
    mode = "delete" if args.delete else args.mode
    try:
        res = quarantine_usb_profile(
            target_path=target,
            mode=mode,
            force=args.force,
            dry_run=args.dry_run,
            flush_volume_cache=not args.no_volume_flush,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        if args.json:
            print(json.dumps({"status": "failed", "error": str(exc)}, indent=2))
        else:
            print(f"QUARANTINE ABORT: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(res, indent=2))
    else:
        action = "DRY-RUN" if res["dry_run"] else res["mode"].upper()
        dest = f" -> {res['quarantined_path']}" if res["quarantined_path"] else " (unlinked)"
        print(
            f"[QUARANTINE {action}] {res['original_path']}{dest} | "
            f"fsync={res['fsync_flushed']} | volume_cache_flushed={res['volume_cache_flushed']}"
        )
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bios_cmo_tool.py",
        description=(
            "SiliconForge ASUS UEFI .CMO / .CMOS offline profile inspector, 3-way 11-VarStore "
            "cataloger, schema verifier, differ, 11-gate fail-closed patch engine, and USB quarantine utility (v1.0.4)."
        ),
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run offline synthetic $ProfileData + #pragma pack(1) + EfiCompress + 3-way catalog + 11-gate patch self-test.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Output structured JSON.",
    )
    sub = parser.add_subparsers(dest="subcommand")

    p_ins = sub.add_parser("inspect", help="Inspect a .CMO or multi-slot .CMOS profile (and optional Setup.efi).")
    p_ins.add_argument("file", nargs="?", help="Path to .CMO or .CMOS file.")
    p_ins.add_argument("-i", "--input", help="Path to .CMO or .CMOS file.")
    p_ins.add_argument("--slot", help="Slot name or index when inspecting a .CMOS container.")
    p_ins.add_argument("--extract-slot", help="Extract a single .CMO slot from a .CMOS container to --output.")
    p_ins.add_argument("-o", "--output", "--out", dest="output", help="Output .CMO path when --extract-slot is used.")
    p_ins.add_argument("--section", help="Decode fields of a specific $ProfileData(<SECTION>) varstore (or alias).")
    p_ins.add_argument("--non-zero", action="store_true", help="Show only non-zero / non-empty fields.")
    p_ins.add_argument("--setup-efi", help="Optional extracted Setup.efi to scan 0x68-byte OCMR descriptors.")
    p_ins.add_argument("--ocmr-guid", default=OCMR_DEFAULT_GUID, help="VarStore GUID for Setup.efi table scan.")
    p_ins.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Output structured JSON.")

    p_ver = sub.add_parser(
        "verify-schema",
        help="Verify $ProfileData v4 header, 100%% #pragma pack(1) sizes, template & EfiCompress round-trip.",
    )
    p_ver.add_argument("file", nargs="?", help="Path to .CMO or .CMOS file.")
    p_ver.add_argument("-i", "--input", help="Path to .CMO or .CMOS file.")
    p_ver.add_argument("--slot", help="Slot name or index when verifying a .CMOS container.")
    p_ver.add_argument("--expected-board", help="Assert exact motherboard model string (@0x0F).")
    p_ver.add_argument("--expected-build-token", help="Assert exact 8-byte hex BIOS build token (@0x38).")
    p_ver.add_argument(
        "--setting-txt",
        "--settings-txt",
        dest="settings_txt",
        help="Optional 1_setting.txt (UTF-16LE/UTF-8) baseline dump to check.",
    )
    p_ver.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Output structured JSON.")

    p_cat = sub.add_parser(
        "catalog",
        help="Build 3-way (.CMO binary + .CAP HII JSON + UTF-16LE 1_setting.txt) 11-VarStore BIOS catalog.",
    )
    p_cat.add_argument("file", nargs="?", help="Path to .CMO or .CMOS profile.")
    p_cat.add_argument("-i", "--input", help="Path to .CMO or .CMOS profile.")
    p_cat.add_argument("--slot", help="Slot name or index if reading from a .CMOS container.")
    p_cat.add_argument("--hii", help="Optional HII JSON database (from bios_firmware_hii.py extract-hii) or .CAP image.")
    p_cat.add_argument(
        "--setting-txt",
        "--settings-txt",
        dest="setting_txt",
        help="Optional ASUS Ctrl+F2 1_setting.txt (UTF-16LE/UTF-8) to flag runtime CPU-suppressed questions.",
    )
    p_cat.add_argument("--varstore", help="Optional VarStore filter (CMO section, HII CamelCase name, OCMR/CBS/AOD, or regex).")
    p_cat.add_argument("--visible-only", action="store_true", help="Exclude IFR SuppressIf backing items.")
    p_cat.add_argument(
        "--compact-arrays",
        action="store_true",
        help="Collapse repetitive multi-core (Core 2..63), P-state/Rank, USB emulation, and port array entries.",
    )
    p_cat.add_argument(
        "-o",
        "--out",
        "--output",
        "--out-dir",
        dest="out",
        help="Optional output JSON/text file path or directory for catalog artifacts.",
    )
    p_cat.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Output structured JSON.")

    p_dif = sub.add_parser("diff", help="Compare two .CMO/.CMOS profiles at C-struct field granularity.")
    p_dif.add_argument("file_a", nargs="?", help="Baseline .CMO/.CMOS path.")
    p_dif.add_argument("file_b", nargs="?", help="Target .CMO/.CMOS path.")
    p_dif.add_argument("--a", "--base", dest="a", help="Baseline .CMO/.CMOS path.")
    p_dif.add_argument("--b", "--target", dest="b", help="Target .CMO/.CMOS path.")
    p_dif.add_argument("--slot-a", help="Slot name/index in baseline .CMOS.")
    p_dif.add_argument("--slot-b", help="Slot name/index in target .CMOS.")
    p_dif.add_argument("--hii", help="Optional HII JSON database to annotate changed OneOf option labels.")
    p_dif.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Output structured JSON.")

    p_pat = sub.add_parser("patch", help="Apply a JSON patch spec enforcing all 11 Fail-Closed BIOS Safety Gates.")
    p_pat.add_argument("file", nargs="?", help="Stock input .CMO/.CMOS path (never overwritten).")
    p_pat.add_argument("-i", "--input", help="Stock input .CMO/.CMOS path (never overwritten).")
    p_pat.add_argument("-s", "--spec", required=True, help="Path to declarative JSON patch specification.")
    p_pat.add_argument("-o", "--output", "--out", dest="output", help="New output .CMO path (e.g. TUNED.CMO).")
    p_pat.add_argument("--slot", help="Slot name/index if reading from a .CMOS container.")
    p_pat.add_argument("--setup-efi", help="Optional extracted Setup.efi to verify 0x68-byte textbox formulas.")
    p_pat.add_argument(
        "--hii",
        help="Optional HII JSON database to verify expected_option_label and prevent inverted 0=Enabled polarity traps.",
    )
    p_pat.add_argument("--dry-run", action="store_true", help="Validate all gates in memory without writing disk.")
    p_pat.add_argument(
        "--pcie-refclk-locked",
        dest="pcie_refclk_locked",
        action="store_true",
        default=None,
        help="Force split-disk eCLK/BCLK/ASPM lock ON.",
    )
    p_pat.add_argument(
        "--cpu-is-x3d",
        dest="cpu_is_x3d",
        action="store_true",
        default=None,
        help="Enforce strict 1.30000V X3D VSOC ceiling and X3D SRAT NUMA guardrail.",
    )
    p_pat.add_argument(
        "--confirm-physical-adie",
        action="store_true",
        help="Explicitly confirm physical SK Hynix A-die ('042...20A' sticker) before permitting tRFC < 160 ns.",
    )
    p_pat.add_argument(
        "--allow-disable-opcache-or-streaming",
        action="store_true",
        help="Explicitly override Gate 11 block on setting CbsCmnCpuOpcacheCtrl=1 or CbsCmnCpuStreamingStoresCtrl=1 (Disabled).",
    )
    p_pat.add_argument(
        "--allow-srat-l3-numa",
        action="store_true",
        help="Explicitly override Gate 11 block on enabling ACPI SRAT L3 Cache As NUMA Domain on X3D.",
    )
    p_pat.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Output structured JSON.")

    p_qua = sub.add_parser(
        "quarantine-usb",
        help="Rename (.quarantined_bad) or delete a failed .CMO/.CMOS profile on USB and flush buffers (os.fsync).",
    )
    p_qua.add_argument("file", nargs="?", help="Path to failed .CMO/.CMOS profile on USB.")
    p_qua.add_argument("-p", "--path", "-i", "--input", dest="path", help="Path to failed .CMO/.CMOS profile on USB.")
    p_qua.add_argument(
        "--mode",
        choices=("rename", "delete"),
        default="rename",
        help="Quarantine action: rename to .quarantined_bad (default, hides from BIOS UI) or delete.",
    )
    p_qua.add_argument("--delete", action="store_true", help="Shortcut for --mode delete.")
    p_qua.add_argument("--force", action="store_true", help="Override stock-backup filename protection guard.")
    p_qua.add_argument("--no-volume-flush", action="store_true", help="Skip PowerShell Write-VolumeCache drive flush.")
    p_qua.add_argument("--dry-run", action="store_true", help="Preview quarantine action without modifying disk.")
    p_qua.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Output structured JSON.")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    if args.subcommand == "inspect":
        return cmd_inspect(args)
    if args.subcommand == "verify-schema":
        return cmd_verify_schema(args)
    if args.subcommand == "catalog":
        return cmd_catalog(args)
    if args.subcommand == "diff":
        return cmd_diff(args)
    if args.subcommand == "patch":
        return cmd_patch(args)
    if args.subcommand == "quarantine-usb":
        return cmd_quarantine_usb(args)
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
