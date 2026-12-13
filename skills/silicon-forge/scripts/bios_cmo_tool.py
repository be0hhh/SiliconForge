#!/usr/bin/env python3
"""SiliconForge Offline ASUS UEFI .CMO / .CMOS Profile Inspector, Verifier & Patcher.

Zero-C-dependency Python 3 stdlib CLI implementing:
- Standard UEFI PI EFI_STANDARD_COMPRESSION (PBIT=4, 8 KiB window) EfiDecompress
  and Kraft-exact Canonical Huffman EfiCompress with mandatory byte-identity round-trip.
- Single-slot .CMO and multi-slot .CMOS ($ProfileDataBMC$) container parsing.
- 72-byte $ProfileData v4 header decoding (board model @0x0F, BIOS build token @0x38).
- Embedded #pragma pack(1) C typedef struct schema parser and 100% section size verifier.
- Setup.efi 0x68-byte OCMR numeric textbox descriptor scanner and 0x22240 dual-field math.
- Declarative JSON patch engine enforcing all 10 Fail-Closed BIOS Safety Gates.
"""

from __future__ import annotations

import argparse
import hashlib
import heapq
import json
import os
import pathlib
import re
import struct
import sys
import tempfile
import uuid
from typing import Any, Dict, List, Optional, Tuple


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


def parse_decompressed_cmo(dec: bytes) -> Dict[str, Any]:
    """Decode header, C schema, and $ProfileData(...) hex sections from decompressed .CMO."""
    hdr = parse_profile_header(dec)
    hdr_len = hdr["header_len"]
    txt = dec[hdr_len:].decode("ascii")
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
        sections[sname] = {
            "name": sname,
            "bytes": bytearray(raw_sec),
            "template": tmpl,
            "actual_size": len(raw_sec),
            "schema_size": calc_sz,
            "size_match": (calc_sz == len(raw_sec)),
        }
        section_order.append(sname)

    return {
        "header": hdr,
        "header_bytes": dec[:hdr_len],
        "body_text": txt,
        "matches": matches,
        "struct_defs": struct_defs,
        "unparsed_schema_items": unparsed,
        "sections": sections,
        "section_order": section_order,
    }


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


def diff_parsed_profiles(parsed_a: Dict[str, Any], parsed_b: Dict[str, Any]) -> Dict[str, Any]:
    """Compute field-level diff across all $ProfileData sections between two profiles."""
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
                    diffs.append(
                        {
                            "varstore": sname,
                            "offset": rows_a[fn]["offset"],
                            "size": rows_a[fn]["size"],
                            "type": rows_a[fn]["type"],
                            "field": fn,
                            "old": rows_a[fn]["value"],
                            "new": rows_b[fn]["value"],
                        }
                    )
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
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Execute declarative JSON patch spec across all 10 Fail-Closed Safety Gates."""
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

    raw_in = in_resolved.read_bytes()
    cmo_bytes, src_label = select_cmo_stream(raw_in, slot=slot)
    orig_dec = efi_decompress(cmo_bytes, tiano=False)
    parsed = parse_decompressed_cmo(orig_dec)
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

    # Optional Setup.efi 0x68-byte descriptor map for automatic cross-verification
    setup_desc_by_val_off: Dict[int, Dict[str, Any]] = {}
    if setup_efi_path is not None:
        ocmr_sz = parsed["sections"].get("VARSTORE_OCMR_SETTINGS", {}).get("actual_size")
        scan_res = scan_setup_efi_descriptors(setup_efi_path.read_bytes(), expected_vs_size=ocmr_sz)
        for d in scan_res["descriptors"]:
            setup_desc_by_val_off[d["val_offset"]] = d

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
        sec_name = p["varstore"]
        if sec_name not in parsed["sections"]:
            raise ValueError(f"[Gate 6 FAIL] Patch #{idx_p}: unknown varstore {sec_name!r}")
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
            struct.pack_into(fmt, sec_buf, actual_off, new_val)
            touched.add(field_name)
            applied_log.append(
                {
                    "kind": kind,
                    "varstore": sec_name,
                    "field": f"{field_name}[{arr_idx}]" if kind == "array_elem" else field_name,
                    "offset": f"0x{actual_off:04X}",
                    "width": width,
                    "old": cur_val,
                    "new": new_val,
                    "description": desc,
                }
            )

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
        "4-Tuple Pre-Patch Schema & Current-Value Assertions",
        f"Verified {len(applied_log)} patch items against packed schema offsets, widths & current bytes",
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
        "} VARSTORE_OCMR_SETTINGS;\r\n"
        "\r\n"
        "typedef struct {\r\n"
        "  UINT8  CbsCmnCpuGlobalCstateCtrl;\r\n"
        "  UINT8  CbsCmnMemCtrllerPowerDownEnDdr;\r\n"
        "  UINT8  CbsCmnMemContextRestoreDdr;\r\n"
        "  UINT8  CbsCmnGnbCppcDynamicPreferredCores;\r\n"
        "} CBS_CONFIG;\r\n"
        "\r\n"
        "typedef struct {\r\n"
        "  UINT8  AodMemCtrllerPowerDownEnDdr;\r\n"
        "  UINT8  AodUclkDiv1Mode;\r\n"
        "} AOD_CONFIG_RPL;\r\n"
        "\r\n"
        "typedef struct {\r\n"
        "  UINT8  SvmMode;\r\n"
        "  UINT8  NativeAspm;\r\n"
        "  UINT8  HdAudioController;\r\n"
        "} SETUP_DATA;\r\n\r\n"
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
    ocmr[f["PowerDownEn"]["offset"]] = 255
    ocmr[f["MemContextRestoreDdr"]["offset"]] = 255
    ocmr[f["UclkDiv1Mode"]["offset"]] = 255
    _put_str20(ocmr, f["AsusPPTLimitString"]["offset"], "Auto")
    _put_str20(ocmr, f["VddsocVoltageManualString"]["offset"], "Auto")
    _put_str20(ocmr, f["VddioVoltageManualString"]["offset"], "Auto")
    _put_str20(ocmr, f["TrcdString"]["offset"], "40")

    cbs = bytearray([3, 255, 255, 255])
    aod = bytearray([255, 255])
    setup = bytearray([1, 2, 1])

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

    parsed = parse_decompressed_cmo(dec_orig)
    f_ocmr = parsed["struct_defs"]["VARSTORE_OCMR_SETTINGS"]["fields"]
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

        # Full positive patch & disk read-back round-trip
        res = apply_patch_spec(stock_cmo, tuned_cmo, valid_spec, dry_run=False)
        assert res["status"] == "ok" and len(res["gates"]) == 10
        assert all(g["passed"] for g in res["gates"])

        parsed_tuned = parse_decompressed_cmo(efi_decompress(tuned_cmo.read_bytes(), tiano=False))
        diff_res = diff_parsed_profiles(parsed, parsed_tuned)
        assert diff_res["changed_count"] == 18  # 4 dual-fields (8) + 2 arrays (2) + 8 single ints = 18

    print(
        json.dumps(
            {
                "self_test": "PASSED",
                "efi_compress_roundtrip": True,
                "cmos_multi_slot": True,
                "packed_schema_100pct": True,
                "gates_verified": 10,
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
        comp_sz, orig_sz = struct.unpack_from("<II", cmo_b, 0)
        dec = efi_decompress(cmo_b, tiano=False)
        parsed = parse_decompressed_cmo(dec)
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
            sn = args.section
            if sn not in parsed["sections"]:
                raise SystemExit(f"Error: section {sn!r} not in profile")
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
    raw = in_path.read_bytes()
    cmo_b, lbl = select_cmo_stream(raw, slot=args.slot)
    dec = efi_decompress(cmo_b, tiano=False)
    parsed = parse_decompressed_cmo(dec)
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
    if args.settings_txt:
        raw_txt = pathlib.Path(args.settings_txt).read_bytes()
        if b"\x00" in raw_txt[:64] or raw_txt[:2] == b"\xff\xfe":
            decoded_txt = raw_txt.decode("utf-16le", errors="replace").lstrip("\ufeff").replace("\x00", "")
        else:
            decoded_txt = raw_txt.decode("utf-8", errors="replace")
        txt_line_count = len([ln for ln in decoded_txt.splitlines() if ln.strip()])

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


def cmd_diff(args: argparse.Namespace) -> int:
    path_a = _resolve_file_arg(args.file_a, args.a, "--a")
    path_b = _resolve_file_arg(args.file_b, args.b, "--b")
    cmo_a, lbl_a = select_cmo_stream(path_a.read_bytes(), slot=args.slot_a)
    cmo_b, lbl_b = select_cmo_stream(path_b.read_bytes(), slot=args.slot_b)
    parsed_a = parse_decompressed_cmo(efi_decompress(cmo_a, tiano=False))
    parsed_b = parse_decompressed_cmo(efi_decompress(cmo_b, tiano=False))
    res = diff_parsed_profiles(parsed_a, parsed_b)
    res["source_a"] = f"{path_a.name} ({lbl_a})"
    res["source_b"] = f"{path_b.name} ({lbl_b})"
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"Diff: {res['source_a']} -> {res['source_b']} ({res['changed_count']} changed fields)")
        for ch in res["changes"]:
            if "status" in ch:
                print(f"  [{ch['varstore']}] {ch['status']}")
            else:
                print(
                    f"  [{ch['varstore']}] {ch['offset']} {ch['field']:<38}: "
                    f"{ch['old']!r} -> {ch['new']!r}"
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
    out_path = pathlib.Path(args.output) if args.output else None
    setup_p = pathlib.Path(args.setup_efi) if args.setup_efi else None
    try:
        res = apply_patch_spec(
            input_path=in_path,
            output_path=out_path,
            spec=spec,
            slot=args.slot,
            setup_efi_path=setup_p,
            dry_run=args.dry_run,
        )
    except (ValueError, RuntimeError) as exc:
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


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bios_cmo_tool.py",
        description=(
            "SiliconForge ASUS UEFI .CMO / .CMOS offline profile inspector, schema verifier, "
            "differ, and 10-gate fail-closed patch engine."
        ),
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run offline synthetic $ProfileData + #pragma pack(1) + EfiCompress + 10-gate patch self-test.",
    )
    sub = parser.add_subparsers(dest="subcommand")

    p_ins = sub.add_parser("inspect", help="Inspect a .CMO or multi-slot .CMOS profile (and optional Setup.efi).")
    p_ins.add_argument("file", nargs="?", help="Path to .CMO or .CMOS file.")
    p_ins.add_argument("-i", "--input", help="Path to .CMO or .CMOS file.")
    p_ins.add_argument("--slot", help="Slot name or index when inspecting a .CMOS container.")
    p_ins.add_argument("--extract-slot", help="Extract a single .CMO slot from a .CMOS container to --output.")
    p_ins.add_argument("-o", "--output", "--out", dest="output", help="Output .CMO path when --extract-slot is used.")
    p_ins.add_argument("--section", help="Decode fields of a specific $ProfileData(<SECTION>) varstore.")
    p_ins.add_argument("--non-zero", action="store_true", help="Show only non-zero / non-empty fields.")
    p_ins.add_argument("--setup-efi", help="Optional extracted Setup.efi to scan 0x68-byte OCMR descriptors.")
    p_ins.add_argument("--ocmr-guid", default=OCMR_DEFAULT_GUID, help="VarStore GUID for Setup.efi table scan.")
    p_ins.add_argument("--json", action="store_true", help="Output structured JSON.")

    p_ver = sub.add_parser(
        "verify-schema",
        help="Verify $ProfileData v4 header, 100%% #pragma pack(1) sizes, template & EfiCompress round-trip.",
    )
    p_ver.add_argument("file", nargs="?", help="Path to .CMO or .CMOS file.")
    p_ver.add_argument("-i", "--input", help="Path to .CMO or .CMOS file.")
    p_ver.add_argument("--slot", help="Slot name or index when verifying a .CMOS container.")
    p_ver.add_argument("--expected-board", help="Assert exact motherboard model string (@0x0F).")
    p_ver.add_argument("--expected-build-token", help="Assert exact 8-byte hex BIOS build token (@0x38).")
    p_ver.add_argument("--settings-txt", help="Optional 1_setting.txt (UTF-16LE/UTF-8) baseline dump to check.")
    p_ver.add_argument("--json", action="store_true", help="Output structured JSON.")

    p_dif = sub.add_parser("diff", help="Compare two .CMO/.CMOS profiles at C-struct field granularity.")
    p_dif.add_argument("file_a", nargs="?", help="Baseline .CMO/.CMOS path.")
    p_dif.add_argument("file_b", nargs="?", help="Target .CMO/.CMOS path.")
    p_dif.add_argument("--a", "--base", dest="a", help="Baseline .CMO/.CMOS path.")
    p_dif.add_argument("--b", "--target", dest="b", help="Target .CMO/.CMOS path.")
    p_dif.add_argument("--slot-a", help="Slot name/index in baseline .CMOS.")
    p_dif.add_argument("--slot-b", help="Slot name/index in target .CMOS.")
    p_dif.add_argument("--json", action="store_true", help="Output structured JSON.")

    p_pat = sub.add_parser("patch", help="Apply a JSON patch spec enforcing all 10 Fail-Closed BIOS Safety Gates.")
    p_pat.add_argument("file", nargs="?", help="Stock input .CMO/.CMOS path (never overwritten).")
    p_pat.add_argument("-i", "--input", help="Stock input .CMO/.CMOS path (never overwritten).")
    p_pat.add_argument("-s", "--spec", required=True, help="Path to declarative JSON patch specification.")
    p_pat.add_argument("-o", "--output", "--out", dest="output", help="New output .CMO path (e.g. TUNED.CMO).")
    p_pat.add_argument("--slot", help="Slot name/index if reading from a .CMOS container.")
    p_pat.add_argument("--setup-efi", help="Optional extracted Setup.efi to verify 0x68-byte textbox formulas.")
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
        help="Enforce strict 1.30000V X3D VSOC ceiling.",
    )
    p_pat.add_argument("--json", action="store_true", help="Output structured JSON.")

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
    if args.subcommand == "diff":
        return cmd_diff(args)
    if args.subcommand == "patch":
        return cmd_patch(args)
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
