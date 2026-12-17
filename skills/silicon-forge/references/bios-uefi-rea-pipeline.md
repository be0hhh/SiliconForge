# Offline UEFI / BIOS Profile & REA Multi-Vendor Binary Pipeline

## Table of Contents

1. [3-Tier Fail-Closed Architecture & Routing](#1-3-tier-fail-closed-architecture--routing)
2. [Pre-Flight Hardware, Topology & Workload Guardrails](#2-pre-flight-hardware-topology--workload-guardrails)
3. [The 11 Fail-Closed BIOS Safety Gates](#3-the-11-fail-closed-bios-safety-gates)
   - [3.1 Two-Class AM5 Memory Split, SPD5118 Ambiguity & USB Quarantine](#31-two-class-am5-memory-split-spd5118-ambiguity--usb-quarantine)
4. [Tier 1 — ASUS `.CMO` / `.CMOS` + `1_setting.txt` + `.CAP` Binary Synthesis](#4-tier-1--asus-cmo--cmos--1_settingtxt--cap-binary-synthesis)
   - [4.1 Multi-Slot `.CMOS` (`$ProfileDataBMC$`) & `.CMO` Compression](#41-multi-slot-cmos-profiledatabmc--cmo-compression)
   - [4.2 72-Byte `$ProfileData` v4 Header & `#pragma pack(1)` C Schema](#42-72-byte-profiledata-v4-header--pragma-pack1-c-schema)
   - [4.3 `Setup.efi` `0x68`-Byte Descriptor Table & `0x22240` Dual-Field Formula](#43-setupefi-0x68-byte-descriptor-table--0x22240-dual-field-formula)
   - [4.4 Reversed AM5 `BCLK1`/`BCLK2`, Cross-VarStore Unit Traps & Validated AM5 Additions](#44-reversed-am5-bclk1bclk2-cross-varstore-unit-traps--validated-am5-additions)
   - [4.5 Tier 1 Execution Commands & Declarative JSON Patch Spec](#45-tier-1-execution-commands--declarative-json-patch-spec)
   - [4.6 3-Way 11-VarStore Catalog (`catalog`), Polarity Traps & Q-Fan Sub-Channels](#46-3-way-11-varstore-catalog-catalog-polarity-traps--q-fan-sub-channels)
5. [Tier 2 — Multi-Vendor (MSI / Gigabyte / ASRock / Unmatched Builds) via REA MCP](#5-tier-2--multi-vendor-msi--gigabyte--asrock--unmatched-builds-via-rea-mcp)
   - [5.1 Vendor Profile Landscape & REA MCP Readiness](#51-vendor-profile-landscape--rea-mcp-readiness)
   - [5.2 Step-by-Step REA MCP DXE Decompilation Playbook](#52-step-by-step-rea-mcp-dxe-decompilation-playbook)
   - [5.3 Strict Unmodified Stock Round-Trip + CRC Gate & HII Breadcrumb Fallback](#53-strict-unmodified-stock-round-trip--crc-gate--hii-breadcrumb-fallback)
6. [Tier 3 — OS-Only Reconnaissance & Guided USB Export Playbook](#6-tier-3--os-only-reconnaissance--guided-usb-export-playbook)
7. [Harmful BIOS & SMU Anti-Examples (`DO NOT APPLY — Only Causes Harm`)](#7-harmful-bios--smu-anti-examples-do-not-apply--only-causes-harm)

---

## 1. 3-Tier Fail-Closed Architecture & Routing

SiliconForge never flashes modified `.CAP`/`.ROM` capsules to SPI flash and never invokes `SetFirmwareEnvironmentVariable` on undocumented `Setup`/`CBS`/`AOD` NVRAM blobs from Windows. All BIOS optimization routes through a deterministic **3-Tier Fail-Closed Pipeline**:

| Tier | Trigger / Available Inputs | Primary Mechanism | Output Artifact | Fail-Closed Fallback |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 1** | **ASUS AMI Aptio V** stock `.CMO` / `.CMOS` exported from current BIOS build + matching `.CAP` firmware (and optional `1_setting.txt` / `F12` `.BMP` SP-VID screenshots) | `bios_firmware_hii.py` + `bios_cmo_tool.py` (`$ProfileData` v4 header, 100% `#pragma pack(1)` struct verification, `Setup.efi` `0x68` dual-field `0x22240` encoding, Kraft-exact `EfiCompress`, 11 Safety Gates + `quarantine-usb`) | Verified `TUNED.CMO` on FAT32 USB (stock `.CMO` untouched) + UEFI `F10` diff preview | Any header (`v != 4`), build-token, struct-size, `0x68` descriptor, or Gate 11 PMU guardrail mismatch immediately aborts or drops to **Tier 2** |
| **Tier 2** | **MSI (`.OCB`), Gigabyte, ASRock**, or ASUS builds with non-v4 headers / altered `Setup.efi` tables + matching `.CAP`/`.ROM`/`.BIO` firmware image | `bios_firmware_hii.py extract-dxe` -> **REA MCP** (`open_binary`, `search_strings`, `find_xrefs_to_name`, `procedure_pseudo_code`, `trace_native_values`) on vendor profile loader DXE & `Setup` | Binary profile **ONLY** if unmodified stock profile passes **100% byte-identical re-encode + CRC match**; otherwise firmware-exact HII menu & search-hotkey guide | If any CRC/header byte is uncertain, stock profile is absent, or REA MCP is unavailable -> `bios_firmware_hii.py search-hii` exact menu breadcrumbs |
| **Tier 3** | **Zero BIOS files provided** (live OS session only) | `audit_hardware.py --json` (SMBIOS, ACPI/CPPC, DIMM speed, PCIe/ReBAR, split-boot topology, PnP endpoints, WHEA) | Architecture-specific BIOS target table + step-by-step FAT32 USB profile export & BIOS hotkey checklist | Closed-loop post-boot audit (`WHEA == 0`, ZenTimings, `y-cruncher`, `OCCT`) |

---

## 2. Pre-Flight Hardware, Topology & Workload Guardrails

Always inspect `python scripts/audit_hardware.py --json` output **before** selecting any BIOS setting or generating a patch specification:

1. **Split-Disk (`IsSystem` ESP != `IsBoot` OS Disk) PCIe Reference Clock Lock (`0xc000000f` Prevention)**:
   - When the EFI System Partition (`IsSystem == True`, e.g., SATA SSD) and Windows OS partition (`IsBoot == True`, e.g., CPU-attached PCIe 3.0/4.0/5.0 M.2 NVMe) reside on different physical disks (`pcie_refclk_locked: true`), **lock `eCLK Mode = Auto`, `BCLK1 = 100.0000`, `BCLK2 = Auto`, `Clock Spread Spectrum = Auto`, `Native PCIE ASPM = Auto`, `CPU PCIE ASPM = Auto`, and `POST Delay Time = Stock`**.
   - *Root Cause*: Under asynchronous `eCLK` + disabled clock spread spectrum, `bootmgfw.efi` loads cleanly from the SATA ESP, but PCIe M.2 NVMe controllers (such as PCIe 3.0 drives on AM5 root ports) can fail cold-boot link negotiation, causing an immediate `0xc000000f` boot failure.
   - *Note*: `VRM Spread Spectrum` (`bVrmSSMode`) modulates VRM PWM switching frequency rather than PCIe 100 MHz reference clocks and remains safe to tune independently.
2. **Virtualization & Anti-Cheat Preservation (`SVM Mode` / `Intel VMX` / `IOMMU`)**:
   - Never disable `SVM Mode` (AMD), `Intel Virtualization Technology (VMX)`, or `VT-d` / `IOMMU` when WSL2, Docker, Hyper-V virtual switches, VBS/HVCI, or Riot Vanguard (`vgk`, `hvci_locked: true`) are present.
3. **Boot Trust & Credential Integrity (`fTPM` / `Secure Boot`)**:
   - Never disable `Security Device Support` (`AMD fTPM` / `Intel PTT` / discrete TPM) or `Secure Boot`. Altering TPM or Secure Boot state invalidates Windows Hello PINs, triggers BitLocker recovery lockouts, and blocks kernel anti-cheat titles.
4. **SMT & Asymmetric Die Integrity (`X3D Turbo Mode` Trap)**:
   - Verify `LogicalProcessors == 2 * PhysicalCores`. Never enable motherboard `"X3D Turbo Mode"` / `"Turbo Game Mode"` presets that disable SMT or hide `CCD1` on dual-CCD X3D workstations; instead use `CPPC Dynamic Preferred Cores = Driver` + `Global C-state Control = Enabled` + Windows `Balanced` `CPMINCORES1=0%` parking.
5. **Active PnP Endpoint Check Before Controller Pruning**:
   - Query active Windows PnP devices before disabling onboard hardware in `SETUP_DATA`:
     - Keep `Thunderbolt / USB4` (e.g., Intel `JHL8540`) **Enabled** if any USB-C external SSD, dock, or audio DAC is attached.
     - Keep `SATA Controller(s)` **Enabled** whenever any SATA SSD/HDD is connected.
     - Disable onboard `HD/USB Audio` (e.g., Realtek ALC4080), `Onboard Wi-Fi`, or `Bluetooth` **only** after confirming the user routes audio/network exclusively through dedicated USB/wireless dongles and wired Ethernet.

---

## 3. The 11 Fail-Closed BIOS Safety Gates

`scripts/bios_cmo_tool.py patch` enforces all 11 gates sequentially in memory before any disk write and aborts with zero partial output if any assertion fails:

| Gate | Safety Invariant | Failure Mode Prevented | Enforcement Mechanism |
| :---: | :--- | :--- | :--- |
| **1** | **Immutable Stock & Output Isolation** | Loss of 1-click USB hardware rollback profile | Never flashes `.CAP` or live OS NVRAM; refuses to overwrite stock input `.CMO`/`.CMOS` or existing output path |
| **2** | **`$ProfileData` v4 Header & Build Token** | Loading profile across mismatched BIOS versions (`Error 0x13`) | Asserts magic `$ProfileData`, `version == 4` (`72 B`), `status_flag in {0x00, 0xFF}`, exact board `@0x0F`, and 8-byte build token `@0x38` |
| **3** | **100% `#pragma pack(1)` Schema Size Match** | Shifted VarStore byte offsets corrupting adjacent NVRAM fields | Parses all embedded C `typedef struct` definitions (including nested structs) and requires `len(section) == sizeof(struct)` on every section |
| **4** | **Pass-1 Zero-Patch Byte & Compression Identity** | Breaking firmware `(strlen(line)+1)/3` hex line parser | Rebuilds unmodified profile via `format_hex_like_template()` and `EfiCompress` -> `EfiDecompress`, asserting 100% byte identity |
| **5** | **Pre-Flight Refclk & Workload Lock** | Split-disk `0xc000000f` NVMe drop or broken WSL2 / Vanguard / PIN | Blocks `eCLK`/`BCLK`/`SpreadSpectrum`/`ASPM`/`POSTDelay` mutations when `pcie_refclk_locked=true`, and blocks `SVM`/`VMX`/`fTPM` disablement |
| **6** | **4-Tuple & HII Option-Label Pre-Patch Assertions** | Patching stale offsets or inverted `0=Enabled`/`1=Disabled` booleans | Asserts `(varstore, offset, width, expected_current)` against C schema & stock bytes, plus optional `--hii` `expected_option_label` verification |
| **7** | **Hard Silicon Voltage Guardrails** | 3D V-Cache / IMC degradation from excessive SoC/PHY voltage | Enforces `VSOC <= 1.30000 V` on X3D (`<= 1.35 V` non-X3D), `VDDP <= 1.15 V`, and `VDDIO / DRAM VDD <= 1.45 V` across dual-field and string sweep |
| **8** | **Atomic Dual-Field `Binary + String[20]` Sync** | UI showing `"1.20000"` while NVRAM applies `"Auto"` (or vice versa) | Computes exact `Setup.efi` `0x22240` integer + 40-byte null-padded UTF-16LE `String[20]` (`<= 38 B`) and blocks orphan single-half edits |
| **9** | **Cross-VarStore Lockstep (`OCMR`/`CBS`/`AOD`)** | Cold-boot AM5 BSOD from `MCR=Enabled` + `PowerDown=Disabled` or `1:2` UCLK | Verifies `MCR == PowerDown` lockstep and identical logical states across `VARSTORE_OCMR_SETTINGS`, `CBS_CONFIG`, and `AOD_CONFIG_RPL` |
| **10** | **Disk Read-Back SHA-256 Round-Trip** | Truncated FAT32 USB writes or silent bit flips | Calls `os.fsync`, re-reads physical output file from disk, runs `EfiDecompress`, verifies SHA-256 & post-patch section bytes (+ `Write-VolumeCache` on USB) |
| **11** | **AM5 Pre-Watchdog PMU, Polarity, SRAT NUMA & Unit Gate** | Unrecoverable PMU POST black screen (`Clear CMOS`), silent IPC/NUMA regression, or `0.18 W` PBO throttle | Blocks Class 1 early-PMU PHY/ODT/Swap-APU overrides, unconfirmed `tRFC < 160 ns` (`--confirm-physical-adie`), inverted `Opcache`/`Streaming Stores = 1 (Disabled)`, X3D `ACPI SRAT L3 As NUMA = 1`, `<Timing>Ctrl` desync, PBO unit mismatches, and requires `Mem Over Clock Fail Count <= 2` for Class 2 subtimings |

### 3.1 Two-Class AM5 Memory Split, SPD5118 Ambiguity & USB Quarantine

Live AM5 post-mortem testing proved that memory/PHY parameters divide into two distinct firmware execution classes with fundamentally different failure consequences:

1. **Class 1 — Pre-Watchdog Early-PMU DDRPHY / ODT / Addressing Overrides (`Clear CMOS` Hazard — Blocked by Default)**:
   - Execute inside AM5 PMU firmware *before* the UEFI `Mem Over Clock Fail Count` watchdog arms. An invalid setting causes a hard PMU training black screen immune to Reset/power-cycling, requiring a physical rear `Clear CMOS` reset:
     - Manual **`ARdPtrInitVal P0`** (`AodMemTimingARdPtrMp0CtlDdr` / `tPHYRDL` FIFO read-pointer symmetry overrides).
     - **`Crosshair Tweak`** (`TweakProfile = Mode 1 / Mode 2`) or hidden vendor ODT/CA/CK/CS termination presets stacked onto manual timings.
     - **`Bank Swap Mode = Swap APU`** (`BankSwapModeDdr = 2` / `CbsCmnMemCtrllerBankSwapModeDdr = 2`) on `>= 64 GB` Dual-Rank desktop kits (hangs POST at `Q-Code 15` even when iGPU is disabled).
     - **`tRFC1 < 160 ns`** (`< 480` clocks at DDR5-6000) without physical IC label confirmation (`--confirm-physical-adie`).
2. **SPD5118 16Gb SK Hynix M-Die vs. A-Die Programmatic Ambiguity**:
   - Live SPD5118 dumps (`ZenStates-Core.dll` / `ZenTimings` / HWiNFO) **cannot distinguish 16Gb SK Hynix M-die (`...20M`) from 16Gb A-die (`...20A`)**: both report identical `FirstDieDensityMbit = 16384`, `DramStepping = 0`, and JEDEC refresh floors (`tRFC1min = 295 ns`, `tRFC2min = 160 ns`, `tRFCsbMin = 130 ns`).
   - A `2024+` manufacture date plus unlocked `Anpec PMIC5100` on `30-40-40-96` bins (e.g., `F5-6000J3040G32G`) is a **false positive** for A-die — those kits frequently hit a hard physical PMU init wall around `~155–160 ns` (`480–500` @ DDR5-6000). Gate 11 blocks `tRFC1 < 160 ns` unless `--confirm-physical-adie` (`"confirm_physical_adie": true`) is explicitly passed after visual verification of a physical `042...20A` sticker.
3. **Class 2 — Watchdog-Protected UMC Subtimings & Atomic Profile Separation Rule**:
   - Standard UMC subtimings (`tREFI = 65535` when loaded SPD `<= 50 °C`, Dual-Rank `*Sd/*Dd = 7/7/7/7`, `tCCD_L = 8`, `tCCD_L_WR = 48` with `Setup.efi` `step=4`, `SCL = 4/4`) execute after watchdog arming.
   - **Atomic Staging & Single-Group Isolation Rule**: Always stage zero-POST-risk CPU / Infinity Fabric `DF P0` (`SoC/Uncore OC Mode = Enabled` + `DF Cstates = Auto`) / `DIGI+ VRM` (`CPU Phase = Extreme`, `VDDSOC Phase = Optimized`, `600 KHz`, `CPU LLC = Auto`) / `CBS` optimizations into a dedicated baseline `.CMO` checkpoint **separate** from experimental Class 2 DDR5 subtimings so a memory rollback never discards validated CPU/VRM/CBS gains. Arm **`Mem Over Clock Fail Count = 2`** (`stored_int = 3, String = "2"`, `<= 2`) first and test at most **one** Class 2 timing group per iteration.
4. **Immediate Post-Brick USB Profile Quarantine (`quarantine-usb`)**:
   - After any failed POST or `Clear CMOS` recovery, immediately quarantine the faulty experimental `.CMO` on the FAT32 USB drive (renaming to `.quarantined_bad` so UEFI Setup hides it, or deleting with `--delete`, flushing `os.fsync` + `Write-VolumeCache`, while refusing to touch protected stock backups):
     ```powershell
     python scripts/bios_cmo_tool.py quarantine-usb --path G:\TUNED_V2.CMO
     ```

---

## 4. Tier 1 — ASUS `.CMO` / `.CMOS` + `1_setting.txt` + `.CAP` Binary Synthesis

### 4.1 Multi-Slot `.CMOS` (`$ProfileDataBMC$`) & `.CMO` Compression

- **Multi-Slot `.CMOS` Directory**:
  - `0x00..0x0F` (`16 B`): ASCII magic `"$ProfileDataBMC$"` (no null terminator).
  - `0x10..0x15` (`6 B`): Container version and 2-byte BIOS tag (`01 00 <tag_lo> <tag_hi> 01 01`).
  - `0x16..0x2F` (`26 B`): Zero padding.
  - `0x30..0x33` (`4 B`): `uint32_le` slot count `N`.
  - `0x34 + i * 0x28` (`40 B` × `N`): `uint32_le offset`, `uint32_le size`, `char slot_name[32]` (e.g., `"1"`, `"Current"`), each pointing to a self-contained `.CMO` stream.
- **Standalone `.CMO` Outer Wrapper (`EFI_STANDARD_COMPRESSION`)**:
  - 8-byte header `<II` `(comp_size, orig_size)` followed by UEFI PI **`EFI_STANDARD_COMPRESSION`** (`tiano=False`: `WNDBIT=13` 8 KiB sliding window, `NC=510`, `CBIT=9`, `NP=14`, `PBIT=4`, `NT=19`, `TBIT=5`) — **not** `TianoCompress` (`PBIT=5`).
  - `EfiCompress` invariants enforced in `bios_cmo_tool.py`:
    1. **Kraft Equality**: Every Huffman tree with `>= 2` active symbols satisfies $\sum_{s} 2^{16 - L_s} = 2^{16}$ (`start[17] == 0` in EDK2 `make_table()`).
    2. **Degenerate `0`/`1`-Symbol Blocks**: Emitted as `put_bits(nbit, 0); put_bits(nbit, sole_sym)`.
    3. **`T`-Table Zero-Run (`i_special = 3`)**: Immediately after emitting `T` index `2` (`idx == 3`), a 2-bit zero-skip count (`0..3`) is always emitted.
    4. **`C`-Length `z == 19` Gap**: Split into `1 + 18` (`sym=0` + `sym=1, extra=15`) between `1` (`3..18` zeros) and `2` (`20..531` zeros).

### 4.2 72-Byte `$ProfileData` v4 Header & `#pragma pack(1)` C Schema

Decompressing a v4 `.CMO` yields three contiguous regions (verified via REA/Ghidra decompilation of ASUS `ProfileData` DXE `845b5427-97d9-4959-8bb2-8b364fe0ad4f`, functions `FUN_000026b4` and `FUN_00001610`):

| Region | Byte Range | Structure & Firmware Validation Rules |
| :--- | :--- | :--- |
| **Region A: Binary Header** | `0x00..0x47` (`72 B`) | `0x00..0x0B`: `"$ProfileData"` (`memcmp == 0`, else `0x11`)<br>`0x0C`: `0x04` (v4 format selector; `< 4` uses legacy `0x41 B` header)<br>`0x0D..0x0E`: 2-byte build tag<br>`0x0F..0x2C`: 30-byte null-padded motherboard string (e.g. `"ROG-CROSSHAIR-X670E-GENE"`, else `0x12`)<br>`0x30..0x37`: `uint64_le` total uncompressed size<br>`0x38..0x3F`: **8-byte BIOS build version token** (`memcmp` against firmware token, else `0x13` `"Incompatible Version"`)<br>`0x40`: Status flag (`0x00` or `0xFF`, else `0x14`)<br>`0x41..0x47`: Zero padding.<br>**Checksum Proof**: `ProfileData` DXE computes **zero CRC, Adler, SHA, or HMAC** over the payload. |
| **Region B: C Struct Schema** | `0x48` to first `$ProfileData(` | Complete `#pragma pack(1)` C `typedef struct { ... } NAME;` declarations for the exact BIOS build. Evaluating declaration-order sizes (`UINT8`/`BOOLEAN`=1, `UINT16`=2, `UINT32`=4, `UINT64`=8, plus nested typedefs) matches every binary section to the exact byte. |
| **Region C: Hex Sections** | `$ProfileData(<STRUCT>)\r\n` ... `$End` | Uppercase space-separated ASCII hex lines per NVRAM VarStore (`SETUP_DATA` -> `Setup`, `VARSTORE_OCMR_SETTINGS` -> `VARSTORE_OCMR_SETTINGS_NAME`, `CBS_CONFIG` -> `AmdSetupRPL`, `AOD_CONFIG_RPL` -> `AodSetupRpl`, `ASUS_QFAN_SETUP_DATA`, etc.). Firmware computes bytes-per-line via **`(strlen(line) + 1) / 3`**; serializers must preserve exact template line lengths, trailing spaces, and `\r\n` delimiters. |

### 4.3 `Setup.efi` `0x68`-Byte Descriptor Table & `0x22240` Dual-Field Formula

In ASUS `Extreme Tweaker` (`VARSTORE_OCMR_SETTINGS`), free-typed numeric inputs (voltages, `PPT`/`TDC`/`EDC`, `BCLK`, DRAM timings) do **not** trigger interactive UI callbacks when loaded via `ProfileData`. Each setting is backed by **two fields** inside `VARSTORE_OCMR_SETTINGS`:
1. Visible UI textbox (`EFI_IFR_STRING`, `op = 0x1C`): 40-byte null-padded UTF-16LE `UINT16 <Field>String[20]` at `str_off`.
2. Suppressed hardware integer (`EFI_IFR_NUMERIC`, `op = 0x07`): `UINT8`/`UINT16`/`UINT32` binary value at `val_off`.

`Setup.efi` (`899407d7-99fe-43d8-9a21-79ec328cac21`) stores an array of **`0x68`-byte (`26 × uint32`) descriptors** in `.data` indexed by `VARSTORE_OCMR_SETTINGS_NAME` GUID (`a3a3b874-7636-4182-ba1e-f52c584494e3`), scanned automatically by `bios_cmo_tool.py inspect --setup-efi Setup.efi`:
- `u32[2]` (`+0x08`): `QuestionId` of `EFI_IFR_STRING`
- `u32[3..6]` (`+0x0C`): VarStore GUID (`16 B` little-endian)
- `u32[10]` (`+0x28`): `str_off` (`String[20]` byte offset)
- `u32[12]` (`+0x30`): `val_off` (binary integer byte offset)
- `u32[14]` (`+0x38`): `vs_size` (matches `sizeof(VARSTORE_OCMR_SETTINGS)`)
- `u32[16]` (`+0x40`): `width` (`1`, `2`, or `4` bytes)
- `u32[17..22]` (`+0x44..0x5B`): `(max_val, min_val, step, scale, base2, step2)`

**Bidirectional Encoder (`Setup.efi` `0x22240`)**:
- `"Auto"` (string starting with `'A'` or `'a'`): **`stored_int = 0`**, `String[20] = "Auto"`.
- Numeric value $V$:
  $$\text{idx} = \left\lfloor \frac{\text{round}(V \times \text{scale}) - \text{min\_val}}{\text{step}} \right\rfloor + 1, \qquad \text{stored\_int} = \text{base2} + (\text{idx} - 1) \times \text{step2}$$

| Parameter Class | `(min_val, max_val, step, scale, base2, step2)` | Encoding Regime | Concrete Example (`stored_int` + `String[20]`) |
| :--- | :--- | :--- | :--- |
| **DRAM Timings** (`Tcl`, `Trcd`, `Trp`, `Tras`, `Trc`, `Tref`, `Trfc*`, ...) | `scale=1, base2=min_val, step2=step` | **Direct Integer** | `Trcd = 38` -> `38` + `"38"` *(patch both `TrcdWr` & `Trcd` on AM5)* |
| **VDDP Voltage** | `(700, 1800, 1, 1000, 700, 1)` | **Direct Millivolts** | `1.050 V` -> `1050` + `"1.050"` |
| **BCLK1 / BCLK2** | `(800000, 10000000, 500, 10000, 800000, 500)` | **Direct `0.0001 MHz`** | `100.0000 MHz` -> `1000000` + `"100.0000"` |
| **PPT / TDC / EDC Limits** | `(0, 65535, 1, 1, 1, 1)` | **1-Based (`val + 1`)** | `0`=`Auto`, `1`=`0 W` -> **`180 W` = `181` + `"180"`** |
| **`MemOverclockFailCnt`** | `(0, 10, 1, 1, 1, 1)` | **1-Based (`min=0` `step_1based`)** | `0`=`Auto`, `1`=`"0"`, `2`=`"1"` -> **`"2"` = `3` + `"2"`** (`UINT8 @ 0x0712`) |
| **Per-Core Boost Clock Limit** | `(3600, 7000, 1, 1, 1, 1)` | **1-Based (`MHz - 3600 + 1`)** | `0`=`Auto` -> **`5725 MHz` = `2126` + `"5725"`** (`Core 0..15` clamping) |
| **CPU VDDSOC Override** | `(62500, 130000*, 500, 100000, 1, 1)` | **1-Based `5.0 mV` Step** | `1.20000 V` -> `((120000-62500)/500)+1` = **`116` + `"1.20000"`** (*`1.30V` X3D cap) |
| **CPU VDDIO / MC Override** | `(62400, 170040, 390, 100000, 1, 1)` | **1-Based `3.9 mV` Step** | Nearest step to `1.35 V` is `62400 + 186×390 = 134940` -> **`187` + `"1.34940"`** |
| **DRAM VDD / VDDQ** | `(80000, 143500, 500, 100000, 1, 1)` | **1-Based `5.0 mV` Step** | `1.40000 V` -> `((140000-80000)/500)+1` = **`121` + `"1.40000"`** |

### 4.4 Reversed AM5 `BCLK1`/`BCLK2`, Cross-VarStore Unit Traps & Validated AM5 Additions

- **ASUS AM5 Dual-Clock Generator Inversion**: On ASUS AM5 boards with external clock generators, HII help strings confirm **`BCLK1` drives DRAM & PCIe**, whereas **`BCLK2` drives CPU cores** — the **exact reverse** of Intel ROG boards. Never infer clock domains without reading `.CAP` HII `help` text, and leave both untouched when `pcie_refclk_locked` is true.
- **`OCMR` vs. `CBS`/`AOD` Dual-Storage Architecture (`<Timing>Ctrl` & `mW`/`mA` Unit Trap)**:
  AM5 firmware splits duplicated controls across two incompatible storage patterns (enforced by Gate 9 and Gate 11):

  | Control Category | VarStore Storage Architecture | Mandatory Patching Rule |
  | :--- | :--- | :--- |
  | **Mode Toggles Without `Ctrl` Bytes** (`UclkDiv1Mode`, `PowerDownEn`, `MemContextRestoreDdr`, `NitroMode`, `NitroRx/TxBurstLength`, `RobustTrainingMode`) | Direct `UINT8` `OneOf` enums duplicated across `VARSTORE_OCMR_SETTINGS`, `CBS_CONFIG` (`AmdSetupRPL`), and `AOD_CONFIG_RPL` (`AodSetupRpl`) (note enum values can differ per VarStore — verify via `search-hii --filter-apu`) | **Synchronize in lockstep** across all present VarStores (`UCLK = 1:1`, `MCR == PowerDown`, `Nitro 1-2-1`). |
  | **DRAM Timings (`Trfc*`, `Scl`, `*Sd/*Dd`)** | `OCMR` uses `Setup.efi` `0x68` dual-textbox (`0 = Auto`); `CBS` & `AOD` use separate 1-byte **`<Timing>Ctrl` (`0 = Auto, 1 = Manual`)** gates guarding uninitialized placeholder integers (`Trfc = 50`, `Scl = 1`, `*Sd/*Dd = 3`) | Drive timings via **`OCMR`** and keep `CBS`/`AOD` **`<Timing>Ctrl = 0 (Auto)`**. Never set `*Ctrl = 1` without patching the companion timing value, or vice versa. |
  | **PBO Power & Current Limits (`PPT / TDC / EDC`)** | `OCMR` (`AsusPPTLimit`, `AsusTDCLimit`, `AsusEDCLimit`) stores **`W` / `A`** (`1-based`: `180 W -> 181 + "180"`); `AOD` (`AodNbioSocketPPTLimit`, `TDCVDDLimit`, `EDCVDDLimit`) & `CBS` store **`mW` / `mA`** (`180,000 mW`) | Drive PBO limits via **`OCMR`** and keep `AOD`/`CBS` limits at **`0 (Auto)`**. Copying `180` into `AOD` sets `PPT = 180 mW` (`0.18 W` severe CPU throttle)! |

- **Validated Safe AM5 Firmware Additions**:
  - **`Mem Over Clock Fail Count = 2`** (`OCMR.MemOverclockFailCnt`, `min=0` `step_1based`: `stored_int = 3, String = "2"`): Mandatory prerequisite before testing any Class 2 UMC subtiming so failed training auto-recovers after 2 POST attempts.
  - **`Core Tunings Configuration for Gaming = Level 2`** (`OCMR.CoreTuningConfig = 2`, options `Legacy=0, Level 1=1, Level 2=2`): Locks AGESA `1.2.0.2a+/1.3.0.1+` scheduler topology and prefetcher guidance for Windows 11.
  - **`SoC/Uncore OC Mode = Enabled`** (`AOD.AodGnbFclkOcFlag = 1`): Pins `FCLK` (`2133 MHz`) and `UCLK` (`3000 MHz`) in `DF P0` to eliminate inter-frame fabric DPM wake jitter while keeping **`DF Cstates = Auto`** and `Global C-state Control = Enabled` intact for Dual-CCD X3D `CCD1` core parking.
  - **Microarchitecture & Interrupt Fast-Paths (`CBS_CONFIG`)**:
    - **`Opcache Control = Enabled (0)`** (`CbsCmnCpuOpcacheCtrl @ 0x002B`, **inverted polarity: `0 = Enabled, 1 = Disabled, 255 = Auto`**) and **`Streaming Stores Control = Enabled (0)`** (`CbsCmnCpuStreamingStoresCtrl @ 0x002C`, **inverted polarity: `0 = Enabled, 1 = Disabled, 255 = Auto`**).
    - **`Fast Short REP MOVSB (FSRM) = Enabled (1)`** (`CbsCmnCpuFSRM @ 0x0371`), **`Enhanced REP MOVSB/STOSB (ERMS) = Enabled (1)`** (`CbsCmnCpuERMS @ 0x0034`), and **`REP-MOV/STOS Streaming (RMSS) = Enabled (1)`** (`CbsCmnCpuRMSS @ 0x00AE`).
    - **`Local APIC Mode = x2APIC (2)`** (`CbsDbgCpuLApicMode @ 0x002D`, `0 = Compatibility, 1 = xAPIC, 2 = x2APIC, 255 = Auto`): Eliminates legacy MMIO `xAPIC` register overhead across multi-core topologies in favor of MSR `x2APIC`.
    - **`SMEE = Disable (0)`** (`CbsCmnCpuSmee @ 0x00B8`, `Auto = 3`): Pairs with `TSME = Disabled` to bypass UMC Secure Memory Encryption latency completely (`100%` `VBS/HVCI` and `Riot Vanguard`-compatible).
    - **Explicit `AVX512 = Enabled (1)`** (`CbsCmnCpuAvx512 @ 0x0373`, verified post-boot without elevation via `audit_hardware.py --json` `cpu.avx512_os_xstate_enabled` calling `ctypes.windll.kernel32.GetEnabledXStateFeatures() & 0xE0 == 0xE0` rather than broken ARM64 constant `IsProcessorFeaturePresent(49)`) and **all 6 L1/L2 Hardware Prefetchers = `Enable (1)`** (`L1 Stream`, `L2 Stream`, `L1 Stride`, `L1 Region`, `L1 Burst`, `L2 Up/Down`).
  - **Dead PCIe Function & POST Option-ROM Pruning**:
    - **`NB Azalia = Disabled (0)`** (`CBS_CONFIG.CbsCmnGnbGfxNbAzalia @ 0x004B`, `Auto = 15`): When Raphael/Granite Ridge integrated graphics (`iGPU`) is disabled (`0` audio endpoints attached, detected by `audit_hardware.py` `orphan_nb_azalia_present`), `Auto (15)` leaves an orphaned `AMD High Definition Audio` Northbridge PCIe function and IRQ on the bus; setting `0` removes the dead endpoint while leaving discrete GPU HDMI/DP audio and USB DACs untouched.
    - **`Onboard PCIE LAN PXE ROM = Disabled (0)`** (`SETUP_DATA.OnBoardPXENIC @ 0x0059`): Skips LAN PXE Option-ROM initialization during POST even when `NETWORK_STACK.Enable == 0`.
  - **Hardware Diagnostics, Safe-Boot Recovery & S5 LED Hygiene (`SETUP_LED_DATA` / `SETUP_DATA`)**:
    - **`Q-Code LED Function = Auto (2)`** (`SETUP_LED_DATA.QCodeLed @ 0x0000`, `0 = Disabled, 1 = POST Code Only, 2 = Auto`): Preserves post-boot **live hardware CPU temperature display** on the motherboard 7-segment Q-Code LED with zero OS sensor-polling DPC cost.
    - **`When system is in sleep, hibernate or soft off states = Stealth Mode (1)`** (`SETUP_LED_DATA.AuraModeSelectS5 @ 0x0005`): Extinguishes motherboard LEDs in S3/S4/S5 while keeping working-state lighting intact.
    - **`FlexKey = Safe Boot`** (`SETUP_DATA`): Optional remap turning the physical chassis `Reset` button into direct Safe-Boot UEFI entry without clearing settings.
  - **DIGI+ VRM Transient Tuning**: `CPU Power Phase Control = Extreme` (`OCMR.bVrmPhaseCtrl = 3`), `VDDSOC Power Phase Control = Optimized` (`bVddsocPhaseCtrl = 2`), `CPU VRM Switching Frequency = Manual` (`500–600 KHz`), while strictly keeping **`CPU Load-line Calibration = Auto`** (natural Vdroop prevents load-release voltage overshoot spikes on 3D V-Cache dies).

### 4.5 Tier 1 Execution Commands & Declarative JSON Patch Spec

```powershell
# 1. Extract DXEs (Setup.efi + ProfileData) and desktop-filtered HII/IFR database from matching .CAP
python scripts/bios_firmware_hii.py extract-dxe G:\BOARD.CAP -o scratch_extract/dxe --json
python scripts/bios_firmware_hii.py extract-hii G:\BOARD.CAP --filter-apu -o scratch_extract/hii_db.json --json

# 2. Inspect stock .CMO/.CMOS, verify schema, and run 3-way 11-VarStore catalog triangulation
python scripts/bios_cmo_tool.py inspect G:\123.CMO --setup-efi scratch_extract/dxe/01_Setup_899407d7.efi --json
python scripts/bios_cmo_tool.py verify-schema G:\123.CMO --setting-txt G:\1_setting.txt --json
python scripts/bios_cmo_tool.py catalog --input G:\123.CMO --hii scratch_extract/hii_db.json --setting-txt G:\1_setting.txt --compact-arrays --out scratch_extract/catalog.json --json

# 3. Validate JSON patch spec (--hii enforces Gate 6 expected_option_label polarity checks), write G:\TUNED.CMO, diff, and flush USB
python scripts/bios_cmo_tool.py patch -i G:\123.CMO -s scratch_extract/patch_spec.json --setup-efi scratch_extract/dxe/01_Setup_899407d7.efi --hii scratch_extract/hii_db.json --dry-run --json
python scripts/bios_cmo_tool.py patch -i G:\123.CMO -s scratch_extract/patch_spec.json --setup-efi scratch_extract/dxe/01_Setup_899407d7.efi --hii scratch_extract/hii_db.json -o G:\TUNED.CMO --json
python scripts/bios_cmo_tool.py diff G:\123.CMO G:\TUNED.CMO --hii scratch_extract/hii_db.json --json
powershell -Command "Write-VolumeCache -DriveLetter G"
```

Minimal JSON patch specification structure (`patch_spec.json`):

```json
{
  "expected_board": "ROG-CROSSHAIR-X670E-GENE",
  "expected_build_token": "000FA60000000000",
  "cpu_is_x3d": true,
  "pcie_refclk_locked": true,
  "preserve_virtualization": true,
  "patches": [
    {
      "kind": "int",
      "varstore": "CBS_CONFIG",
      "field": "CbsCmnCpuOpcacheCtrl",
      "offset": "0x002B",
      "width": 1,
      "expected_current": 255,
      "value": 0,
      "expected_option_label": "Enabled",
      "description": "Opcache Control = Enabled (0; inverted CBS polarity verified via --hii)"
    },
    {
      "kind": "dual_textbox",
      "varstore": "VARSTORE_OCMR_SETTINGS",
      "field": "MemOverclockFailCnt",
      "val_offset": "0x0712",
      "width": 1,
      "str_field": "MemOverclockFailCntString",
      "str_offset": "0x24A2",
      "expected_current_int": 0,
      "expected_current_str": "Auto",
      "human_value": "2",
      "expected_encoded_int": 3,
      "formula": { "min": 0, "max": 10, "step": 1, "scale": 1, "base2": 1, "step2": 1 },
      "description": "Mem Over Clock Fail Count = 2 (min=0 step_1based -> stored 3 + '2')"
    },
    {
      "kind": "dual_textbox",
      "varstore": "VARSTORE_OCMR_SETTINGS",
      "field": "VddsocVoltageManual",
      "val_offset": "0x0632",
      "width": 2,
      "str_field": "VddsocVoltageManualString",
      "str_offset": "0x1552",
      "expected_current_int": 0,
      "expected_current_str": "Auto",
      "human_value": "1.20000",
      "rail": "VSOC",
      "formula": { "min": 62500, "max": 130000, "step": 500, "scale": 100000, "base2": 1, "step2": 1 },
      "description": "VDDSOC Override = 1.20000 V"
    }
  ]
}
```

> **Human Commit Gate**: Instruct the user to save their current state to an internal BIOS slot (`Profile 1`) first, load `TUNED.CMO` via `Tool -> ASUS User Profile`, and press **`F10`** to review AMI/ASUS's native plain-text change summary dialog before confirming reset.

### 4.6 3-Way 11-VarStore Catalog (`catalog`), Polarity Traps & Q-Fan Sub-Channels

`bios_cmo_tool.py catalog` joins all three offline firmware sources — **`.CMO` binary + `#pragma pack(1)` C structs**, **`.CAP` HII/IFR questions (`hii_db.json`)**, and **ASUS `Ctrl+F2` UTF-16LE (`FF FE` BOM) `1_setting.txt`** — across all 11 AMI Aptio V VarStores (resolving CamelCase HII VarStore names and short CLI aliases `OCMR`, `CBS`, `AOD`, `PBS`, `Setup` automatically):

1. **Canonical 11-VarStore HII-to-`$ProfileData` Mapping Table**:

   | HII IFR `varstore` Name (`.CAP`) | `$ProfileData(<STRUCT>)` Section (`.CMO`) | Short Alias | Role & Discovery Notes |
   | :--- | :--- | :---: | :--- |
   | `Setup` | `SETUP_DATA` | `Setup` | Main AMI Setup (`Trusted Computing`, `SATA`, `PCI/ASPM`, `OnBoardPXENIC`, `FlexKey`) |
   | `VARSTORE_OCMR_SETTINGS_NAME` | `VARSTORE_OCMR_SETTINGS` | `OCMR` | `Extreme Tweaker`, `DIGI+ VRM`, `PBO`, `Per-Core Boost Clock Limit`, `Curve Optimizer`, `DRAM Timing Control` + `String[20]` pairs |
   | `AmdSetupRPL` | `CBS_CONFIG` | `CBS` | `AMD CBS` (`CPU Common`, `Opcache/Streaming`, `Prefetchers`, `DF/SRAT`, `UMC`, `NB Azalia`) |
   | `AodSetupRpl` | `AOD_CONFIG_RPL` | `AOD` | `AMD Overclocking` (`SoC/Uncore OC Mode`, `DDR5 Nitro`, `UCLK DIV1`) |
   | `AMD_PBS_SETUP` | `AMD_PBS_SETUP_OPTION` | `PBS` | `AMD PBS` (`USB4/Thunderbolt`, `PM L1 SS`, `Unused GPP Clocks Off`) — *note `_OPTION` suffix!* |
   | `AsusQFanSetupData` | `ASUS_QFAN_SETUP_DATA` | — | `Q-Fan` curves/profiles (`CpuFan`, `SysFan`, `Aux4Fan` + **`Plc0_1..3FanProfile` splitter sub-channels**) |
   | `SetupLedData` | `SETUP_LED_DATA` | — | **`QCodeLed`** (`Auto=2` live CPU temp LED) & **`AuraModeSelectS5`** (`Stealth=1`) — *CamelCase in HII!* |
   | `UsbSupport` | `USB_SUPPORT_SETUP` | — | `Legacy USB`, `XHCI Hand-off`, `UsbEmu1..32` |
   | `NetworkStackVar` | `NETWORK_STACK` | — | UEFI `Network Stack` (`Enable`, `Ipv4Pxe`, `Ipv6Pxe`, `Ipv4Http`, `Ipv6Http`) |
   | `AsusHwmSetupOneof` | `ASUS_HWM_SETUP_ONEOF` | — | `Monitor` sensor `Ignore=0 / Monitor=1` toggles |
   | `AMITSESETUP` | `AMITSESETUP` | — | AMI TSE boot UI / `Numlock` / quiet boot state |

   - **Runtime CPU-Generation Visibility (`1_setting.txt` Triangulation)**: Unified AM5 AGESA firmwares pack Zen 4 (`Raphael`), Zen 5 (`Granite Ridge`), and APU questions into shared HII tables. `bios_cmo_tool.py catalog --setting-txt 1_setting.txt` decodes UTF-16LE `FF FE` BOM exports and marks items absent from `1_setting.txt` as `"runtime_cpu_suppressed": true` — deterministically filtering out Zen 5-only questions (**`AI Cache Boost`**, **`Latency Under Load`**, **`Curve Shaper`**) on Zen 4 hosts while `--compact-arrays` collapses repetitive `Core 2..63`, `UsbEmu3..32`, and `Port 3..20` entries.

2. **Inverted `0 = Enabled` Polarity & Heterogeneous `Auto` Sentinels in `CBS_CONFIG`**:
   Adjacent 1-byte fields inside **`AMD CBS > CPU Common Options`** invert `0` and `1` and mix three different `Auto` sentinels (`3`, `15`, `255`). Always pass `--hii hii_db.json` with `"expected_option_label"` (Gate 6 + Gate 11):

   | `CBS_CONFIG` Field | Typical Offset | `Auto` | `Enabled` | `Disabled` | Hazard Without `--hii` Lookup |
   | :--- | :---: | :---: | :---: | :---: | :--- |
   | **`CbsCmnCpuOpcacheCtrl`** (`Opcache Control`) | `0x002B` | `255` | **`0` (!)** | **`1` (!)** | **Writing `1` DISABLES the Zen µOp Cache**, severely degrading IPC (blocked by Gate 6/11)! |
   | **`CbsCmnCpuStreamingStoresCtrl`** (`Streaming Stores Control`) | `0x002C` | `255` | **`0` (!)** | **`1` (!)** | **Writing `1` DISABLES non-temporal streaming stores** (blocked by Gate 6/11)! |
   | `CbsCmnCpuSmee` (`SMEE`) | `0x00B8` | `3` | `1` | **`0`** | Desired state is **`Disable = 0`** (paired with `TSME = Disabled`). |
   | `CbsCmnCpuAvx512` / `CbsCmnCpuFSRM` | `0x0373` / `0x0371` | `255` | **`1`** | `0` | Standard polarity (`Auto = 255`). |
   | `CbsCmnCpuERMS` / `CbsCmnCpuRMSS` / 6 L1-L2 Prefetchers | `0x0021..0x0369` | `3` | **`1`** | `0` | Standard polarity (`Auto = 3`). |
   | `CbsDbgCpuLApicMode` (`Local APIC Mode`) | `0x002D` | `255` | **`2` (`x2APIC`)** | `0` (`Compat`), `1` (`xAPIC`) | `1` forces legacy MMIO `xAPIC`; **`2` = MSR `x2APIC`**. |
   | `CbsCmnGnbGfxNbAzalia` (`NB Azalia`) | `0x004B` | `15` | `1` | **`0`** | `Auto` is **`15`** (`0x0F`), not `255` or `3`. |

3. **Non-Monotonic `ASUS_QFAN_SETUP_DATA` Enum & Hidden `Plc0_1..3` Splitter Sub-Channels**:
   - Q-Fan profile enums are non-monotonic: `Standard = 0`, `Silent = 1`, `Turbo = 2`, **`Manual = 3`**, **`Full Speed = 4`** (never assume `3` is `Full Speed` — verify with `"expected_option_label": "Full Speed"`).
   - Even when primary `CpuFanProfile (@0x0008)`, `SysFanProfile (@0x0029)`, and `Aux4FanProfile (@0x004A)` are configured, secondary Hydranode/splitter sub-channels **`Plc0_1FanProfile (@0x006B)`, `Plc0_2FanProfile (@0x008C)`, `Plc0_3FanProfile (@0x00AD)`** remain at `Standard (0)` unless explicitly inspected in `catalog` and synchronized.

---

## 5. Tier 2 — Multi-Vendor (MSI / Gigabyte / ASRock / Unmatched Builds) via REA MCP

### 5.1 Vendor Profile Landscape & REA MCP Readiness

All four desktop motherboard vendors ship AMI Aptio V / UEFI PI firmware images whose `LZMA_CUSTOM_DECOMPRESS` Firmware Volumes and HII String/IFR packages unpack identically via `bios_firmware_hii.py`. However, their USB-exported profile containers differ:

| Vendor | USB Profile Format | Firmware DXE Profile Handler Characteristics |
| :--- | :--- | :--- |
| **MSI** (`Click BIOS 5 / X`) | `.OCB` (binary) + optional `.TXT` diff | `OcProfile` DXE serializes AMI NVRAM variable records with board/BIOS version tag + **header/payload CRC checksum** |
| **Gigabyte** | `Save Profiles` binary file | OEM Setup/Profile DXE packs NVRAM VarStores tied to exact BIOS version (`.Fxx`) with header size & checksum validation |
| **ASRock** | `User UEFI Setup Profile` blob | Setup profile DXE wraps AMI NVRAM variable blocks with board model check and checksum |
| **ASUS Legacy / Intel** | `.CMO` (`version < 4` or altered `Setup.efi`) | `ProfileData` (`0x41 B` header on `< v4`) or non-`0x68` `Setup.efi` textbox table on older platforms |

If **REA (`reverse-engineer-anything`) MCP** tools (`open_binary`, `procedure_pseudo_code`, etc.) are not visible in the active agent session, check registration without mutating client state:

```powershell
npx -y rea-agents doctor --json
# If registration is missing and user approves MCP setup:
npx -y rea-agents setup --client <codex|claude_code|antigravity|cursor> --dry-run --json
```

### 5.2 Step-by-Step REA MCP DXE Decompilation Playbook

When the user supplies a non-Tier-1 motherboard firmware image (`.CAP` / `.ROM` / `.BIO` / `.Fxx`) and a stock USB-exported profile:

1. **Unpack DXE Binaries & HII Database**:
   ```powershell
   python scripts/bios_firmware_hii.py extract-dxe <FIRMWARE_IMAGE> -o scratch_extract/dxe --json
   python scripts/bios_firmware_hii.py extract-hii <FIRMWARE_IMAGE> --filter-apu -o scratch_extract/hii_db.json --json
   ```
   Inspect `scratch_extract/dxe/dxe_manifest.json` for candidate PE32+ modules (`OcProfile`, `ProfileData`, `SaveProfiles`, `UserProfile`, `Setup`, `AMITSE`). If a vendor uses a custom UI name, re-run with `--pattern "(profile|ocb|cmos|save)"` or `--all-pe`.
2. **Open Target DXE in REA MCP**:
   - Call **`open_binary`** with the absolute `pe32_path` from `dxe_manifest.json`.
3. **Locate Profile Load / Save & Checksum Dispatchers**:
   - Call **`search_strings`** on the open DXE for format anchors: `".OCB"`, `"Profile"`, `"CRC"`, `"Checksum"`, `"Incompatible"`, `"Invalid"`, `"$ProfileData"`, or target VarStore names (`"Setup"`, `"AmdSetup"`, `"CpuSetup"`, `"SaSetup"`).
   - Call **`find_xrefs_to_name`** (or string/data cross-references) on the matched string symbols or `gRT->GetVariable` / `SetVariable` GUIDs to identify the container parser and serializer procedures.
4. **Recover Container Layout, Compression & CRC via Decompilation**:
   - Call **`procedure_pseudo_code`** on the Load and Save procedures.
   - Call **`trace_native_values`** (and `read_bytes` / `address_to_file_offset` for static CRC lookup tables or descriptor arrays) to establish static facts:
     - Magic bytes, motherboard ID field, and BIOS build-version token offsets;
     - Compression wrapper (uncompressed, `EFI_STANDARD_COMPRESSION` `PBIT=4`, `TianoCompress` `PBIT=5`, or `LZMA`);
     - NVRAM VarStore record framing (GUID, variable name, attribute flags, data size, byte payload);
     - Exact checksum / CRC16 / CRC32 / HMAC algorithm (polynomial, initial seed, final XOR, and exact covered byte slice).
   - If `Setup.efi` applies custom UI-to-NVRAM scaling on textbox widgets, repeat `open_binary` -> `search_strings` -> `procedure_pseudo_code` on `Setup.efi` for the target `QuestionId`.
5. **Clean Up Session**:
   - Call **`close_binary`** once static facts and REA Evidence IDs are recorded.

### 5.3 Strict Unmodified Stock Round-Trip + CRC Gate & HII Breadcrumb Fallback

> **NON-NEGOTIABLE FAIL-CLOSED GATE**: Static decompilation alone never authorizes emitting a patched vendor binary profile. Before generating any modified binary profile in Tier 2, you **must** execute an offline verification check against the user's **unmodified stock USB profile** and prove all three invariants:
> 1. **Exact Checksum Reproduction**: Your standalone Python implementation of the recovered CRC/checksum algorithm reproduces the stock profile's stored checksum byte-for-byte.
> 2. **100% Lossless Round-Trip**: `encode(decode(stock_profile_bytes)) == stock_profile_bytes` (`SHA-256` identical).
> 3. **Exact IFR VarStore Alignment**: Every target `(VarStore, GUID, VarOffset, Width, OptionValue)` matches `scratch_extract/hii_db.json` extracted from the **same** BIOS version, and output is written to a new file without touching the stock backup.

**Automatic Fallback to Authoritative HII Menu Breadcrumbs**:
If **any** header field, compression bit, VarStore record boundary, or CRC/HMAC calculation is uncertain — or if the user has not exported a stock binary profile, or REA MCP / Ghidra is unavailable on the host — **do not emit a binary profile**. Immediately query `hii_db.json` to produce a zero-guesswork, firmware-exact manual BIOS guide:

```powershell
python scripts/bios_firmware_hii.py search-hii scratch_extract/hii_db.json -q "UCLK|Memory Context|Power Down|Curve Optimizer|CEP|Loadline" --visible-only --filter-apu --vendor <asus|msi|gigabyte|asrock>
```

Present each recommended setting with:
- Exact **Menu Breadcrumb** from `hii_db.json` (e.g., `OC > Advanced DRAM Configuration` or `Tweaker > Advanced CPU Settings`),
- Exact **Vendor Prompt Spelling** and **Valid Option Label** (never generic aliases),
- Exact **In-BIOS Search Hotkey** (`F9` on ASUS, `Ctrl+F` on MSI, `Alt+F` on Gigabyte, `F4` on ASRock).

---

### Experimental MSI inventory (read-only, not an import validator)

`python scripts/bios_firmware_hii.py inspect-msi PROFILE.OCB` recognizes a narrow `$MOS$`/`$OCI$` layout. An optional `--firmware IMAGE` accepts the matching trusted, extracted image (not a ZIP). The observed additive check is not authentication. Never use an inspection result to authorize flashing or profile writes.

The reader expects a 12-byte version, 32-bit additive field, a count of little-endian `(u32 key, u16 length, bytes)` records, 256 opaque bytes and a 106-byte footer. Candidate mappings for records 0, 120 and 122 require exact HII store sizes, bounded offsets and an unambiguous enumerated option. Conditional and duplicate menu entries can be inactive. A candidate is neither a live measurement nor proof of precedence. Confirm values on screen. Unrecognized layouts, missing options and security state require manual inspection. Keep private exports local.

## 6. Tier 3 — OS-Only Reconnaissance & Guided USB Export Playbook

When the user has not yet provided any BIOS `.CMO`/`.OCB` profile or `.CAP`/`.ROM` firmware file:

1. **Run Read-Only OS & Hardware Audit**:
   ```powershell
   python scripts/audit_hardware.py --json
   ```
   Extract `BaseBoard` (`Manufacturer`, `Product`), `SMBIOSBIOSVersion`, CPU topology class, DIMM configured speed vs rated speed, `pcie_refclk_locked` split-boot status, ReBAR/PCIe link width, VBS/HVCI/Vanguard state, and `WHEA-Logger` baseline.
2. **Provide Exact FAT32 USB Export Instructions** (if the user wants Tier 1 / Tier 2 automation):
   - Format or use an existing **FAT32** USB flash drive, enter UEFI Setup (`Del` / `F2` during POST), and save a clean baseline:
     - **ASUS**:
       1. Save an internal rollback copy to `Tool -> ASUS User Profile -> Profile 1`.
       2. Export binary profile to USB (`Load/Save Profile from/to USB Drive` -> `STOCK.CMO`).
       3. Press **`Ctrl+F2`** to export human-readable `1_setting.txt` to USB.
       4. *(Optional for Per-Core CO)* Open `Extreme Tweaker -> AI Features` and press **`F12`** to save per-core `SP`/`VID` `.BMP` screenshots to USB.
     - **MSI**: Save internal slot `OC Profile 1`, then `OC Profile -> Save Overclocking Profile to USB` (`.OCB` + text snapshot if offered).
     - **Gigabyte**: Save internal profile slot, then `Save & Exit -> Save Profiles` to FAT32 USB.
     - **ASRock**: `Tool -> Save User UEFI Setup Profile to Disk` onto FAT32 USB.
   - Pair the exported profile with the **exact matching official BIOS firmware file** (`.CAP` / `.ROM` / `.Fxx`) matching `Win32_BaseBoard.Product` and `Win32_BIOS.SMBIOSBIOSVersion`.
3. **Deliver Immediate Safe Target Table & Post-Boot Validation Plan**:
   - Provide an architecture-matched target checklist obeying all Section 2 pre-flight guardrails (`pcie_refclk_locked`, `SVM`/`VMX`, `fTPM`/Secure Boot).
   - After the user applies settings via BIOS `F10` diff review and boots Windows, verify closed-loop stability using `scripts/stress_orchestrator.py` (`check-whea` == `0`, `y-cruncher` `VT3`/`FFTv4`, and `OCCT Core Cycling`).

---

## 7. Harmful BIOS & SMU Anti-Examples (`DO NOT APPLY — Only Causes Harm`)

Every anti-example below was empirically audited via live hardware telemetry, SMU mailbox probing, or HII/DXE binary reverse engineering and proven to cause POST bricks, silent scheduler regressions, or silicon hazards:

| Harmful BIOS / SMU Anti-Example | Firmware / Hardware Failure Proof | Safe SiliconForge Engineering Alternative |
| :--- | :--- | :--- |
| **`Curve Shaper` on Zen 4 (`Ryzen 7000 / 7950X3D`) via `SMUDebugTool` or `.CMO` NVRAM edits** | Zen 4 SMU microcode rejects `RSMU 0x84` (`GetCurveShaperMargin`) and `0xA6` (`SetCurveShaperMargin`) with **`CMD_REJECTED_PREREQ` (`0xFD`)**; UEFI hides Form `306` via parent `EFI_IFR_REF` `SuppressIf`; `SMUDebugTool` displays a misleading zero-filled tab due to `Zen5Settings : Zen4Settings` inheritance whose `Apply` silently fails. | Calibrate **Per-Core Curve Optimizer** in UEFI using the SP/VID + Lowest-`SP` Outlier law (`Curve Shaper` is Zen 5 `Granite Ridge` microcode only). |
| **`SMUDebugTool` / `PawnIO` `"Apply on Startup"` for 24/7 CPU/PBO persistence** | Leaves POST and early OS boot un-tuned, adds a persistent user-mode startup daemon, and risks logon boot-loop lockouts if an aggressive CO margin crashes during startup. | Use `PawnIO` / `ZenStates-Core.dll` **strictly ephemerally** in an **Administrator-elevated** shell (`audit_hardware.py` `smu_ready_in_current_shell == true`) for live SMU/CO/UMC telemetry & `DLDO` stretch checks, then commit validated values to UEFI `.CMO`/BIOS. |
| **`ACPI SRAT L3 Cache As NUMA Domain = Enabled` (`CBS_CONFIG @ 0x01C6`) on X3D / Dual-CCD AM5** | Splits a single AM5 socket into **2 separate OS NUMA nodes** (one per CCD), breaking Windows 11 game thread scheduling, `amd3dvcacheSvc` `CCD1` parking assumptions, and cross-thread allocator locality. | Blocked by **Safety Gate 11**; keep **`ACPI SRAT L3 Cache As NUMA Domain = Auto` (`Disabled`)** so the socket remains a single unified NUMA node (`Node 0`). |
| **Blind `1 = Enabled` Writes to `Opcache Control` (`0x002B`) or `Streaming Stores Control` (`0x002C`) in `CBS_CONFIG`** | Inverted CBS `OneOf` polarity encodes **`0 = Enabled`** and **`1 = Disabled`** (`255 = Auto`); writing `1` silently disables the Zen µOp Cache or non-temporal streaming stores, causing severe IPC loss. | Blocked by **Safety Gate 6 (`--hii` `expected_option_label`)** and **Safety Gate 11**; write **`0` (`Enabled`)** or leave `255` (`Auto`). |
| **Mutating Zen 5-Only Hidden Variables (`AI Cache Boost`, `Latency Under Load`) on Zen 4 (`Ryzen 7000 / 7950X3D`)** | Absent from runtime UTF-16LE `1_setting.txt` (`runtime_cpu_suppressed: true` in `bios_cmo_tool.py catalog`) and ignored/rejected by Zen 4 microcode. | Triangulate every candidate against `bios_cmo_tool.py catalog --setting-txt 1_setting.txt` and patch only active host-CPU settings. |
| **Manual `ARdPtrInitVal P0` (`tPHYRDL` symmetry force), `Crosshair Tweak` (`Mode 1/2`), or `Bank Swap Mode = Swap APU` on `>= 64 GB` Dual-Rank AM5** | `Ch A = 34` vs `Ch B = 36` `tPHYRDL` reflects real Dual-Rank trace/load delay; overriding early-PMU FIFO read pointers, hidden ODT tables, or APU bank swap hangs AM5 PMU training *before* `Mem Over Clock Fail Count` arms, requiring physical `Clear CMOS`. | Blocked by **Safety Gate 11**; leave `ARdPtrInitVal = Auto`, `Crosshair Tweak = Auto`, and `Bank Swap Mode = Auto`. |
| ** SPD-Inferred `tRFC1 < 160 ns` (`e.g. 420 / 140 ns`) on `30-40-40-96` 16Gb SK Hynix DDR5 Kits** | Programmatic SPD5118 dumps cannot distinguish 16Gb Hynix M-die from A-die (`DramStepping = 0`, identical `295/160/130 ns` fields); `30-40-40-96` bins frequently hit a physical refresh wall around `~155–160 ns` and hang PMU init below it. | Blocked by **Safety Gate 11** unless `--confirm-physical-adie` is explicitly passed after verifying a physical `042...20A` IC label; use `500 / 480 / 390` (`~160 ns`) otherwise. |
| **`DF Cstates = Disabled` on Dual-CCD X3D (`7950X3D` / `9950X3D`)** | Disabling Data Fabric C-states breaks `Global C-state Control = Enabled` coupling required by `amd3dvcacheSvc` for clean `CCD1` core parking during games. | Keep **`DF Cstates = Auto`** + `Global C-state Control = Enabled`, and enable **`SoC/Uncore OC Mode = Enabled`** to pin `FCLK`/`UCLK` in `DF P0` without breaking `CCD1` parking. |
| **Asynchronous `eCLK` / `BCLK`, `Clock Spread Spectrum = Disabled`, or `PCIe ASPM = Disabled` on Split-Boot NVMe Systems** | Causes cold-boot M.2 PCIe link training dropouts when `bootmgfw.efi` resides on a separate disk (`IsSystem != IsBoot`), triggering `0xc000000f` boot failure. | Blocked by **Safety Gate 5** (`pcie_refclk_locked: true`); keep `eCLK = Auto`, `BCLK = 100.0000`, `Spread Spectrum = Auto`, and `PCIe ASPM = Auto`. |
| **Manual Flat `CPU Load-line Calibration` (`LLC Level 6–8`), `Fclk VDCI = Predictive`, `FCLK = 2033/2067 MHz`, `Performance Bias`, `Gaming Adaptive CCD Parker`, or disabling DDR5 `Data Scramble` / `RFM`** | Flat LLC causes transient voltage overshoot spikes on 3D V-Cache silicon; `Predictive` VDCI and `2033/2067` FCLK add async FIFO latency; `Gaming Adaptive CCD Parker` conflicts with `amd3dvcacheSvc`; disabling `Data Scramble`/`RFM` degrades Dual-Rank SI and row-hammer safety. | Keep `CPU LLC = Auto` (pair with `CPU Power Phase Control = Extreme`), `Fclk VDCI = Auto`, jump `FCLK` `2000 -> 2133 MHz`, `Performance Bias = Auto`, `Gaming Adaptive CCD Parker = Disabled`, and `Data Scramble / RFM = Auto`. |
