# Safe CPU & RAM Overclocking, Undervolting & Crash-Resilient Convergence

## Table of Contents
1. [Pre-Flight Safety Invariants & Split-Disk `eCLK` Lock](#1-pre-flight-safety-invariants--split-disk-eclk-lock)
2. [AMD Ryzen & X3D CPU Tuning (AM5 & AM4)](#2-amd-ryzen--x3d-cpu-tuning-am5--am4)
   - [2.1 Disabling Harmful Auto-Overclocks & Cooler-Matched PBO Limits](#21-disabling-harmful-auto-overclocks--cooler-matched-pbo-limits)
   - [2.2 The SP/VID Inverse-Headroom & Lowest-`SP` Outlier Per-Core CO Law](#22-the-spvid-inverse-headroom--lowest-sp-outlier-per-core-co-law)
   - [2.3 Zen 4 vs. Zen 5 Curve Shaper, Ephemeral `PawnIO` Telemetry & Game Worker Clamping](#23-zen-4-vs-zen-5-curve-shaper-ephemeral-pawnio-telemetry--game-worker-clamping)
3. [AMD DDR5 & DDR4 Memory & Interconnect Pipeline](#3-amd-ddr5--ddr4-memory--interconnect-pipeline)
   - [3.1 AGESA `1:2` Dual-Rank Trap, `FCLK`, and `MCR`+`PowerDown` Lockstep](#31-agesa-12-dual-rank-trap-fclk-and-mcrpowerdown-lockstep)
   - [3.2 SK Hynix Dual-Rank / Single-Rank DDR5-6000 Safe-Fast Profile](#32-sk-hynix-dual-rank--single-rank-ddr5-6000-safe-fast-profile)
   - [3.3 Two-Class AM5 Memory Split, SPD5118 Ambiguity & Isolated Tier-2 Subtimings](#33-two-class-am5-memory-split-spd5118-ambiguity--isolated-tier-2-subtimings)
4. [Intel Core Tuning (12th–14th Gen LGA1700 & Core Ultra LGA1851)](#4-intel-core-tuning-12th14th-gen-lga1700--core-ultra-lga1851)
   - [4.1 Degradation Ceiling (`<= 1.40V`), `IA CEP`, and `AC/DC Loadline` Matching](#41-degradation-ceiling--140v-ia-cep-and-acdc-loadline-matching)
   - [4.2 Per-Point V/F Curve Undervolting, Ring/NGU Ratios & `Gear 2` DDR5](#42-per-point-vf-curve-undervolting-ringngu-ratios--gear-2-ddr5)
5. [Crash-Resilient Convergence Loop (`stress_orchestrator.py`)](#5-crash-resilient-convergence-loop-stress_orchestratorpy)

---

## 1. Pre-Flight Safety Invariants & Split-Disk `eCLK` Lock

Before modifying any CPU, IMC, or DRAM parameter (via offline UEFI profile or manual BIOS guide), verify all three pre-flight locks:

1. **Out-of-Band Immutable Stock Backup**: Export the unmodified BIOS profile (`.CMO` / `.CMOS` / vendor profile + text dump) to both local storage and a FAT32 USB drive. Never overwrite `Profile 1` or the stock input file.
2. **Split-Boot Disk `eCLK` / `BCLK` Lock (`pcie_refclk_locked`)**:
   - Inspect `audit_hardware.py --json` for `pcie_refclk_locked` (`IsSystem` EFI System Partition disk vs `IsBoot` `C:\Windows` OS disk) and NVMe PCIe generation.
   - **Failure Mechanism (`0xc000000f`)**: When `bootmgfw.efi` resides on a SATA SSD while `C:\Windows` resides on a CPU-attached PCIe Gen 3 NVMe controller (e.g., Samsung Phoenix/Elpis), enabling `Asynchronous eCLK` or disabling `Clock Spread Spectrum` / `PCIe ASPM` causes cold-boot M.2 link training failure so Windows Boot Manager cannot enumerate `C:\`.
   - **Rule**: Keep `eCLK Mode = Auto (Synchronous)`, `BCLK = 100.0000 MHz`, `Clock Spread Spectrum = Auto`, `PCIe ASPM = Auto`, and `POST Delay >= 3 sec` whenever `pcie_refclk_locked == true` or any Gen 3 NVMe boot volume is present.
   - **ASUS AM5 `BCLK` Polarity & CO Coupling**: On ASUS AM5 external-clock boards, `BCLK1` drives DRAM/PCIe (`100.0 MHz`) while `BCLK2` drives CPU cores (inverted relative to Intel). Every `+1.0 MHz` increase in CPU `eCLK` shifts the V/F curve horizontally, consuming `~4–5` Curve Optimizer points across every core.
3. **Heavy Stress-Tool Certification Gate**: Run `python scripts/stress_orchestrator.py check-tools`. If `OCCT.exe` or `y-cruncher.exe` is missing, present the approved `winget` / official portable release instructions and **never** certify a CPU or RAM tune as final-verified without passing both gates plus `WHEA == 0`.

---

## 2. AMD Ryzen & X3D CPU Tuning (AM5 & AM4)

### 2.1 Disabling Harmful Auto-Overclocks & Cooler-Matched PBO Limits

| BIOS Parameter | Safe Engineering Setting | Why Vendor Defaults Fail on Ryzen / X3D |
| :--- | :--- | :--- |
| `Ai Overclock Tuner` | `DOCP I` / `EXPO I` | Avoids `DOCP Tweaked` hidden scalar overrides and unstable secondary subtimings. |
| `Medium Load Boostit` | **`Disabled`** | Vendor `Medium Load Boostit` bypasses AMD C-state boost limiters, causing transient Vmin crashes on X3D. |
| `PBO Scalar` | **`Auto` (`1x`)** | Never raise Scalar (`8x`/`10x`) on 3D V-Cache silicon; elevated FIT voltage degrades the stacked L3 cache die. |
| `CPU Boost Clock Override` | **`Disabled` (`+0 MHz`)** on Dual-CCD X3D | `CCD1` preferred cores on `7950X3D/9950X3D` already fuse to `5.70–5.75 GHz`; `+100..+200 MHz` forces single-core Vmin hard resets on `SP 124–125` cores. *(Single-CCD `9800X3D` may test `+50..+100 MHz` only after CO converges at `0` errors.)* |
| `CPPC Dynamic Preferred Cores` | **`Driver`** (2-CCD X3D) / `Auto` (1-CCD) | Couples with `Global C-state Control = Enabled`, `amd3dvcacheSvc`, and Windows `Balanced` plan for deterministic CCD parking. |
| `Core Tunings Configuration for Gaming` | **`Level 2`** (AGESA `1.2.0.2a+` / `1.3.0.1+`) | Locks validated AGESA gaming scheduler topology and hardware prefetcher guidance on Windows 11. |
| `SoC/Uncore OC Mode` & `DF Cstates` | **`Enabled`** (`SoC/Uncore OC`) + **`Auto`** (`DF Cstates`) | Pins `FCLK` and `UCLK` in `DF P0` to eliminate inter-frame fabric DPM wake jitter *without* disabling `DF Cstates` (which must remain `Auto` so Dual-CCD X3D `CCD1` parking works). |
| `SMEE` & `TSME` | **`Disable` / `Disabled`** | Bypasses UMC Secure Memory Encryption pipeline latency (`5–7 ns` reduction, `100%` `VBS/HVCI` and `Riot Vanguard`-safe). |
| `AVX512` & 6 L1/L2 HW Prefetchers | **`Enabled` / `Enable`** | Explicitly keep `AVX512` and all 6 prefetchers (`L1/L2 Stream`, `L1 Stride`, `L1 Region`, `L1 Burst`, `L2 Up/Down`) enabled. |
| DIGI+ VRM Phase / Freq & `CPU LLC` | `CPU Phase = Extreme`, `VDDSOC Phase = Optimized`, `500–600 KHz`, **`CPU LLC = Auto`** | Improves transient VRM response while preserving natural Vdroop (`CPU LLC = Auto`); manual flat `LLC Level 6–8` causes load-release voltage overshoot spikes on 3D V-Cache silicon. |
| `Performance Bias` & `Gaming Adaptive CCD Parker` | **`Auto`** & **`Disabled`** | Vendor `Performance Bias` (`CB R23`/`GB3`) applies benchmark-only MSR hacks; `Gaming Adaptive CCD Parker` conflicts with Windows Ring-0 `amd3dvcacheSvc`. |

#### Cooler-Matched Manual PBO `PPT / TDC / EDC` Ceilings

| CPU Class | Stock `PPT / TDC / EDC` | SFF / Compact Air | 240mm AIO / Dual-Tower Air | 280–360mm AIO (`~140+ pts`) |
| :--- | :---: | :---: | :---: | :---: |
| **Single-CCD X3D** (`7800X3D` / `9800X3D`) | `120–162W / 75–120A / 150–180A` | Stock (`Auto` / `Eco 88W`) | `135W / 95A / 160A` | `145–162W / 110–120A / 170–180A` |
| **Dual-CCD X3D** (`7900X3D` / `7950X3D` / `9950X3D`) | `162–200W / 120–160A / 180–225A` | Stock (`162W / 120A / 180A`) | `175W / 130A / 190A` | **`180–200W / 135–150A / 195–215A`** |
| **Symmetric Dual-CCD** (`7950X` / `9950X`) | `200–230W / 160A / 225A` | `142W / 110A / 170A` | `200W / 150A / 210A` | `220–230W / 160A / 225A` |

---

### 2.2 The SP/VID Inverse-Headroom & Lowest-`SP` Outlier Per-Core CO Law

Blanket all-core Curve Optimizer offsets (`-20` or `-30` all-core) consistently crash during light-load transitions because **per-core undervolt headroom is governed by three physical silicon boundaries — peak fused frequency, shared-rail lowest VID, AND lowest-`SP` defect-bin outliers**:

1. **Peak-Frequency / Highest-`SP` Cores Have Near-Zero Margin**: AMD fuses the `#1` and `#2` preferred cores on the frequency CCD (e.g., `5700–5750 MHz`, `SP 124–125`) directly against the physical silicon Vmin wall. Even `-5` to `-15` CO causes instant `Kernel-Power 41` hard resets or soft FPU errors during `1 Thread/Core` variable load.
2. **Shared-Rail Lowest-VID Outliers Must Be Protected**: On `CCD0` (3D V-Cache, shared SVI3 voltage rail), factory `P0 VID` frequently spans a `50 mV` spread across cores on the same die (e.g., `1.048 V` min-VID core vs `1.098 V` max-VID core). Protecting the leanest-VID core (`-5` to `-7`) while deeper-undervolting healthy mid-SP high-VID padded cores (`-14` to `-15`, where `1 CO pt ≈ 3.5–4.5 mV`) **equalizes effective Vmin across all 8 cores** and lowers the entire CCD rail without starving the lowest-VID core.
3. **Weakest-Silicon Lowest-`SP` Core CO Outlier Rule**: Not every low-frequency, high-VID core has excess factory padding! When a single outlier core exhibits the **lowest silicon quality score on the die** (`SP >= 3` points below the CCD median — e.g., a `7950X3D` `CCD1` core at **`SP 118` / `5525 MHz` / `1.356 V`** alongside `SP 120–125` siblings running the same `1.356 V` VID at `-15` CO), its elevated factory VID compensates for **genuinely weak/leaky silicon** rather than excess guardband. Treating a lowest-`SP` outlier as a `-15` padded core triggers `OCCT Core Cycling` failures; constrain it conservatively around **`-8` to `-10` CO** (`seed -6 to -8`).

| Per-Core Silicon Tier (from BIOS `SP` / Fused `P0 VID` / Preferred Order) | Initial Safe Seed CO | Converged 24/7 Target Band | Rationale |
| :--- | :---: | :---: | :--- |
| **#1 & #2 Peak Frequency Preferred Cores** (`5.70+ GHz`, `SP >= 124`) | `0` to `-5` | **`0` to `-3`** | Zero factory voltage slack at peak single-thread boost ceiling. |
| **#3–#4 Upper-Mid Frequency Cores** (`5.62–5.68 GHz`, `SP 121–123`) | `-8` to `-12` | **`-8` to `-11`** | Moderate boost bin; step back immediately on handoff micro-errors. |
| **Shared-CCD Lowest-VID Outliers** (lowest `1–2` fused VIDs on V-Cache CCD) | `-6` to `-9` | **`-5` to `-9`** | Prevents sub-`1.00 V` light-load rail starvation on shared SVI3 plane. |
| **Weakest-Silicon Lowest-`SP` Defect-Bin Outliers** (`SP >= 3` pts below CCD median, e.g. `SP 118`) | `-6` to `-8` | **`-8` to `-10`** | High factory VID compensates for genuinely weak/leaky transistors, NOT excess margin. |
| **Healthy Mid-`SP` / Higher-VID Padded Cores** (`+30..50 mV` factory VID pad, normal `SP`) | `-14` to `-16` | **`-13` to `-15`** | Harvests excess factory VID padding, dropping die temp & freeing PPT/EDC. |

---

### 2.3 Zen 4 vs. Zen 5 Curve Shaper, Ephemeral `PawnIO` Telemetry & Game Worker Clamping

1. **Zen 4 `Curve Shaper` Microcode Rejection (`CMD_REJECTED_PREREQ 0xFD`) & `SMUDebugTool` UI Trap**:
   - **Zen 4 (`Ryzen 7000` / `7950X3D`, `Raphael`)**: `Curve Shaper` is **strictly unsupported in Zen 4 SMU microcode** — probing `RSMU 0x84` (`GetCurveShaperMargin`) and `RSMU 0xA6` (`SetCurveShaperMargin`) returns **`CMD_REJECTED_PREREQ` (`0xFD` / `253`)**. Unified AM5 AGESA BIOSes hide Form `306` (`Curve Shaper`) via a `SuppressIf` condition on the parent `EFI_IFR_REF` link (writing those NVRAM bytes in `.CMO` on Zen 4 has zero effect). Beware the **`SMUDebugTool v1.42–v1.45` UI false-positive**: because `Zen5Settings` inherits from `Zen4Settings` in `ZenStates-Core`, `0xFD` returns a zeroed array that renders an active-looking zero-filled Curve Shaper tab whose `Apply` button silently fails!
   - **Zen 5 (`Ryzen 9000` / `9800X3D` / `9950X3D`, `Granite Ridge`)**: When per-core CO is calibrated via Section 2.2, keep `Curve Shaper` `High Frequency` and `Max Frequency` bands at `0` (neutral) so they do not double-subtract Vmin from `#1/#2` preferred cores; apply optional `-5` to `-10` Shaper offsets only to `Medium Frequency` (`High Temp`).
2. **HVCI/Vanguard-Safe Ephemeral `ZenStates-Core.dll` (`PawnIO`) Readout (`DO NOT Apply on Startup`)**:
   - Modern `ZenTimings v1.35+` and `SMUDebugTool v1.40+` use the signed **`PawnIO`** kernel driver (`100%` compatible with `VBS/HVCI` and `Riot Vanguard`).
   - **PawnIO Ephemeral-Only Rule**: Never enable `SMUDebugTool` `"Apply on Startup"` for permanent 24/7 CPU/PBO persistence (leaves POST/early boot un-tuned and risks startup boot-loops). Use `ZenStates-Core.dll` strictly ephemerally from an elevated PowerShell prompt to audit **both UMC channels** (`Ch 0` = Channel A, `Ch 0x100000` / `1048576` = Channel B — catching natural `Ch A tPHYRDL = 34` vs `Ch B tPHYRDL = 36` Dual-Rank trace skew invisible in single-channel `ZenTimings` screenshots), **live DDR5 SPD5118 DIMM temperatures**, and **live SMU Per-Core CO margins (`RSMU 0xD5`)**:
     ```powershell
     $ztDir = "<path_to_ZenTimings_folder>"
     Set-Location $ztDir
     $asm = [System.Reflection.Assembly]::LoadFrom("$ztDir\ZenStates-Core.dll")
     $ctor = $asm.GetType("ZenStates.Core.Cpu").GetConstructors()[0]
     $cpu = $ctor.Invoke(@($ctor.GetParameters() | ForEach-Object { $null }))
     try {
         # 1) Dual-channel UMC readout (keys: 0 = Ch A, 1048576 / 0x100000 = Ch B)
         $mc = $cpu.memoryConfig
         $mc.ReadTimings()
         $mc.RefreshSpdInfo(); $mc.WaitForSpdInfo(5000) | Out-Null  # explicit int ms timeout required
         $umc = [ordered]@{}; foreach ($kv in $mc.Timings) { $umc[$kv.Key.ToString()] = $kv.Value }
         # Stringify System.Byte SPD slot keys (e.g. 81, 83) before ConvertTo-Json
         $spd = [ordered]@{}; foreach ($kv in $mc.SpdInfo.GetEnumerator()) { $spd[$kv.Key.ToString()] = $kv.Value }
         # 2) Live SMU Per-Core CO (RSMU 0xD5, 32-bit two's-complement; CCD selector: ((ccd -shl 8) -bor core) -shl 20)
         $co0 = [int32][uint32]$cpu.GetPsmMarginSingleCore([uint32]0)
         $co8 = [int32][uint32]$cpu.GetPsmMarginSingleCore([uint32]0x10000000)
         [ordered]@{ CoCore0 = $co0; CoCore8 = $co8; Timings = $umc; Spd = $spd } | ConvertTo-Json -Depth 4
     } finally {
         $cpu.Dispose()
     }
     ```
3. **Dual-CCD X3D Game-Engine Worker-Thread Clamping (`RendererWorkerCount = 7..8`)**:
   - Even when `amd3dvcacheSvc` + Windows `Balanced` parks `CCD1` cleanly, game engines that size their render worker pool from `LogicalProcessors / 2` (e.g., *Call of Duty / Warzone* `options.*.cod*` defaulting to `RendererWorkerCount = 15` or `16` on `7950X3D`/`9950X3D`) spawn 16 heavy workers onto an 8-core V-Cache `CCD0` (or force unparking spillover onto non-V-Cache `CCD1`), causing micro-stutter.
   - Clamp `RendererWorkerCount` to **`7` or `8`** (`PhysicalCores_CCD0 - 1` or `PhysicalCores_CCD0`) so the entire render thread pool stays resident inside the 96 MB 3D V-Cache die.

---

## 3. AMD DDR5 & DDR4 Memory & Interconnect Pipeline

### 3.1 AGESA `1:2` Dual-Rank Trap, `FCLK`, and `MCR`+`PowerDown` Lockstep

1. **AGESA `1:2` `UCLK` Divider Trap on 64 GB / 48 GB Dual-Rank Kits**:
   - On AM5 with `2×32 GiB` or `2×24 GiB` Dual-Rank DDR5-6000, leaving `UCLK DIV1 MODE = Auto` silently drops the IMC into **`UCLK = 1500 MHz (1:2)`** (`MCLK = 3000 MHz`), adding `10–15 ns` DRAM latency.
   - Always force **`UCLK DIV1 MODE = UCLK=MEMCLK (1:1)`** (`3000 : 3000 MHz` at DDR5-6000; `3100 : 3100 MHz` at DDR5-6200 only if `y-cruncher VT3` passes cleanly).
2. **Multi-VarStore Lockstep Synchronization (`OCMR` + `CBS` + `AOD`)**:
   - AM5 UEFI firmwares duplicate `UCLK DIV1 MODE`, `Memory Context Restore (MCR)`, `Power Down Enable`, and `DDR5 Nitro Mode` across Vendor Tweaker (`OCMR`), `AMD CBS`, and `AMD Overclocking (AOD)`. Set all duplicate instances identically so AGESA init order never overrides them.
3. **The `MCR` + `Power Down` Lockstep Invariant**:
   - **NEVER** combine `Memory Context Restore = Enabled` with `Power Down Enable = Disabled` (triggers cold/warm-boot memory corruption BSODs on AM5).
   - Set **both `Disabled`** (deterministic full PHY retraining on boot, lowest latency, highest Dual-Rank stability) OR **both `Enabled`** (fast POST after stability is proven).
4. **Infinity Fabric (`FCLK`) & VDCI Latency**:
   - **AM5 (Decoupled)**: `FCLK = 2133 MHz` at DDR5-6000 (`3:2` harmonic alignment, `+6.7%` read/cross-CCD bandwidth over stock `2000 MHz`). **Skip `2033` and `2067 MHz`** at DDR5-6000 (breaks the `3:2` synchronous ratio without enough clock delta to overcome the async FIFO latency penalty — slower than `2000 MHz`!), keep **`Fclk VDCI Mode Pref = Auto`** (`Predictive` adds latency and is only for extreme LN2 clocking), and avoid `2167–2200 MHz` unless `y-cruncher` `VT3` and `FFTv4` show zero iteration-to-iteration speed regression.
   - **AM4 (Coupled `1:1:1`)**: Lock `FCLK = UCLK = MCLK` (`1800 MHz` for DDR4-3600, `1867–1900 MHz` for DDR4-3733/3800 only with `WHEA == 0`).

---

### 3.2 SK Hynix Dual-Rank / Single-Rank DDR5-6000 Safe-Fast Profile

| Group | Timing / Rail | Safe-Fast Target (`DDR5-6000 1:1`) | Engineering Invariant & Guardrail |
| :--- | :--- | :---: | :--- |
| **Clocks & PHY** | `MCLK : UCLK : FCLK` | **`3000 : 3000 : 2133 MHz`** | Synchronous `1:1` IMC; `DDR5 Nitro Mode = 1-2-1` (`Rx=1, Tx=2, Ctrl=1`). |
| **Bus & Security** | `Gear Down Mode` / `TSME` / `SMEE` | **`Enabled` / `Disabled` / `Disable`** | Keep `GDM Enabled`, `Data Scramble = Auto`, and `RFM = Auto` on Dual-Rank 64 GB; disabling `TSME` + `SMEE` saves `5–7 ns`. |
| **Primaries** | `tCL - tRCD - tRP - tRAS` | **`30 - 38 - 38 - 48`** | Matches native `1.35–1.40 V` EXPO `CL30` kits with tightened `tRCD/tRP/tRAS`. |
| **Row Cycle** | `tRC` / `tWR` / `tRTP` | **`86` / `48` / `12`** | Strict row-cycle sum: **`tRC = tRP + tRAS = 38 + 48 = 86`**. |
| **Refresh Cycle** | `tRFC1 / tRFC2 / tRFCsb` | **`500 / 480 / 390`** (`~160 ns`) | Populate **all 3 registers**; `~160 ns` (`>= 480` @ 6000) is 100% safe for both 16Gb Hynix M-die (`...20M`) and A-die (`...20A`). **Gate 11 blocks `< 160 ns` unless `--confirm-physical-adie` is explicitly confirmed from physical `042...20A` IC label** (SPD5118 dumps cannot distinguish M-die from A-die!). |
| **Thermal Refresh** | `tREFI` | **`50000`** *(or **`32768`** if hot)* | **GPU Exhaust Rule**: Use `50000` when DIMM SPD stays `<= 58 °C`; drop to **`32768`** whenever GPU heat dump pushes SPD **`> 58–60 °C`** (`< 0.3%` perf diff, prevents retention bit flips). |
| **Activate Window** | `tRRD_L / tRRD_S / tFAW` | **`8 / 6 / 24`** | Strict invariant: **`tFAW = max(16, 4 * tRRD_S) = 24`** (extra Dual-Rank margin over `8/4/16`). |
| **Turnarounds** | `tWTR_L / tWTR_S` / `tRDRDSCL / tWRWRSCL` | **`16 / 6`** / **`5 / 5`** | `SCL = 5/5` prevents Dual-Rank IMC saturation errors under AVX-512 `FFTv4`. |
| **Rank-to-Rank** | `tRDRDSC / tWRWRSC / tRDWR / tWRRD` / `*Sd,*Dd` | **`1 / 1 / 16 / 4`** / **`Auto`** | Leave Dual-Rank `*Sd` and `*Dd` on **`Auto`** in baseline Tier-1 tuning so board-trace PHY training sets safe rank turnarounds. |
| **Voltages** | `VSOC` / `VDDIO_MC` / `CLDO_VDDP` / `VDD,VDDQ` | **`1.20 V` / `1.35 V` / `1.05 V` / `1.40 V`** | **X3D Hard Cap: `VSOC <= 1.30 V`** (recommended daily `<= 1.25 V`; `1.18–1.20 V` SVI3 suffices for `6000 1:1` and cools IOD). |

---

### 3.3 Two-Class AM5 Memory Split, SPD5118 Ambiguity & Isolated Tier-2 Subtimings

1. **SPD5118 16Gb A-Die False-Positive Guardrail**:
   - Programmatic SPD5118 dumps (`ZenStates-Core.dll`, `ZenTimings`, HWiNFO) report **identical** JEDEC fields (`FirstDieDensityMbit = 16384`, `DramStepping = 0`, `tRFC1min = 295 ns`, `tRFC2min = 160 ns`, `tRFCsbMin = 130 ns`) for both 16Gb SK Hynix M-die and 16Gb A-die.
   - Inferring A-die from a `2024+` manufacture week + unlocked `Anpec PMIC5100` on `30-40-40-96` kits (e.g., `F5-6000J3040G32G`) and setting `tRFC1 = 420` (`140 ns`) triggers an unrecoverable PMU init hang: `30-40-40-96` bins frequently use 16Gb M-die or borderline silicon with a hard `~155–160 ns` (`480–500` @ 6000) refresh wall. Never go below `160 ns` without visually confirming a physical `042...20A` heatspreader/IC sticker (`--confirm-physical-adie`).
2. **Class 1 Pre-Watchdog Early-PMU Locks (`DO NOT TOUCH`) vs. Class 2 Watchdog-Protected Subtimings**:
   - **Class 1 (Early-PMU PHY / ODT / Addressing — `Clear CMOS` Hazard)**: Never override manual `ARdPtrInitVal P0` (forcing `tPHYRDL` `34/34` symmetry across Dual-Rank channels that naturally train `34/36`), `Crosshair Tweak` (`Mode 1/2` hidden ODT tables), or `Bank Swap Mode = Swap APU` on `>= 64 GB` Dual-Rank kits. These hang AM5 PMU firmware *before* `Mem Over Clock Fail Count` arms (blocked by `bios_cmo_tool.py` Gate 11).
   - **Class 2 (Optional Tier-2 UMC Subtimings — Isolated 1-Group-at-a-Time Under `Mem Over Clock Fail Count = 2`)**: The Tier-1 Safe-Fast profile in Section 3.2 already captures **`~92–95%`** of total DDR5 gaming/latency upside on 3D V-Cache CPUs (96 MB L3 absorbs most DRAM misses). If pursuing the final `~0.8–1.2 ns` / `+2–3.5 GB/s`, first arm **`Mem Over Clock Fail Count = 2`** and test **one** group per boot:
     - `tREFI = 65535` *(only when loaded DIMM SPD temperature stays `<= 50 °C`)*;
     - Dual-Rank `tRDRDSD / tRDRDDD / tWRWRSD / tWRWRDD = 7 / 7 / 7 / 7` *(down from `Auto = 9`)*;
     - `tCCD_L = 8` and `tCCD_L_WR = 48` *(note ASUS `Setup.efi` `0x68` enforces `step = 4` on `tCCD_L_WR` in `[32..88]`)*;
     - `tRDRDSCL / tWRWRSCL = 4 / 4`.
   - If any experimental `.CMO` fails POST, immediately quarantine it on the USB drive via `python scripts/bios_cmo_tool.py quarantine-usb --path <bad_cmo_on_usb>` so it cannot be reloaded after recovery.

---

## 4. Intel Core Tuning (12th–14th Gen LGA1700 & Core Ultra LGA1851)

### 4.1 Degradation Ceiling (`<= 1.40V`), `IA CEP`, and `AC/DC Loadline` Matching

1. **Mandatory Silicon Protection Floor (LGA1700 Raptor Lake & LGA1851 Arrow Lake)**:
   - Confirm latest motherboard microcode (`>= 0x12B` on 13th/14th Gen) before any stress run.
   - Enforce **`IA VR Voltage Limit <= 1400 mV` (`1.40 V`)** to eliminate high-VID single-core Vmin-shift silicon degradation.
   - Enforce Intel Default **`ICCMax`** (`307 A` Performance / `400 A` Extreme only on 360mm+ cooling) and cooler-matched **`PL1 == PL2`** (`180–200 W` dual-tower/240mm AIO; `253 W` 360mm AIO).
2. **`IA CEP` (Current Excursion Protection) & `AC/DC Loadline` Clock-Stretching Prevention**:
   - **The CEP Trap**: Lowering `CPU Lite Load` or `AC Loadline` (`AC_LL << DC_LL`) while `IA CEP = Enabled` causes the VR controller to deliver less voltage than the CPU's VID table expects (`VID = V_base + I * AC_LL`), triggering immediate **IA CEP clock stretching** (`30–50%` real throughput loss while reported MHz stays high).
   - **Clean Engineering Rule**:
     - Set **`DC Loadline`** equal to the VRM's true `LLC` output impedance (so `CPU Package Power` telemetry matches actual watts).
     - Match **`AC Loadline == DC Loadline`** (keeping `IA CEP = Enabled` active as a real Vdroop safety net!) and apply undervolting cleanly through the **Adaptive Per-Point V/F Offset Curve**.
     - Only disable `IA CEP` if the board lacks per-point V/F offsets and requires `AC_LL < DC_LL` undervolting — and always verify unstretched throughput via `y-cruncher` `BKT`/`SNT` speed scores.

---

### 4.2 Per-Point V/F Curve Undervolting, Ring/NGU Ratios & `Gear 2` DDR5

| Subsystem | LGA1700 (`12th–14th Gen`) Target | LGA1851 (`Core Ultra 200S`) Target | Safety & Stability Rule |
| :--- | :--- | :--- | :--- |
| **Top 1–2 Core Boost V/F Points** (`Pts 8–11`, `5.5–6.0 GHz`) | `-10` to `-25 mV` | `-10` to `-20 mV` | Same **Inverse-Headroom Law**: peak boost bins operate near silicon Vmin; keep UV conservative (`<= -25 mV`) + `IA VR Limit <= 1400 mV`. |
| **All-Core Gaming/Load V/F Points** (`Pts 4–7`, `4.8–5.3 GHz`) | `-45` to `-75 mV` | `-35` to `-65 mV` | Harvests factory VID guardband under multi-core load, cutting `25–45 W` and eliminating thermal throttling. |
| **Idle / Low V/F Points** (`Pts 1–3`, `< 2.5 GHz`) | `0 mV` | `0 mV` | Never undervolt C-state / desktop idle points. |
| **Uncore / Fabric Ratios** | **Ring (`Uncore`) `<= 45x–48x`** | **`NGU` `30x–32x`, `D2D` `32x–36x`** | On LGA1700, shared P+E+Ring Vcore means `50x` Ring starves P-cores (`WHEA ID 19`). On LGA1851, `D2D` + `NGU` cut fabric/L3 latency cleanly without raising compute tile Vcore. |
| **DDR5 IMC Mode & Speed** | **`Gear 2` (`UCLK = 1/2 MCLK`)**, `6400–7200 MT/s` (`4-DIMM board`) / `7600–8000` (`2-DIMM`) | **`Gear 2`**, `6400–8200+ MT/s` (CUDIMM / 2-DIMM) | Intel DDR5 runs `Gear 2` natively (`Gear 1` applies only to DDR4 `3600–4000 MT/s`). |
| **Intel IMC Voltages** | `VCCSA <= 1.25–1.30 V`, `VDDQ_TX 1.25–1.35 V`, `IMC/VDD2 1.30–1.40 V` | `VCCSA <= 1.20–1.28 V`, `VNNAON 0.77 V` (stock), `VDD2 1.30–1.40 V` | Apply the exact same SK Hynix `tRC = tRP + tRAS`, `tFAW = 4 * tRRD_S`, `tRFC ~160 ns`, and thermal `tREFI` (`50000` vs `32768` at SPD `> 58–60 °C`) rules. |

---

## 5. Crash-Resilient Convergence Loop (`stress_orchestrator.py`)

Execute RAM/IMC validation **before** finalizing tight per-core CPU undervolts so IMC bit errors never masquerade as core FPU errors:

### Step A — Headless `y-cruncher` IMC / DRAM / Fabric Gate
1. Generate safe non-paging memory sizing (`clamp(floor(FreeRAM * 0.80), 16, 46)` GiB) and headless command:
   ```powershell
   python scripts/stress_orchestrator.py ycruncher-cmd --logfile ycruncher_stress.log
   ```
2. Execute the emitted `VT3 FFTv4 N63 SVT SNT BKT` command, then audit both hard errors and iteration speed stability:
   ```powershell
   python scripts/stress_orchestrator.py parse-ycruncher-log --logfile ycruncher_stress.log --max-drop-pct 3.0
   python scripts/stress_orchestrator.py check-whea
   ```

| `y-cruncher` Subtest | Primary Hardware Subsystem Stressed | Deterministic Remediation on Failure or `> 3%` Speed Drop |
| :--- | :--- | :--- |
| **`VT3`** (`1.24 GiB/T`, AVX-512/AVX2 Int) | IMC `UCLK 1:1` / `Gear 2`, `FCLK`, `VSOC` / `VCCSA` / `VDDP`, `DDR5 Nitro` | Verify `UCLK` divider & `VSOC` (`1.20–1.24 V` AM5) / `VCCSA`+`VDD2` (Intel); step `FCLK` `2167 -> 2133` or `2000 MHz`; relax `Nitro 1-2-1 -> 2-3-1`. |
| **`FFTv4`** (`246 MiB/T`, Float Bandwidth) | Peak DRAM thermal soak, `tREFI`, `tRFC1/2/sb`, `VDD/VDDQ` | If iter-1 speed drops `> 3%` vs iter-0 or errors appear at SPD `> 58 °C`, drop **`tREFI 50000 -> 32768`** and verify `tRFC ~160 ns`. |
| **`N63`** (`1.22 GiB/T`, Full Address NTT) | Row/bank subtimings (`tRCD`, `tRP`, `tRC`, `tFAW`, `tWTR`, `SCL`) | Relax `tRCD/tRP` `+1..2` ticks (`38 -> 39/40`), recompute `tRC = tRP + tRAS`, verify `SCL = 5/5`. |
| **`SVT` / `SNT` / `BKT`** (In-Cache & ALU) | L2/L3 / 3D V-Cache & all-core AVX Vmin / CEP stretch | Back off all-core mid-V/F offset (`+10..15 mV` Intel) or padded-core CO (`+3..4` pts AMD); verify no CEP throughput collapse. |

### Step B — `OCCT Core Cycling` Flight-Recorder Convergence
1. Generate the `1 Min/Core`, `1 Thread/Core` (`CpuOnlyOcct`, `Large`, `Normal`, `Variable`) schedule so all `16+` physical cores are covered inside OCCT Personal's `60-minute` window:
   ```powershell
   python scripts/stress_orchestrator.py occt-core-cycle-config --profile cpu-core-cycle
   ```
   > **OCCT 17 `StartAtCycle` Gotcha**: `StartAtCycle` selects the load-intensity wave (`1..10`) of `Variable` load, **NOT** the starting physical core! To re-test specific failing cores immediately, pass `--cores 9,13` (sets `AdvancedThreadType = "Custom"` and `CoreConfigs[i].State = 2`).
2. After any soft error or `Kernel-Power 41` instant black-screen reset, parse OCCT's 1-second `%TEMP%\OCCT\State\schedule_execution0..4.json` ring buffer:
   ```powershell
   python scripts/stress_orchestrator.py parse-occt-crash
   python scripts/stress_orchestrator.py check-whea
   ```

| Fault Class in `parse-occt-crash` | Failure Signature | AMD Per-Core CO Step-Back | Intel V/F Point Step-Back |
| :--- | :--- | :---: | :---: |
| **`hard_reset_kernel_power_41`** | Instant black-screen reset on core switch (`Ended == null` at core `N` slot) | **`+10` CO** *(or set **`0`** if already `>= -5`)* | **`+40` to `+50 mV`** on top boost V/F points |
| **`sustained_math_error`** | `> 5` error entries or `> 3 s` error window on `physical core #N` | **`+8` to `+10` CO** *(or halve negative CO)* | **`+30` to `+40 mV`** on matching V/F bin |
| **`handoff_micro_error`** | `1–5` error entries clustered in first `<= 3 s` of core switch | **`+6` to `+8` CO** | **`+20` to `+25 mV`** |
| **Clean Full-Sweep Margin** | `0` OCCT errors + `0` `y-cruncher` errors + `WHEA == 0` | Optional **`+1` to `+2` CO** ambient thermal cushion | Optional **`+5` to `+10 mV`** ambient cushion |
