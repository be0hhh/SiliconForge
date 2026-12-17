# Safe CPU & RAM Overclocking, Undervolting & Crash-Resilient Convergence

## Table of Contents
1. [Pre-Flight Safety Invariants & Split-Disk `eCLK` Lock](#1-pre-flight-safety-invariants--split-disk-eclk-lock)
2. [AMD Ryzen & X3D CPU Tuning (AM5 & AM4)](#2-amd-ryzen--x3d-cpu-tuning-am5--am4)
   - [2.1 Disabling Harmful Auto-Overclocks, Selective `CCD1` Fmax & Cooler-Matched PBO Limits](#21-disabling-harmful-auto-overclocks-selective-ccd1-fmax--cooler-matched-pbo-limits)
   - [2.2 Asymmetric Per-CCD Shared-Rail `SVI3 Vdd` Anchor-Core Equalization & `DLDO` Stretching Gate](#22-asymmetric-per-ccd-shared-rail-svi3-vdd-anchor-core-equalization--dldo-stretching-gate)
   - [2.3 Zen 4 vs. Zen 5 Curve Shaper, Ephemeral `PawnIO` PM Table Telemetry & Game Worker Clamping](#23-zen-4-vs-zen-5-curve-shaper-ephemeral-pawnio-pm-table-telemetry--game-worker-clamping)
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

1. **Out-of-Band Immutable Stock Backup & Atomic CPU/DRAM Staging**: Export the unmodified BIOS profile (`.CMO` / `.CMOS` / vendor profile + `1_setting.txt`) to both local storage and a FAT32 USB drive. Never overwrite `Profile 1` or the stock input file, and always stage zero-POST-risk CPU / `DIGI+ VRM` / `DF P0` / `CBS` optimizations in a dedicated checkpoint `.CMO` separate from experimental Class 2 DDR5 subtimings.
2. **Split-Boot Disk `eCLK` / `BCLK` Lock (`pcie_refclk_locked`)**:
   - Inspect `audit_hardware.py --json` for `pcie_refclk_locked` (`IsSystem` EFI System Partition disk vs `IsBoot` `C:\Windows` OS disk) and NVMe PCIe generation.
   - **Failure Mechanism (`0xc000000f`)**: When `bootmgfw.efi` resides on a SATA SSD while `C:\Windows` resides on a CPU-attached PCIe Gen 3 NVMe controller (e.g., Samsung Phoenix/Elpis), enabling `Asynchronous eCLK` or disabling `Clock Spread Spectrum` / `PCIe ASPM` causes cold-boot M.2 link training failure so Windows Boot Manager cannot enumerate `C:\`.
   - **Rule**: Keep `eCLK Mode = Auto (Synchronous)`, `BCLK = 100.0000 MHz`, `Clock Spread Spectrum = Auto`, `PCIe ASPM = Auto`, and `POST Delay >= 3 sec` whenever `pcie_refclk_locked == true` or any Gen 3 NVMe boot volume is present.
   - **ASUS AM5 `BCLK` Polarity & CO Coupling**: On ASUS AM5 external-clock boards, `BCLK1` drives DRAM/PCIe (`100.0 MHz`) while `BCLK2` drives CPU cores (inverted relative to Intel). Every `+1.0 MHz` increase in CPU `eCLK` shifts the V/F curve horizontally, consuming `~4–5` Curve Optimizer points across every core.
3. **Heavy Stress-Tool Certification Gate**: Run `python scripts/stress_orchestrator.py check-tools --json`. If `OCCT.exe` or `y-cruncher.exe` is missing, present the approved `winget` / official portable release instructions and **never** certify a CPU or RAM tune as final-verified without passing both gates plus `WHEA == 0`.

---

## 2. AMD Ryzen & X3D CPU Tuning (AM5 & AM4)

### AM4 desktop Zen 3 / DDR4: separate path

For a confirmed AM4 board with DDR4 (for example a non-X3D Ryzen 5000 desktop), use this path instead of the AM5-specific examples below. Topology classification alone does not determine the socket. Never transfer AM5 voltage, DDR5 timings, CCD-specific ceilings or per-core offsets to this platform.

1. Record firmware version, stock CPU limits, boot/security settings, baseline frame times and task throughput. Establish recovery **before** changes: a known-good configuration, the board-specific no-POST procedure and access to any required disk recovery key outside the machine. Preserve SVM and the security configuration required by virtualized workloads and anti-cheat.
2. Compare the module slots, part numbers, capacities and per-module configured transfer rates. SMBIOS `Speed` is not an SPD profile table; `expo_xmp_active: null` means **unknown**. A DDR4-2133 reading alone proves neither a faster supported bin nor that XMP is available. If data are incomplete or mixed, confirm the kit and population rules before proceeding.
3. Keep the CPU stock while evaluating one supported memory profile. Start with fabric and controller on Auto. Check actual MCLK/UCLK/FCLK: a synchronous DDR4-3200 example is 1600/1600/1600 MHz, not 3200 MHz fabric. This is a unit conversion, not a prescribed frequency. Validate memory errors, cold boot, sleep/resume and application integrity before resuming production work. Do not copy DDR5 Nitro, MCR or refresh presets.
4. If there is a measured CPU bottleneck, compare default Precision Boost against one PBO change at a time. Check available controls on that CPU and firmware. Treat CO as a separate optional experiment: include light single-threaded loads, idle transitions and individual cores, not just all-core heat. Record effective clocks, temperatures under the same workload, completed work and new hardware events. No WHEA events alone is not proof of stability. On errors, reduced throughput or a failed mandatory workload, revert to the last validated state.

### 2.1 Disabling Harmful Auto-Overclocks, Selective `CCD1` Fmax & Cooler-Matched PBO Limits

| BIOS Parameter | Safe Engineering Setting | Why Vendor Defaults Fail on Ryzen / X3D |
| :--- | :--- | :--- |
| `Ai Overclock Tuner` | `DOCP I` / `EXPO I` | Avoids `DOCP Tweaked` hidden scalar overrides and unstable secondary subtimings. |
| `Medium Load Boostit` | **`Disabled`** | Vendor `Medium Load Boostit` bypasses AMD C-state boost limiters, causing transient Vmin crashes on X3D. |
| `PBO Scalar` | **`Auto` (`1x`)** | Never raise Scalar (`8x`/`10x`) on 3D V-Cache silicon; elevated FIT voltage degrades the stacked L3 cache die. |
| `CPU Boost Clock Override` & `Per-Core Boost Clock Limit` | **`Disabled` (`+0 MHz`)** by default; or **`+100 MHz` paired with `OCMR` `Per-Core Boost Clock Limit`** on Dual-CCD X3D | On Zen 4 X3D, `CCD0` is hardware-fuse-locked to `<= 5250 MHz` (`52.5x`) in SMU microcode and ignores `Boost Clock Override` completely, whereas `CCD1`'s `#1/#2` `SP 124–125` peak cores (`5.70–5.75 GHz`) crash if pushed `+100 MHz` uncapped. On boards exposing `OCMR` `Per-Core Boost Clock Limit` (`0x048E..0x04AC`, `step_1based`: `0 = Auto`, `stored_int = MHz - 3600 + 1`), clamping `CCD1`'s `#1/#2` peak cores to their stock fused Fmax (`5725` / `5700 MHz`) while setting `CPU Boost Clock Override = +100 MHz` (`OCMR @ 0x0489`) safely unlocks `+100 MHz` across the remaining mid-frequency, high-VID `CCD1` cores without touching `CCD0` or crashing `#1/#2`. |
| `CPPC Dynamic Preferred Cores` | **`Driver`** (2-CCD X3D) / `Auto` (1-CCD) | Couples with `Global C-state Control = Enabled`, `amd3dvcacheSvc`, and Windows `Balanced` plan for deterministic CCD parking. |
| `Core Tunings Configuration for Gaming` | **`Level 2`** (AGESA `1.2.0.2a+` / `1.3.0.1+`) | Locks validated AGESA gaming scheduler topology and hardware prefetcher guidance on Windows 11. |
| `SoC/Uncore OC Mode` & `DF Cstates` | **`Enabled`** (`SoC/Uncore OC`) + **`Auto`** (`DF Cstates`) | Pins `FCLK` and `UCLK` in `DF P0` to eliminate inter-frame fabric DPM wake jitter *without* disabling `DF Cstates` (which must remain `Auto` so Dual-CCD X3D `CCD1` parking works). Keep `ACPI SRAT L3 Cache As NUMA Domain = Auto` (`Disabled`). |
| `SMEE`, `TSME`, `Opcache` & `Streaming Stores` | **`SMEE/TSME = Disable`**; **`Opcache = Enabled (0)`**; **`Streaming Stores = Enabled (0)`** | Bypasses UMC encryption latency (`5–7 ns` saved, `100%` `VBS/HVCI` & Vanguard-safe). **Inverted CBS Polarity Warning**: in `CBS_CONFIG`, `Opcache Control (@0x002B)` and `Streaming Stores Control (@0x002C)` encode **`0 = Enabled` and `1 = Disabled`**! |
| `AVX512`, `x2APIC` & 6 L1/L2 HW Prefetchers | **`Enabled` / `x2APIC (2)` / `Enable`** | Keep `AVX512` (verified post-boot via `GetEnabledXStateFeatures() & 0xE0 == 0xE0`), `FSRM`/`ERMS`/`RMSS`, `Local APIC Mode = x2APIC (2)`, and all 6 prefetchers enabled. |
| DIGI+ VRM Phase / Freq & `CPU LLC` | `CPU Phase = Extreme`, `VDDSOC Phase = Optimized`, `500–600 KHz`, **`CPU LLC = Auto`** | Improves transient VRM response while preserving natural Vdroop (`CPU LLC = Auto`); manual flat `LLC Level 6–8` causes load-release voltage overshoot spikes on 3D V-Cache silicon. |
| `Performance Bias` & `Gaming Adaptive CCD Parker` | **`Auto`** & **`Disabled`** | Vendor `Performance Bias` (`CB R23`/`GB3`) applies benchmark-only MSR hacks; `Gaming Adaptive CCD Parker` conflicts with Windows Ring-0 `amd3dvcacheSvc`. |

#### Cooler-Matched Manual PBO `PPT / TDC / EDC` Ceilings

| CPU Class | Stock `PPT / TDC / EDC` | SFF / Compact Air | 240mm AIO / Dual-Tower Air | 280–360mm AIO (`~140+ pts`) |
| :--- | :---: | :---: | :---: | :---: |
| **Single-CCD X3D** (`7800X3D` / `9800X3D`) | `120–162W / 75–120A / 150–180A` | Stock (`Auto` / `Eco 88W`) | `135W / 95A / 160A` | `145–162W / 110–120A / 170–180A` |
| **Dual-CCD X3D** (`7900X3D` / `7950X3D` / `9950X3D`) | `162–200W / 120–160A / 180–225A` | Stock (`162W / 120A / 180A`) | `175W / 130A / 190A` | **`180–200W / 135–150A / 195–215A`** |
| **Symmetric Dual-CCD** (`7950X` / `9950X`) | `200–230W / 160A / 225A` | `142W / 110A / 170A` | `200W / 150A / 210A` | `220–230W / 160A / 225A` |

---

### 2.2 Asymmetric Per-CCD Shared-Rail `SVI3 Vdd` Anchor-Core Equalization & `DLDO` Stretching Gate

Frequency-uncapped chiplets (`CCD1` on Dual-CCD X3D and standard non-X3D Ryzen) and Fmax-fuse-locked 3D V-Cache chiplets (`CCD0` on Dual-CCD and Single-CCD X3D) obey **two fundamentally different silicon-physics regimes**:

#### Regime A — Frequency-Uncapped Chiplet (`CCD1` / Non-X3D Ryzen, `5.50–5.75+ GHz`)
1. **Peak-Frequency / Highest-`SP` Cores Have Near-Zero Margin**: `#1` and `#2` preferred cores (`5700–5750 MHz`, `SP >= 124`) operate directly against intrinsic transistor switching Vmin (`0` to `-3` CO converged).
2. **Weakest-Silicon Lowest-`SP` Defect-Bin Outlier Rule**: At `5.5+ GHz`, a single outlier core exhibiting the lowest silicon quality score on the die (`SP >= 3` points below the CCD median, e.g. `SP 118 @ 5525 MHz / 1.356 V`) genuinely requires its elevated factory VID to switch at high frequency; constrain it conservatively around **`-8` to `-10` CO**, while healthy mid-`SP` padded cores converge around **`-13` to `-15` CO**.

#### Regime B — Fmax-Fuse-Locked 3D V-Cache Chiplet (`CCD0`, `Fmax <= 5050–5250 MHz`)
Because AMD fuses a hard multiplier ceiling on 3D V-Cache dies (`~500–700 MHz` below the underlying Zen core's intrinsic frequency wall, running `4850–5050 MHz` under 6–8 core FIT load), **even the lowest-`SP` / highest-`VID` core on `CCD0` carries `35–55 mV` of excess factory VID guardband** rather than hitting a transistor switching wall.

1. **The Shared-Rail `SVI3 Vdd` Anchor-Core Pinning Law**:
   - All physical cores on `CCD0` share a **single `VDDCR_VDD` (`SVI3`) voltage plane**. At every instant $t$, the rail voltage delivered to the entire chiplet is pinned by the **single highest-VID active core**:
     $$V_{\text{rail, CCD0}}(t) = \max_{c \in \text{active}} \text{VID}_{\text{eff}, c}(f_c, T, \text{CO}_c), \qquad \text{VID}_{\text{eff}, c} \approx \text{VID}_{\text{fused}, c} - |\text{CO}_c| \cdot \Delta V_{\text{CO}}$$
     where $\Delta V_{\text{CO}} \approx 3.5\text{–}4.5\text{ mV/pt}$.
   - Factory `P0 VID` across cores on the same V-Cache CCD routinely spans **`~50 mV`** (e.g. `1.048 V` min-VID core vs `1.098 V` max-VID anchor core). Capping the high-VID anchor core at a flat `-14` leaves it demanding `+22 mV` more than the leanest core — **pinning the entire shared `CCD0` SVI3 rail elevated**, preventing die power/temperature from dropping under the 3D V-Cache thermal blanket, and stopping FIT from raising sustained gaming clocks!
2. **VID-Proportional `CCD0` Equalization Formula**:
   - Hold the minimum-VID core $c_{\min}$ safely above the unstretched `~1.004 V` `DLDO` floor (`seed -9..-11`, converged **`-10` to `-13`**), and assign every sibling core $c$ on `CCD0` a deeper negative CO proportional to its factory VID excess over $c_{\min}$:
     $$\text{CO}_c = \text{CO}_{c_{\min}} - \text{round}\!\left(\frac{\text{VID}_{\text{fused}, c} - \text{VID}_{\text{fused}, c_{\min}}}{4.5\text{ mV}}\right)$$
     pulling high-VID anchor cores proportionally deeper (typically **`-18` to `-22`** converged) so all cores on `CCD0` converge onto one equalized effective Vmin plane.
3. **The `~1.004 V` `DLDO` Floor & Silent Clock-Stretching Gate (`WHEA == 0`)**:
   - Once effective core voltage breaches the per-core **Digital LDO (`DLDO`) + `NAFLL` droopsensor floor** (`~1.004 V` boost / `~0.95 V` SVI3 heavy AVX-512), Zen 4/5 cores do **not** immediately BSOD or log `WHEA`. Instead, `DLDO` engages **autonomous clock stretching** (skipping internal clock edges within nanosecond droop windows).
   - **Why `-25` / `-30` Fools Overlays**: Pushing the equalized vector past its unstretched optimum (e.g. `-25`) causes hardware overlays to report **higher** requested `SetClock` (`4708.8 MHz`) with **`0` crashes and `WHEA = 0`**, while true hardware `EffectiveClock` drops below baseline and **`500M Pi` compute throughput regresses by `-9%` to `-14%`**!

| `CCD0` Shared-Rail Stage (Illustrative 8C/16T AVX-512 `500M Pi`, `LP 0..15` `0xFFFF`) | `AvgSetClock` | `AvgEffectiveClock` / `MaxEff` | `StretchDelta` (`Set - Eff`) | `500M Pi` Compute | Physical Regime |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Flat-Capped Baseline** (`-15..-7`) | `4666.3 MHz` | `4182.7` / `4625.7 MHz` | `483.6 MHz` | `6.865 s` | High-VID anchor core pins shared `SVI3 Vdd` `+22 mV` high |
| **VID-Equalized Peak** (`-21..-11`) | `4695.5 MHz` | **`4235.7` / `4702.9 MHz` (`+77 MHz`!)** | **`459.8 MHz` (min!)** | **`6.868 s`** | **True unstretched optimum (`0` OCCT errors, `WHEA = 0`)** |
| **Micro-Stretch Inflection** (`-23..-13`) | `4704.2 MHz` *(up)* | `4228.8` / `4675.8 MHz` *(down!)* | `475.4 MHz` *(widens)* | `7.053 s` (`+2.7%` slower) | Low-VID cores breach `~1.004 V` `DLDO` floor |
| **Severe `DLDO` Stretch** (`-26..-15`) | **`4708.8 MHz` *(fake peak!)*** | **`4173.3 MHz` *(below stock!)*** | **`535.4 MHz` (`+75 MHz` stretch!)** | **`7.807 s` (`+13.7%` slower!)** | Severe silent `DLDO` clock stretching at `WHEA = 0` |

| Per-Core Silicon Tier (by Chiplet Regime) | Initial Safe Seed CO | Converged 24/7 Target Band | Mandatory Gate |
| :--- | :---: | :---: | :--- |
| **`CCD1` / Uncapped #1 & #2 Peak Cores** (`5.70+ GHz`, `SP >= 124`) | `0` to `-5` | **`0` to `-3`** | `OCCT Core Cycling` `1T/Core` (`State=0` exclusion) |
| **`CCD1` / Uncapped Upper-Mid Cores** (`5.62–5.68 GHz`, `SP 121–123`) | `-8` to `-12` | **`-8` to `-11`** | `OCCT Core Cycling` + `check-whea --json` |
| **`CCD1` / Uncapped Lowest-`SP` Defect-Bin Outliers** (`SP >= 3` pts below median) | `-6` to `-8` | **`-8` to `-10`** | High VID compensates for leaky high-GHz silicon |
| **`CCD1` / Uncapped Healthy Mid-`SP` Padded Cores** | `-14` to `-16` | **`-13` to `-15`** | `OCCT Core Cycling` + `y-cruncher` |
| **`CCD0` (Fmax-Locked V-Cache) Min-VID Floor Core ($c_{\min}$)** | `-9` to `-11` | **`-10` to `-13`** | Holds shared SVI3 rail above `~1.004 V` `DLDO` floor |
| **`CCD0` (Fmax-Locked V-Cache) High-VID Anchor Cores** (`+35..55 mV` fused VID excess) | `CO_min - round(dVID/4.5mV)` | **`-18` to `-22`** | Equalizes shared rail; **MUST pass `parse-ycruncher-pi` `<= 1.5%` stretch gate + `OCCT`!** |

---

### 2.3 Zen 4 vs. Zen 5 Curve Shaper, Ephemeral `PawnIO` PM Table Telemetry & Game Worker Clamping

1. **Zen 4 `Curve Shaper` Microcode Rejection (`CMD_REJECTED_PREREQ 0xFD`) & `SMUDebugTool` UI Trap**:
   - **Zen 4 (`Ryzen 7000` / `7950X3D`, `Raphael`)**: `Curve Shaper` is **strictly unsupported in Zen 4 SMU microcode** — probing `RSMU 0x84` (`GetCurveShaperMargin`) and `RSMU 0xA6` (`SetCurveShaperMargin`) returns **`CMD_REJECTED_PREREQ` (`0xFD` / `253`)**. Unified AM5 AGESA BIOSes hide Form `306` (`Curve Shaper`) via a `SuppressIf` condition (confirmed absent from UTF-16LE `1_setting.txt`). Never enable `SMUDebugTool` `"Apply on Startup"`.
   - **Zen 5 (`Ryzen 9000` / `9800X3D` / `9950X3D`, `Granite Ridge`)**: Keep `Curve Shaper` `High Frequency` and `Max Frequency` bands at `0` so they do not double-subtract Vmin from `#1/#2` preferred cores; apply optional `-5` to `-10` Shaper offsets only to `Medium Frequency` (`High Temp`).
2. **HVCI/Vanguard-Safe Ephemeral `ZenStates-Core.dll` (`PawnIO`) SMU PM Table & Dynamic `4xN` Offset Readout**:
   - Executing `ZenStates-Core.dll` requires an **Administrator-elevated** shell (`audit_hardware.py --json` reports `smu_ready_in_current_shell` separately from `zenstates_pawnio_capable`) and `Set-Location` into the `ZenStates-Core.dll` directory before `Assembly::LoadFrom`.
   - **`powerTable` Wrapper Null Trap & Dynamic `4 × N_cores` Float-Array Discovery**:
     - On Zen 4 Raphael (`TableSize = 2236 B` = `594 × float32`), wrapper properties `$pt.PPTLimit`, `$pt.TDCLimit`, `$pt.EDCLimit`, and `$pt.THMLimit` return **`$null`** — read **`$pt.Table[2]` (`PPT W`), `$pt.Table[8]` (`TDC A`), `$pt.Table[61]` (`EDC A`), and `$pt.Table[10]` (`THM °C`)** directly (alongside `$pt.Table[3]` `PkgPower W` and `$pt.Table[11]` `Tdie °C`).
     - Per-core telemetry sits in a contiguous **`4 × N_cores` `float32` block** `[CoreVoltages_V, CoreTemps_C, SetClocks_GHz, EffectiveClocks_GHz]` (at indices `309..372` on 16-core Zen 4 `TableLen == 594`). Because SMU `TableVersion` updates shift float indices across Zen 3 / Zen 4 / Zen 5 firmwares, **always dynamically locate and validate** the `4 × N_cores` base offset $k$ satisfying physical range invariants (`V in [0.45..1.55]`, `T in [18..98]`, `Set in [1.5..6.5]`, `Eff in [0.0..6.5]`) rather than trusting unchecked static indices:
     ```powershell
     # Elevated PowerShell: Ephemeral All-Core CO + Dynamic 4xN PM Table Stretch Readout (Zero Startup Persistence)
     Set-Location $ztDir
     $asm = [System.Reflection.Assembly]::LoadFrom("$ztDir\ZenStates-Core.dll")
     $ctor = $asm.GetType("ZenStates.Core.Cpu").GetConstructors()[0]
     $cpu = $ctor.Invoke(@($ctor.GetParameters() | ForEach-Object { $null }))
     try {
         $pt = $cpu.powerTable; $pt.Refresh()
         $t = $pt.Table; $n = [int]$cpu.info.topology.cores
         # Fallback for null wrapper limits on Zen 4 Raphael: Table[2, 8, 61, 10]
         $limits = @{ PPT = $t[2]; PkgW = $t[3]; TDC = $t[8]; EDC = $t[61]; THM = $t[10]; Tdie = $t[11] }
         # Dynamically locate 4xN [Voltages_V, Temps_C, SetClocks_GHz, EffectiveClocks_GHz] block
         $baseIdx = -1
         for ($k = 150; $k -le ($t.Length - 4 * $n); $k++) {
             $vOk = ($t[$k] -ge 0.45 -and $t[$k] -le 1.55)
             $cOk = ($t[$k + $n] -ge 18.0 -and $t[$k + $n] -le 98.0)
             $sOk = ($t[$k + 2 * $n] -ge 1.5 -and $t[$k + 2 * $n] -le 6.5)
             $eOk = ($t[$k + 3 * $n] -ge 0.0 -and $t[$k + 3 * $n] -le 6.5)
             if ($vOk -and $cOk -and $sOk -and $eOk) { $baseIdx = $k; break }
         }
         # Per-core CO readback (CCD selector mask: (ccd << 28) | (core_in_ccd << 20), 64-bit two's-complement)
         $co = for ($ccd = 0; $ccd -lt 2; $ccd++) {
             for ($c = 0; $c -lt ($n / 2); $c++) {
                 $mask = ([uint32]$ccd -shl 28) -bor ([uint32]$c -shl 20)
                 $raw = [uint32]$cpu.GetPsmMarginSingleCore($mask)
                 if ($raw -gt 0x7FFFFFFF) { [int]([int64]$raw - 0x100000000) } else { [int]$raw }
             }
         }
         [ordered]@{ Limits = $limits; PmSliceBase = $baseIdx; PerCoreCO = $co } | ConvertTo-Json -Depth 4
     } finally {
         $cpu.Dispose()
     }
     ```
3. **Dual-CCD X3D Game-Engine Worker-Thread Clamping & Config Path Migration**:
   - Clamp DX12 game-engine worker pools (`RendererWorkerCount`) to **`PhysicalCores_CCD0` (`8` on `7950X3D`/`9950X3D`, `6` on `7900X3D`/`9900X3D`, or `7` leaving 1 OS/audio core)** so render workers never spill across Infinity Fabric onto `CCD1` or oversubscribe `CCD0` `2:1` when `CCD1` is parked.
   - **Config Migration Pitfall**: Verify active engine config paths by `mtime` and build token — e.g., modern *Call of Duty HQ* (`cod26`) reads **`%LOCALAPPDATA%\Activision\Call of Duty\players\s.1.0.cod26.txt`** (Unix `\n` LF line endings, hashed `@0;...` key suffixes) while leaving dead legacy `cod24` files untouched inside `Documents\Call of Duty\players\`. Always preserve original `\n` vs `\r\n` newline bytes and create a `.bak` backup.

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
   - **AM4 (Coupled `1:1:1`)**: Verify the effective ratios and validate the memory independently; see the AM4 desktop path above.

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
   - Programmatic SPD5118 dumps (`ZenStates-Core.dll`, `ZenTimings`, HWiNFO) report **identical** JEDEC fields (`FirstDieDensityMbit = 16384`, `DramStepping = 0`, `tRFC1min = 295 ns`, `tRFC2min = 160 ns`, `tRFCsbMin = 130 ns`) for both 16Gb SK Hynix M-die and 16Gb A-die. Never go below `160 ns` without visually confirming a physical `042...20A` heatspreader/IC sticker (`--confirm-physical-adie`).
2. **Class 1 Pre-Watchdog Early-PMU Locks (`DO NOT TOUCH`) vs. Class 2 Watchdog-Protected Subtimings**:
   - **Class 1 (Early-PMU PHY / ODT / Addressing — `Clear CMOS` Hazard)**: Never override manual `ARdPtrInitVal P0` (forcing `tPHYRDL` `34/34` symmetry across Dual-Rank channels that naturally train `34/36`), `Crosshair Tweak`, or `Bank Swap Mode = Swap APU` on `>= 64 GB` Dual-Rank kits (blocked by `bios_cmo_tool.py` Gate 11).
   - **Class 2 (Optional Tier-2 UMC Subtimings — Isolated 1-Group-at-a-Time Under `Mem Over Clock Fail Count = 2`)**: Arm **`Mem Over Clock Fail Count = 2`** (note `OCMR` `min=0` `step_1based` encoding stores human `"2"` as integer `3` + string `"2"`) in a separate `.CMO` from validated CPU/VRM/CBS changes, testing **one** group per boot (`tREFI = 65535` only at SPD `<= 50 °C`; Dual-Rank `*Sd/*Dd = 7`; `tCCD_L = 8` / `tCCD_L_WR = 48`; `SCL = 4/4`).
   - If any experimental `.CMO` fails POST, immediately quarantine it on the USB drive via `python scripts/bios_cmo_tool.py quarantine-usb --path <bad_cmo_on_usb>`.

---

## 4. Intel Core Tuning (12th–14th Gen LGA1700 & Core Ultra LGA1851)

### 4.1 Degradation Ceiling (`<= 1.40V`), `IA CEP`, and `AC/DC Loadline` Matching

1. **Mandatory Silicon Protection Floor (LGA1700 Raptor Lake & LGA1851 Arrow Lake)**:
   - Confirm latest motherboard microcode (`>= 0x12B` on 13th/14th Gen) before any stress run.
   - Enforce **`IA VR Voltage Limit <= 1400 mV` (`1.40 V`)** to eliminate high-VID single-core Vmin-shift silicon degradation.
   - Enforce Intel Default **`ICCMax`** (`307 A` Performance / `400 A` Extreme only on 360mm+ cooling) and cooler-matched **`PL1 == PL2`** (`180–200 W` dual-tower/240mm AIO; `253 W` 360mm AIO).
2. **`IA CEP` (Current Excursion Protection) & `AC/DC Loadline` Clock-Stretching Prevention**:
   - **The CEP Trap**: Lowering `CPU Lite Load` or `AC Loadline` (`AC_LL << DC_LL`) while `IA CEP = Enabled` causes the VR controller to deliver less voltage than the CPU's VID table expects (`VID = V_base + I * AC_LL`), triggering immediate **IA CEP clock stretching** (`30–50%` real throughput loss while reported MHz stays high).
   - **Clean Engineering Rule**: Set **`DC Loadline`** equal to the VRM's true `LLC` output impedance, match **`AC Loadline == DC Loadline`** (keeping `IA CEP = Enabled` active as a real Vdroop safety net!), and apply undervolting cleanly through the **Adaptive Per-Point V/F Offset Curve**.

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
1. Generate the headless command using Windows Python. The preset uses `min(floor(FreeRAM * 0.80), 46)` GiB. If less than 20 GiB is available, stop: the 16 GiB minimum would exceed the budget. Non-Windows Python (including WSL) requires an explicit `--free-ram-gib` for offline estimates; remeasure on Windows before running.
   ```powershell
   python scripts/stress_orchestrator.py ycruncher-cmd --logfile ycruncher_stress.log --json
   ```
2. Execute the emitted `VT3 FFTv4 N63 SVT SNT BKT` command, then audit both hard errors and iteration speed stability:
   ```powershell
   python scripts/stress_orchestrator.py parse-ycruncher-log --logfile ycruncher_stress.log --max-drop-pct 3.0 --json
   python scripts/stress_orchestrator.py check-whea --json
   ```

| `y-cruncher` Subtest | Primary Hardware Subsystem Stressed | Deterministic Remediation on Failure or `> 3%` Speed Drop |
| :--- | :--- | :--- |
| **`VT3`** (`1.24 GiB/T`, AVX-512/AVX2 Int) | IMC `UCLK 1:1` / `Gear 2`, `FCLK`, `VSOC` / `VCCSA` / `VDDP`, `DDR5 Nitro` | Verify `UCLK` divider & `VSOC` (`1.20–1.24 V` AM5) / `VCCSA`+`VDD2` (Intel); step `FCLK` `2167 -> 2133` or `2000 MHz`; relax `Nitro 1-2-1 -> 2-3-1`. |
| **`FFTv4`** (`246 MiB/T`, Float Bandwidth) | Peak DRAM thermal soak, `tREFI`, `tRFC1/2/sb`, `VDD/VDDQ` | If iter-1 speed drops `> 3%` vs iter-0 or errors appear at SPD `> 58 °C`, drop **`tREFI 50000 -> 32768`** and verify `tRFC ~160 ns`. |
| **`N63`** (`1.22 GiB/T`, Full Address NTT) | Row/bank subtimings (`tRCD`, `tRP`, `tRC`, `tFAW`, `tWTR`, `SCL`) | Relax `tRCD/tRP` `+1..2` ticks (`38 -> 39/40`), recompute `tRC = tRP + tRAS`, verify `SCL = 5/5`. |
| **`SVT` / `SNT` / `BKT`** (In-Cache & ALU) | L2/L3 / 3D V-Cache & all-core AVX Vmin / CEP stretch | Back off all-core mid-V/F offset (`+10..15 mV` Intel) or padded-core CO (`+3..4` pts AMD); verify no `DLDO` / CEP throughput collapse. |

### Step B — CCD-Pinned `y-cruncher` Pi `DLDO` Clock-Stretching Gate (`ycruncher-bench-cmd` & `parse-ycruncher-pi`)
Whenever calibrating V-Cache `CCD0` VID-proportional Curve Optimizer (or Intel `AC/DC Loadline`), verify real CCD compute throughput against baseline so silent `DLDO` clock stretching (`WHEA == 0`) is caught deterministically:
```powershell
python scripts/stress_orchestrator.py ycruncher-bench-cmd --digits 500m --affinity-mask 0xFFFF --json
python scripts/stress_orchestrator.py parse-ycruncher-pi --baseline-log pi_base.log --test-log pi_stage.log --max-regression-pct 1.5 --json
```
- **Three `y-cruncher` Headless `/affinity` Rules**:
  1. **Launch `Binaries\*.exe` Directly**: `y-cruncher.exe` is a console launcher that spawns an ISA-specific child worker (`Binaries\22-ZN4 ~ Kizuna.exe`, `24-ZN5 ~ Komari.exe`, `18-CNL ~ Shinoa.exe`, `14-BDW ~ Kurumi.exe`). Setting `$proc.ProcessorAffinity` on `y-cruncher.exe` after `Start()` races against child spawn; `ycruncher-bench-cmd` resolves the CPU-matched `Binaries\*.exe` worker (checking OS AVX-512 XSTATE via `GetEnabledXStateFeatures() & 0xE0 == 0xE0`) and invokes `cmd /c start "" /b /wait /affinity <MASK> "<Binaries_exe>" bench 500m -od:0` so every thread is strictly confined to the target CCD (`0xFFFF` for 8C/16T `CCD0`, `0x0FFF` for 6C/12T `CCD0`).
  2. **Never Pass `-PF:none`**: `-PF:none` disables multi-threading (`Multi-Threading: None`, `~3.1%` 1-thread efficiency).
  3. **Never Pass `-NW`**: `-NW` is an invalid `bench` flag that stalls `y-cruncher` on an interactive error prompt at `0%` CPU when stdout is redirected.

### Step C — `OCCT 17` 3-State Physical Core Isolation & Flight-Recorder Convergence
1. Generate the `1 Min/Core`, `1 Thread/Core` (`CpuOnlyOcct`, `Large`, `Normal`, `Variable`) schedule:
   ```powershell
   # Full all-core sequential sweep across all physical cores
   python scripts/stress_orchestrator.py occt-core-cycle-config --profile cpu-core-cycle --json

   # Per-CCD sequential cycling (CCD0 cores 0..7 -> [2, 1, 1, ...], CCD1 cores 8..15 -> State=0 Excluded)
   python scripts/stress_orchestrator.py occt-core-cycle-config --profile cpu-core-cycle --cores 0,1,2,3,4,5,6,7 --custom-mode cycle --json

   # Simultaneous single-CCD multi-core soak (CCD0 cores 0..7 -> State=2 Active, CCD1 cores 8..15 -> State=0 Excluded)
   python scripts/stress_orchestrator.py occt-core-cycle-config --profile cpu-core-cycle --cores 0,1,2,3,4,5,6,7 --custom-mode all-active --json
   ```
   > [!IMPORTANT]
   > **OCCT 17 3-State `CoreConfigs` Exclusion Law (`State = 0` vs `State = 1`)**: In OCCT 17's `CoreConfigs` schema, `State = 2` (`✓`) is **Active on Cycle 1**, `State = 1` (`➜`) is **Cycle-Eligible Standby** (rotating load onto that core on minute 2!), and **`State = 0` (`✕`) is Excluded**. Non-selected cores **must** be set to `State = 0` — setting `CCD1` cores `8..15` to `State = 1` causes OCCT 17 to rotate stress off `CCD0` onto `CCD1` after minute 1! Also remember `StartAtCycle` selects the `Variable` load wave (`1..10`), not the starting core, and OCCT 17 writes `%TEMP%\OCCT\State\schedule_execution*.json` only for **Stability Schedule** runs (not manual interactive tab runs).
2. After any soft error or `Kernel-Power 41` instant black-screen reset, parse OCCT's 1-second `%TEMP%\OCCT\State\schedule_execution0..4.json` ring buffer:
   ```powershell
   python scripts/stress_orchestrator.py parse-occt-crash --json
   python scripts/stress_orchestrator.py check-whea --json
   ```

| Fault Class in `parse-occt-crash` | Failure Signature | AMD Per-Core CO Step-Back | Intel V/F Point Step-Back |
| :--- | :--- | :---: | :---: |
| **`hard_reset_kernel_power_41`** | Instant black-screen reset on core switch (`Ended == null` at core `N` slot) | **`+10` CO** *(or set **`0`** if already `>= -5`)* | **`+40` to `+50 mV`** on top boost V/F points |
| **`sustained_math_error`** | `> 5` error entries or `> 3 s` error window on `physical core #N` | **`+8` to `+10` CO** *(or halve negative CO)* | **`+30` to `+40 mV`** on matching V/F bin |
| **`handoff_micro_error`** | `1–5` error entries clustered in first `<= 3 s` of core switch | **`+6` to `+8` CO** | **`+20` to `+25 mV`** |
| **`dldo_clock_stretching`** (`parse-ycruncher-pi`) | `> 1.5%` Pi compute slowdown at `WHEA == 0` (`SetClock - EffectiveClock` widens) | **`+2` to `+4` CO** across `CCD0` equalized vector | Re-align `AC Loadline == DC Loadline` (`IA CEP`) |
| **Clean Full-Sweep Margin** | `0` OCCT errors + `0` `y-cruncher` errors + unstretched Pi + `WHEA == 0` | Optional **`+1` to `+2` CO** ambient thermal cushion | Optional **`+5` to `+10 mV`** ambient cushion |
