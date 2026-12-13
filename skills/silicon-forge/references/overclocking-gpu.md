# Safe GPU Overclocking, VF-Curve Shaping, Fan Persistence & Multi-Vendor Workflows

## Table of Contents
1. [Core GPU Tuning Invariants & Pre-Existing Anti-Patterns](#1-core-gpu-tuning-invariants--pre-existing-anti-patterns)
2. [NVIDIA GeForce NVAPI 127-Point VF Physics (`gpu_nvidia_oc.py`)](#2-nvidia-geforce-nvapi-127-point-vf-physics-gpu_nvidia_ocpy)
   - [2.1 `nvapi64.dll` Binary Control & Telemetry Surface](#21-nvapi64dll-binary-control--telemetry-surface)
   - [2.2 The Three Mandatory GPU Physics Guardrails](#22-the-three-mandatory-gpu-physics-guardrails)
   - [2.3 Watchdog-Supervised Inline `nvcuda.dll` PTX Workflow](#23-watchdog-supervised-inline-nvcudadll-ptx-workflow)
3. [MSI Afterburner Staging & DPC vs Fan-Curve Persistence (`afterburner_profile.py`)](#3-msi-afterburner-staging--dpc-vs-fan-curve-persistence-afterburner_profilepy)
4. [Hybrid Workflows for AMD Radeon & Intel Arc](#4-hybrid-workflows-for-amd-radeon--intel-arc)
   - [4.1 AMD Radeon (RDNA 2 / 3 / 4 — `ADLX`, Adrenalin & Afterburner `VEN_1002`)](#41-amd-radeon-rdna-2--3--4--adlx-adrenalin--afterburner-ven_1002)
   - [4.2 Intel Arc (Alchemist & Battlemage — `IGCL` & Intel Graphics Software)](#42-intel-arc-alchemist--battlemage--igcl--intel-graphics-software)
5. [Universal 3D Engine & VRAM Gate (`OCCT`) + Optional REA DLL Analysis](#5-universal-3d-engine--vram-gate-occt--optional-rea-dll-analysis)

---

## 1. Core GPU Tuning Invariants & Pre-Existing Anti-Patterns

1. **Mandatory Tool & Stock Backup Gate**:
   - Run `python scripts/stress_orchestrator.py check-tools` first. Never certify a GPU overclock or undervolt as final-verified until `OCCT 3D Adaptive Variable (20% -> 100%)` and `OCCT VRAM (85%)` complete with `0` errors.
   - Capture an immutable stock snapshot (`python scripts/gpu_nvidia_oc.py backup` + `.bak` copies of MSI Afterburner `.cfg` files) before mutating any clock, voltage, or fan register.
2. **Eliminate the `CoreVoltageBoost = +100%` Power-Cap Trap**:
   - Pushing the Core Voltage `%` slider to `+100%` forces load voltage up by `15–30 mV` (`1.040 V -> 1.065 V`). Because dynamic power scales quadratically with voltage ($P \propto V^2 \cdot f$), overvolting hits `SwPowerCap` prematurely and *lowers* sustained 3D clocks.
   - Setting **`CoreVoltageBoost = 0%`** unlocks `+120` to `+165 MHz` higher sustained core boost inside the exact same board power envelope.
3. **Avoid Global `P0` Desktop Idle Lock**:
   - Keep global driver Power Management on **Normal / Adaptive** so desktop idle drops cleanly into `P8` (`< 15 W`), and apply *Prefer Maximum Performance* only per-application for latency-critical games.

---

## 2. NVIDIA GeForce NVAPI 127-Point VF Physics (`gpu_nvidia_oc.py`)

### 2.1 `nvapi64.dll` Binary Control & Telemetry Surface

Consumer GeForce cards reject NVML clock-offset writes (`NVML_ERROR_NOT_SUPPORTED`). `scripts/gpu_nvidia_oc.py` pairs unprivileged NVML + NVAPI telemetry with elevated (`Administrator`, preventing `rc = -137` `NVAPI_INVALID_USER_PRIVILEGE`) `nvapi_QueryInterface` structs (header `@0x00 = (ver << 16) | size_bytes`):

| NVAPI Interface | QueryInterface ID | Ver / Size | Privilege | Critical Byte Offsets & Semantics |
| :--- | :---: | :---: | :---: | :--- |
| `ClockClientGetClockBoostMask` | `0x507B4B59` | `v1 / 6188 B` | Any | Bytes `[4:36]` (32-byte active domain bitmask) **must** be copied into `ClockBoostTable[4:36]` before reading or writing. |
| `ClockClientGet/SetClockBoostTable` | `0x23F1B133` / `0x0733E009` | `v1 / 9248 B` | Any / **Admin** | `36 B` entries starting `@68`; signed `int32` delta (`kHz`) at `88 + i * 36`: `i = 0..126` = **127 Core VF points**; `i = 130` (`@4768`) = **VRAM `P0` (`kHz`)**; `i = 131` (`@4804`) = **VRAM `P2` (`kHz`)**. |
| `CoreVoltageBoostGet` / `Set` | `0x9DF23CA1` / `0xB9306D9B` | `v1 / 40 B` | Any / **Admin** | `int32` `%` voltage slider (`0..100`) at `@+4`; locked to **`0%`** by `gpu_nvidia_oc.py`. |
| `ClientPowerPoliciesGetInfo/Status/Set` | `0x34206D86` / `0x70916171` / `0xAD95F5ED` | `v1 / 184, 72 B` | Any / **Admin** | Power limit in millipercent (`100000` = `100.0%`, `105556` = `105.56%`) at `Status + 16` (`count = 1` at `+4`), clamped to hardware `GetInfo` bounds. |
| `GetCurrentVoltage` | `0x465F9BCF` | `v1 / 76 B` | Any | Live core voltage in **microvolts (`uV`)** as `u32` at `@+40` (`mV = uV / 1000.0`). |
| `ClientFanCoolersGetInfo` | `0xFB85B01E` | `v1 / 1580 B` | Any | `44 B` header (`count` `u32` at `@+8`) + `32 × 48 B` cooler entries (`cooler_id` at `44 + i * 48`, controller/policy flags, max RPM). |
| `ClientFanCoolersGetStatus` | `0x35AED5E8` | `v1 / 1704 B` | Any | `40 B` header (`count` `u32` at `@+4`) + `32 × 52 B` cooler entries (`cooler_id` at `40 + i * 52`, live `u32` RPM at `44 + i * 52`, min/max/current duty `%`). |
| `ClientFanCoolersGet/SetControl` | `0x814B209F` / `0xA58971A5` | `v1 / 1452 B` | Any / **Admin** | `44 B` header (`count` `u32` at `@+8`) + `32 × 44 B` cooler entries (`cooler_id` `@+0`, `level_pct` `@+4`, `control_mode` `@+8`: **`0` = Auto / VBIOS Firmware Control**, **`1` = Manual Software Duty `%`** with `>= 25%` thermal safety floor). |

---

### 2.2 The Three Mandatory GPU Physics Guardrails

Every curve produced by `gpu_nvidia_oc.py` (`apply-vf`, `sweep-vram`, `sweep-core`) and `afterburner_profile.py` (`write-profile`) enforces three silicon-physics invariants:

#### Guardrail 1 — The `P2 -> P0` GDDR6X / GDDR7 VRAM Guardband (`-400..-600 MHz` Backoff)
- **Physics**: Whenever a CUDA compute context (`nvcuda.dll`) is active, NVIDIA drivers automatically downshift VRAM into **`P2` (`-200 MHz` effective clock below pure DX12/Vulkan 3D `P0`)**. Furthermore, GDDR6X/GDDR7 PAM3/PAM4 links execute hardware **ECC link retries** before failing hard, silently dropping effective `GB/s` bandwidth.
- **Enforcement**: `sweep-vram` aborts and rolls back immediately if `median_gbps < best_gbps - 1.5 GB/s` (ECC regression), then automatically subtracts a **`-400` to `-600 MHz` (`default -500 MHz`) `P2 -> P0` guardband** below the CUDA `P2` ceiling to cover the `+200 MHz` 3D `P0` jump and GPU core heat dump.

#### Guardrail 2 — Zero-Stretch Horizontal UV Plateau (Preventing 24% NAFLL Clock Stretching)
- **Physics**: Flattening an undervolt curve by setting bins `> cap_mv` to steep negative offsets (`-1000 MHz`) causes NVIDIA's Noise-Aware Frequency Locked Loop (**NAFLL**) to interpolate across the cliff during microsecond Vdroop, triggering severe **clock stretching** (`~24%` real shader throughput loss with `0` errors while NVML still reports unstretched MHz!).
- **Enforcement**: For all points `v_mv >= cap_mv`, set **`delta = target_mhz - base_mhz`**, producing a monotonically non-decreasing, strictly horizontal plateau (`Base(V) + Delta(V) == Target_MHz`) with zero negative cliff, verified via `sustained_score` throughput parity.

#### Guardrail 3 — Partial-Load 3D Boost Ceiling Clamp (`fracture_mhz - 90 MHz` across `>= 1015 mV`)
- **Physics**: Under 100% torture load, `SwPowerCap` and `~70–76 °C` die temps pin the GPU around `~1.00–1.045 V`. Under **light/partial 3D load (`20–50%` — Unreal Engine 5 menus, skyboxes, scene transitions)**, power drops below `SwPowerCap` and the cool GPU boosts into upper factory voltage bins (`1.055–1.070+ V`), where a uniform `+350..+375 MHz` slider overshoots the silicon Vmin fracture wall (`VK_ERROR_DEVICE_LOST`).
- **Enforcement**: Shape all 127 VF points across three piecewise smooth zones:
  1. **`v_mv < 770 mV` (Idle & Video Decode Lock)**: `delta = 0.0 MHz`.
  2. **`770 mV <= v_mv < 795 mV` (Smooth Entry Ramp)**: `delta = offset_mhz * ((v_mv - 770.0) / 25.0)`.
  3. **`v_mv >= 795 mV` (Active Gaming + Flat Top-Bin Ceiling)**: `delta = min(offset_mhz, (fracture_mhz - 90.0) - base_mhz)`. Heavy 3D load (`800–1000 mV`) receives 100% of `+offset_mhz`, while upper bins (`>= 1015 mV`) taper smoothly onto a flat `fracture_mhz - 90 MHz` ceiling.

---

### 2.3 Watchdog-Supervised Inline `nvcuda.dll` PTX Workflow

All live NVAPI sweeps run hardware mutations in the parent supervisor while executing inline `.version 8.0 .target sm_80` PTX kernels in a child `--worker` subprocess bounded by a **`25–45 s` watchdog timeout** (restoring `nvapi_stock_backup.json` automatically on timeout, TDR `CUDA rc=999`, or `returncode != 0`):

1. **Read-Only Recon & Mandatory Stock Backup**:
   ```powershell
   python scripts/gpu_nvidia_oc.py telemetry
   python scripts/gpu_nvidia_oc.py backup --out nvapi_stock_backup.json
   ```
2. **VRAM Sweep (128-Bit SplitMix64 XOR/NOT + ECC Bandwidth Check + `P2->P0` Guardband)** *(Elevated Admin Shell)*:
   ```powershell
   python scripts/gpu_nvidia_oc.py sweep-vram --backup nvapi_stock_backup.json --guardband-mhz 500 --out vram_sweep.json
   ```
3. **Core Sweep (FP32 FMA+SFU+INT32 Golden-Hash Stretch Check + Light/4ms/Heavy `dI/dt` Vdroop Slam)** *(Elevated Admin Shell)*:
   ```powershell
   python scripts/gpu_nvidia_oc.py sweep-core --backup nvapi_stock_backup.json --mem-offset-mhz <P0_SAFE_MHZ> --out core_sweep.json
   ```
4. **Dry-Run / Direct Curve Application, Direct NVAPI Cooler Control, or Instant Stock Rollback**:
   ```powershell
   python scripts/gpu_nvidia_oc.py apply-vf --offset-mhz 330 --fracture-mhz 3330 --cuda-p2-max-mhz 3000 --p0-guardband-mhz 500 --dry-run
   python scripts/gpu_nvidia_oc.py fan-control --duty-pct 72 --dry-run
   python scripts/gpu_nvidia_oc.py restore-fan-auto
   python scripts/gpu_nvidia_oc.py restore --backup nvapi_stock_backup.json --restore-fan-auto
   ```

---

## 3. MSI Afterburner Staging & DPC vs Fan-Curve Persistence (`afterburner_profile.py`)

MSI Afterburner `Profiles\VEN_*.cfg` files require **`latin1` encoding, `\r\n` CRLF line endings, and zero blank lines between `[Section]` headers** (`MSIAfterburner.exe` must be terminated before writing `.cfg` files so tray exit does not overwrite edits):

- **`VFCurve` (`3224 B` = `6448` uppercase hex chars)**: `<3I` header `(0x00020000, 127, 0)` + `127 * <3f` float32 triples `(voltage_mv, default_base_mhz, delta_mhz)` + zero padding; set `CoreClkBoost=-502296` whenever `VFCurve` is non-uniform.
- **`SwAutoFanControlCurve` (`256 B` = `512` uppercase hex chars in `MSIAfterburner.cfg`)**: `<3I` header `(0x00010000, N, 0)` + `N * <2f` `(temp_c, speed_pct)` pairs + zero padding, paired with `SwAutoFanControl=1` and `SwAutoFanControlFlags=00000005h` (`0x01` periodic update + `0x04` VBIOS Firmware Control Mode, `0x02` zero-override kept `0` to prevent GDDR/VRM Zero-RPM heat soak; use **3 nodes** e.g. `35:42,55:72,68:100` so NVIDIA VBIOS hardware LUT tables and resident `/s` software fan control both accept the curve cleanly).
- **Complete Zero-DPC Sensor-Strip Specification (`--strip-sensor-polling` / `strip-sensor-polling`)**:
  Whenever resident `/s` fan persistence is used, `afterburner_profile.py` automatically creates an immutable `MSIAfterburner.cfg.bak` backup and strips MMIO/SMBus/MSR polling overhead inside `Profiles\MSIAfterburner.cfg`:
  - `HwPollPeriod=2000` (`2000 ms` interval instead of `100–1000 ms`);
  - `StartMinimized=1` (`StartWithWindows=1` added only when `--promote-startup` is explicitly passed);
  - `UnlockVoltageMonitoring=0` (strictly preserving `UnlockVoltageControl=1`);
  - `NormalizedTotalPowerMonitoring=0` in `[NVAPIHAL]` (and `[Settings]`);
  - Demoting every non-GPU-temperature entry in `Sources=` (`+Sensor` / `Sensor` -> `-Sensor`) while explicitly preserving `+GPU temperature` required by `SwAutoFanControlCurve`, and clearing `ShowInOSD=0` / `ShowInLCD=0` / `ShowInTray=0` on demoted `[Source ...]` sections.
- **Stage First (`Profile3` / `Profile4`), Promote `[Startup]` Last**:
  ```powershell
  python scripts/afterburner_profile.py unlock-buttons --slots 3,4
  python scripts/afterburner_profile.py write-profile --slot Profile3 --offset-mhz 330 --fracture-mhz 3330 --mem-offset-mhz 2400 --power-limit-pct 105 --fan-curve "35:42,55:72,68:100" --strip-sensor-polling --dry-run
  python scripts/afterburner_profile.py strip-sensor-polling --dry-run
  ```
  Pass `--promote-startup` **only** after the staged slot passes full `OCCT 3D Adaptive Variable` + `OCCT VRAM` validation.

### Reconciling Input-Lag DPC vs Fan-Curve Persistence (`generate-apply-task`)

| Cooling Configuration | Required Logon Command | DPC / Latency & Persistence Behavior |
| :--- | :--- | :--- |
| **VBIOS Hardware Auto Fans** (`--fan-mode vbios-auto`) | `MSIAfterburner.exe -Profile3 -q` | **Zero-DPC Apply-and-Exit**: Programs GPU VF curve, VRAM, and PowerLimit registers at logon and quits immediately (`0` resident `IOMap` / SMBus polling DPCs). |
| **Custom Software `SwAutoFanControlCurve`** (`--fan-mode software-curve`) | `MSIAfterburner.exe /s` *(via detached Scheduled Task)* | **Stripped-Sensor Resident Mode**: Exiting Afterburner allows GPU drivers to drop `FanCoolersGetControl` overrides. Launch `/s` via Task Scheduler (`schtasks /Run`) with `HwPollPeriod=2000` and non-GPU motherboard/CPU SMBus sensors unchecked to eliminate mouse/frame DPC spikes. |

---

## 4. Hybrid Workflows for AMD Radeon & Intel Arc

### 4.1 AMD Radeon (RDNA 2 / 3 / 4 — `ADLX`, Adrenalin & Afterburner `VEN_1002`)

On RDNA 2/3/4 GPUs, `Voltage Offset (mV)` shifts the entire boost curve upward in frequency at every voltage point. Lowering voltage without bounding maximum clock causes the **exact same partial-load 3D boost overshoot crash (`DXGI_ERROR_DEVICE_HUNG`)** seen on uncapped NVIDIA curves.

| Step | Parameter (`Adrenalin` / `ADLX` / `VEN_1002`) | Safe Engineering Rule & Guardrail |
| :--- | :--- | :--- |
| **1. Power & Thermal Envelope** | `Power Tuning (%)` = `+10%` to `+15%` | Monitor **GPU Hotspot (Junction)** (`<= 95–100 °C` hard ceiling; `Edge-to-Hotspot delta <= 20–25 °C`) and **VRAM Junction** (`<= 95 °C`). |
| **2. Partial-Load Ceiling Cap** | `Max Frequency (MHz)` = `Validated_Ceiling - 50 MHz` | **Mandatory before undervolting**: explicitly cap `Max Frequency` so cool-chip `20–50%` UE5/DX12 loads cannot boost past silicon Vmin when `-mV` offset is applied. Keep `Min Frequency` default or set per-game only (`Max - 150 MHz`) so desktop idle `P-states` still downclock. |
| **3. Iterative Undervolt** | `Voltage Offset` in **`-10` to `-15 mV` steps** | Typical daily stable band: `-25` to `-55 mV` (RDNA 3/4). Stop and step back `+15 mV` on any partial-load TDR or `OCCT 3D Adaptive` error. |
| **4. VRAM & `Fast Timing` ECC Check** | `+50 MHz` GDDR6 steps + `Fast Timing` toggle | GDDR6 link-level ECC masks errors by stalling transfers. Benchmark real bandwidth/FPS at every `+50 MHz` step and across `Default` vs `Fast Timing`; immediately revert if throughput plateaus or regresses (`> 1%` drop). |
| **5. Hotspot-Referenced Fan Curve** | `Zero RPM = Disabled` (optional) + 5-point PWM | Reference fan speed to **Hotspot Temperature** (not GPU Edge Temp) with smooth hysteresis to prevent fan hunting. |

---

### 4.2 Intel Arc (Alchemist & Battlemage — `IGCL` & Intel Graphics Software)

| Step | Parameter (`Intel Graphics Software` / `IGCL`) | Safe Engineering Rule & Guardrail |
| :--- | :--- | :--- |
| **1. Platform Prerequisite** | **`Resizable BAR = Enabled`** + `Above 4G Decoding` | Hard architectural requirement on Alchemist (`ACM-G10/G11`) and Battlemage (`BMG-G21`); verify in `audit_hardware.py` before touching clocks. |
| **2. Power & Thermal Cap** | `GPU Power Limit` within cooler budget | Keep sustained GPU Core & GDDR6 temperatures `<= 85 °C`. |
| **3. VF / Performance Boost Offset** | Frequency / Voltage Offset (`+25 MHz` or `-10 mV` steps) | Step conservatively via Intel Graphics Software or `IGCL` (`ControlLib.dll` `ctlOverclock*`), verifying that light-load boost bins do not overshoot stable peak MHz. |
| **4. GDDR6 Bandwidth Verification** | Memory speed offset (Battlemage / unlocked SKUs) | Apply the same monotonic bandwidth-gain gate to catch silent GDDR6 error-retry stalls. |

---

## 5. Universal 3D Engine & VRAM Gate (`OCCT`) + Optional REA DLL Analysis

### Final 3D & Full-Allocation VRAM Certification (All GPU Vendors)
Compute kernels alone cannot test rasterizers, RT cores, Vulkan descriptor pipelines, or `P0` 3D power states. Certify every NVIDIA, AMD, or Intel GPU profile with `OCCT` using isolated standalone gates followed by combined thermal soak:
```powershell
# 1. Standalone 3D Adaptive Variable (TestType="GpuUnreal", 20% -> 100%) — isolates shader/VF partial-load stability
python scripts/stress_orchestrator.py occt-core-cycle-config --profile gpu-3d-adaptive

# 2. Standalone VRAM (TestType="Vram", 80-90% allocation) — isolates full-framebuffer P0 GDDR6X/GDDR7 bit & thermal stability
python scripts/stress_orchestrator.py occt-core-cycle-config --profile gpu-vram --vram-percent 85

# 3. Combined 3D Adaptive + VRAM (TestType="Combined") — simultaneous core + framebuffer thermal/power soak
python scripts/stress_orchestrator.py occt-core-cycle-config --profile gpu-3d-vram --vram-percent 85

python scripts/stress_orchestrator.py parse-occt-crash
python scripts/stress_orchestrator.py check-whea
```
- **Standalone `gpu-3d-adaptive` (`TestType="GpuUnreal"`, Unreal Engine 5 Vulkan `Variable 20% -> 100%`)**: Sweeps every partial-load (`20–50%`) cool-chip VF bin up to `100%` power saturation without VRAM error ambiguity, catching light-load boost overshoots cleanly.
- **Standalone `gpu-vram` (`TestType="Vram"`, `80–90%` physical VRAM)**: Exercises nearly the entire framebuffer in true 3D `P0` clock state so any memory error is unambiguously attributed to VRAM rather than core VF.
- **Combined `gpu-3d-vram` (`TestType="Combined"`)**: Certifies final 24/7 stability under simultaneous GPU core + GDDR heat dump inside board power limits.

### Optional REA (`reverse-engineer-anything` MCP) Vendor DLL Inspection
When custom CLI automation is needed for undocumented driver generations or non-NVIDIA vendor DLLs (`nvapi64.dll` new `nvapi_QueryInterface` IDs, AMD `amdadlx64.dll` / `amdadlxx.dll`, or Intel `ControlLib.dll` `IGCL` structs):
1. Open the shipped vendor DLL **read-only** in **REA MCP** (`open_binary`, `search_strings`, `find_xrefs_to_name`, `procedure_pseudo_code`).
2. Recover exact struct version words (`(ver << 16) | sizeof(struct)`), array bounds, and privilege return codes before issuing any write call.
3. Wrap every hardware mutation in the mandatory **stock JSON backup + `25–45 s` isolated `--worker` subprocess watchdog** so any driver hang or TDR restores stock clocks automatically.
