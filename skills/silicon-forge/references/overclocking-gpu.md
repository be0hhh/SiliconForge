# Safe GPU Overclocking, VF-Curve Shaping, Fan Persistence & Multi-Vendor Workflows

## Table of Contents
1. [Core GPU Tuning Invariants & Pre-Existing Anti-Patterns](#1-core-gpu-tuning-invariants--pre-existing-anti-patterns)
2. [NVIDIA GeForce NVAPI 127-Point VF Physics (`gpu_nvidia_oc.py`)](#2-nvidia-geforce-nvapi-127-point-vf-physics-gpu_nvidia_ocpy)
   - [2.1 `nvapi64.dll` Binary Control & Masked Readback Surface](#21-nvapi64dll-binary-control--masked-readback-surface)
   - [2.2 The Four Mandatory GPU Physics Guardrails](#22-the-four-mandatory-gpu-physics-guardrails)
   - [2.3 Watchdog-Supervised Inline `nvcuda.dll` PTX & Masked Readback Workflow](#23-watchdog-supervised-inline-nvcudadll-ptx--masked-readback-workflow)
3. [MSI Afterburner Multi-GPU Discovery, Thermal-Blindness Safety & Live IPC (`afterburner_profile.py`)](#3-msi-afterburner-multi-gpu-discovery-thermal-blindness-safety--live-ipc-afterburner_profilepy)
4. [Hybrid Workflows for AMD Radeon & Intel Arc](#4-hybrid-workflows-for-amd-radeon--intel-arc)
   - [4.1 AMD Radeon (RDNA 2 / 3 / 4 — `ADLX`, Adrenalin & Afterburner `VEN_1002`)](#41-amd-radeon-rdna-2--3--4--adlx-adrenalin--afterburner-ven_1002)
   - [4.2 Intel Arc (Alchemist & Battlemage — `IGCL` & Intel Graphics Software)](#42-intel-arc-alchemist--battlemage--igcl--intel-graphics-software)
5. [Universal 3D Engine & VRAM Gate (`OCCT`), DX12 TDR Forensics & REA Analysis](#5-universal-3d-engine--vram-gate-occt-dx12-tdr-forensics--rea-analysis)
   - [5.1 Final 3D & Full-Allocation VRAM Certification (All GPU Vendors)](#51-final-3d--full-allocation-vram-certification-all-gpu-vendors)
   - [5.2 Real-Game DX12 / Aftermath Crash & `nvlddmkm` Event `153` Forensics (`diagnose-tdr`)](#52-real-game-dx12--aftermath-crash--nvlddmkm-event-153-forensics-diagnose-tdr)
   - [5.3 Optional REA (`reverse-engineer-anything` MCP) Vendor DLL Inspection](#53-optional-rea-reverse-engineer-anything-mcp-vendor-dll-inspection)

---

## 1. Core GPU Tuning Invariants & Pre-Existing Anti-Patterns

1. **Mandatory Tool & Stock Backup Gate**:
   - Run `python scripts/stress_orchestrator.py check-tools --json` first. Never certify a GPU overclock or undervolt as final-verified until `OCCT 3D Adaptive Variable (20% -> 100%)` and `OCCT VRAM (85%)` complete with `0` errors and `WHEA == 0`.
   - Capture an immutable stock snapshot (`python scripts/gpu_nvidia_oc.py backup --json` + `.bak` copies of MSI Afterburner `.cfg` files) before mutating any clock, voltage, or fan register.
2. **Eliminate the `CoreVoltageBoost = +100%` Power-Cap Trap**:
   - Pushing the Core Voltage `%` slider to `+100%` forces load voltage up by `15–30 mV` (`1.040 V -> 1.065 V`). Because dynamic power scales quadratically with voltage ($P \propto V^2 \cdot f$), overvolting hits `SwPowerCap` prematurely and *lowers* sustained 3D clocks.
   - Setting **`CoreVoltageBoost = 0%`** unlocks `+120` to `+165 MHz` higher sustained core boost inside the exact same board power envelope.
3. **Avoid Global `P0` Desktop Idle Lock**:
   - Keep global driver Power Management on **Normal / Adaptive** so desktop idle drops cleanly into `P8` (`< 15 W`), and apply *Prefer Maximum Performance* only per-application for latency-critical games.

---

## 2. NVIDIA GeForce NVAPI 127-Point VF Physics (`gpu_nvidia_oc.py`)

### 2.1 `nvapi64.dll` Binary Control & Masked Readback Surface

Consumer GeForce cards reject NVML clock-offset writes (`NVML_ERROR_NOT_SUPPORTED`). `scripts/gpu_nvidia_oc.py` pairs unprivileged NVML + NVAPI telemetry with elevated (`Administrator`, preventing `rc = -137` `NVAPI_INVALID_USER_PRIVILEGE`) `nvapi_QueryInterface` structs (header `@0x00 = (ver << 16) | size_bytes`):

| NVAPI Interface | QueryInterface ID | Ver / Size | Privilege | Critical Byte Offsets & Semantics |
| :--- | :---: | :---: | :---: | :--- |
| `ClockClientGetClockBoostMask` | `0x507B4B59` | `v1 / 6188 B` | Any | Bytes `[4:36]` (32-byte active domain bitmask, typically `132` set bits covering indices `0..131`) **must** be copied into `ClockBoostTable[4:36]` before **both** `Get` and `Set`. |
| `ClockClientGet/SetClockBoostTable` | `0x23F1B133` / `0x0733E009` | `v1 / 9248 B` | Any / **Admin** | `36 B` entries starting `@68`; signed `int32` delta (`kHz`) at `88 + i * 36`: `i = 0..126` = **127 Core VF points**; `i = 130` (`@4768`) = **VRAM `P0` (`kHz`)**; `i = 131` (`@4804`) = **VRAM `P2` (`kHz`)**. |
| `CoreVoltageBoostGet` / `Set` | `0x9DF23CA1` / `0xB9306D9B` | `v1 / 40 B` | Any / **Admin** | `int32` `%` voltage slider (`0..100`) at `@+4`; locked to **`0%`** by `gpu_nvidia_oc.py`. |
| `ClientPowerPoliciesGetInfo/Status/Set` | `0x34206D86` / `0x70916171` / `0xAD95F5ED` | `v1 / 184, 72 B` | Any / **Admin** | Power limit in millipercent (`100000` = `100.0%`, `105556` = `105.56%`) at `Status + 16` (`count = 1` at `+4`), clamped to hardware `GetInfo` bounds. |
| `GetCurrentVoltage` | `0x465F9BCF` | `v1 / 76 B` | Any | Live core voltage in **microvolts (`uV`)** as `u32` at `@+40` (`mV = uV / 1000.0`). |
| `ClientFanCoolersGetInfo` | `0xFB85B01E` | `v1 / 1580 B` | Any | `44 B` header (`count` `u32` at `@+8`) + `32 × 48 B` cooler entries (`cooler_id` at `44 + i * 48`, controller/policy flags, max RPM). |
| `ClientFanCoolersGetStatus` | `0x35AED5E8` | `v1 / 1704 B` | Any | `40 B` header (`count` `u32` at `@+4`) + `32 × 52 B` cooler entries (`cooler_id` at `40 + i * 52`, live `u32` RPM at `44 + i * 52`, min/max/current duty `%`). |
| `ClientFanCoolersGet/SetControl` | `0x814B209F` / `0xA58971A5` | `v1 / 1452 B` | Any / **Admin** | `44 B` header (`count` `u32` at `@+8`) + `32 × 44 B` cooler entries (`cooler_id` `@+0`, `level_pct` `@+4`, `control_mode` `@+8`: **`0` = Auto / VBIOS Firmware Control**, **`1` = Manual Software Duty `%`** with `>= 25%` thermal safety floor). |

> [!IMPORTANT]
> **Unmasked `ClockClientGetClockBoostTable` (`0x23F1B133`) Silent `rc = 0` All-Zero Readback Trap**: Calling `0x23F1B133` with only the 4-byte struct version header (`0x00012420`) and zeroed `[4:36]` mask bytes returns **`rc = 0` (`NVAPI_OK`)** while leaving all 127 core VF `delta_khz` fields and both `Mem P0` (`@4768`) / `Mem P2` (`@4804`) offsets filled with **`0`**! `gpu_nvidia_oc.py` always pre-populates `ClockBoostMask[4:36]` (`0x507B4B59`) before `GetClockBoostTable` and rejects all-zero `[4:36]` masks fail-closed in `unpack_clock_boost_table()`. Always verify live hardware state via `python scripts/gpu_nvidia_oc.py read-vf --verify-slot Profile3 --json` rather than ad-hoc unmasked `ctypes` calls.

---

### 2.2 The Four Mandatory GPU Physics Guardrails

Every curve produced by `gpu_nvidia_oc.py` (`apply-vf`, `sweep-vram`, `sweep-core`) and `afterburner_profile.py` (`write-profile`) enforces four silicon-physics invariants:

#### Guardrail 1 — The `P2 -> P0` GDDR6X / GDDR7 VRAM Guardband (`-400..-1200 MHz` Backoff)
- **Physics**: Whenever a CUDA compute context (`nvcuda.dll`) is active, NVIDIA drivers automatically downshift VRAM into **`P2` (`-200 MHz` effective clock below pure DX12/Vulkan 3D `P0`)**. Furthermore, GDDR6X/GDDR7 PAM3/PAM4 links execute hardware **ECC link retries** before failing hard, silently dropping effective `GB/s` bandwidth. On modern DX12 titles enabling **`GPUUploadHeaps = true` + PCIe Resizable BAR**, continuous CPU-to-VRAM PCIe DMA writes run concurrently with 3D `P0` + Frame Generation framebuffer traffic, compressing GDDR7 signal-integrity margin further.
- **Enforcement**: `sweep-vram` aborts and rolls back immediately if `median_gbps < best_gbps - 1.5 GB/s` (ECC regression), then subtracts a **`-400` to `-1200 MHz` `P2 -> P0` guardband** (`default -500 MHz` for standard raster; **`-900` to `-1000 MHz`** via `--p0-guardband-mhz 1000` for DX12 `GPUUploadHeaps` + ReBAR + GDDR7 workloads, e.g. stepping `+3000 MHz` CUDA `P2` max down to `+2000 MHz` 3D `P0`).

#### Guardrail 2 — Zero-Stretch Horizontal UV Plateau (Preventing 24% NAFLL Clock Stretching)
- **Physics**: Flattening an undervolt curve by setting bins `> cap_mv` to steep negative offsets (`-1000 MHz`) causes NVIDIA's Noise-Aware Frequency Locked Loop (**NAFLL**) to interpolate across the cliff during microsecond Vdroop, triggering severe **clock stretching** (`~24%` real shader throughput loss with `0` errors while NVML still reports unstretched MHz!).
- **Enforcement**: For all points `v_mv >= cap_mv`, set **`delta = target_mhz - base_mhz`**, producing a monotonically non-decreasing, strictly horizontal plateau (`Base(V) + Delta(V) == Target_MHz`) with zero negative cliff, verified via `sustained_score` throughput parity.

#### Guardrail 3 — Partial-Load 3D Boost Ceiling Clamp (`fracture_mhz - 90 MHz` Raster / `fracture_mhz - 200 MHz` DX12+Tensor)
- **Physics**: Under 100% torture load, `SwPowerCap` and `~70–76 °C` die temps pin the GPU around `~1.00–1.045 V`. Under **light/partial 3D load (`20–50%` — Unreal Engine 5 menus, skyboxes, scene transitions)**, power drops below `SwPowerCap` and the cool GPU boosts into upper factory voltage bins (`1.055–1.070+ V`), where a uniform `+350..+375 MHz` slider overshoots the silicon Vmin fracture wall (`VK_ERROR_DEVICE_LOST` / `DXGI_ERROR_DEVICE_HUNG`).
- **Enforcement**: Clamp `base_mhz + delta <= effective_ceiling` across all upper bins (`>= 1015 mV`), where `effective_ceiling = fracture_mhz - 90.0 MHz` in `raster` mode and **`fracture_mhz - 200.0 MHz`** in `dx12-tensor` mode.

#### Guardrail 4 — Mid-Voltage Knee (`795 -> 975 mV`) DX12 + DLSS 4 Tensor `Vmin` Ramp & Strict Monotonicity
- **Physics**: Pure FP32/INT32 CUDA (`shader_stress`) and pure Vulkan raster (`OCCT 3D Adaptive`) operate near `1.00–1.05 V` without firing Tensor `FP8/FP16` matrix units concurrently with DX12 Async Compute `Dispatch` queues. In modern games combining **DLSS 4 Transformer (`FP8/FP16` Tensor Cores) + DLSS Frame Generation + DX12 Async Compute + NVIDIA Reflex Boost**, concurrent SM + Tensor + Async Compute execution pulls steeper localized `dI/dt` Vdroop while FrameGen/Reflex transitions sweep **`850–965 mV` mid-voltage knee bins**. Applying a flat high-voltage `+300..+350 MHz` offset across `800–965 mV` imposes an unsustainable `+12%..+25%` relative clock jump at low voltage margin, triggering `DXGI_ERROR_DEVICE_HUNG` (`0x887A0006`) / `nvlddmkm` Event `153` around `920–960 mV` (`2940–3060 MHz`) even when `3240 MHz @ 1.03 V` passes synthetic raster stress.
- **Enforcement (`--workload-mode dx12-tensor` / `--entry-offset-mhz`)**: Shape all 127 VF points across four smooth zones followed by a strict `1 kHz` (`round(..., 3)`) monotonicity pass:
  1. **`v_mv < 770 mV` (Idle & Video Decode Lock)**: `delta = 0.0 MHz`.
  2. **`770 mV <= v_mv < 795 mV` (Smooth Entry Ramp)**: `delta = entry_offset_mhz * ((v_mv - 770.0) / 25.0)` (where `entry_offset_mhz` defaults to `0.60 * offset_mhz` in `dx12-tensor`, e.g. `+135 MHz` entry for `+225 MHz` peak).
  3. **`795 mV <= v_mv < 975 mV` (Proportional Mid-Knee Voltage-Margin Ramp)**: `delta = entry_offset_mhz + (offset_mhz - entry_offset_mhz) * ((v_mv - 795.0) / 180.0)`, protecting `850–965 mV` Tensor + Async Compute bins from Vmin droop starvation.
  4. **`v_mv >= 975 mV` (Peak Load + Ceiling / UV Plateau Clamp)**: `delta = min(offset_mhz, effective_ceiling - base_mhz)` (with `effective_ceiling = fracture_mhz - 200.0 MHz` in `dx12-tensor`).
  5. **Strict 127-Point Monotonicity Invariant**: Enforce `F(V_i) >= F(V_{i-1})` across all `i = 0..126` after `1 kHz` quantization so zero negative frequency cliffs exist anywhere on the curve.

---

### 2.3 Watchdog-Supervised Inline `nvcuda.dll` PTX & Masked Readback Workflow

`bench`, `sweep-vram` and `sweep-core` first load the PTX and resolve all kernels in a separate worker without writing or restoring NVAPI state. An unsupported target (e.g. Turing with `sm_80`), driver failure, or timeout aborts before tuning. Do not retry at higher power. Sweeps require a single physical NVIDIA GPU, a backup made on that GPU and a matching index; `--max-power-limit` is opt-in. A failed measurement process is not a measured frequency ceiling.

**Turing (compute capability 7.5) — experimental, not an OC preset.** With consent, `python scripts/gpu_nvidia_oc.py probe-cuda --turing` asks the driver to JIT the same PTX 8.0 kernels for `sm_75` and resolve their symbols. It does not launch them or change settings. Only after a successful probe, at verified stock settings and with separate stress-test approval, `bench --turing` may exercise the kernels. This path never writes NVAPI state, including rollback, and does not accept a backup. Neither sweep accepts this target. Buffer size is per buffer; two buffers and an error counter must fit in currently available device memory. Offline tests cover routing and sizing, not hardware correctness.

All live NVAPI sweeps run hardware mutations in the parent supervisor while executing inline `.version 8.0 .target sm_80` PTX kernels in a child `--worker` subprocess bounded by a **`25–45 s` watchdog timeout** (restoring `nvapi_stock_backup.json` automatically on timeout, TDR `CUDA rc=999`, or worker errors):

1. **Read-Only Recon, Masked VF Readback & Mandatory Stock Backup**:
   ```powershell
   python scripts/gpu_nvidia_oc.py telemetry --json
   python scripts/gpu_nvidia_oc.py read-vf --json
   python scripts/gpu_nvidia_oc.py backup --out nvapi_stock_backup.json --json
   ```
2. **VRAM Sweep (128-Bit SplitMix64 XOR/NOT + ECC Bandwidth Check + `P2->P0` Guardband)** *(Elevated Admin Shell)*:
   ```powershell
   python scripts/gpu_nvidia_oc.py sweep-vram --backup nvapi_stock_backup.json --guardband-mhz 1000 --out vram_sweep.json --json
   ```
3. **Core Sweep (FP32 FMA+SFU+INT32 Golden-Hash Stretch Check + Light/4ms/Heavy `dI/dt` Vdroop Slam)** *(Elevated Admin Shell)*:
   ```powershell
   python scripts/gpu_nvidia_oc.py sweep-core --backup nvapi_stock_backup.json --workload-mode dx12-tensor --mem-offset-mhz <P0_SAFE_MHZ> --out core_sweep.json --json
   ```
4. **Dry-Run / Direct DX12-Tensor Curve Application, Slot Parity Readback, or Instant Stock Rollback**:
   ```powershell
   python scripts/gpu_nvidia_oc.py apply-vf --offset-mhz 225 --fracture-mhz 3320 --workload-mode dx12-tensor --cuda-p2-max-mhz 3000 --p0-guardband-mhz 1000 --dry-run --json
   python scripts/gpu_nvidia_oc.py read-vf --verify-slot Profile3 --json
   python scripts/gpu_nvidia_oc.py fan-control --duty-pct 72 --dry-run --json
   python scripts/gpu_nvidia_oc.py restore --backup nvapi_stock_backup.json --restore-fan-auto --json
   ```

---

## 3. MSI Afterburner Multi-GPU Discovery, Thermal-Blindness Safety & Live IPC (`afterburner_profile.py`)

MSI Afterburner `Profiles\VEN_*.cfg` files require **`latin1` encoding, `\r\n` CRLF line endings, and zero blank lines between `[Section]` headers**, written atomically via sibling `.tmp` + `os.fsync()` + `os.replace()` after testing real NTFS ACL writeability via `open("r+b")` (never trusting `os.access(os.W_OK)`, which falsely returns `True` on `Program Files (x86)` for non-elevated Windows tokens).

### Multi-GPU Discovery Trap (`VEN_0000` Placeholder & `VEN_1002` AM5 iGPU Ranking)
On AMD AM5 (`7000/9000`) desktops with an NVIDIA GeForce dGPU, `Profiles\` commonly contains three `VEN_*.cfg` files whose alphabetical order is **`"VEN_0000" < "VEN_1002" < "VEN_10DE"`**:
1. `VEN_0000&DEV_0000&...&BUS_0...cfg` — Afterburner's uninitialized fallback file (`[Startup]` only, no `[Defaults]` or `[Profile1..5]`, often holding stale offsets).
2. `VEN_1002&DEV_164E&...&BUS_107...cfg` (`126 B`) — integrated AMD Raphael/Granite Ridge iGPU stub without `VFCurve`.
3. `VEN_10DE&DEV_...&BUS_1...cfg` (`~50 KB`) — the discrete NVIDIA GPU containing `[Defaults].VFCurve` and `[Profile1..5]`.

`afterburner_profile.py` (`--vendor auto|nvidia|amd|intel`) hard-excludes `VEN_0000`/`DEV_0000` placeholders, ranks discrete PCIe (`&BUS_1..99`) profiles with `[Defaults].VFCurve` and full `[Profile1..5]` sections ahead of iGPU stubs, and automatically synchronizes `VEN_0000` `[Startup]` whenever `--promote-startup` is passed.

### Eliminating the Thermal-Blindness Fan Trap (`SwAutoFanControl=1` + `HwPollPeriod=60000`)
- **The Failure Mode**: Extreme "zero-DPC" tweaks that set `HwPollPeriod=60000` (`60,000 ms`), `FanSync=0`, or disable `-GPU temperature` inside `Sources=` while `SwAutoFanControl=1` is active lock NVAPI `FanCoolers` into manual software duty at static idle RPM (`~30–42%`), completely blinding the fan curve to rapid GPU die/hotspot heating (`dVmin/dT > 0`) when 3D + Tensor load begins.
- **Mandatory Invariant**: Whenever `SwAutoFanControl=1` (`SwAutoFanControlCurve` `256 B` / `512` hex chars, `SwAutoFanControlFlags=00000005h`) is active, `afterburner_profile.py` (`inspect`, `strip-sensor-polling`, and `write-profile` — even with `--no-strip-sensor-polling`) enforces **`HwPollPeriod=1000..2000` (`2000 ms` zero-DPC default), active `+GPU temperature` in `Sources=`, and `FanSync=1`**, while demoting all non-GPU SMBus/MSR sensors (`-CPU*`, `-Power`, `-Framerate`), `UnlockVoltageMonitoring=0` (preserving `UnlockVoltageControl=1`), and `NormalizedTotalPowerMonitoring=0`.

### Non-Admin Staging (`--stage-dir`), Slot Validation & Two-Step Live IPC Apply (`apply-live`)
1. **Inspect, Unlock & Stage into `Profile3` / `Profile4` (or Non-Admin `--stage-dir`)**:
   ```powershell
   python scripts/afterburner_profile.py inspect --vendor nvidia --json
   python scripts/afterburner_profile.py unlock-buttons --slots 3,4 --json
   python scripts/afterburner_profile.py write-profile --slot 3 --offset-mhz 225 --fracture-mhz 3320 --workload-mode dx12-tensor --mem-offset-mhz 2000 --power-limit-pct 105 --fan-curve "35:42,55:72,68:100" --strip-sensor-polling --dry-run --json
   ```
   *(If running in a non-elevated shell, pass `--stage-dir <scratch_dir>` to read live `Profiles\*.cfg` and stage verified files atomically without UAC failure.)*
2. **Apply Live Over Single-Instance IPC & Verify Masked Hardware Readback**:
   - Launching `MSIAfterburner.exe /s` alone loads **`[Startup]`**, leaving an unpromoted `[Profile3]` unapplied! Conversely, passing `-Profile3 -q` exits Afterburner and drops software fan control back to VBIOS Zero-RPM.
   - `apply-live --slot 3 --resident-fan` starts `/s` via the existing `MSIAfterburner` Scheduled Task (`schtasks /Run`, or direct detached process), waits **`1.5 s`** for IPC mutex initialization, and dispatches `MSIAfterburner.exe -Profile3` (**strictly without `-q`**) so all 127 NVAPI VF deltas update immediately while the `/s` fan daemon remains resident:
     ```powershell
     python scripts/afterburner_profile.py apply-live --slot 3 --resident-fan --json
     python scripts/gpu_nvidia_oc.py read-vf --verify-slot Profile3 --json
     ```
   - Pass `--promote-startup` **only** after `OCCT` + real DX12/Tensor gaming validation passes with `0` errors.

| Cooling Configuration | Logon / Live Apply Strategy | DPC / Latency & Persistence Behavior |
| :--- | :--- | :--- |
| **VBIOS Hardware Auto Fans** (`--no-resident-fan` / `--fan-mode vbios-auto`) | `MSIAfterburner.exe -Profile3 -q` | **Zero-DPC Apply-and-Exit**: Programs GPU VF curve, VRAM, and PowerLimit registers and quits immediately (`0` resident `IOMap` / SMBus polling DPCs). |
| **Custom Software `SwAutoFanControlCurve`** (`--resident-fan` / `--fan-mode software-curve`) | `/s` (`schtasks /Run /TN "MSIAfterburner"`) + `1.5 s` + `MSIAfterburner.exe -Profile3` *(no `-q`)* | **Stripped-Sensor Resident Mode**: Retains software fan curve with `HwPollPeriod=2000`, `FanSync=1`, and *only* `+GPU temperature` enabled (`0` motherboard/CPU SMBus DPC spikes) while programming staged `Profile3` over IPC. |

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

## 5. Universal 3D Engine & VRAM Gate (`OCCT`), DX12 TDR Forensics & REA Analysis

### 5.1 Final 3D & Full-Allocation VRAM Certification (All GPU Vendors)

Compute kernels alone cannot test rasterizers, RT/Tensor pipelines, Vulkan/DX12 descriptor heaps, or `P0` 3D power states. Certify every NVIDIA, AMD, or Intel GPU profile with `OCCT` using isolated standalone gates followed by combined thermal soak:
```powershell
# 1. Standalone 3D Adaptive Variable (TestType="GpuUnreal", 20% -> 100%) — isolates shader/VF partial-load stability
python scripts/stress_orchestrator.py occt-core-cycle-config --profile gpu-3d-adaptive --json

# 2. Standalone VRAM (TestType="Vram", 80-90% allocation) — isolates full-framebuffer P0 GDDR6X/GDDR7 bit & thermal stability
python scripts/stress_orchestrator.py occt-core-cycle-config --profile gpu-vram --vram-percent 85 --json

# 3. Combined 3D Adaptive + VRAM (TestType="Combined") — simultaneous core + framebuffer thermal/power soak
python scripts/stress_orchestrator.py occt-core-cycle-config --profile gpu-3d-vram --vram-percent 85 --json

python scripts/stress_orchestrator.py parse-occt-crash --json
python scripts/stress_orchestrator.py check-whea --json
```

### 5.2 Real-Game DX12 / Aftermath Crash & `nvlddmkm` Event `153` Forensics (`diagnose-tdr`)

When a DirectX 12 game crashes with `DXGI_ERROR_DEVICE_REMOVED` (`0x887A0005`) / `DXGI_ERROR_DEVICE_HUNG` (`0x887A0006`):
1. **Eliminate CPU / DDR5 / PCIe Hardware Faults First**: Run `python scripts/stress_orchestrator.py check-whea --json` (`whea_count_since_boot == 0` rules out CPU/PCIe machine-check resets).
2. **Decode Raw XML `nvlddmkm` & `LiveKernelEvent` Payloads (`diagnose-tdr`)**:
   - On modern NVIDIA drivers, Windows `Get-WinEvent` frequently returns an **empty `.Message` string (`""`)** for `nvlddmkm` Event ID `153` (and `13`/`14`) because the localized message table is unregistered; the true fault strings (`"\Device\Video3"`, `"Error occurred on GPUID: 100"`, binary word `0x00000099`) and `Windows Error Reporting` `LiveKernelEvent 141` / `117` codes reside inside `$_.Properties` and `$_.ToXml()` `<EventData>`.
   - Run `diagnose-tdr` (passing optional `--crash-core-mhz <MHZ>` from the game crash archive or NVIDIA Aftermath dump):
     ```powershell
     python scripts/gpu_nvidia_oc.py diagnose-tdr --hours 24 --crash-core-mhz 3056 --json
     ```
3. **Map Crash Clock to Active VF Bin & Remediate**:
   - `diagnose-tdr` reads the live masked NVAPI `ClockBoostTable` merged with `[Defaults].VFCurve` and matches `crash_core_mhz` to `(idx, v_mv, stock_base_mhz, live_delta_mhz)`:
     - **`800–975 mV` (`mid_knee_dx12_tensor_vmin_droop`)**: Classic DLSS 4 Transformer + FrameGen + DX12 Async Compute mid-knee Vmin droop -> rebuild with `--workload-mode dx12-tensor` (`795 -> 975 mV` proportional ramp + `fracture - 200 MHz` ceiling) and verify `MSIAfterburner.cfg` has `HwPollPeriod <= 2000` with `+GPU temperature` enabled.
     - **`>= 1015 mV` (`top_bin_partial_load_overshoot`)**: Menu/skybox light-load boost spike -> lower `--fracture-mhz` / `--ceiling-mhz`.
     - **Concurrent `GPUUploadHeaps` + High GDDR7 Offset (`> +2100 MHz`)**: Widen `--p0-guardband-mhz` to `900..1000` MHz (`+2000 MHz` P0).

### 5.3 Optional REA (`reverse-engineer-anything` MCP) Vendor DLL Inspection
When custom CLI automation is needed for undocumented driver generations or non-NVIDIA vendor DLLs (`nvapi64.dll` new `nvapi_QueryInterface` IDs, AMD `amdadlx64.dll` / `amdadlxx.dll`, or Intel `ControlLib.dll` `IGCL` structs):
1. Open the shipped vendor DLL **read-only** in **REA MCP** (`open_binary`, `search_strings`, `find_xrefs_to_name`, `procedure_pseudo_code`).
2. Recover exact struct version words (`(ver << 16) | sizeof(struct)`), array bounds, and privilege return codes before issuing any write call.
3. Wrap every hardware mutation in the mandatory **stock JSON backup + `25–45 s` isolated `--worker` subprocess watchdog** so any driver hang or TDR restores stock clocks automatically.
