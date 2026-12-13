# CPU Topology Classification & BIOS / Windows Scheduling Matrix

## Table of Contents
1. [Architecture Classification Overview](#1-architecture-classification-overview)
2. [Dual-CCD Asymmetric 3D V-Cache (`dual_ccd_x3d`)](#2-dual-ccd-asymmetric-3d-v-cache-dual_ccd_x3d)
   - [The 4-Pillar Synchronization Contract](#21-the-4-pillar-synchronization-contract)
   - [Heterogeneous `SUB_PROCESSOR` Reference GUIDs](#22-heterogeneous-sub_processor-reference-guids)
   - [Diagnostic Traps & False Positives](#23-diagnostic-traps--false-positives)
   - [Live Per-Core Parking Verification](#24-live-per-core-parking-verification)
3. [Single-CCD 3D V-Cache (`single_ccd_x3d`)](#3-single-ccd-3d-v-cache-single_ccd_x3d)
   - [Migrated-OS Stale `amd3dvcache` Cleanup](#31-migrated-os-stale-amd3dvcache-cleanup)
4. [Symmetric AMD Ryzen (`symmetric_ryzen`)](#4-symmetric-amd-ryzen-symmetric_ryzen)
5. [Intel Hybrid P+E Architecture (`intel_hybrid`)](#5-intel-hybrid-pe-architecture-intel_hybrid)
6. [Intel Monolithic Architecture (`intel_monolithic`)](#6-intel-monolithic-architecture-intel_monolithic)
7. [Universal UEFI / BIOS Topology Sanity Checks](#7-universal-uefi--bios-topology-sanity-checks)

---

## 1. Architecture Classification Overview

`scripts/audit_hardware.py` classifies the host processor into one of five deterministic topology classes using `Win32_Processor`, PnP `ACPI\AMDI0101`, and the Windows boot ACPI CPPC capability log (`Microsoft-Windows-Kernel-Processor-Power` Event ID `55`). Never apply a power scheme, core-parking rule, or Game Bar tweak before verifying `cpu.classification`.

| Class ID | Representative SKUs | Detection Signature | Asymmetric Cache / IPC? | Required Gaming Power Scheme | Scheduler & Driver Strategy |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`dual_ccd_x3d`** | Ryzen 9 `7900X3D`, `7950X3D`, `9900X3D`, `9950X3D` | `AuthenticAMD`, `Name` matches `X3D`, `Cores >= 12` (or SKU `7900/7950/9900/9950X3D`), `L3CacheSize == 131072` KB (96 MB CCD0 + 32 MB CCD1) | **Yes**: CCD0 has 96 MB 3D V-Cache; CCD1 has ~300–500 MHz higher boost (`HighestPerf` ~178–195% vs ~137–166% on CCD0) | **`Balanced` (`381b4222-f694-41f0-9685-ff5bb260df2e`) MANDATORY** (`ActiveOverlayAcPowerScheme` must NOT be `Best Performance`) | **4-Pillar Sync**: BIOS CPPC `Auto`/`Driver` (`ACPI\AMDI0101`) + `amd3dvcache` (Session 0 + Session 1) & `AmdPpkg` + `Balanced` (`CPMINCORES1 = 0%`) + Game Bar KGL (`GameDVR_Enabled = 1`, `AppCaptureEnabled = 0`). |
| **`single_ccd_x3d`** | Ryzen `5600X3D`, `5700X3D`, `5800X3D`, `7500X3D`, `7600X3D`, `7800X3D`, `9800X3D` | `AuthenticAMD`, `Name` matches `X3D`, `Cores <= 8`, `L3CacheSize == 98304` KB (unified 96 MB L3) | **No**: All physical cores share the single 96 MB 3D V-Cache CCD | **`Balanced` (`381b4222-...`)** recommended (preserves LPI C-States & max PBO boost) | **No cross-CCD parking.** Must verify no stale `amd3dvcacheSvc` remains active from a previous Dual-CCD CPU on a migrated OS install. Keep `AmdPpkg` + Game Mode ON. |
| **`symmetric_ryzen`** | Ryzen `5600X`–`5950X`, `7600X`–`7950X`, `9600X`–`9950X` | `AuthenticAMD`, `Name` does not match `X3D`, `L3CacheSize` `32768` or `65536` KB | **No**: Symmetric L3 per CCD; CPPC2 `HighestPerf` ranks fastest silicon cores | `Balanced` (gaming / single-thread PBO) or `High Performance` (`ContentAI` all-core compute) | `amd3dvcache` must remain inactive. Rely on ACPI CPPC2 Preferred Cores (`Event 55`), LPI C-States, and `AMD.Power.Processor.2.ppkg`. |
| **`intel_hybrid`** | 12th–14th Gen (`i5/i7/i9-12xxx/13xxx/14xxx`) & Core Ultra 200S (`245K`, `265K`, `285K`) | `GenuineIntel`, `Event 55` exposes `>1` distinct `EfficiencyClass` (`0` = E-cores, `1` = P-cores) or hybrid SKU signature | **Yes**: Heterogeneous P-cores vs E-cores (and LP E-cores on mobile/tile SKUs) | **`Balanced` (`381b4222-...`) MANDATORY** on Windows 11 | Windows 11 Hardware Guided Scheduling (Intel Thread Director) + Intel DTT / Intel APO. Forcing `High Performance` or `CPMINCORES = 100%` globally breaks E-core containment and reduces P-core thermal/TVB headroom. |
| **`intel_monolithic`** | 10th/11th Gen Core (`10900K`, `11900K`), non-hybrid i3/i5, Xeon workstation | `GenuineIntel`, single `EfficiencyClass` (`0`) across all cores | **No**: Homogeneous ISA and cache hierarchy | `Balanced` (general / Turbo C-states) or `High Performance` (sustained workstation) | Keep C-States enabled in UEFI when relying on max Turbo Boost ratios; verify PCI MSI mode on GPU/HDA/NVMe controllers. |

---

## 2. Dual-CCD Asymmetric 3D V-Cache (`dual_ccd_x3d`)

On `7900X3D`, `7950X3D`, `9900X3D`, and `9950X3D`, cross-CCD cache coherence penalties across the Infinity Fabric introduce severe frame-time variance if game threads spill onto CCD1. Conversely, locking CCD1 off permanently in UEFI sacrifices half the CPU's multi-threaded throughput for shader compilation, code builds, and background tasks.

### 2.1 The 4-Pillar Synchronization Contract

Dynamic CCD1 core parking during gameplay (while keeping all 16/12 physical cores available on the desktop) requires all four subsystems active simultaneously:

1. **Pillar 1 — UEFI CPPC & ACPI Exposure (`ACPI\AMDI0101\0`)**:
   - **UEFI Setting**: `CPPC Dynamic Preferred Cores` = **`Auto`** or **`Driver`** (never `Frequency`, which prefers CCD1's higher boost clock and steers games *away* from 3D V-Cache; avoid static `Cache` on hybrid dev/gaming systems).
   - **UEFI Setting**: `Global C-State Control` = **`Enabled`** (confirmed in Windows via `Kernel-Processor-Power` Event `55` reporting `Idle state type: ACPI Idle (LPI) States`).
   - **Live OS Verification**: PnP device `ACPI\AMDI0101\0` (*AMD 3D V-Cache Performance Optimizer*) must exist with `Status = OK`.
2. **Pillar 2 — Ring-0 Chipset Drivers & Two-Session Service Pair**:
   - **Kernel Drivers (`Running`)**: `amd3dvcache`, `AmdAppCompat`, `AmdPpkg`, `AmdPPM`, `amdwps` (`StartMode = Boot`).
   - **Session 0 Services (`Running / Automatic`)**: `amd3dvcacheSvc`, `AmdAppCompatSvc`, `AmdPpkgSvc`.
   - **Session 1 Foreground Agent**: `amd3dvcacheUser.exe` **must be running in the interactive desktop session (`SessionId >= 1`)**. It monitors foreground game window focus and signals `amd3dvcacheSvc` / `amd3dvcache.sys` to flip CPPC dynamic ranking and park CCD1.
3. **Pillar 3 — `Balanced` Power Plan Without `Best Performance` Overlay**:
   - Active power scheme must be **`Balanced` (`381b4222-f694-41f0-9685-ff5bb260df2e`)**.
   - **Windows 11 Power Mode Overlay Trap**: Even when `powercfg /getactivescheme` reports `Balanced`, setting Windows 11 *Settings -> System -> Power -> Power Mode* to **Best Performance** writes `ActiveOverlayAcPowerScheme = ded574b5-45a0-4f42-8737-46345c09c238` under `HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes`. That overlay overrides `CPMINCORES1` and **blocks CCD1 core parking**. `ActiveOverlayAcPowerScheme` must remain empty/default or `961cc777-2547-4f9d-8174-7d86181b8a7a` (*Better Performance*).
4. **Pillar 4 — Surgical Xbox Game Bar KGL Decoupling**:
   - `amd3dvcache` relies on Xbox Game Bar's KGL (Known Game List) detection (`Microsoft.XboxGamingOverlay` + `GamingServices`).
   - Generic "debloat" scripts that set `GameDVR_Enabled = 0`, set `HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR\AllowGameDVR = 0`, or uninstall `Microsoft.XboxGamingOverlay` **break X3D game detection and prevent CCD1 parking**.
   - **Decoupled Zero-Overhead Configuration**:
     - `HKCU:\Software\Microsoft\GameBar\AutoGameModeEnabled = 1` (`DWord`)
     - `HKCU:\Software\Microsoft\GameBar\AllowAutoGameMode = 1` (`DWord`)
     - `HKCU:\System\GameConfigStore\GameDVR_Enabled = 1` (`DWord`, with `AllowGameDVR` policy unset or `1`)
     - `HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR\AppCaptureEnabled = 0` (`DWord`)
     - `HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR\HistoricalCaptureEnabled = 0` (`DWord`)

### 2.2 Heterogeneous `SUB_PROCESSOR` Reference GUIDs

Under `SCHEME_CURRENT` (`Balanced`) and subgroup `SUB_PROCESSOR` (`54533251-82be-4824-96c1-47b60b740d00`), healthy Dual-CCD X3D behavior enforces:

| Setting Alias | GUID | Healthy AC Value | Technical Purpose |
| :--- | :--- | :--- | :--- |
| **`CPMINCORES`** | `0cc5b647-c1df-4637-891a-dec35c318583` | `100%` (`0x64`) | Keeps Efficiency Class 0 (preferred V-Cache CCD0 during games) unparked for instant thread wakeup. |
| **`CPMINCORES1`** | `0cc5b647-c1df-4637-891a-dec35c318584` | **`0%` (`0x00`)** | **Critical**: Permits Efficiency Class 1 (non-preferred frequency CCD1 during games) to park 100% of its cores. |
| **`CPMAXCORES` / `1`** | `ea062031-0e34-4ff1-9b6d-eb1059334028` / `...29` | `100%` (`0x64`) | Allows all cores across both CCDs to unpark under heavy multi-threaded desktop/compilation loads. |
| **`HETEROPOLICY`** | `7f2f5cfa-f10c-4823-b5e1-e93ae85f46b5` | `4` (`0x04`) | Enables Windows heterogeneous scheduling policy 4 configured by `AMD.Power.Processor.2.ppkg`. |
| **`SCHEDPOLICY`** | `93b8b6dc-0698-4d1c-9ee4-0644e900c85d` | `5` (`0x05`) | Automatic long-running thread placement across heterogeneous classes. |
| **`SHORTSCHEDPOLICY`** | `bae08b81-2d5e-4688-ad6a-13243356654b` | **`2` (`0x02`)** | *Prefer performant processors*: steers short background OS bursts onto high-clock CCD1, keeping 3D V-Cache CCD0 clean. |
| **`HETEROCONTAINMENT`** | `60fbe21b-efd9-49f2-b066-8674d8e9f423` | `1` (`0x01`) | Contains game worker threads inside the active preferred CCD unless capacity saturates. |
| **`IDLEDISABLE`** | `5d76a2ca-e8c0-402f-a133-2158492d58ad` | **`0` (`0x00`)** | **Never set to `1`**: disabling processor idle states prevents C-state entry, ruining PBO boost and thermals. |

### 2.3 Diagnostic Traps & False Positives

1. **BIOS `"X3D Turbo Mode"` / `"Turbo Game Mode"` Trap**:
   - Many motherboard firmwares expose a 1-click *"X3D Turbo Mode"* toggle that disables SMT (`Logical == Cores`) and/or disables CCD1 completely (turning a 16C/32T `7950X3D`/`9950X3D` into an 8C/8T chip, or an 8C/16T `9800X3D` into 8C/8T).
   - `audit_hardware.py` checks `smt_intact: Logical == 2 * Cores` and SKU core count (`x3d_turbo_mode_trap`). Keep SMT and both CCDs enabled in UEFI; the 4-pillar Windows pipeline already isolates games onto CCD0 without crippling shader compilation or workstation tasks.
2. **False `IsInstalled = False` from `Get-ProvisioningPackage`**:
   - Running `Get-ProvisioningPackage -AllInstalledPackages` in a non-elevated shell (or after OS provisioning handoff) routinely reports `IsInstalled = False` for `AMD.Power.Processor.2.Settings`, and `HKLM:\SYSTEM\CurrentControlSet\Services\AmdPpkgSvc\LastCpu` may display `0 Core(s)`.
   - **Authoritative Check**: Query `Microsoft-Windows-Provisioning-Diagnostics-Provider/Admin` for Event IDs `10`, `11`, and `20` confirming `AMD.Power.Processor.2.ppkg` and `AMD.Power.NVMe.ppkg` completed `PowerSettings` provisioning.
3. **Why User-Mode Affinity Pollers (`CPUSetSetter` / `Process Lasso`) Fail Under Kernel Anti-Cheat**:
   - Kernel anti-cheats (**Riot Vanguard `vgk.sys`**, **EasyAntiCheat**, **BattlEye**, **RICOCHET**) register `ObRegisterCallbacks` object callbacks that strip `PROCESS_SET_INFORMATION` / `PROCESS_ALL_ACCESS` handle rights from user-mode processes.
   - Calls to `SetProcessDefaultCpuSets` or `SetProcessAffinityMask` from user-mode daemons silently fail with `ACCESS_DENIED` while burning background handle-polling CPU. Always use the Ring-0 `amd3dvcache.sys` + CPPC + Game Bar pipeline for anti-cheat titles.
4. **False `AMD PCI Device Driver: Fail` in Chipset Installer Logs**:
   - When Windows Update has already installed a newer `AMD PCI` inbox driver (`DriverVersion` newer than the MSI bundle) and `ConfigManagerErrorCode == 0`, the installer skips downgrading and writes `Fail` in `AMD_Chipset_Software_Install_Summary.txt`. Verify PnP `Status == OK` rather than forcing unnecessary driver rollbacks.

### 2.4 Live Per-Core Parking Verification

```powershell
Get-CimInstance Win32_PerfFormattedData_Counters_ProcessorInformation |
    Where-Object { $_.Name -match '^0,' } |
    Sort-Object { [int]($_.Name -split ',')[1] } |
    Select-Object Name, PercentProcessorTime, PercentProcessorPerformance, ParkingStatus
```

- **Desktop / Idle**: All logical threads (`0,0`..`0,31` on 16C/32T) report `ParkingStatus = 0`, with short desktop bursts preferentially boosting on CCD1 (`0,16`..`0,31`).
- **Foreground Game Active**: CCD1 threads (`0,16`..`0,31`) transition to `ParkingStatus = 1`, confining game threads to the 96 MB 3D V-Cache CCD0 (`0,0`..`0,15`).

---

## 3. Single-CCD 3D V-Cache (`single_ccd_x3d`)

Processors such as Ryzen 7 `5700X3D`, `5800X3D`, `7800X3D`, `9800X3D`, and Ryzen 5 `5600X3D` / `7600X3D` have a single unified CCD where every core shares the 96 MB L3 3D V-Cache pool.

- **Power Plan**: Use **`Balanced` (`381b4222-...`)** with `Global C-State Control = Enabled` in UEFI so idle cores enter LPI C-states and active gaming cores reach maximum PBO boost clocks.
- **SMT Check**: Verify `Logical == 2 * Cores` (e.g., `8C/16T` on `7800X3D`/`9800X3D`). Disable BIOS *"X3D Turbo Mode"* if it stripped SMT down to `8C/8T`, unless specifically A/B testing an older 4–6 thread DX11 title.
- **Game Bar**: Unlike Dual-CCD X3D, Single-CCD X3D does not need cross-CCD parking; however, keeping `AutoGameModeEnabled = 1` with `AppCaptureEnabled = 0` remains optimal for Windows Game Mode background-update suppression.

### 3.1 Migrated-OS Stale `amd3dvcache` Cleanup

A common pitfall occurs when a user upgrades or swaps from a Dual-CCD Ryzen (`7900X3D`/`7950X3D`/`9950X3D`) to a Single-CCD X3D (`7800X3D`/`9800X3D`) **without reinstalling Windows**:
- Residual `amd3dvcacheSvc` / `amd3dvcache.sys` remaining active on the migrated OS can misclassify cores and **erroneously park half of the single CCD during games**.
- `audit_hardware.py` flags `stale_amd3dvcache_warning: true` whenever `amd3dvcacheSvc` is `Running` on `single_ccd_x3d` or `symmetric_ryzen`, and `windows_optimizer.ps1` cleanly stops `amd3dvcacheSvc` and sets its startup mode to `Manual` (recorded in the rollback JSON manifest).

---

## 4. Symmetric AMD Ryzen (`symmetric_ryzen`)

Standard 1-CCD (`7600X`, `7700X`, `9600X`, `9700X`) and 2-CCD (`5900X`, `5950X`, `7900X`, `7950X`, `9900X`, `9950X`) non-X3D processors have identical L3 cache capacity per CCD (32 MB per CCD).

- **CPPC2 Preferred Cores**: Event `55` reports per-core `HighestPerformancePercent`, enabling the Windows scheduler to place lightly threaded workloads onto the highest-binned physical cores first.
- **Power Plan by Profile**:
  - `CompetitiveGaming` / `HybridDevGaming` / `QuietWorkstation`: Keep **`Balanced`** with `AMD.Power.Processor.2.ppkg` active so single/few-core PBO boost reaches peak clocks.
  - `ContentAI` (sustained all-core rendering/compilation): `High Performance` (`8c5e7fda-...`) or `Switch-PcMode.ps1 -Action Work` unparks all cores immediately.
- **Stale Driver Check**: Ensure `amd3dvcacheSvc` is not running if the OS was migrated from a Dual-CCD X3D processor.

---

## 5. Intel Hybrid P+E Architecture (`intel_hybrid`)

Intel 12th/13th/14th Gen (Alder Lake / Raptor Lake) and Core Ultra 200S (Arrow Lake) combine high-IPC Performance-cores (P-cores, `EfficiencyClass = 1` in Event 55) with high-density Efficiency-cores (E-cores, `EfficiencyClass = 0`).

- **SMT / Thread Count Nuance**:
  - **12th–14th Gen**: P-cores have Hyper-Threading (2 threads/core) while E-cores are single-threaded (`Logical > Cores`, e.g., `i9-14900K` = `24C/32T`).
  - **Core Ultra 200S (Arrow Lake)**: Neither Lion Cove P-cores nor Skymont E-cores use Hyper-Threading (`Logical == Cores`, e.g., `Core Ultra 9 285K` = `24C/24T`). `audit_hardware.py` explicitly recognizes Arrow Lake SKUs so `24C/24T` reports `smt_intact: true`.
- **Mandatory Windows 11 + `Balanced` Scheme**:
  - Intel Thread Director (Hardware Guided Scheduling) feeds real-time instruction-mix telemetry (AVX/VNNI/pause-loop classes) to the Windows 11 scheduler **only** when heterogeneous policies are active under **`Balanced` (`381b4222-...`)** without a locked `Best Performance` overlay blocking containment.
  - Forcing legacy `High Performance` or setting global `CPMINCORES = 100%` across E-core classes defeats E-core containment, risks background or game worker threads landing inconsistently, and consumes package power/thermal budget needed for P-core Thermal Velocity Boost (TVB).
- **Intel DTT & Intel APO (Application Optimization)**:
  - Keep **Intel Dynamic Tuning Technology (DTT)** enabled in UEFI and Windows Device Manager (`System devices`) on 14th Gen and Core Ultra 200S to support **Intel APO** per-title P/E thread topology profiles.
  - Never disable E-cores in UEFI on mixed gaming/workstation builds unless diagnosing a specific legacy DRM bug (such as early Denuvo builds from 2021).

---

## 6. Intel Monolithic Architecture (`intel_monolithic`)

Pre-12th Gen desktop processors (`10900K`, `11900K`) and homogeneous Intel workstation SKUs expose a single `EfficiencyClass = 0` across all cores.

- **SMT Check**: `Logical == 2 * Cores` when Hyper-Threading is enabled in UEFI.
- **Power Scheme**: `Balanced` (with `CPMINCORES = 100%` on desktop AC for `CompetitiveGaming`) or `High Performance` (`8c5e7fda-...`) for `ContentAI`. Keep UEFI C-States (`C1E`, `C3`, `C6`) enabled if relying on single/dual-core Turbo Boost ratios above the all-core multiplier.

---

## 7. Universal UEFI / BIOS Topology Sanity Checks

Regardless of CPU vendor, `audit_hardware.py` verifies four cross-cutting firmware invariants before OS or overclocking changes:

1. **Split-Boot Disk `pcie_refclk_locked` Invariant**:
   - Compares `Get-Partition` `IsSystem` (EFI System Partition / ESP) disk number & bus type against `IsBoot` (Windows `C:` OS volume) disk number & bus type.
   - When the ESP resides on one controller (e.g., Disk 1 SATA SSD left over from an older Windows install) while `C:` resides on another (e.g., Disk 2 PCIe NVMe), `pcie_refclk_locked` is set to **`true`**. Asynchronous `eCLK` / `BCLK` adjustments or aggressive PCIe link clock changes are strictly blocked so secondary storage controllers never drop offline during POST.
2. **Discrete-GPU Desktop iGPU UMA Carve-Out Check**:
   - Compares `Win32_PhysicalMemory` installed capacity against `Win32_OperatingSystem.TotalVisibleMemorySize`. If `installed_gb - visible_gb >= 0.75 GB` (or an unused iGPU PnP adapter is active alongside a discrete GPU and the user does not use QuickSync/AMF dual-encode), disabling the iGPU in UEFI reclaims `0.5–2.0 GB` RAM, eliminates multi-adapter WDDM routing quirks, and lowers SoC idle power.
3. **EXPO / XMP Post-Flash Verification**:
   - Compares `ConfiguredClockSpeed` against base JEDEC `Speed` (`4800 MT/s` DDR5 / `2133–2666 MT/s` DDR4). Firmware updates routinely reset memory to JEDEC base clocks.
4. **Resizable BAR & Above 4G Decoding**:
   - Verified via GPU BAR1 aperture (`BAR1 Total > 512 MiB`, e.g., `16384 MiB` vs legacy `256 MiB`). Keep enabled for modern DX12 titles across NVIDIA, AMD Radeon, and Intel Arc GPUs (mandatory on Intel Arc).
