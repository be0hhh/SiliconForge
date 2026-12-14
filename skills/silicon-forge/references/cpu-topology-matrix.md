# CPU Topology Classification & BIOS / Windows Scheduling Matrix

## Table of Contents
1. [Architecture Classification Overview](#1-architecture-classification-overview)
2. [Dual-CCD Asymmetric 3D V-Cache (`dual_ccd_x3d`)](#2-dual-ccd-asymmetric-3d-v-cache-dual_ccd_x3d)
   - [The 4-Pillar Synchronization Contract](#21-the-4-pillar-synchronization-contract)
   - [Heterogeneous `SUB_PROCESSOR` Reference GUIDs](#22-heterogeneous-sub_processor-reference-guids)
   - [Diagnostic Traps, Game Worker Clamping & Harmful Anti-Examples](#23-diagnostic-traps-game-worker-clamping--harmful-anti-examples)
   - [Live Per-Core Parking Verification](#24-live-per-core-parking-verification)
   - [Low-Latency Trading & Network Locality on Dual-CCD X3D](#25-low-latency-trading--network-locality-on-dual-ccd-x3d)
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
| **`dual_ccd_x3d`** | Ryzen 9 `7900X3D`, `7950X3D`, `9900X3D`, `9950X3D` | `AuthenticAMD`, `Name` matches `X3D`, `Cores >= 12` (or SKU `7900/7950/9900/9950X3D`), `L3CacheSize == 131072` KB (96 MB CCD0 + 32 MB CCD1) | **Yes**: CCD0 has 96 MB 3D V-Cache; CCD1 has ~300–500 MHz higher boost (`HighestPerf` ~178–195% vs ~137–166% on CCD0) | **`Balanced` (`381b4222-f694-41f0-9685-ff5bb260df2e`) MANDATORY** (`ActiveOverlayAcPowerScheme` must NOT be `Best Performance`) | **4-Pillar Sync**: BIOS CPPC `Auto`/`Driver` (`ACPI\AMDI0101`) + `amd3dvcache` (Session 0 + Session 1) & `AmdPpkg` + `Balanced` (`CPMINCORES1 = 0%`) + Game Bar KGL & `PresenceWriter` ON (`GameDVR_Enabled = 1`, `AppCaptureEnabled = 0`). |
| **`single_ccd_x3d`** | Ryzen `5600X3D`, `5700X3D`, `5800X3D`, `7500X3D`, `7600X3D`, `7800X3D`, `9800X3D` | `AuthenticAMD`, `Name` matches `X3D`, `Cores <= 8`, `L3CacheSize == 98304` KB (unified 96 MB L3) | **No**: All physical cores share the single 96 MB 3D V-Cache CCD | **`Balanced` (`381b4222-...`)** recommended (preserves LPI C-States & max PBO boost) | **No cross-CCD parking.** Must verify no stale `amd3dvcacheSvc` remains active from a previous Dual-CCD CPU on a migrated OS install. Keep `AmdPpkg` + Game Mode ON. |
| **`symmetric_ryzen`** | Ryzen `5600X`–`5950X`, `7600X`–`7950X`, `9600X`–`9950X` | `AuthenticAMD`, `Name` does not match `X3D`, `L3CacheSize` `32768` or `65536` KB | **No**: Symmetric L3 per CCD; CPPC2 `HighestPerf` ranks fastest silicon cores | `Balanced` (gaming / single-thread PBO) or `Ultimate`/`High Performance` (`LowLatencyTrading` / `ContentAI` with `IDLEDISABLE = 0`) | `amd3dvcache` must remain inactive. Rely on ACPI CPPC2 Preferred Cores (`Event 55`), LPI C-States, and `AMD.Power.Processor.2.ppkg`. |
| **`intel_hybrid`** | 12th–14th Gen (`i5/i7/i9-12xxx/13xxx/14xxx`) & Core Ultra 200S (`245K`, `265K`, `285K`) | `GenuineIntel`, `Event 55` exposes `>1` distinct `EfficiencyClass` (`0` = E-cores, `1` = P-cores) or hybrid SKU signature | **Yes**: Heterogeneous P-cores vs E-cores (and LP E-cores on mobile/tile SKUs) | **`Balanced` (`381b4222-...`) MANDATORY** on Windows 11 | Windows 11 Hardware Guided Scheduling (Intel Thread Director) + Intel DTT / Intel APO. Forcing `High Performance` or `CPMINCORES = 100%` globally breaks E-core containment and reduces P-core thermal/TVB headroom. |
| **`intel_monolithic`** | 10th/11th Gen Core (`10900K`, `11900K`), non-hybrid i3/i5, Xeon workstation | `GenuineIntel`, single `EfficiencyClass` (`0`) across all cores | **No**: Homogeneous ISA and cache hierarchy | `Balanced` (general / Turbo C-states) or `Ultimate`/`High Performance` (`LowLatencyTrading` / `ContentAI` with `IDLEDISABLE = 0`) | Keep C-States enabled in UEFI when relying on max Turbo Boost ratios; verify PCI MSI mode on GPU/HDA/NIC/NVMe controllers. |

---

## 2. Dual-CCD Asymmetric 3D V-Cache (`dual_ccd_x3d`)

On `7900X3D`, `7950X3D`, `9900X3D`, and `9950X3D`, cross-CCD cache coherence penalties (`~60–80 ns`) across the Infinity Fabric introduce severe frame-time and order-book tick variance if hot-path worker threads spill across CCD0 and CCD1. Conversely, locking CCD1 off permanently in UEFI sacrifices half the CPU's multi-threaded throughput for shader compilation, code builds, and background workloads.

### 2.1 The 4-Pillar Synchronization Contract

Dynamic CCD1 core parking during gameplay (while keeping all 16/12 physical cores available on the desktop) requires all four subsystems active simultaneously:

1. **Pillar 1 — UEFI CPPC, `DF Cstates = Auto`, Unified Single-NUMA SRAT & ACPI Exposure (`ACPI\AMDI0101\0`)**:
   - **UEFI Setting**: `CPPC Dynamic Preferred Cores` = **`Auto`** or **`Driver`** (never `Frequency`, which prefers CCD1's higher boost clock and steers games *away* from 3D V-Cache; avoid static `Cache` on hybrid dev/trading/gaming systems; keep vendor `Gaming Adaptive CCD Parker = Disabled` so it never fights Ring-0 `amd3dvcacheSvc`).
   - **UEFI Setting**: `Global C-State Control` = **`Enabled`** and `DF Cstates` = **`Auto`** (never `DF Cstates = Disabled`, which blocks clean CCD1 deep sleep; use `SoC/Uncore OC Mode = Enabled` instead to pin `FCLK`/`UCLK` in `DF P0` without breaking CCD1 parking).
   - **UEFI Setting**: **`ACPI SRAT L3 Cache As NUMA Domain` = `Auto` (`!= Enabled`)** — must keep the entire AM5 socket in a single unified OS NUMA node (`Node 0`). Enabling `SRAT L3 Cache As NUMA Domain` splits Dual-CCD X3D into 2 separate OS NUMA nodes, breaking Windows 11 game scheduling, cross-thread memory locality, and `amd3dvcacheSvc` `CCD1` parking (blocked by `bios_cmo_tool.py` Gate 11).
   - **Live OS Verification**: PnP device `ACPI\AMDI0101\0` (*AMD 3D V-Cache Performance Optimizer*) must exist with `Status = OK`.
2. **Pillar 2 — Ring-0 Chipset Drivers & Two-Session Service Pair**:
   - **Kernel Drivers (`Running`)**: `amd3dvcache`, `AmdAppCompat`, `AmdPpkg`, `AmdPPM`, `amdwps` (`StartMode = Boot`).
   - **Session 0 Services (`Running / Automatic`)**: `amd3dvcacheSvc`, `AmdAppCompatSvc`, `AmdPpkgSvc`.
   - **Session 1 Foreground Agent**: `amd3dvcacheUser.exe` **must be running in the interactive desktop session (`SessionId >= 1`)**. It monitors foreground game window focus and signals `amd3dvcacheSvc` / `amd3dvcache.sys` to flip CPPC dynamic ranking and park CCD1.
3. **Pillar 3 — `Balanced` Power Plan Without `Best Performance` Overlay**:
   - Active power scheme must be **`Balanced` (`381b4222-f694-41f0-9685-ff5bb260df2e`)**.
   - **Windows 11 Power Mode Overlay Trap**: Setting Windows 11 *Settings -> System -> Power -> Power Mode* to **Best Performance** writes `ActiveOverlayAcPowerScheme = ded574b5-45a0-4f42-8737-46345c09c238` under `HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes`, overriding `CPMINCORES1` and **blocking CCD1 core parking**. `ActiveOverlayAcPowerScheme` must remain empty/default or `961cc777-2547-4f9d-8174-7d86181b8a7a` (*Better Performance*).
4. **Pillar 4 — Surgical Xbox Game Bar KGL Decoupling & `GameBarPresenceWriter` Protection**:
   - `amd3dvcache` relies on Xbox Game Bar's KGL (Known Game List) and foreground game-presence broker (`Microsoft.XboxGamingOverlay` + `GamingServices` + `GameBarPresenceWriter`).
   - **Harmful Anti-Example Warning**: Popular debloat packs that set `GameDVR_Enabled = 0`, `AllowGameDVR = 0`, uninstall `Microsoft.XboxGamingOverlay`, or set `HKLM:\SOFTWARE\Microsoft\WindowsRuntime\ActivatableClassId\Windows.Gaming.GameBar.PresenceServer.Internal.PresenceWriter\ActivationType = 0` (or rename `GameBarPresenceWriter.exe` to `.exee`) **break X3D game detection and prevent CCD1 parking even when `GameDVR_Enabled = 1`**!
   - **Decoupled Zero-Overhead Configuration**:
     - `HKCU:\Software\Microsoft\GameBar\AutoGameModeEnabled = 1` (`DWord`)
     - `HKCU:\Software\Microsoft\GameBar\AllowAutoGameMode = 1` (`DWord`)
     - `HKCU:\System\GameConfigStore\GameDVR_Enabled = 1` (`DWord`, with `AllowGameDVR` policy unset or `1`, and `PresenceWriter\ActivationType` untouched/`!= 0`)
     - `HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR\AppCaptureEnabled = 0` (`DWord`)
     - `HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR\HistoricalCaptureEnabled = 0` (`DWord`)

### 2.2 Heterogeneous `SUB_PROCESSOR` Reference GUIDs

Under `SCHEME_CURRENT` (`Balanced`) and subgroup `SUB_PROCESSOR` (`54533251-82be-4824-96c1-47b60b740d00`), healthy Dual-CCD X3D behavior enforces:

| Setting Alias | GUID | Healthy AC Value | Technical Purpose |
| :--- | :--- | :---: | :--- |
| **`CPMINCORES`** | `0cc5b647-c1df-4637-891a-dec35c318583` | `100%` (`0x64`) | Keeps Efficiency Class 0 (preferred V-Cache CCD0 during games, unparked on desktop/trading) awake for instant wakeup. |
| **`CPMINCORES1`** | `0cc5b647-c1df-4637-891a-dec35c318584` | **`0%` (`0x00`)** | **Critical**: Permits Efficiency Class 1 (non-preferred frequency CCD1 during games) to park 100% of its cores. |
| **`CPMAXCORES` / `1`** | `ea062031-0e34-4ff1-9b6d-eb1059334028` / `...29` | `100%` (`0x64`) | Allows all cores across both CCDs to unpark under heavy multi-threaded desktop/compilation loads. |
| **`HETEROPOLICY`** | `7f2f5cfa-f10c-4823-b5e1-e93ae85f46b5` | `4` (`0x04`) | Enables Windows heterogeneous scheduling policy 4 configured by `AMD.Power.Processor.2.ppkg`. |
| **`SCHEDPOLICY`** | `93b8b6dc-0698-4d1c-9ee4-0644e900c85d` | `5` (`0x05`) | Automatic long-running thread placement across heterogeneous classes. |
| **`SHORTSCHEDPOLICY`** | `bae08b81-2d5e-4688-ad6a-13243356654b` | **`2` (`0x02`)** | *Prefer performant processors*: steers short background OS bursts onto high-clock CCD1, keeping 3D V-Cache CCD0 clean. |
| **`HETEROCONTAINMENT`** | `60fbe21b-efd9-49f2-b066-8674d8e9f423` | `1` (`0x01`) | Contains game worker threads inside the active preferred CCD unless capacity saturates. |
| **`IDLEDISABLE`** | `5d76a2ca-e8c0-402f-a133-2158492d58ad` | **`0` (`0x00`)** | **Never set to `1`**: disabling processor idle states prevents C-state entry, clamping Zen 4/5 PBO from `5.25–5.7 GHz` down to `~4.2 GHz` base clock across *all* schemes (including `Ultimate Performance`). |

### 2.3 Diagnostic Traps, Game Worker Clamping & Harmful Anti-Examples

1. **BIOS `"X3D Turbo Mode"` / `"Turbo Game Mode"` Trap**: Firmware 1-click toggles disable SMT (`Logical == Cores`) and/or disable CCD1 (`16C/32T -> 8C/8T`). Keep SMT and both CCDs enabled in UEFI (`audit_hardware.py` checks `x3d_turbo_mode_trap`).
2. **Game-Engine Worker-Thread Count Spillover & Active `cod26` Config Path Migration (`RendererWorkerCount = 7..8`)**:
   - Even when `amd3dvcacheSvc` parks `CCD1` properly, engines that auto-size DX12 render worker pools from total physical cores (e.g., *Call of Duty / Warzone* defaulting `RendererWorkerCount = 15` or `16` on `7950X3D`/`9950X3D`) either oversubscribe an 8-core V-Cache `CCD0` `2:1` or force unparking spillover across Infinity Fabric onto non-V-Cache `CCD1`. Clamp `RendererWorkerCount` to **`7..8`** (`7` or `8` on 8-core V-Cache `CCD0`, `5..6` on 6-core `7900X3D`/`9900X3D` `CCD0`).
   - **Active `cod26` vs. Dead `Documents\Call of Duty` (`cod24`) Path & LF Trap**: On modern *Call of Duty HQ* installs, `Documents\Call of Duty\players\` frequently remains on disk containing **dead legacy `cod24` files** (`options.4.cod24.cst`), whereas the live engine reads **`%LOCALAPPDATA%\Activision\Call of Duty\players\s.1.0.cod26.txt`** (formatted with **Unix `\n` LF** line endings and hashed `@0;51989;59387` key suffixes such as `RendererWorkerCount@0;51989;59387 = 8`). Always verify file modification timestamp / active `cod26` generation, create a `.bak` backup, and preserve exact Unix `\n` LF line endings when updating `RendererWorkerCount`.
3. **False `IsInstalled = False` from `Get-ProvisioningPackage`**: Non-elevated shells routinely report `IsInstalled = False` for `AMD.Power.Processor.2.Settings`; verify Event IDs `10`, `11`, and `20` under `Microsoft-Windows-Provisioning-Diagnostics-Provider/Admin` instead.
4. **Harmful Anti-Examples (`DO NOT APPLY` — `ACPI SRAT L3 Cache As NUMA Domain = Enabled`, `ReservedCpuSets`, `AutoGpuAffinity`, `CPUSetSetter`/`Process Lasso`, `Process Hacker`/`WindowsD`)**:
   - **`ACPI SRAT L3 Cache As NUMA Domain = Enabled` (`CBS_CONFIG @ 0x01C6`)**: Exposes each CCD as a separate OS NUMA node on X3D, breaking Windows 11 game scheduling and `amd3dvcacheSvc` `CCD1` parking assumptions (leave `Auto` / `Disabled`).
   - **`ReservedCpuSets`**: Marks reserved cores with `SYSTEM_CPU_SET_INFORMATION.RealTime = 1`, paradoxically steering real-time audio/network/game threads *onto* non-V-Cache CCD1 or Intel E-cores.
   - **`AutoGpuAffinity` & Manual `AssignmentSetOverride`**: Hard-pinning `dxgkrnl`, xHCI, or NIC MSI/MSI-X interrupts onto CCD1 (`LP 16..31`) forces interrupts to wake parked C6 cores across Infinity Fabric.
   - **User-Mode Affinity Pollers & Kernel-Driver Handle Bypasses**: Kernel anti-cheats (**Riot Vanguard `vgk.sys`**, **EAC**, **BattlEye**, **FACEIT**) strip `PROCESS_SET_INFORMATION` via `ObRegisterCallbacks` (causing user-mode pollers like `Process Lasso`/`CPUSetSetter` to fail with `ACCESS_DENIED`), while protected-handle exploit drivers (`Process Hacker`/`kprocesshacker.sys`, `WindowsD`) trigger **permanent anti-cheat bans**.

### 2.4 Live Per-Core Parking Verification

Filter strictly with `^\d+,\d+$` (never `'^0,'`, which matches `"0,_Total"` and throws `[int]` cast errors):

```powershell
Get-CimInstance Win32_PerfFormattedData_Counters_ProcessorInformation |
    Where-Object { $_.Name -match '^\d+,\d+$' } |
    Sort-Object { [int]($_.Name -split ',')[1] } |
    Select-Object Name, PercentProcessorTime, PercentProcessorPerformance, ParkingStatus
```

- **Desktop / Trading / Idle**: All logical threads (`0,0`..`0,31` on 16C/32T) report `ParkingStatus = 0`, with `CCD0` (`0,0`..`0,15`) held awake (`CPMINCORES = 100%`) and short bursts boosting on `CCD1` (`0,16`..`0,31`).
- **Foreground Game Active**: `CCD1` threads (`0,16`..`0,31`) transition to `ParkingStatus = 1`, confining game threads to the 96 MB 3D V-Cache `CCD0` (`0,0`..`0,15`).

### 2.5 Low-Latency Trading & Network Locality on Dual-CCD X3D

1. **NIC MSI-X RSS & Order-Book Engine CCD0 Locality**: On `7950X3D` / `9950X3D`, `CCD0` (`LP 0..15`, 96 MB L3) is always unparked (`CPMINCORES = 100%`), whereas `CCD1` (`LP 16..31`) is parkable (`CPMINCORES1 = 0%`). Never pin NIC or Wi-Fi `AssignmentSetOverride` interrupts onto `CCD1`, and keep custom native trading bot / order-book reconstruction worker pools inside a **single CCD** (`CCD0` `LP 2..15`, skipping `LP 0..1` timer/OS housekeeping) so L2/L3 order-book state stays resident in the 96 MB 3D V-Cache with zero `60–80 ns` cross-CCD cache-line bounces.
2. **Zero Conflict Between `LowLatencyTrading` and `CompetitiveGaming` NIC Stack**: `RSC = Disabled`, `PacketCoalescingFilter = Disabled`, `RSS = Enabled` (4 MSI-X queues), `AutoTuningLevel = normal`, `TcpAckFrequency = 1`, `TCPNoDelay = 1`, `ITR = '0'`, `*ReceiveBuffers = '2048'`, `*IdleRestriction = '1'`, `PnPCapabilities = 56`, and `WDF\IdleInWorkingState = 0` accelerate both TCP/TLS WebSockets and 128-tick UDP shooters (`< 0.01–0.4%` CPU cost) without ever needing mode switches.
3. **Unused Wi-Fi Background Channel-Scan DPC Warning**: When primary wired `Ethernet` is `Up`, an enabled unused onboard Wi-Fi adapter (`Intel AX210` / MediaTek — especially one with manual `AssignmentSetOverride` pinning) executes periodic background WLAN channel scans that generate avoidable NDIS DPC spikes. Disable unused Wi-Fi adapters when running wired trading or esports sessions.

---

## 3. Single-CCD 3D V-Cache (`single_ccd_x3d`)

Processors such as Ryzen 7 `5700X3D`, `5800X3D`, `7800X3D`, `9800X3D`, and Ryzen 5 `5600X3D` / `7600X3D` have a single unified CCD where every core shares the 96 MB L3 3D V-Cache pool.

- **Power Plan**: Use **`Balanced` (`381b4222-...`)** with `Global C-State Control = Enabled` and `IDLEDISABLE = 0` so active cores reach maximum PBO boost clocks.
- **SMT Check**: Verify `Logical == 2 * Cores` (`8C/16T` on `7800X3D`/`9800X3D`); disable BIOS *"X3D Turbo Mode"* if it stripped SMT down to `8C/8T`.

### 3.1 Migrated-OS Stale `amd3dvcache` Cleanup
When upgrading from a Dual-CCD Ryzen (`7950X3D`) to a Single-CCD X3D (`9800X3D`) without reinstalling Windows, residual active `amd3dvcacheSvc` can erroneously park half of the single CCD during games. `audit_hardware.py` flags `stale_amd3dvcache_warning: true` and `windows_optimizer.ps1` stops `amd3dvcacheSvc` (`Manual`, backed up in JSON manifest).

---

## 4. Symmetric AMD Ryzen (`symmetric_ryzen`)

Standard 1-CCD (`7600X`, `7700X`, `9600X`, `9700X`) and 2-CCD (`5900X`, `5950X`, `7900X`, `7950X`, `9900X`, `9950X`) non-X3D processors have identical L3 cache capacity per CCD (32 MB per CCD).

- **CPPC2 Preferred Cores**: Event `55` reports per-core `HighestPerformancePercent` for single-thread placement.
- **Power Plan by Profile**: Keep **`Balanced`** for `CompetitiveGaming` / `HybridDevGaming` / `QuietWorkstation`; activate dynamically discovered `Ultimate Performance` or `High Performance` (with **`IDLEDISABLE = 0`** guarded!) for `LowLatencyTrading` and `ContentAI`.

---

## 5. Intel Hybrid P+E Architecture (`intel_hybrid`)

Intel 12th/13th/14th Gen (`Logical > Cores`, e.g., `i9-14900K` `24C/32T`) and Core Ultra 200S Arrow Lake (`Logical == Cores`, e.g., `Core Ultra 9 285K` `24C/24T`, recognized as `smt_intact: true` in `audit_hardware.py`) combine P-cores (`EfficiencyClass = 1`) and E-cores (`EfficiencyClass = 0`).

- **Mandatory Windows 11 + `Balanced` Scheme**: Intel Thread Director + Intel DTT / Intel APO require **`Balanced` (`381b4222-...`)** without a `Best Performance` overlay blocking E-core containment. Never use `ReservedCpuSets` (whose `RealTime = 1` flag can trap real-time threads on E-cores) or disable `mcupdate_GenuineIntel.dll` (`0x12B` Vmin microcode protection).

---

## 6. Intel Monolithic Architecture (`intel_monolithic`)

Pre-12th Gen desktop processors (`10900K`, `11900K`) and homogeneous Xeon SKUs expose a single `EfficiencyClass = 0`. Use `Balanced` (`CPMINCORES = 100%`, `IDLEDISABLE = 0`) for gaming or dynamically discovered `Ultimate` / `High Performance` (`IDLEDISABLE = 0`) for `LowLatencyTrading` / `ContentAI`.

---

## 7. Universal UEFI / BIOS Topology Sanity Checks

1. **Split-Boot Disk `pcie_refclk_locked` Invariant**: When the EFI System Partition (`IsSystem`) and Windows OS partition (`IsBoot`) reside on separate disks or bus types (e.g., SATA ESP + PCIe NVMe `C:`), `pcie_refclk_locked` is **`true`** — async `eCLK` / `BCLK` and firmware PCIe link clock overrides are strictly blocked (`0xc000000f` protection).
2. **Discrete-GPU Desktop iGPU UMA Carve-Out Check**: When `installed_gb - visible_gb >= 0.75 GB` alongside a discrete GPU and unused iGPU, disabling the iGPU in UEFI reclaims `0.5–2.0 GB` RAM and lowers SoC idle power.
3. **EXPO / XMP Post-Flash Verification & Resizable BAR**: Verify `ConfiguredClockSpeed > JEDEC` after BIOS flashes, and confirm GPU BAR1 aperture `> 512 MiB` (`16384+ MiB`).
4. **Zero-Elevation Post-Boot `AVX-512` XState Verification (`avx512_os_xstate_enabled`)**: `audit_hardware.py --json` verifies both UEFI `AVX512 = Enabled` and OS XSAVE enablement via Win32 `ctypes.windll.kernel32.GetEnabledXStateFeatures() & 0xE0 == 0xE0` (`k0..k7` opmask + `ZMM_Hi256` + `Hi16_ZMM`, e.g., `0x8E7` on Zen 4/5) — avoiding the broken `IsProcessorFeaturePresent(49)` Windows SDK trap (`49` is `PF_ARM_V83_LRCPC_INSTRUCTIONS_AVAILABLE` and returns `False` on x64 AVX-512 hosts).
5. **Orphaned `NB Azalia` (`AMD High Definition Audio`) & Unused PXE Option-ROM Pruning**: When Raphael/Granite Ridge iGPU is disabled in UEFI (`0` audio endpoints attached), leaving `AMD CBS > NBIO > GFX > NB Azalia = Auto (15)` exposes an orphaned Northbridge PCIe HD-Audio function and IRQ (`audit_hardware.py` flags `orphan_nb_azalia_present: true`); set **`NB Azalia = Disabled (0)`** (and **`Onboard PCIE LAN PXE ROM = Disabled (0)`** in `SETUP_DATA.OnBoardPXENIC` when PXE boot is unused).
6. **MSR `x2APIC` Interrupt Fast-Path, Live Q-Code CPU Temp LED & Elevated `PawnIO` SMU Readiness**:
   - Set **`Local APIC Mode = x2APIC (2)`** (`CBS_CONFIG.CbsDbgCpuLApicMode`) to replace legacy MMIO `xAPIC` accesses with MSR `x2APIC`, and keep **`Q-Code LED Function = Auto (2)`** (`SETUP_LED_DATA.QCodeLed`) for zero-DPC hardware CPU temperature readout on the motherboard 7-segment display (`AuraModeSelectS5 = Stealth Mode (1)` for dark S5 sleep/off).
   - `audit_hardware.py --json` distinguishes `amd_telemetry.zenstates_pawnio_capable` (driver/DLL installed) from `amd_telemetry.smu_ready_in_current_shell` (`zenstates_pawnio_capable and is_elevated`), preventing non-elevated `ZenStates.Core.CoreException` false positives when querying live SMU/CO/UMC telemetry.
