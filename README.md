<p align="center">
  <img src="./assets/banner.svg" alt="SiliconForge — Hardware-Aware Windows, Low-Latency Trading/Gaming Network, UEFI/BIOS + REA &amp; Crash-Resilient Overclocking Skill" width="100%" />
</p>

<p align="center">
  <strong>English</strong> &nbsp;|&nbsp; <a href="./README.ru.md"><strong>Русский (README.ru.md)</strong></a>
</p>

<div align="center">

[![CI](https://github.com/decoded-brain/SiliconForge/actions/workflows/ci.yml/badge.svg)](https://github.com/decoded-brain/SiliconForge/actions/workflows/ci.yml)
<img src="https://img.shields.io/badge/Version-v1.0.3-00F0FF?style=flat-square&labelColor=0B0F17" alt="Version v1.0.3" />
<a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-00F0FF?style=flat-square&labelColor=0B0F17" alt="MIT License" /></a>
<img src="https://img.shields.io/badge/Agents-Codex%20%7C%20Claude%20Code%20%7C%20Antigravity%20%7C%20Cursor-00F0FF?style=flat-square&labelColor=0B0F17" alt="Cross-Agent Compatible" />
<a href="https://www.npmjs.com/package/rea-agents"><img src="https://img.shields.io/badge/UEFI%20DXE%20Analysis-REA--Powered-FFB020?style=flat-square&labelColor=0B0F17" alt="REA Powered" /></a>
<img src="https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20x64-38BDF8?style=flat-square&labelColor=0B0F17" alt="Windows 10/11 x64" />
<img src="https://img.shields.io/badge/Policy-Telemetry--First%20%26%20Fail--Closed-10B981?style=flat-square&labelColor=0B0F17" alt="Telemetry-First & Fail-Closed" />

</div>

---

**SiliconForge `v1.0.3`** (`silicon-forge`) is an open-source, cross-agent hardware engineering skill and plugin bundle that turns an AI coding agent (**OpenAI Codex**, **Claude Code**, **Google Antigravity**, **Cursor**) into a **telemetry-driven, fail-closed PC architecture, Low-Latency Trading & Gaming Network, UEFI/BIOS, Windows kernel latency, and silicon-tuning engineer**.

Instead of applying blind "gaming booster" registry packs or unverified overclock sliders, SiliconForge inspects your exact CPU die topology, PCIe/NVMe boot layout, NIC/NDIS/TCP transport path, USB xHCI hop tree, UEFI HII/IFR firmware tables, prior system damage from harmful tweaks, and active workloads before staging transactional, fully reversible optimizations backed by bit-exact stress-test gates.

---

## Table of Contents

- [Why Generic PC "Boosters" Fail — And How SiliconForge Works](#why-generic-pc-boosters-fail--and-how-siliconforge-works)
- [1-Command Installation & REA Companion Setup](#1-command-installation--rea-companion-setup)
- [System Architecture (`v1.0.3`)](#system-architecture-v103)
- [The 5 Core Engineering Pipelines](#the-5-core-engineering-pipelines)
  - [1. Read-Only Hardware, Topology, Network & Anti-Example Reconnaissance](#1-read-only-hardware-topology-network--anti-example-reconnaissance)
  - [2. Workload-Aware Windows Engine, Mode Switcher & Input-Lag Diagnostics](#2-workload-aware-windows-engine-mode-switcher--input-lag-diagnostics)
  - [3. Low-Latency Trading & Gaming Network Engine (`LowLatencyTrading`)](#3-low-latency-trading--gaming-network-engine-lowlatencytrading)
  - [4. Offline UEFI / BIOS Profile & REA Multi-Vendor Firmware Engine (11 Safety Gates)](#4-offline-uefi--bios-profile--rea-multi-vendor-firmware-engine-11-safety-gates)
  - [5. Crash-Resilient GPU, CPU & RAM Overclocking & Stress Orchestration](#5-crash-resilient-gpu-cpu--ram-overclocking--stress-orchestration)
- [CPU Topology Adaptation Matrix](#cpu-topology-adaptation-matrix)
- [GPU VF-Curve & Per-Core CPU/RAM Silicon Physics](#gpu-vf-curve--per-core-cpuram-silicon-physics)
- [Harmful Anti-Examples — Popular Tweaks That Only Cause Harm](#harmful-anti-examples--popular-tweaks-that-only-cause-harm)
- [Fail-Closed Auto-Update & Rollback Engine (`auto_updater.py`)](#fail-closed-auto-update--rollback-engine-auto_updaterpy)
- [Self-Improvement Flywheel (Opt-In Community Contributions)](#self-improvement-flywheel-opt-in-community-contributions)
- [Repository Layout](#repository-layout)
- [Safety Notice & License](#safety-notice--license)

---

## Why Generic PC "Boosters" Fail — And How SiliconForge Works

Most public "Windows gaming debloaters," network tweak packs, and overclocking guides apply static, cargo-cult recipes that actively degrade modern hardware, open kernel security holes, or break production workflows:

- **They break asymmetric CPU schedulers:** Forcing `Ultimate Performance`, setting `GameDVR_Enabled = 0`, or disabling `GameBarPresenceWriter` (`ActivationType = 0`) on Dual-CCD AMD 3D V-Cache CPUs (`7900X3D` / `7950X3D` / `9900X3D` / `9950X3D`) disables foreground game detection and `CPMINCORES1 = 0%`, preventing `amd3dvcache.sys` from parking the frequency CCD and introducing cross-CCD Infinity Fabric cache-miss stutters.
- **They silently destroy memory, SSD & durability subsystems:** Disabling `SysMain` outright terminates Windows kernel `Memory Compression`; setting `MaintenanceDisabled = 1` or disabling `\Microsoft\Windows\Defrag\ScheduledDefrag` silently kills periodic SSD **TRIM**; setting `CacheIsPowerProtected = 1` without a UPS suppresses NVMe `FLUSH_CACHE` barriers; and forcing `bcdedit /set useplatformclock true` replaces ~25-cycle user-mode `TSC` reads with ~1,000+ cycle MMIO HPET transitions.
- **They sabotage low-latency trading & anti-cheat security:** Loading vulnerable physical-memory drivers (`RwDrv.sys` via `XHCI-IMOD-Interval.ps1`) with `VulnerableDriverBlocklistEnable = 0` opens a BYOVD rootkit vector and triggers Riot Vanguard / FACEIT / EAC blocks; shrinking NIC `*ReceiveBuffers` to `128/256` or disabling `AutoTuningLevel` / `RSS` induces packet drops and **`+40–300 ms` TCP Head-of-Line (HoL) stalls** on TLS WebSockets; and setting Intel's inverted `*IdleRestriction = 0` actually *enables* 5-second RTD3 NIC power-down sleep.
- **They create "phantom" overclocks or pre-watchdog POST bricks:** Steep negative VF cliffs (`-1000 MHz`) above an undervolt cap trick NVIDIA's **NAFLL** into ~24% droop-adaptive clock stretching while reporting high MHz; uniform `+375 MHz` GPU core sliders pass 100% compute torture yet crash Unreal Engine 5 (`VK_ERROR_DEVICE_LOST`) during 20–50% light loads; and touching early-PMU AM5 DDRPHY overrides (`ARdPtrInitVal`, `Crosshair Tweak`, `Bank Swap = Swap APU`, or SPD-misidentified `< 160 ns` `tRFC`) deadlocks memory training *before* `Mem Over Clock Fail Count` arms, requiring a physical `Clear CMOS`.

### The 4 SiliconForge Invariants

| Pillar | Engineering Guarantee |
| :--- | :--- |
| **1. Telemetry-First ("Iron Law")** | Zero mutations occur before read-only reconnaissance maps CPU topology, CPPC/LPI Event `55` tables, `D3DKMT` kernel HAGS state, split-disk boot partitions, TCP retransmission / VPN metric HoL-blocking, NIC WDF/NDIS posture, PCI-to-USB xHCI hop depth, SSD free-space headroom, Fault Tolerant Heap (`FTH`) shims, and prior harmful anti-example damage. |
| **2. Workload-Aware Coexistence** | Automatically respects kernel anti-cheats (`vgk` locks HVCI ON), WSL2/Docker/Hyper-V (`SVM`/`VMX` preserved + `.wslconfig` `networkingMode=mirrored` & VHDX exclusions), WebSocket trading terminals (`LowLatencyTrading` profile + `32768–65535` collision-free dynamic ports), and wireless 2.4 GHz/USB audio hardware, generating a dynamic-GUID zero-reboot `Work <-> Gaming` mode toggle (`Switch-PcMode.ps1`) for hybrid rigs. |
| **3. Zero Snake-Oil & Active Damage Detection** | Every tuning rule maps to an audited kernel, NDIS, bus, or silicon mechanism. Destructive tweaks (`RwDrv.sys`/`XHCI-IMOD`, `VulnerableDriverBlocklistEnable=0`, `GameBarPresenceWriter=0`, `MaintenanceDisabled=1`, `.exee`/`.dlll` binary renames, `useplatformclock`, `IDLEDISABLE=1`, disabling `RSS`/`AutoTuningLevel`/`ms_pacer`) are blocked in code and actively flagged if already present on the host. |
| **4. Fail-Closed & Transactional Rollback** | Windows changes require Dry-Run approval, flush `state_backup_<ts>.json` inside a `try/finally` guard (recording rollback entries strictly *after* verified write success), and emit a System Restore Point + AST-verified `Rollback-SiliconForge.ps1`. BIOS profiles enforce **11 pre/post-patch safety gates** into a separate `TUNED.CMO` plus `quarantine-usb` rollback hygiene. Overclocks run inside watchdog-supervised worker processes and require bit-exact + throughput + `WHEA == 0` validation before startup promotion. |

---

## 1-Command Installation & REA Companion Setup

### Universal Agent Skills CLI (`npx skills`)

Install `silicon-forge` directly across supported coding agents in one command:

```bash
npx skills add decoded-brain/SiliconForge
```

### Agent-Specific Installation

#### OpenAI Codex (`~/.agents/skills/silicon-forge`)

```powershell
git clone https://github.com/decoded-brain/SiliconForge.git "$env:TEMP\SiliconForge"
New-Item -ItemType Directory -Force "$HOME\.agents\skills" | Out-Null
Copy-Item -Recurse -Force "$env:TEMP\SiliconForge\skills\silicon-forge" "$HOME\.agents\skills\silicon-forge"
Remove-Item -Recurse -Force "$env:TEMP\SiliconForge"
```

#### Claude Code (`~/.claude/skills/silicon-forge` or Plugin)

```powershell
git clone https://github.com/decoded-brain/SiliconForge.git "$env:TEMP\SiliconForge"
New-Item -ItemType Directory -Force "$HOME\.claude\skills" | Out-Null
Copy-Item -Recurse -Force "$env:TEMP\SiliconForge\skills\silicon-forge" "$HOME\.claude\skills\silicon-forge"
Remove-Item -Recurse -Force "$env:TEMP\SiliconForge"
```

*(SiliconForge also ships `.claude-plugin/plugin.json` (`v1.0.3`) at the repository root for native Claude Code plugin loading.)*

#### Google Antigravity (`~/.gemini/config/skills/silicon-forge` or Full Plugin)

```powershell
# Option A: Standalone global skill
git clone https://github.com/decoded-brain/SiliconForge.git "$env:TEMP\SiliconForge"
New-Item -ItemType Directory -Force "$HOME\.gemini\config\skills" | Out-Null
Copy-Item -Recurse -Force "$env:TEMP\SiliconForge\skills\silicon-forge" "$HOME\.gemini\config\skills\silicon-forge"
Remove-Item -Recurse -Force "$env:TEMP\SiliconForge"

# Option B: Full Antigravity plugin bundle (includes plugin.json v1.0.3, logo & starter prompts)
git clone https://github.com/decoded-brain/SiliconForge.git "$HOME\.gemini\config\plugins\silicon-forge"
```

#### Cursor (`.cursor/skills/silicon-forge`)

```powershell
npx skills add decoded-brain/SiliconForge
```

---

### Companion MCP Setup: REA (`reverse-engineer-anything`) for UEFI DXE Binary Analysis

SiliconForge integrates cleanly with **[REA (`rea-agents`)](https://www.npmjs.com/package/rea-agents)** to inspect and decompile motherboard UEFI DXE binaries (`Setup.efi`, `ProfileData`, MSI `OcProfile` `.OCB`, Gigabyte, and ASRock profile loaders) extracted from official `.CAP` / `.ROM` firmware images:

```bash
# Configure REA MCP server for your AI coding client:
npx -y rea-agents setup --client codex
npx -y rea-agents setup --client claude_code
npx -y rea-agents setup --client antigravity
npx -y rea-agents setup --client cursor

# Verify REA binary analysis readiness:
npx -y rea-agents doctor
```

**Why REA powers Tier 1 & Tier 2 UEFI tuning:**
1. `bios_firmware_hii.py` unpacks AMI Aptio V LZMA Firmware Volumes and extracts HII String/IFR tables (including `40 B` `UINT16 String[20]` widths and propagated submenu `SuppressIf` visibility conditions) plus raw PE32+ DXE drivers (`Setup.efi`, vendor profile loaders) in pure Python.
2. With **REA MCP** (`open_binary`, `search_strings`, `find_xrefs_to_name`, `procedure_pseudo_code`, `trace_native_values`), the agent decompiles the exact firmware build's numeric textbox scaling tables (`0x68`-byte OCMR descriptors), VarStore mappings, container compression, and CRC/HMAC routines — guaranteeing zero guesswork across BIOS versions and motherboard vendors, while failing closed to exact HII menu breadcrumbs whenever unmodified binary round-trip verification is not 100% byte-identical.

---

## System Architecture (`v1.0.3`)

```mermaid
flowchart TD
    User["User Prompt (EN / RU)"] --> Skill["skills/silicon-forge/SKILL.md (v1.0.3)"]
    Skill --> AutoUpd["scripts/auto_updater.py (6h Release Check, Staged --self-test & Atomic Rollback)"]
    AutoUpd --> Recon["scripts/audit_hardware.py --json (Topology, NIC/TCP, FTH & Anti-Pattern Recon)"]
    Recon --> Gate["Topology + Network + Workload + Safety Profile"]

    Gate --> WinPipe["Windows, Trading Network & Latency Pipeline"]
    Gate --> BiosPipe["UEFI / BIOS + REA 11-Gate Pipeline"]
    Gate --> OcPipe["Crash-Resilient OC & Stress Pipeline"]

    WinPipe --> WinOpt["scripts/windows_optimizer.ps1 (LowLatencyTrading / HybridDevGaming + Transactional Rollback)"]
    WinPipe --> LatDiag["scripts/latency_diag.ps1 (TCP HoL + USB xHCI Hop + 8000 Hz Raw Input + 72 MB WPR)"]

    BiosPipe --> FwHii["scripts/bios_firmware_hii.py (LZMA FV + PE32+ DXE + Propagated HII/IFR JSON)"]
    FwHii --> Tier1["Tier 1: scripts/bios_cmo_tool.py (11 Safety Gates + Dual-Field Patch + quarantine-usb)"]
    FwHii --> Tier2["Tier 2: REA MCP DXE Decompilation (100% Byte/CRC Round-Trip -> Binary or HII Menu Map)"]

    OcPipe --> GpuOc["scripts/gpu_nvidia_oc.py (NVAPI 127-pt VF + FanCoolers + PTX Watchdog) + afterburner_profile.py"]
    OcPipe --> Stress["scripts/stress_orchestrator.py (OCCT cpu-core-cycle / gpu-3d-adaptive / gpu-vram + y-cruncher + WHEA == 0)"]

    WinOpt & Tier1 & Stress -. "Post-Task Opt-In Only" .-> Flywheel["scripts/contribute_finding.py (Zero-PII Scrubber -> Auto-PR / 1-Click Issue Form)"]
```

---

## The 5 Core Engineering Pipelines

All tools reside under `skills/silicon-forge/scripts/` and use zero third-party Python packages (100% Python 3 stdlib + `ctypes` and PowerShell 5.1/7+ inbox APIs).

### 1. Read-Only Hardware, Topology, Network & Anti-Example Reconnaissance

```powershell
python -B skills/silicon-forge/scripts/audit_hardware.py --json
```

- **CPU, Scheduler & HVCI-Safe AMD SMU/IMC Forensics:** Classifies `Dual-CCD Asymmetric X3D`, `Single-CCD X3D`, `Symmetric Ryzen`, `Intel Hybrid P+E`, or `Intel Monolithic`; checks `Logical == 2 * Cores` to catch BIOS *"X3D Turbo Mode"* SMT disabling; parses `Kernel-Processor-Power` Event `55` CPPC `HighestPerf` rankings and ACPI LPI C-states; verifies `amd3dvcacheSvc` (Session 0) and `amd3dvcacheUser.exe` (Session 1); and detects HVCI/Vanguard-safe **`ZenStates-Core.dll` (`PawnIO`)** for ephemeral read-only dual-channel UMC/PHY timing verification (reading **both** `Ch 0` and `Ch 0x100000` to catch cross-channel `tPHYRDL` skew invisible in single-channel screenshots), live DDR5 SPD5118 `TemperatureC`, and SMU per-core CO margins (`RSMU 0xD5`).
- **Transport HoL-Blocking & Non-Elevated NIC/NDIS Recon:** Computes zero-DNS-hang IPv4/IPv6 `% TCP Retransmissions` via `Get-NetTCPStatistics`, compares active VPN/WireGuard/TUN `InterfaceMetric` and `NlMtu` against physical Ethernet (`OutboundPacketErrors` fragmentation check), and inspects physical NIC NDIS Class keys + `Device Parameters\WDF\IdleInWorkingState`, `*IdleRestriction`, `PnPCapabilities`, `ITR`, `*ReceiveBuffers`, global `RSC`/`RSS`/`PacketCoalescingFilter`/`AutoTuningLevel`, per-interface `TcpAckFrequency`/`TCPNoDelay`/`TcpDelAckTicks`, and `.wslconfig` `networkingMode` without requiring elevation.
- **Split-Disk Boot Lock (`pcie_refclk_locked`), `D3DKMT` HAGS, FTH, Damage Audit & `skill_update` Status:** Compares `IsSystem` (EFI System Partition) vs `IsBoot` (`C:\Windows`) physical disks to lock `pcie_refclk_locked: true` against `0xc000000f` cold-boot failures; queries `gdi32.dll!D3DKMTQueryAdapterInfo(KMTQAITYPE_WDDM_2_7_CAPS=70)` for live kernel HAGS state; audits SSD free-space %, `FTH\Enabled` + shimmed executables under `FTH\State`, Riot Vanguard (`vgk`) / anti-cheats; surfaces prior system damage (`RwDrv.sys`, `VulnerableDriverBlocklistEnable == 0`, `GameBarPresenceWriter == 0`, `MaintenanceDisabled == 1`, disabled `RSS`/`AutoTuningLevel`, unbound `ms_pacer`, `useplatformclock`) in `anti_pattern_warnings`; and includes non-blocking cached `skill_update` release status via `auto_updater.py`.

---

### 2. Workload-Aware Windows Engine, Mode Switcher & Input-Lag Diagnostics

#### Hardened Transactional Windows Optimizer (`windows_optimizer.ps1`)

```powershell
# 1. Read-only audit & diff preview for Hybrid Dev/Gaming or Low-Latency Trading
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/windows_optimizer.ps1 -Mode DryRun -Profile HybridDevGaming
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/windows_optimizer.ps1 -Mode DryRun -Profile LowLatencyTrading

# 2. Apply approved profile (Restore Point + try/finally state_backup_<ts>.json + Rollback-SiliconForge.ps1)
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/windows_optimizer.ps1 -Mode Apply -Profile HybridDevGaming
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/windows_optimizer.ps1 -Mode Apply -Profile LowLatencyTrading

# 3. Optional flags: Minimal NIC ITR ('32') for >=2.5G bulk-download hosts & unused dGPU PCI HDA disable
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/windows_optimizer.ps1 -Mode Apply -Profile CompetitiveGaming -NicItrMode Minimal -DisableUnusedGpuHda

# 4. Generate dynamic-GUID zero-reboot Work <-> Gaming toggle
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/windows_optimizer.ps1 -Mode GenerateModeSwitcher

# 5. Exact 1-click transactional rollback from JSON snapshot
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/windows_optimizer.ps1 -Mode Rollback -BackupPath state_backup_<ts>.json
```

Key surgical mechanisms in `v1.0.3`:
- **Transactional Rollback Hardening (`try/finally` + Post-Mutation Recording):** `Invoke-ApplyOptimization` wraps all stages in `try { ... } finally { & $SaveManifest }`, executes every mutation inside per-item `try/catch` (`-ErrorAction Stop`), and appends rollback entries to `$manifest` **only after** write verification succeeds — logging kernel-protected keys (such as Windows 11 24H2/26300 `ucpd.sys`-guarded `Policies\Microsoft\Dsh`) in `$manifest.SkippedOrProtected` rather than creating phantom rollback records.
- **4-Pillar X3D & Hybrid Scheduler Sync:** Enforces `Balanced` (`381b4222-f694-41f0-9685-ff5bb260df2e`), clears Windows 11 `Best Performance` power-overlay blocks (`ActiveOverlayAcPowerScheme`), verifies `CPMINCORES1 = 0%` and `SHORTSCHEDPOLICY = 2`, protects `GameBarPresenceWriter` (`ActivationType != 0`), and **decouples Xbox Game Bar KGL from DVR recording** (`GameDVR_Enabled = 1` + `AutoGameModeEnabled = 1` kept ON for CCD1 parking, while `AppCaptureEnabled = 0` + `HistoricalCaptureEnabled = 0` eliminate background capture overhead).
- **Fault Tolerant Heap (`FTH`) Disable & 6-Key Windows Update Driver-Overwrite Lock:** Sets `HKLM:\SOFTWARE\Microsoft\FTH\Enabled = 0` (preventing Windows from silently attaching the `AcXtrnal.dll` heap-validation shim to games/apps after OC test crashes) and applies the **6-key WU Driver-Exclusion Pack** (`ExcludeWUDriversInQualityUpdate = 1` in Policy + UX, `DriverSearching\SearchOrderConfig = 0`, `DontSearchWindowsUpdate = 1`, `PreventDeviceMetadataFromNetwork = 1`) so cumulative OS security & Defender updates continue normally without Windows Update silently overwriting curated AMD Chipset (`amd3dvcache.sys`), Intel NIC, or NVIDIA drivers (which otherwise resets `MSISupported=1`, NIC `000X` keys, and USB HID power flags).
- **`SysMain` Decoupling, NTFS `8dot3`, Fast Startup & Hygiene:** Keeps `SysMain` `Automatic` with `MemoryCompression` ON while disabling `ApplicationLaunchPrefetching`; enforces desktop AC `HiberbootEnabled = 0` (clean `S5` cold shutdowns without stale kernel carry-over or false `Kernel-Power 41` alerts); disables creation of *new* NTFS DOS short names via `fsutil 8dot3name set 1` (with `$manifest.Ntfs8dot3Prior` rollback and a hard block forbidding live-OS `fsutil 8dot3name strip`); disables `InventorySvc` telemetry; protects `bthserv` conditionally when Bluetooth PnP hardware is present; clears `StickyKeys\Flags` hotkeys safely via bitmask (`-band -bnot 0x0C`); optionally disables unused dGPU PCI HD Audio functions (`-DisableUnusedGpuHda` strictly gated on `0` active child `AudioEndpoint`s with `Enable-PnpDevice` rollback); and keeps Defender Real-Time Protection **ON** (`ScanAvgCPULoadFactor = 25` + scoped exclusions).
- **Dynamic-GUID `Switch-PcMode.ps1` & Multi-Scheme AC Power Lockdown:** Dynamically discovers duplicated `Ultimate Performance` scheme GUIDs via `powercfg /list` (instead of assuming a static template GUID) and applies desktop AC hardware sleep lockdowns (`PCIe ASPM = 0`, `USB Suspend / USB3 LPM / Hub Timeout = 0`, `Disk / Standby / Hybrid Sleep / Hibernate = 0`, `Wireless Power Save = 0`, and **`IDLEDISABLE = 0` guard** preserving Zen 4/5 PBO single-core boost while leaving `SUB_VIDEO` display timeout untouched for OLED safety) across **all non-Power-Saver plans**.

#### USB/xHCI Topology, Transport HoL & Anti-Cheat-Safe Input-Lag Diagnostics (`latency_diag.ps1`)

```powershell
# Read-only PCI-to-USB xHCI hop audit, TCP HoL/VPN/NIC check, HID power scan, FTH & DPC baseline
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/latency_diag.ps1 -AuditOnly -Json

# Passive anti-cheat-safe 8000 Hz Raw Input + 72 MB RAM-only WPR ETW flight recorder
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/latency_diag.ps1 -StartFlightRecorder
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/latency_diag.ps1 -StopFlightRecorder
```

- **PCI-to-USB Hop, RF Congestion & Network HoL Mapper:** Distinguishes **1-hop CPU-direct SoC xHCI controllers** (AMD `VEN_1022&DEV_15B6/15B7/15B8`, ideal for `4000–8000 Hz` / `125–250 µs` mice & wireless dongles) from **2-hop chipset hubs** (`DEV_43F7`) shared with bulk USB 3.x UASP SSDs; scans per-`MI_xx` HID `EnhancedPowerManagementEnabled` / `AllowIdleIrpInD3` flags; and audits zero-DNS-hang TCP retransmission %, VPN metric/MTU fragmentation, NIC `RSC`/WDF `IdleInWorkingState`, FTH shims, and unused dGPU PCI HDA functions.
- **Anti-Cheat-Safe Flight Recorder (`MouseDiagCollector.cs` + `UsbMouseDpc.wprp`):** Uses a passive `HWND_MESSAGE` `RIDEV_INPUTSINK` Raw Input listener (**zero `WH_MOUSE_LL` hooks**, 100% safe with Vanguard/EAC/BattlEye/FACEIT) paired with a high-resolution `CreateWaitableTimerEx` scheduler-jitter watchdog and a 72 MB in-RAM circular WPR kernel buffer (`DPC`, `Interrupt`, `USBXHCI`, `USBHUB3`, `HIDCLASS`).

---

### 3. Low-Latency Trading & Gaming Network Engine (`LowLatencyTrading`)

SiliconForge `v1.0.3` includes a full-stack **Low-Latency Trading & Competitive Gaming Network Engine** (`-Profile LowLatencyTrading`, with its NIC/NDIS/TCP stack also active in `CompetitiveGaming` and `HybridDevGaming` because **zero protocol or hardware conflict exists between TCP/TLS WebSockets and 64–128 tick UDP shooters**):

| Layer | Validated Mechanism & Exact Target | Quantitative Latency & Stability Proof |
| :--- | :--- | :--- |
| **Priority-0 Transport & VPN HoL-Blocking Triage** | Zero-DNS-hang `Get-NetTCPStatistics` (`netstat -s -n -p tcp` with mandatory `-n`) `% Retransmissions` audit + active VPN (`WireGuard`/TUN) `InterfaceMetric` vs physical Ethernet & `NlMtu` (`1380–1400`) check | Under TCP strict in-order delivery, **1 dropped segment freezes ALL subsequent TLS WebSocket order-book deltas** until Fast Retransmit / `MinRto` (`300 ms`) completes — causing **`+40–300 ms` stalls** that dwarf microsecond NIC tweaks. |
| **Global & Adapter `RSC = Disabled` + `PacketCoalescingFilter = Disabled`** | `rsc=disabled` + `Disable-NetAdapterRsc -IPv4 -IPv6` + `PacketCoalescingFilter=Disabled` while strictly enforcing **`RSS = Enabled`** (4+ MSI-X queues) & **`AutoTuningLevel = normal`** | Eliminates **`50–250 µs`** NDIS Receive Segment Coalescing micro-batching jitter that clumps live exchange ticks into bursts and stalls Hyper-V/WSL2/WireGuard vSwitches, while `RSS` keeps CPU DPC load at `< 0.01%` (128-tick UDP) to `~0.1–0.4%` (dense WebSockets) and `AutoTuningLevel=normal` prevents `64 KB` RWIN exchange-side throttling. |
| **Per-Interface Immediate TCP ACK & Nagle Bypass** | `Tcpip\Parameters\Interfaces\<Guid>`: `TcpAckFrequency = 1`, `TCPNoDelay = 1`, `TcpDelAckTicks = 0` (`REG_DWORD`) | Eliminates Windows 11's `40 ms` `DelayedAckTimeout` + Nagle interaction on TCP/TLS WebSocket order entry, cancel/replace, `ping`/`pong`, and TLS record flow control (*`0 µs` transparent on raw UDP game packets*). |
| **22-Key NIC & NetAdapterCx WDF `D0` Lockdown** | Strict `REG_SZ` vs `REG_DWORD` preservation on active physical NIC Class `000X` + PnP keys (`Intel e2fn.sys` I225/I226/Killer E3100 + generic NDIS): **`Device Parameters\WDF\IdleInWorkingState = 0`**, **inverted Intel `*IdleRestriction = '1'`**, **`PnPCapabilities = 56` (`0x38`)**, `*InterruptModeration = '0'`, `ITR = '0'` (or `-NicItrMode Minimal` `'32'` on `>= 2.5G` heavy downloads), `TxIntDelay = '0'`, **`*ReceiveBuffers = '2048'`**, `*TransmitBuffers`, `*LsoV2IPv4/v6 = '0'`, `*FlowControl = '0'`, `DMACoalescing = '0'`, `*EEE = '0'`, `*SelectiveSuspend = '0'`, `*DeviceSleepOnDisconnect = '0'`, `EnableModernStandby = '0'`, `*ModernStandbyWoLMagicPacket = '0'`, `EnablePME = '0'`, WoL & `*PMARP`/`*PMNSOffload = '0'` (preserving **TCP/UDP Checksum Offload `Rx & Tx`**) | Locks modern NetAdapterCx WDF NICs in full-power `D0` (`*IdleRestriction = '1'` *blocks* Intel's 5,000 ms RTD3 sleep; `'0'` *enables* sleep!), fixes malformed `PnPCapabilities = 280` guides with exact NDIS bitmask `56` (`0x20\|0x10\|0x08`), removes `15–40 µs` IRQ/EEE LPI wake jitter, and pre-allocates `2048` free DMA RX descriptors (`0 µs` added latency) to absorb volatility snapshot bursts with zero dropped packets. |
| **L2 Discovery & NetBIOS Pruning** | Unbinds `ms_lldp`, `ms_lltdio`, `ms_rspndr` (preserving **`ms_pacer` QoS Packet Scheduler**); sets physical-NIC `NetbiosOptions = 2` + live `SetTcpipNetbios(2)` + `lmhosts` Manual; expands dynamic ports to `32768–65535` | Silences L2 topology & UDP/TCP `137–139` broadcast chatter without breaking DSCP/QoS prioritization, DNS, SMB `445`, WSL2, or local trading proxies. |
| **Trading Terminal, Native Bot & WSL2 Runtime Rules** | Chromium/Electron flags: `--disable-background-timer-throttling --disable-renderer-backgrounding --disable-features=CalculateNativeWinOcclusion,IntensiveWakeUpThrottling`; native bot `TCP_NODELAY` + WebSocket **`permessage-deflate` OFF**; `.wslconfig` `networkingMode=mirrored`; Dual-CCD X3D `CCD0` locality & unused Wi-Fi scan DPC check | Prevents Windows 11 Window Occlusion & EcoQoS from freezing overlapping TradingView/exchange chart updates, removes `zlib` per-tick decompression CPU/GC churn, and avoids Hyper-V NAT translation jitter and `~60–80 ns` cross-CCD cache bounces. |

---

### 4. Offline UEFI / BIOS Profile & REA Multi-Vendor Firmware Engine (11 Safety Gates)

SiliconForge routes UEFI/BIOS tuning across **3 Fail-Closed Capability Tiers** — never flashing modified `.CAP` capsules to SPI and never calling `SetFirmwareEnvironmentVariable` on undocumented NVRAM blobs from Windows:

```powershell
# Unpack AMI Aptio V .CAP/.ROM firmware: extract PE32+ DXE drivers (for REA) & propagated HII/IFR JSON database
python -B skills/silicon-forge/scripts/bios_firmware_hii.py extract-dxe --firmware CX670EG.CAP --out scratch_extract/dxe
python -B skills/silicon-forge/scripts/bios_firmware_hii.py extract-hii --firmware CX670EG.CAP --out scratch_extract/hii.json
python -B skills/silicon-forge/scripts/bios_firmware_hii.py search-hii --hii scratch_extract/hii.json --query "UCLK DIV1"

# Tier 1: Inspect, schema-verify, apply 11-Gate fail-closed patch, diff, and quarantine faulty USB profiles
python -B skills/silicon-forge/scripts/bios_cmo_tool.py inspect --input 123.CMO
python -B skills/silicon-forge/scripts/bios_cmo_tool.py verify-schema --input 123.CMO
python -B skills/silicon-forge/scripts/bios_cmo_tool.py patch --input 123.CMO --spec patch_spec.json --output TUNED.CMO
python -B skills/silicon-forge/scripts/bios_cmo_tool.py diff --base 123.CMO --target TUNED.CMO
python -B skills/silicon-forge/scripts/bios_cmo_tool.py quarantine-usb --path E:\TUNED_BAD.CMO
```

| Tier | Target Motherboards & Inputs | Pipeline & 11-Gate Fail-Closed Guarantee |
| :--- | :--- | :--- |
| **Tier 1** | **ASUS AMI Aptio V** (`.CMO` / `.CMOS` USB backup + `1_setting.txt` UTF-16LE dump + matching `.CAP` firmware) | Transparent `load_cmo_profile()` `EFI_STANDARD_COMPRESSION` (`PBIT=4`, 8 KiB window) loader; validates 72-byte `$ProfileData` v4 header & BIOS build token; asserts **100% `#pragma pack(1)` C-struct byte-size equality** across all VarStores; maps `Setup.efi` `0x68`-byte numeric scaling descriptors (via REA / binary scanner) to atomically update **paired binary integers + exact `40 B` UTF-16LE `UINT16 String[20]` fields** (`PPT = W + 1`, 3.9 mV `VDDIO` DAC steps, reversed AM5 `BCLK1`/`BCLK2`); synchronizes lockstep `OCMR` ↔ `CBS` ↔ `AOD` mode toggles (`UCLK=MEMCLK 1:1`, `MCR == Power Down`, `DDR5 Nitro 1-2-1`) while guarding **`<Timing>Ctrl = 0` & `OCMR` (`W`/`A`) vs `CBS`/`AOD` (`mW`/`mA`) PBO unit mismatches**; enforces `VSOC <= 1.30 V` on X3D; enforces **Safety Gate 11 (AM5 Pre-Watchdog PMU POST-Brick & SPD5118 M-Die/A-Die Ambiguity Guardrail)** + **`quarantine-usb`** (`os.fsync` USB removal of any failed `.CMO` after `Clear CMOS`); and writes `TUNED.CMO` via Kraft-exact Canonical Huffman `EfiCompress` with disk read-back SHA-256 verification for human `F10` diff review in BIOS. |
| **Tier 2** | **MSI (`.OCB`), Gigabyte, ASRock & Unmatched UEFI Builds** (official `.CAP` / `.ROM` / `.Fxx` image + optional exported USB profile) | `bios_firmware_hii.py extract-dxe` unpacks `LZMA_CUSTOM_DECOMPRESS` (`ee4e5898-3914-4259-9d6e-dc7bd79403cf`) Firmware Volumes and hands vendor profile DXE & `Setup` PE32+ binaries to **REA MCP** (`open_binary`, `procedure_pseudo_code`, `trace_native_values`) to recover container compression, VarStore bindings, and CRC/HMAC routines. Binary profile output is unlocked **only** if unmodified stock re-encoding passes 100% byte-identical + CRC round-trip verification; otherwise it **fails closed automatically** to `search-hii` (with parent `EFI_IFR_REF` `SuppressIf` propagation filtering out CPU-family-hidden menus), outputting exact firmware-build menu breadcrumbs and in-BIOS search keys (`F9` ASUS, `Ctrl+F` MSI, `Alt+F` Gigabyte, `F4` ASRock). |
| **Tier 3** | **Any Motherboard (Zero BIOS Files Provided)** | Synthesizes an architecture-exact BIOS target matrix from `audit_hardware.py` SMBIOS/ACPI telemetry (including audited AM5 targets: `Mem Over Clock Fail Count = 2`, `Core Tunings for Gaming = Level 2`, `SoC/Uncore OC Mode = Enabled` with `DF Cstates = Auto`, `SMEE = Disable`, `AVX512` + 6 L1/L2 Prefetchers `Enable`, DIGI+ VRM `Extreme` / `500–600 KHz` with `CPU LLC = Auto`), and validates post-boot via `ZenTimings` / `ZenStates-Core`, `WHEA == 0`, and stress gates. |

> [!IMPORTANT]
> **Why BIOS Safety Gate 11 Exists (The AM5 Pre-Watchdog PMU Brick & SPD5118 Ambiguity Law):**
> Live hardware forensics proved that AM5 memory settings split into two distinct firmware execution phases:
> - **Class 1 (Early-PMU DDRPHY / Addressing Overrides — Blocked by Default in Gate 11):** Manual `ARdPtrInitVal` (`tPHYRDL` FIFO force), vendor hidden ODT/impedance presets (`Crosshair Tweak`), `Bank Swap Mode = Swap APU` on `>= 64 GB` Dual-Rank kits, and **`tRFC < 160 ns` without `--confirm-physical-adie`**. Because **DDR5 SPD5118 programmatic dumps cannot distinguish 16Gb SK Hynix M-die from A-die** (both report identical `DramStepping = 0` and `295/160/130 ns` JEDEC fields even on 2024+ `PMIC5100` modules), setting `tRFC = 140 ns` (`420` @ DDR5-6000) on `30-40-40-96` bins or forcing `ARdPtrInitVal` deadlocks PMU training *before* `Mem Over Clock Fail Count` arms — causing a black screen that requires a physical `Clear CMOS` and immediate `bios_cmo_tool.py quarantine-usb --path <bad_cmo>`.
> - **Class 2 (Watchdog-Protected UMC Subtimings):** Standard UMC timings (`tREFI = 65535` when loaded SPD `<= 50 °C`, `*Sd/*Dd = 7`, `tCCD_L / tCCD_L_WR = 8 / 48` respecting `Setup.efi` `step=4`, `SCL = 4/4`) are gated in Gate 11 behind **`Mem Over Clock Fail Count <= 2`** and single-group isolation so any unstable step auto-recovers cleanly.

---

### 5. Crash-Resilient GPU, CPU & RAM Overclocking & Stress Orchestration

```powershell
# 1. Discover external validation & tuning tools (OCCT, y-cruncher, MSI Afterburner, ZenTimings)
python -B skills/silicon-forge/scripts/stress_orchestrator.py check-tools

# 2. NVIDIA GPU read-only telemetry (including NVAPI FanCoolers), stock backup, VF sweeps & VBIOS fan restore
python -B skills/silicon-forge/scripts/gpu_nvidia_oc.py telemetry
python -B skills/silicon-forge/scripts/gpu_nvidia_oc.py backup --out stock_nvapi_backup.json
python -B skills/silicon-forge/scripts/gpu_nvidia_oc.py sweep-vram --backup stock_nvapi_backup.json
python -B skills/silicon-forge/scripts/gpu_nvidia_oc.py sweep-core --backup stock_nvapi_backup.json
python -B skills/silicon-forge/scripts/gpu_nvidia_oc.py restore-fan-auto

# 3. Stage calibrated VF curve & full zero-DPC sensor-stripped fan profile into Profile3 / Profile4
python -B skills/silicon-forge/scripts/afterburner_profile.py inspect
python -B skills/silicon-forge/scripts/afterburner_profile.py write-profile --slot Profile3 --offset-mhz 330 --fracture-mhz 3330 --mem-offset-mhz 2400 --power-limit-pct 105 --strip-sensor-polling

# 4. CPU Per-Core & Standalone GPU 3D-Adaptive / GPU-VRAM OCCT schedules, crash-JSON parser, y-cruncher & WHEA == 0
python -B skills/silicon-forge/scripts/stress_orchestrator.py occt-core-cycle-config --profile cpu-core-cycle --physical-cores 16
python -B skills/silicon-forge/scripts/stress_orchestrator.py occt-core-cycle-config --profile gpu-3d-adaptive
python -B skills/silicon-forge/scripts/stress_orchestrator.py occt-core-cycle-config --profile gpu-vram --vram-percent 85
python -B skills/silicon-forge/scripts/stress_orchestrator.py parse-occt-crash
python -B skills/silicon-forge/scripts/stress_orchestrator.py ycruncher-cmd
python -B skills/silicon-forge/scripts/stress_orchestrator.py parse-ycruncher-log --logfile ycruncher_stress.log
python -B skills/silicon-forge/scripts/stress_orchestrator.py check-whea
```

- **Supervisor / Worker GPU Watchdog & Direct NVAPI `FanCoolers` (`gpu_nvidia_oc.py`):** Programs live 127-point `ClockBoostTable` VF curves and supports direct NVAPI cooler telemetry/control (`FanCoolersGetInfo` `0xFB85B01E`, `FanCoolersGetControl` `0x814B209F`, `FanCoolersSetControl` `0xA58971A5`, plus `restore-fan-auto` back to VBIOS firmware control) in a supervisor process while running zero-dependency inline `nvcuda.dll` PTX torture kernels (`--worker`: 128-bit SplitMix VRAM bandwidth + XOR/NOT check, FP32 FMA + SFU + INT32 golden-hash check, and light-to-heavy `dI/dt` Vdroop transient slams) with automatic `stock_nvapi_backup.json` rollback on any TDR or timeout.
- **MSI Afterburner Bridge with Complete Zero-DPC Sensor Strip (`afterburner_profile.py`):** Exact blank-line-free `latin1` CRLF serializer for `VEN_*.cfg` (`3224 B` `VFCurve` hex blob, `256 B` 3-node `SwAutoFanControlCurve` blob) and `MSIAfterburner.cfg` (with `.bak` backup). Stages profiles into `Profile3` / `Profile4` before `[Startup]` promotion, reconciling **zero-DPC apply-and-exit (`-Profile3 -q`)** vs **resident `/s` fan control** with complete `--strip-sensor-polling` (`HwPollPeriod=2000`, `StartMinimized=1`, `NormalizedTotalPowerMonitoring=0`, `UnlockVoltageMonitoring=0`, and non-GPU `Sources=` demotion while keeping GPU temperature active).
- **Standalone & Combined OCCT Schedules + Crash-Resilient CPU/RAM Convergence (`stress_orchestrator.py`):** Generates single-thread `Variable` `cpu-core-cycle` schedules (`CycleActiveCoreInterval = 1`, `NumThreadsPerGroup = 1`), standalone **`gpu-3d-adaptive`** (UE5 Vulkan variable-load VF stability), standalone **`gpu-vram`** (`80–90%` full-framebuffer GDDR6X/GDDR7 bit/thermal stability), and combined `gpu-3d-vram` configs; parses `%TEMP%\OCCT\State\schedule_execution0..4.json` even after an instant `Kernel-Power 41` reset to pinpoint the exact failing `physical core #N`; sizes headless `y-cruncher` (`VT3 FFTv4 N63 SVT SNT BKT`) to `clamp(floor(FreeRAM * 0.80), 16, 46)` GiB; and requires `Microsoft-Windows-WHEA-Logger == 0`.

---

## CPU Topology Adaptation Matrix

| CPU Architecture Class | Detection Signature (`audit_hardware.py`) | Required Windows Power Scheme & Scheduler Policy | Critical BIOS, Network & Engine Invariants |
| :--- | :--- | :--- | :--- |
| **AMD Dual-CCD Asymmetric X3D** (`7900X3D`, `7950X3D`, `9900X3D`, `9950X3D`) | `AuthenticAMD`, `X3D`, `>= 12` cores, asymmetric `128 MB` L3 (`96 MB` CCD0 + `32 MB` CCD1) | **`Balanced` MANDATORY** (no `Best Performance` overlay block); `CPMINCORES1 = 0%`; `SHORTSCHEDPOLICY = 2`; `IDLEDISABLE = 0` | **4-Pillar Sync:** BIOS `CPPC Dynamic Preferred Cores = Driver` + `Global C-State = Enabled` (`DF Cstates = Auto` + `SoC/Uncore OC Mode = Enabled`) + `amd3dvcacheSvc` & `amd3dvcacheUser.exe` + `GameBarPresenceWriter` ON (`GameDVR_Enabled = 1`, `AppCaptureEnabled = 0`). Clamp game `RendererWorkerCount = 7..8` (matching `CCD0` physical cores) and keep trading/NIC RSS locality off parkable `CCD1`. |
| **AMD Single-CCD X3D** (`5700X3D`, `5800X3D`, `7600X3D`, `7800X3D`, `9800X3D`) | `AuthenticAMD`, `X3D`, `<= 8` cores, unified `96 MB` L3 | **`Balanced`** recommended (enables LPI C-states & maximum PBO boost); `IDLEDISABLE = 0` | **Purge stale `amd3dvcache` drivers** on OS installs migrated from Dual-CCD CPUs (prevents false half-CPU core parking!). Keep `PBO Scalar = Auto`, `CPU LLC = Auto`, and `VSOC <= 1.30 V`. |
| **AMD Symmetric Ryzen** (`5600X`–`5950X`, `7600X`–`7950X`, `9600X`–`9950X`) | `AuthenticAMD`, non-`X3D`, symmetric `32/64 MB` L3 | `Balanced` (single-thread boost) or `High/Ultimate Performance` (`IDLEDISABLE = 0` guarded!) | `CPPC Preferred Cores` active (`Event 55`), AM5 `UCLK = MEMCLK (1:1)` at `6000–6200 MT/s`, `MCR == Power Down` lockstep, Gate 11 pre-watchdog PHY protection, `0` `WHEA-Logger` events. |
| **Intel Hybrid P+E** (`12th–14th Gen LGA1700`, `Core Ultra 200S LGA1851`) | `GenuineIntel`, heterogeneous `EfficiencyClass` (`0` = E-core, `1` = P-core) in `Event 55` | **`Balanced` MANDATORY** on Windows 11 (Intel Thread Director + DTT / Intel APO) | Latest microcode (`>= 0x12B` on 13th/14th Gen; never rename `mcupdate_GenuineIntel.dll`), Intel Default `ICCMax`/`PL1`/`PL2`, **`IA VR Voltage Limit <= 1.40 V`**, `IA CEP` matched to `AC/DC Loadline`, DDR5 `Gear 2`. |
| **Intel Monolithic** (`10th/11th Gen` & P-only SKUs) | `GenuineIntel`, uniform `EfficiencyClass == 0` | `Balanced` or `High Performance` | Clean `TSC` timer defaults, MSI mode enabled on PCI endpoints, NIC `RSC = Disabled` + WDF `D0` lock, XMP verified with `y-cruncher` + `WHEA == 0`. |

---

## GPU VF-Curve & Per-Core CPU/RAM Silicon Physics

SiliconForge codifies five non-obvious hardware physics laws proven through binary telemetry and crash forensics:

1. **The `P2 -> P0` GDDR6X/GDDR7 Guardband & ECC Throughput Gate:**
   NVIDIA drivers automatically downshift VRAM into `P2` (`-200 MHz` below 3D `P0`) whenever a CUDA compute context runs (unless `CUDA - Force P2 State = Off` is explicitly forced), and modern GDDR6X/GDDR7 memory masks early instability via link-level ECC retries before throwing pixel errors. SiliconForge measures 128-bit SplitMix `GB/s` bandwidth at every step (aborting immediately on `> 1.5 GB/s` throughput regression), applies an automatic **`-400` to `-600 MHz` `P2 -> P0` thermal guardband**, and validates full-framebuffer stability with standalone `OCCT gpu-vram` (`85%`).
2. **Zero-Stretch Horizontal Undervolt Plateau (No Negative NAFLL Cliffs):**
   Flattening an NVIDIA VF curve by placing steep negative offsets (`-1000 MHz`) on voltage points above `cap_mv` causes the **Noise-Aware Frequency Locked Loop (NAFLL)** to engage aggressive droop-adaptive clock stretching — collapsing measured ALU/SFU throughput by **~24%** even while `nvidia-smi` reports unstretched `3100+ MHz` clocks! SiliconForge programs an exact horizontal plateau (`delta = target_mhz - base_mhz` for `v >= cap_mv`) and verifies real `work_units/sec` retention.
3. **Partial-Load 3D Boost Ceiling Clamp (`fracture_mhz - 90 MHz`):**
   Under 100% compute torture, power (`SwPowerCap`) and temperature hold a GPU around middle voltage bins (`~1.04 V`). During light 20–50% 3D scenes (Unreal Engine 5 menus, skyboxes, loading transitions), low power draw lets GPU Boost jump to upper factory voltage bins (`1.06+ V`), where a uniform `+375 MHz` slider overshoots the silicon Vmin wall (`VK_ERROR_DEVICE_LOST`). SiliconForge builds a 3-zone curve (`0 MHz` below `770 mV` idle decode, smooth ramp `770..795 mV`, full boost across `800..1000 mV`, and a horizontal `fracture_mhz - 90 MHz` ceiling clamp across `>= 1015 mV`), validated with standalone `OCCT gpu-3d-adaptive`.
4. **The Paradoxical Per-Core Binning Law + Weakest-`SP` Defect-Bin Outlier Rule:**
   - **Peak-Boost & Minimum-VID Cores:** Factory-fused top preferred cores (`SP 125`, `5.725+ GHz`) and shared-rail minimum-VID cores (`1.048 V` on `CCD0`) already operate right against physical Vmin and tolerate the *smallest* negative Curve Optimizer offsets (`0` to `-7`), whereas mid-frequency higher-VID cores tolerate `-13` to `-15`.
   - **Weakest-`SP` Defect-Bin Outliers:** A core whose silicon quality score (`SP`) sits **`>= 3` points below its CCD median** (e.g., `SP 118` vs `SP 120–125` on `CCD1`) carries an elevated factory VID (`1.356 V`) to compensate for genuinely weak/leaky transistors rather than excess margin — requiring conservative CO seeds (`-8` to `-10`) instead of aggressive `-15` assumptions!
5. **Dual-Rank DDR5 `UCLK 1:1`, Dual-Channel `tPHYRDL` Reality & Thermal `tREFI`:**
   Fixes AGESA's silent `UCLK 1:2` (`1500 MHz`) fallback on `2x32 GiB` Dual-Rank DDR5-6000 by synchronizing `UCLK = MEMCLK (3000 MHz 1:1)` across `OCMR` + `CBS` + `AOD`, enforcing `MCR == Power Down` lockstep, reading **both** UMC channels (`Ch 0` & `Ch 0x100000`) via `ZenStates-Core.dll` without forcing PMU-bricking `ARdPtrInitVal` overrides across naturally asymmetric Dual-Rank PCB trace delays (`tPHYRDL 34 vs 36`), and scaling `tREFI` (`50000` baseline; `65535` only if loaded SPD `<= 50 °C`; `32768` if GPU exhaust pushes DIMM SPD `> 58–60 °C`).

---

## Harmful Anti-Examples — Popular Tweaks That Only Cause Harm

SiliconForge `v1.0.3` actively **blocks these destructive "tweaks" in code** (`windows_optimizer.ps1` / `bios_cmo_tool.py`) and **scans for prior damage from them during read-only reconnaissance** (`audit_hardware.py` `anti_pattern_warnings` & `latency_diag.ps1`):

| Harmful Anti-Example (DO NOT APPLY) | Exact Hardware, Kernel, Anti-Cheat, or Protocol Proof of Harm |
| :--- | :--- |
| **`XHCI-IMOD-Interval.ps1` (`RwDrv.sys` MMIO `IMODI = 0x0`) + `VulnerableDriverBlocklistEnable = 0`** | Loads the vulnerable `RW-Everything` `RwDrv.sys` physical-memory/MMIO driver and disables Microsoft's Vulnerable Driver Blocklist — **opening a BYOVD (Bring Your Own Vulnerable Driver) kernel rootkit exploit surface**, triggering **Riot Vanguard (`vgk`), FACEIT, EAC, and BattlEye anti-cheat blocks/bans**, risking xHCI MMIO bus lockups, and providing zero latency benefit because Windows 11 `usbxhci.sys` already defaults to **`50 µs` (`20,000 IRQ/s`)** xHCI IMOD (`2.5x` faster than an `8000 Hz` / `125 µs` mouse poll; `1 ms` IMOD was a Windows 7 limitation). |
| **`GameBarPresenceWriter` Disable (`ActivationType = 0` or binary rename), `GameDVR_Enabled = 0`, or `Ultimate Performance` on Dual-CCD X3D** | Disabling `Windows.Gaming.GameBar.PresenceServer.Internal.PresenceWriter` (`ActivationType = 0`) kills foreground game-presence notifications to `amd3dvcacheUser.exe` / `amd3dvcache.sys` — **breaking Dual-CCD X3D (`7900X3D`/`7950X3D`/`9900X3D`/`9950X3D`) CCD1 core parking even when `GameDVR_Enabled = 1` remains set**, forcing games across the Infinity Fabric interconnect. |
| **`MaintenanceDisabled = 1` (`Schedule\Maintenance`) or Disabling `\Microsoft\Windows\Defrag\ScheduledDefrag`** | Setting `MaintenanceDisabled = 1` stops the Windows Automatic Maintenance coordinator, **silently killing periodic NVMe/SATA SSD TRIM (`Retrim`) even when the `ScheduledDefrag` task still shows `Enabled` / `Ready`** — causing long-term SSD write amplification and I/O latency spikes. |
| **`service-list-builder` Whitelist Service Wipes, `NSudo` System Binary Renaming (`.exee` / `.dlll` / `mcupdate_*.dll`) & Class Filter Stripping** | Bulk-disabling non-whitelisted user-mode/per-user services, stripping `UpperFilters`/`LowerFilters`, and renaming `System32` binaries (`*.exee`, `*.dlll`, `mcupdate_AuthenticAMD.dll` / `mcupdate_GenuineIntel.dll`) ignores runtime RPC/COM/WNF dependencies — breaking WSL2, Hyper-V, VPNs, Vanguard, X3D Game Bar, critical CPU microcode errata (`0x12B` / SMU), and `SFC`/`DISM`/Windows Update servicing for `0%` FPS gain over idle `Manual` services (`0.0%` DPC). |
| **`CacheIsPowerProtected = 1` (Disabling Disk Write-Cache Buffer Flushing) Without UPS & Live-OS `fsutil 8dot3name strip`** | `CacheIsPowerProtected = 1` suppresses NVMe/SATA `FLUSH_CACHE` / FUA durability barriers so any OC TDR/BSOD/`Kernel-Power 41` reset corrupts NTFS journals, git repositories, and WSL2 `ext4.vhdx`; running `fsutil 8dot3name strip` on a booted live OS corrupts existing MSI installer/uninstaller short paths (use `fsutil 8dot3name set 1` for *new* files only). |
| **Global `DisableDynamicPstate = 1` (Forced Desktop GPU P-State 0) & Negative VF Cliffs (`-1000 MHz`)** | `DisableDynamicPstate = 1` prevents desktop `P8` idle downclocking (`~20 W` -> `60–90 W` continuous idle heat) and risks light-load upper-bin Vmin crashes (use per-game *Prefer Maximum Performance* + 3-zone VF ceiling instead); steep `-1000 MHz` VF cliffs trigger **~24% NAFLL clock stretching**. |
| **Zen 4 `Curve Shaper` via `SMUDebugTool` (`CMD_REJECTED_PREREQ 0xFD`), `SMUDebugTool` Startup Persistence & AM5 Early-PMU PHY Overrides** | Zen 4 (`Ryzen 7000 / 7950X3D`) SMU microcode rejects `RSMU 0x84/0xA6` with **`CMD_REJECTED_PREREQ (0xFD)`** (`SMUDebugTool` displays a misleading zero-filled tab due to C# `Zen5Settings : Zen4Settings` inheritance), and Windows startup SMU injection risks boot-loop bricks compared to UEFI `.CMO`; manual AM5 `ARdPtrInitVal`, `Crosshair Tweak`, `Bank Swap = Swap APU` on 64 GB Dual-Rank, and unconfirmed `< 160 ns` `tRFC` deadlock PMU training pre-watchdog (`Clear CMOS`). |
| **Disabling `RSS`, Hardware `TCP/UDP Checksum Offload`, `ms_pacer`, or `AutoTuningLevel`; Shrinking `*ReceiveBuffers` (`128/256`); or Intel `*IdleRestriction = '0'`** | Disabling `RSS` funnels all network DPCs onto CPU0; disabling wire-speed inline MAC Checksum Offload wastes CPU cycles in `tcpip.sys` and breaks hardware RSS hashing; unbinding `ms_pacer` breaks DSCP/QoS (`0%` bandwidth is reserved by default); `autotuninglevel=disabled` clamps TCP `RWIN` to `64 KB` and throttles exchange WebSockets; shrinking `*ReceiveBuffers` causes burst packet loss and **`+40–300 ms` TCP HoL-blocking stalls** (`2048` free DMA slots add `0 µs` latency); and Intel **`*IdleRestriction = '0'`** is an inverted boolean that *enables* 5-second RTD3 NIC chip sleep! |
| **`bcdedit /set useplatformclock true` / `disabledynamictick yes` & Processor `IDLEDISABLE = 1`** | `useplatformclock` replaces ~25-cycle user-mode invariant `TSC` reads with ~1,000+ cycle MMIO `HPET` calls (crippling 1% low FPS and tick timestamping); `SUB_PROCESSOR\IDLEDISABLE = 1` breaks AMD Zen 4/5 Precision Boost 2 opportunistic single-core boosting (`5.25–5.7 GHz` clamped down to base clock). |
| **Disabling `SysMain` Outright, Disabling `pagefile.sys`, or Disabling VBS / HVCI with Riot Vanguard (`vgk`)** | Disabling `SysMain` kills kernel `Memory Compression` (decouple via `Disable-MMAgent -ApplicationLaunchPrefetching` instead); removing `pagefile.sys` causes `Event 2004` commit crashes in DX12/Rust/WSL2; disabling VBS/HVCI triggers Vanguard `VAN: RESTRICTION` blocks. |
| **Manual IRQ Pinning (`AssignmentSetOverride`), `ReservedCpuSets` (`RealTime = 1`), `AutoGpuAffinity`, `Process Hacker` Handle Exploits & `msisadrv` (`Start = 4`)** | Manual IRQ pinning routes `8000 Hz` USB/GPU/NIC interrupts onto parkable `CCD1` cores; `ReservedCpuSets` marks reserved cores `RealTime = 1` (paradoxically steering real-time threads onto E-cores/CCD1); kernel-handle affinity exploits trigger anti-cheat bans (`ObRegisterCallbacks`); disabling `msisadrv` risks ISA/EC boot failures. |
| **Global `PowerThrottlingOff = 1`, Disabling Defender (`WinDefend`) / Exploit Protection (`DEP/CFG/ASLR`), or Ephemeral Ports `start=16384`** | `PowerThrottlingOff = 1` kills **EcoQoS** so background browser tabs steal foreground cache/power; disabling Defender or `CFG`/`DEP` breaks anti-cheats and exposes trading workstations; `start=16384` collides with Hyper-V/WinNAT, local trading proxies (`18080`), and Steam (`27000–27050`) instead of `32768–65535`. |

---

## Fail-Closed Auto-Update & Rollback Engine (`auto_updater.py`)

SiliconForge `v1.0.3` ships a zero-dependency **Fail-Closed Auto-Update & Rollback Engine** ([`skills/silicon-forge/scripts/auto_updater.py`](./skills/silicon-forge/scripts/auto_updater.py)) that keeps installed coding agents synchronized with verified upstream hardware rules, driver quirks, and UEFI mappings without ever risking broken pulls or clobbering active git work:

- **6-Hour Cached GitHub Release Check & Graceful Offline Fallback:** Queries `https://api.github.com/repos/decoded-brain/SiliconForge/releases/latest` backed by a lightweight `21600 s` (`6h`) local cache (`%LOCALAPPDATA%\SiliconForge\update_cache.json`). Offline machines, air-gapped sessions, or API timeouts degrade cleanly (`"ok": true, "offline": true, "update_available": false`) without stalling reconnaissance.
- **Supply-Chain & Pre-Swap Stability Gates:** Enforces a strict `https://` GitHub domain allowlist (`api.github.com`, `github.com`, `codeload.github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`), blocks **Zip-Slip path-traversal** (`..`, rooted paths, drive letters) and external symlinks during staging extraction, validates `SKILL.md` frontmatter (`name: silicon-forge`, `< 380` lines, `0` extraneous root `.md` files, and `metadata.version` matching the release tag), and runs **mandatory staged `--self-test` execution** across every staged `scripts/*.py` engine before replacing any live file. If any check fails, the staged archive is discarded and live installations remain untouched.
- **Multi-Agent Lockstep Sync & Dirty `.git` Worktree Protection:** Synchronizes standalone installed copies across **Google Antigravity** (`~/.gemini/config/skills/silicon-forge`), **OpenAI Codex** (`~/.agents/skills/silicon-forge`), and **Claude Code** (`~/.claude/skills/silicon-forge`) in lockstep via Windows-safe transactional `.tmp` + `os.replace` writes (`0` `__pycache__`/`.pyc` artifacts). Default discovery never auto-mutates a `.git` developer checkout, and any `.git` target with uncommitted edits (`git status --porcelain`) is skipped automatically (`"skipped_dirty_git": true`).
- **Policy Control & 1-Command Atomic `rollback`:** Respects `SILICONFORGE_AUTO_UPDATE=auto|check|off` (plus `--policy` and `--pin`) and snapshots SHA-256-verified backups under `%LOCALAPPDATA%\SiliconForge\backups\` (`latest_backup.json`) before every update for instant atomic restoration:

```powershell
# Run from the skill directory (skills/silicon-forge or an installed agent skill root):
python scripts/auto_updater.py ensure-latest --json
python scripts/auto_updater.py check --force --json
python scripts/auto_updater.py update --force --json
python scripts/auto_updater.py rollback --json
```

---

## Self-Improvement Flywheel (Opt-In Community Contributions)

SiliconForge `v1.0.3` ships an **Opt-In, Zero-PII Self-Improvement Engine** ([`skills/silicon-forge/scripts/contribute_finding.py`](./skills/silicon-forge/scripts/contribute_finding.py) + [`references/self-improvement.md`](./skills/silicon-forge/references/self-improvement.md) + [`CONTRIBUTING.md`](./CONTRIBUTING.md)) so real-world field discoveries compound across every user without ever compromising privacy or engineering rigor:

- **4 Qualifying Universal Categories (Zero Silicon-Lottery Noise):** Only generalizable findings qualify — `script-bugfix` (script, OS build, or locale fixes), `uefi-rea-map` (verified motherboard UEFI DXE profile schemas & HII mappings via REA), `hardware-driver-quirk` (telemetry-proven NIC, GPU, CPU, NVMe, or USB xHCI driver quirks), and `harmful-antipattern` (third-party "booster" tweaks proven harmful). Personal silicon-lottery numbers (e.g. a specific chip's `-20` Curve Optimizer or `+350 MHz` GPU core offset) are strictly rejected.
- **Deterministic Multi-Layer PII Scrubber & Fail-Closed Consent:** `contribute_finding.py` makes **zero** silent network requests. `prepare` redacts live `USERNAME` and `COMPUTERNAME` tokens, Windows/POSIX user home paths (`<USER_HOME>`), MAC addresses (`<REDACTED_MAC>`), non-loopback IPs (`<REDACTED_IP>`), hardware serials/`MachineGuid`, email addresses, Wi-Fi `SSID`s, labeled `VPN`/`WireGuard` profile names, and API/GitHub tokens (while preserving public architectural GUIDs such as Windows `Balanced` `381b4222-f694-41f0-9685-ff5bb260df2e` and UEFI LZMA `ee4e5898-3914-4259-9d6e-dc7bd79403cf`). `submit` re-verifies zero PII and **fails closed (exit code `2`) unless `--confirm-send` is explicitly passed** after human review:

```powershell
# 1. Scrub PII locally & render the full human-readable capsule preview (zero network activity)
python -B skills/silicon-forge/scripts/contribute_finding.py prepare --category hardware-driver-quirk --title "Intel I226-V e2fn 2.1.4.x WDF IdleInWorkingState RTD3 wake stall" --hardware "AMD Ryzen 9 7950X3D | X670E | Intel I226-V (e2fn 2.1.4.3) | Windows 11 24H2 (26100)" --evidence "Before: IdleInWorkingState=1 caused 48 ms WebSocket stalls after 5 s idle. After: IdleInWorkingState=0 + *IdleRestriction='1' eliminated wake stalls (0% TCP retransmissions)." --proposal "Lock Device Parameters\WDF\IdleInWorkingState=0 alongside *IdleRestriction='1' on NetAdapterCx Intel NICs." --out finding_capsule.json

# 2. Submit ONLY after explicit human review & approval (auto-cascades: gh Fork+PR -> 1-Click GitHub Issue Form + clipboard bundle)
python -B skills/silicon-forge/scripts/contribute_finding.py submit --capsule finding_capsule.json --channel auto --confirm-send
```

---

## Repository Layout

```text
SiliconForge/
├── .github/
│   ├── workflows/
│   │   └── ci.yml                          # Windows 4-gate CI Gatekeeper (SKILL.md, 8 self-tests, PS AST/WPR/C#, 3-way parity & PII)
│   ├── ISSUE_TEMPLATE/
│   │   └── community-finding.yml           # Pre-fillable GitHub Issue Form matching contribute_finding.py
│   └── PULL_REQUEST_TEMPLATE.md            # Telemetry-backed Evidence Card PR checklist
├── assets/
│   ├── banner.svg                          # 1280x360 GitHub hero vector banner
│   ├── logo.svg                            # 512x512 SiliconForge vector emblem
│   └── logo.png                            # 512x512 4x-supersampled raster emblem
├── .claude-plugin/
│   └── plugin.json                         # Claude Code plugin manifest (v1.0.3)
├── plugin.json                             # Google Antigravity plugin manifest (v1.0.3)
├── CONTRIBUTING.md                         # Opt-In Self-Improvement Flywheel, Auto-Update & Zero-PII contribution guide
├── README.md                               # Flagship English documentation (v1.0.3)
├── README.ru.md                            # Flagship Russian documentation (v1.0.3)
├── LICENSE                                 # MIT License + Hardware & Firmware Safety Notice
└── skills/
    └── silicon-forge/                      # Pure Agent Skill package (quick_validate.py clean)
        ├── SKILL.md                        # Core orchestrator & progressive-disclosure router (v1.0.3)
        ├── agents/
        │   └── openai.yaml                 # Codex / OpenAI agent UI metadata
        ├── assets/
        │   ├── logo.svg                    # Vector skill icon
        │   ├── icon-small.png              # 400x400 raster skill icon
        │   ├── MouseDiagCollector.cs       # Anti-cheat-safe passive 8000 Hz Raw Input C# sink
        │   └── UsbMouseDpc.wprp            # 72 MB RAM-only circular WPR kernel ETW profile
        ├── references/
        │   ├── cpu-topology-matrix.md      # X3D 1-CCD/2-CCD, RendererWorkerCount, Ryzen & Intel Hybrid
        │   ├── bios-uefi-rea-pipeline.md   # Tier 1 .CMO/.CMOS, Tier 2 REA DXE & 11 Fail-Closed Gates
        │   ├── overclocking-cpu-ram.md     # PBO/CO Weakest-SP laws, PawnIO dual-UMC, Intel CEP & DDR5
        │   ├── overclocking-gpu.md         # NVAPI VF + FanCoolers, Afterburner sensor strip & AMD/Intel GPUs
        │   ├── self-improvement.md         # Auto-Update lifecycle + Opt-In Zero-PII Self-Improvement protocol
        │   └── windows-workload-latency.md # LowLatencyTrading NIC/TCP stack, FTH/WU locks & Anti-Examples
        └── scripts/
            ├── auto_updater.py             # Fail-closed GitHub release updater, staged --self-test & atomic rollback
            ├── audit_hardware.py           # Zero-dep read-only topology, NIC/TCP, FTH & anti-example recon
            ├── windows_optimizer.ps1       # Transactional DryRun / Apply / Rollback / dynamic ModeSwitcher
            ├── latency_diag.ps1            # TCP HoL, PCI-to-USB xHCI hop audit, HID power & flight recorder
            ├── bios_firmware_hii.py        # AMI Aptio V LZMA FV unpacker, DXE extractor & HII/IFR parser
            ├── bios_cmo_tool.py            # Offline ASUS .CMO/.CMOS EfiCompress, 11-gate patcher & quarantine-usb
            ├── gpu_nvidia_oc.py            # NVAPI 127-pt VF + FanCoolers controller + inline nvcuda PTX watchdog
            ├── afterburner_profile.py      # Blank-line-free latin1 CRLF serializer + complete zero-DPC sensor strip
            ├── stress_orchestrator.py      # OCCT CPU/GPU-3D-Adaptive/GPU-VRAM configs, crash parser, y-cruncher & WHEA
            └── contribute_finding.py       # Opt-In multi-layer PII scrubber & Auto-PR / Issue-URL / Bundle publisher
```

---

## Safety Notice & License

> [!CAUTION]
> **Fail-Closed Hardware & Firmware Safety:** SiliconForge never flashes modified UEFI firmware capsules (`.CAP` / `.ROM`) to SPI flash, never writes raw setup blobs directly to live UEFI NVRAM from Windows, never loads vulnerable physical-memory BYOVD drivers (`RwDrv.sys`), and never mutates OS, NIC, BIOS, or GPU states without a read-only reconnaissance pass, user confirmation, and a verified transactional backup (`state_backup_<ts>.json`, `stock_nvapi_backup.json`, untouched stock `.CMO` on FAT32 USB with `quarantine-usb` cleanup on rollback). Always verify adequate cooling, PSU stability, and `0` `WHEA-Logger` / compute errors before promoting any tuning profile to daily startup.

Released under the **[MIT License](./LICENSE)** — Copyright © 2026 [decoded-brain](https://github.com/decoded-brain).
