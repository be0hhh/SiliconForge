<p align="center">
  <img src="./assets/banner.svg" alt="SiliconForge — Hardware-Aware Windows, UEFI/BIOS + REA, Latency &amp; Crash-Resilient Overclocking Skill" width="100%" />
</p>

<p align="center">
  <strong>English</strong> &nbsp;|&nbsp; <a href="./README.ru.md"><strong>Русский (README.ru.md)</strong></a>
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-00F0FF?style=flat-square&labelColor=0B0F17" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/Agents-Codex%20%7C%20Claude%20Code%20%7C%20Antigravity%20%7C%20Cursor-00F0FF?style=flat-square&labelColor=0B0F17" alt="Cross-Agent Compatible" />
  <a href="https://www.npmjs.com/package/rea-agents"><img src="https://img.shields.io/badge/UEFI%20DXE%20Analysis-REA--Powered-FFB020?style=flat-square&labelColor=0B0F17" alt="REA Powered" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20x64-38BDF8?style=flat-square&labelColor=0B0F17" alt="Windows 10/11 x64" />
  <img src="https://img.shields.io/badge/Policy-Telemetry--First%20%26%20Fail--Closed-10B981?style=flat-square&labelColor=0B0F17" alt="Telemetry-First & Fail-Closed" />
</p>

---

**SiliconForge** (`silicon-forge`) is an open-source, cross-agent hardware engineering skill and plugin bundle that turns an AI coding agent (**OpenAI Codex**, **Claude Code**, **Google Antigravity**, **Cursor**) into a **telemetry-driven, fail-closed PC architecture, UEFI/BIOS, Windows kernel latency, and silicon-tuning engineer**.

Instead of applying blind "gaming booster" registry packs or unverified overclock sliders, SiliconForge inspects your exact CPU die topology, PCIe/NVMe boot layout, USB xHCI hop tree, UEFI HII/IFR firmware tables, and active workloads before staging transactional, fully reversible optimizations backed by bit-exact stress-test gates.

---

## Table of Contents

- [Why Generic PC "Boosters" Fail — And How SiliconForge Works](#why-generic-pc-boosters-fail--and-how-siliconforge-works)
- [1-Command Installation & REA Companion Setup](#1-command-installation--rea-companion-setup)
- [System Architecture](#system-architecture)
- [The 4 Core Engineering Pipelines](#the-4-core-engineering-pipelines)
  - [1. Read-Only Hardware, Topology & Workload Reconnaissance](#1-read-only-hardware-topology--workload-reconnaissance)
  - [2. Workload-Aware Windows Engine, Mode Switcher & Input-Lag Diagnostics](#2-workload-aware-windows-engine-mode-switcher--input-lag-diagnostics)
  - [3. Offline UEFI / BIOS Profile & REA Multi-Vendor Firmware Engine](#3-offline-uefi--bios-profile--rea-multi-vendor-firmware-engine)
  - [4. Crash-Resilient GPU, CPU & RAM Overclocking & Stress Orchestration](#4-crash-resilient-gpu-cpu--ram-overclocking--stress-orchestration)
- [CPU Topology Adaptation Matrix](#cpu-topology-adaptation-matrix)
- [GPU VF-Curve & Per-Core CPU/RAM Silicon Physics](#gpu-vf-curve--per-core-cpuram-silicon-physics)
- [The Forbidden Snake-Oil Blacklist](#the-forbidden-snake-oil-blacklist)
- [Repository Layout](#repository-layout)
- [Safety Notice & License](#safety-notice--license)

---

## Why Generic PC "Boosters" Fail — And How SiliconForge Works

Most public "Windows gaming debloaters" and overclocking guides apply static, cargo-cult recipes that actively degrade modern hardware or break production workflows:

- **They break asymmetric CPU schedulers:** Forcing `Ultimate Performance` or setting `GameDVR_Enabled = 0` on Dual-CCD AMD 3D V-Cache CPUs (`7900X3D` / `7950X3D` / `9900X3D` / `9950X3D`) disables Xbox Game Bar KGL detection and `CPMINCORES1 = 0%`, preventing `amd3dvcache.sys` from parking the frequency CCD and introducing cross-CCD Infinity Fabric cache-miss stutters.
- **They silently destroy memory & SSD subsystems:** Disabling `SysMain` outright terminates Windows kernel `Memory Compression`; disabling `\Microsoft\Windows\Defrag\ScheduledDefrag` breaks periodic SSD **TRIM**; forcing `bcdedit /set useplatformclock true` replaces ~25-cycle user-mode `TSC` reads with ~1,000+ cycle MMIO HPET transitions.
- **They collide with anti-cheats, WSL2, and trading stacks:** Blindly disabling VBS/HVCI triggers `VAN: RESTRICTION` blocks in Riot Vanguard; user-mode affinity pollers (`CPUSetSetter`, Process Lasso) fail with `ACCESS_DENIED` against kernel anti-cheat `ObRegisterCallbacks` handle stripping; shrinking ephemeral TCP/UDP port bases down to `16384` causes Hyper-V/WinNAT port reservations to collide with local proxies and game ports.
- **They create "phantom" overclocks that lose performance or crash at idle:** Steep negative VF cliffs (`-1000 MHz`) above an undervolt cap trick NVIDIA's **NAFLL** into ~24% droop-adaptive clock stretching while reporting high MHz; uniform positive GPU core sliders pass 100% compute torture yet crash Unreal Engine 5 (`VK_ERROR_DEVICE_LOST`) during light 20–50% loads when cool-chip boost overshoots the silicon Vmin wall.

### The 4 SiliconForge Invariants

| Pillar | Engineering Guarantee |
| :--- | :--- |
| **1. Telemetry-First ("Iron Law")** | Zero mutations occur before read-only reconnaissance maps CPU topology, CPPC/LPI Event `55` tables, `D3DKMT` kernel HAGS state, split-disk boot partitions, PCI-to-USB xHCI hop depth, SSD free-space headroom, and installed workloads. |
| **2. Workload-Aware Coexistence** | Automatically respects kernel anti-cheats (`vgk` locks HVCI ON), WSL2/Docker/Hyper-V (`SVM`/`VMX` preserved + `.wslconfig` & VHDX exclusions), trading terminals (`32768–65535` collision-free dynamic ports), and wireless 2.4 GHz/USB audio hardware, generating a zero-reboot `Work <-> Gaming` mode toggle (`Switch-PcMode.ps1`) for hybrid rigs. |
| **3. Zero Snake-Oil** | Every tuning rule maps to an audited kernel, bus, or silicon mechanism. Destructive tweaks (`useplatformclock`, `PowerThrottlingOff=1`, manual X3D IRQ pinning, disabling `pagefile.sys` or `ScheduledDefrag`) are blocked in code. |
| **4. Fail-Closed & Reversible** | Windows changes require Dry-Run approval and emit a System Restore Point + JSON state snapshot + AST-verified `Rollback-SiliconForge.ps1`. BIOS profiles enforce 10 pre/post-patch assertions into a separate `TUNED.CMO`. Overclocks run inside watchdog-supervised worker processes and require bit-exact + throughput + `WHEA == 0` validation before startup promotion. |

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

*(SiliconForge also ships `.claude-plugin/plugin.json` at the repository root for native Claude Code plugin loading.)*

#### Google Antigravity (`~/.gemini/config/skills/silicon-forge` or Full Plugin)

```powershell
# Option A: Standalone global skill
git clone https://github.com/decoded-brain/SiliconForge.git "$env:TEMP\SiliconForge"
New-Item -ItemType Directory -Force "$HOME\.gemini\config\skills" | Out-Null
Copy-Item -Recurse -Force "$env:TEMP\SiliconForge\skills\silicon-forge" "$HOME\.gemini\config\skills\silicon-forge"
Remove-Item -Recurse -Force "$env:TEMP\SiliconForge"

# Option B: Full Antigravity plugin bundle (includes plugin.json, logo & starter prompts)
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
1. `bios_firmware_hii.py` unpacks AMI Aptio V LZMA Firmware Volumes and extracts HII String/IFR tables plus raw PE32+ DXE drivers (`Setup.efi`, vendor profile loaders) in pure Python.
2. With **REA MCP** (`open_binary`, `search_strings`, `find_xrefs_to_name`, `procedure_pseudo_code`, `trace_native_values`), the agent decompiles the exact firmware build's numeric textbox scaling tables (`0x68`-byte OCMR descriptors), VarStore mappings, container compression, and CRC/HMAC routines — guaranteeing zero guesswork across BIOS versions and motherboard vendors, while failing closed to exact HII menu breadcrumbs whenever unmodified binary round-trip verification is not 100% byte-identical.

---

## System Architecture

```mermaid
flowchart TD
    User["User Prompt (EN / RU)"] --> Skill["skills/silicon-forge/SKILL.md"]
    Skill --> Recon["scripts/audit_hardware.py --json (Read-Only Hardware & Workload Recon)"]
    Recon --> Gate["Topology + Workload + Safety Profile"]

    Gate --> WinPipe["Windows & Latency Pipeline"]
    Gate --> BiosPipe["UEFI / BIOS + REA Pipeline"]
    Gate --> OcPipe["Crash-Resilient OC & Stress Pipeline"]

    WinPipe --> WinOpt["scripts/windows_optimizer.ps1 (DryRun -> Restore Point + JSON -> Apply / Rollback / Switch-PcMode.ps1)"]
    WinPipe --> LatDiag["scripts/latency_diag.ps1 + assets/MouseDiagCollector.cs + assets/UsbMouseDpc.wprp"]

    BiosPipe --> FwHii["scripts/bios_firmware_hii.py (LZMA FV + PE32+ DXE + HII/IFR JSON)"]
    FwHii --> Tier1["Tier 1: scripts/bios_cmo_tool.py (ASUS .CMO/.CMOS 10-Gate Schema & Dual-Field Patch -> TUNED.CMO)"]
    FwHii --> Tier2["Tier 2: REA MCP DXE Decompilation (100% Byte/CRC Round-Trip Gate -> Binary or Exact HII Menu Map)"]

    OcPipe --> GpuOc["scripts/gpu_nvidia_oc.py (NVAPI 127-pt VF + Inline nvcuda PTX Watchdog) + afterburner_profile.py"]
    OcPipe --> Stress["scripts/stress_orchestrator.py (OCCT Crash-JSON Core Parser + Headless y-cruncher + WHEA == 0 Gate)"]
```

---

## The 4 Core Engineering Pipelines

All tools reside under `skills/silicon-forge/scripts/` and use zero third-party Python packages (100% Python 3 stdlib + `ctypes` and PowerShell 5.1/7+ inbox APIs).

### 1. Read-Only Hardware, Topology & Workload Reconnaissance

```powershell
python skills/silicon-forge/scripts/audit_hardware.py --json
```

- **CPU & Scheduler Forensics:** Classifies `Dual-CCD Asymmetric X3D`, `Single-CCD X3D`, `Symmetric Ryzen`, `Intel Hybrid P+E`, or `Intel Monolithic`; checks `Logical == 2 * Cores` to catch BIOS *"X3D Turbo Mode"* SMT disabling; parses `Kernel-Processor-Power` Event `55` CPPC `HighestPerf` rankings and ACPI LPI C-states; checks both Session-0 `amd3dvcacheSvc` and Session-1 `amd3dvcacheUser.exe` plus `Provisioning-Diagnostics-Provider` Events `10/11/20`.
- **Split-Disk Boot & PCIe Reference Clock Lock (`pcie_refclk_locked`):** Compares `IsSystem` (EFI System Partition) vs `IsBoot` (`C:\Windows`) physical disks via `Get-Partition`. When split across SATA and CPU-attached NVMe (or legacy PCIe Gen 3 NVMe controllers), SiliconForge sets `pcie_refclk_locked: true` so asynchronous `eCLK`/`BCLK` and `PCIe ASPM` overrides cannot trigger `0xc000000f` cold-boot link negotiation failures.
- **Kernel Graphics, Storage & Anti-Cheat Detection:** Queries `gdi32.dll!D3DKMTQueryAdapterInfo(KMTQAITYPE_WDDM_2_7_CAPS=70)` for live kernel HAGS state (avoiding the missing `HwSchMode` registry false negative on clean Windows 11 installs), checks PCIe link width/gen & Resizable BAR, audits SSD free-space % across **all** volumes (preventing `<15–20%` DRAM-less SLC exhaustion from triggering shared `RaidPort0` `storahci 129` bus resets), checks `MMAgent` and `SamsungRapid*.sys` filter drivers, and detects Riot Vanguard (`vgk`), EAC/BattlEye/FACEIT, WSL2/Docker, and installed stress suites (`OCCT`, `y-cruncher`, `MSI Afterburner`, `ZenTimings`).

---

### 2. Workload-Aware Windows Engine, Mode Switcher & Input-Lag Diagnostics

#### Transactional Windows Optimizer (`windows_optimizer.ps1`)

```powershell
# 1. Read-only audit & diff preview (never modifies the system)
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/windows_optimizer.ps1 -Mode DryRun

# 2. Apply approved profile (creates System Restore Point + state_backup_<ts>.json + Rollback-SiliconForge.ps1)
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/windows_optimizer.ps1 -Mode Apply -Profile HybridDevGaming

# 3. Generate zero-reboot Work <-> Gaming toggle for Dev/WSL2/Trading + Gaming machines
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/windows_optimizer.ps1 -Mode GenerateModeSwitcher

# 4. Exact 1-click transactional rollback from JSON snapshot
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/windows_optimizer.ps1 -Mode Rollback -BackupPath state_backup_<ts>.json
```

Key surgical mechanisms:
- **4-Pillar X3D & Hybrid Scheduler Sync:** Enforces `Balanced` (`381b4222-f694-41f0-9685-ff5bb260df2e`), clears Windows 11 `Best Performance` power-overlay blocks (`ActiveOverlayAcPowerScheme`), verifies `CPMINCORES1 = 0%` and `SHORTSCHEDPOLICY = 2`, and **decouples Xbox Game Bar KGL from DVR recording** (`GameDVR_Enabled = 1` + `AutoGameModeEnabled = 1` kept ON for CCD1 core parking, while `AppCaptureEnabled = 0` + `HistoricalCaptureEnabled = 0` eliminate background capture overhead).
- **`SysMain` Memory-Compression Decoupling:** Keeps `SysMain` `Automatic` with `Enable-MMAgent -MemoryCompression` while disabling `ApplicationLaunchPrefetching` and `ApplicationPreLaunch` — retaining fast in-RAM page compression for heavy WSL2/IDE/browser multitasking with zero background SSD prefetch churn.
- **Storage, Defender & Ephemeral Port Hygiene:** Preserves `\Microsoft\Windows\Defrag\ScheduledDefrag` (SSD TRIM), sets `fsutil behavior set DisableLastAccess 1`, disables `SearchHost` Bing WebView2 bloat (`DisableSearchBoxSuggestions = 1`), keeps Defender Real-Time Protection **ON** with `ScanAvgCPULoadFactor = 25` + auto-discovered exclusions (game libraries, `DXCache`/`GLCache`, `.cargo`/`.rustup`, WSL2 `.vhdx` directories), enables `MSISupported = 1` on legacy line-IRQ PCI audio/GPU endpoints, and sets TCP/UDP dynamic ports to `32768–65535` (preventing Hyper-V/WinNAT collisions with ports `1024–32767`).
- **Zero-Reboot `Switch-PcMode.ps1` (`Work <-> Gaming`):** Cleanly transitions hybrid machines between **Work Mode** (all cores unparked, WSL2/Docker active, developer services online) and **Gaming Mode** (`wsl --shutdown` freeing tens of GiB of `vmmemWSL` RAM, `WslService`/`vmcompute` paused to `Manual` without touching HVCI so Riot Vanguard requires zero reboot, and `Balanced` + `amd3dvcacheSvc` engaged).

#### USB/xHCI Topology & Anti-Cheat-Safe Input-Lag Diagnostics (`latency_diag.ps1`)

```powershell
# Read-only PCI-to-USB xHCI hop audit, HID power-flag scan, MSI & DPC baseline
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/latency_diag.ps1 -AuditOnly -Json

# Passive anti-cheat-safe 8000 Hz Raw Input + 72 MB RAM-only WPR ETW flight recorder
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/latency_diag.ps1 -StartFlightRecorder
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/latency_diag.ps1 -StopFlightRecorder
```

- **PCI-to-USB Hop & RF Congestion Mapper:** Reconstructs `DEVPKEY_Device_Parent` chains to distinguish **1-hop CPU-direct SoC xHCI controllers** (e.g., AMD `VEN_1022&DEV_15B6/15B7/15B8`, ideal for `4000–8000 Hz` / `125–250 µs` microframe mice & wireless audio dongles) from **2-hop daisy-chained chipset hubs** (`DEV_43F7`) shared with bulk USB 3.x UASP SSDs (a primary source of bus resets and 2.4 GHz RF noise).
- **4-Layer USB/HID Idle D3 Audit & PnP Reset Clustering:** Scans per-`MI_xx` composite HID `Device Parameters` for hidden `EnhancedPowerManagementEnabled = 1` and `AllowIdleIrpInD3 = 1` flags left active even when Power Plan USB Selective Suspend is disabled, and correlates `Kernel-PnP 1010/1011` + `USBXHCI 50` events within `±30 s` windows.
- **Anti-Cheat-Safe Flight Recorder (`MouseDiagCollector.cs` + `UsbMouseDpc.wprp`):** Uses a passive `HWND_MESSAGE` `RIDEV_INPUTSINK` Raw Input listener (**zero `WH_MOUSE_LL` hooks**, 100% safe with Vanguard/EAC/BattlEye/FACEIT) paired with a high-resolution `CreateWaitableTimerEx` scheduler-jitter watchdog and a 72 MB in-RAM circular WPR kernel buffer (`DPC`, `Interrupt`, `USBXHCI`, `USBHUB3`, `HIDCLASS`) to isolate 2.4 GHz RF drops vs USB hub resets vs `.sys` kernel DPC spikes vs user-space hooks (PowerToys `FindMyMouse`, TranslucentTB dynamic watchers, or 154-sensor MSI Afterburner MMIO polling).

---

### 3. Offline UEFI / BIOS Profile & REA Multi-Vendor Firmware Engine

SiliconForge routes UEFI/BIOS tuning across **3 Fail-Closed Capability Tiers** — never flashing modified `.CAP` capsules to SPI and never calling `SetFirmwareEnvironmentVariable` on undocumented NVRAM blobs from Windows:

```powershell
# Unpack AMI Aptio V .CAP/.ROM firmware: extract PE32+ DXE drivers (for REA) & HII/IFR JSON database
python skills/silicon-forge/scripts/bios_firmware_hii.py extract-dxe --firmware CX670EG.CAP --out scratch_extract/dxe
python skills/silicon-forge/scripts/bios_firmware_hii.py extract-hii --firmware CX670EG.CAP --out scratch_extract/hii.json
python skills/silicon-forge/scripts/bios_firmware_hii.py search-hii --hii scratch_extract/hii.json --query "UCLK DIV1"

# Tier 1: Inspect, schema-verify, diff, and synthesize fail-closed ASUS .CMO / .CMOS profiles
python skills/silicon-forge/scripts/bios_cmo_tool.py inspect --input 123.CMO
python skills/silicon-forge/scripts/bios_cmo_tool.py verify-schema --input 123.CMO
python skills/silicon-forge/scripts/bios_cmo_tool.py patch --input 123.CMO --spec patch_spec.json --output TUNED.CMO
python skills/silicon-forge/scripts/bios_cmo_tool.py diff --base 123.CMO --target TUNED.CMO
```

| Tier | Target Motherboards & Inputs | Pipeline & Fail-Closed Guarantee |
| :--- | :--- | :--- |
| **Tier 1** | **ASUS AMI Aptio V** (`.CMO` / `.CMOS` USB backup + `1_setting.txt` UTF-16LE dump + matching `.CAP` firmware) | Decompresses `EFI_STANDARD_COMPRESSION` (`PBIT=4`, 8 KiB window); validates the 72-byte `$ProfileData` v4 header & BIOS build token; asserts **100% `#pragma pack(1)` C-struct byte-size equality** across all VarStores; maps `Setup.efi` `0x68`-byte numeric scaling descriptors (via REA / binary scanner) to atomically update **paired binary integers + 40-byte UTF-16LE `String[20]` fields** (`PPT = W + 1`, 3.9 mV `VDDIO` DAC steps, reversed AM5 `BCLK1`/`BCLK2`); synchronizes duplicate `OCMR` ↔ `CBS` ↔ `AOD` settings (`UCLK=MEMCLK 1:1`, `MCR` + `Power Down` lockstep, `DDR5 Nitro 1-2-1`); enforces `VSOC <= 1.30 V` on X3D; preserves `(strlen(line)+1)/3` hex tokenization; compresses via Kraft-exact Canonical Huffman `EfiCompress` into `TUNED.CMO` with disk read-back SHA-256 verification (stock `.CMO` stays untouched) for human `F10` diff confirmation in BIOS. |
| **Tier 2** | **MSI (`.OCB`), Gigabyte, ASRock & Unmatched UEFI Builds** (official `.CAP` / `.ROM` / `.Fxx` image + optional exported USB profile) | `bios_firmware_hii.py extract-dxe` unpacks `LZMA_CUSTOM_DECOMPRESS` (`ee4e5898-3914-4259-9d6e-dc7bd79403cf`) Firmware Volumes and hands the vendor profile DXE & `Setup` PE32+ binaries to **REA MCP** (`open_binary`, `procedure_pseudo_code`, `trace_native_values`) to recover container compression, VarStore bindings, and CRC/HMAC routines. Binary profile output is unlocked **only** if unmodified stock re-encoding passes 100% byte-identical + CRC round-trip verification; otherwise it **fails closed automatically** to `search-hii`, outputting exact firmware-build menu breadcrumbs and in-BIOS search keys (`F9` ASUS, `Ctrl+F` MSI, `Alt+F` Gigabyte, `F4` ASRock). |
| **Tier 3** | **Any Motherboard (Zero BIOS Files Provided)** | Synthesizes an architecture-exact BIOS target matrix from `audit_hardware.py` SMBIOS/ACPI telemetry, provides step-by-step FAT32 USB backup/export instructions, and validates applied settings post-boot via `ZenTimings`, `WHEA == 0`, and stress gates. |

---

### 4. Crash-Resilient GPU, CPU & RAM Overclocking & Stress Orchestration

```powershell
# 1. Discover external validation & tuning tools (OCCT, y-cruncher, MSI Afterburner, ZenTimings)
python skills/silicon-forge/scripts/stress_orchestrator.py check-tools

# 2. NVIDIA GPU read-only telemetry, stock NVAPI backup, and watchdog-guarded VRAM & Core VF sweeps
python skills/silicon-forge/scripts/gpu_nvidia_oc.py telemetry
python skills/silicon-forge/scripts/gpu_nvidia_oc.py backup --out stock_nvapi_backup.json
python skills/silicon-forge/scripts/gpu_nvidia_oc.py sweep-vram --backup stock_nvapi_backup.json
python skills/silicon-forge/scripts/gpu_nvidia_oc.py sweep-core --backup stock_nvapi_backup.json

# 3. Stage calibrated VF curve & 3-node fan curve into non-startup MSI Afterburner slots (Profile3 / Profile4)
python skills/silicon-forge/scripts/afterburner_profile.py inspect
python skills/silicon-forge/scripts/afterburner_profile.py write-profile --slot 3 --offset-mhz 330 --fracture-mhz 3330 --mem-offset-mhz 2400 --power-limit-pct 105

# 4. CPU Per-Core OCCT schedule, post-reset crash-JSON core locator, headless y-cruncher & WHEA == 0 gate
python skills/silicon-forge/scripts/stress_orchestrator.py occt-core-cycle-config --physical-cores 16
python skills/silicon-forge/scripts/stress_orchestrator.py parse-occt-crash
python skills/silicon-forge/scripts/stress_orchestrator.py ycruncher-cmd
python skills/silicon-forge/scripts/stress_orchestrator.py parse-ycruncher-log --logfile ycruncher_stress.log
python skills/silicon-forge/scripts/stress_orchestrator.py check-whea
```

- **Supervisor / Worker GPU Watchdog (`gpu_nvidia_oc.py`):** Programs live 127-point `ClockBoostTable` VF curves via `nvapi64.dll` in a supervisor process while running zero-dependency inline `nvcuda.dll` PTX torture kernels (`--worker`: 128-bit SplitMix VRAM bandwidth + XOR/NOT check, FP32 FMA + SFU + INT32 golden-hash check, and light-to-heavy `dI/dt` Vdroop transient slams) under a strict hardware watchdog timeout that restores `stock_nvapi_backup.json` automatically on any driver TDR or timeout.
- **MSI Afterburner Bridge (`afterburner_profile.py`):** Exact blank-line-free `latin1` CRLF serializer for `VEN_*.cfg` (`3224 B` `VFCurve` hex blob, `256 B` 3-node `SwAutoFanControlCurve` blob, profile button unlocking). Stages profiles into `Profile3` (Max Validated Perf) and `Profile4` (Quiet Undervolt) before `[Startup]` promotion, and reconciles **zero-DPC apply-and-exit (`-Profile3 -q`)** when using VBIOS firmware fans vs **stripped-sensor resident `/s` Scheduled Task** when software fan curves require persistence.
- **AMD Radeon & Intel Arc Hybrid Playbooks:** Combines universal `OCCT 3D Adaptive (UE5 Vulkan Variable 20% -> 100%)` + `OCCT VRAM` validation and Afterburner/`ADLX`/`IGCL` guardrails (capping RDNA Max Frequency alongside negative mV offsets to prevent light-load overshoot, monitoring Hotspot `<= 100 °C`, and checking VRAM ECC bandwidth regressions).
- **Crash-Resilient CPU & RAM Convergence (`stress_orchestrator.py`):** Generates single-thread `Variable` `OCCT Core Cycling` schedules (`CycleActiveCoreInterval = 1`, `NumThreadsPerGroup = 1`) so all 16+ physical cores are tested within OCCT Personal's session cap; parses `%TEMP%\OCCT\State\schedule_execution0..4.json` even after an instant `Kernel-Power 41` black-screen reset to pinpoint the exact failing `physical core #N` and compute deterministic Curve Optimizer / V-F step-backs; sizes headless `y-cruncher` to `clamp(floor(FreeRAM * 0.80), 16, 46)` GiB across `VT3 FFTv4 N63 SVT SNT BKT` (comparing `FFTv4` iter-0 vs iter-1 throughput to catch silent FCLK/IMC error retries); and requires `Microsoft-Windows-WHEA-Logger == 0`.

---

## CPU Topology Adaptation Matrix

| CPU Architecture Class | Detection Signature (`audit_hardware.py`) | Required Windows Power Scheme & Scheduler Policy | Critical BIOS & Driver Invariants |
| :--- | :--- | :--- | :--- |
| **AMD Dual-CCD Asymmetric X3D** (`7900X3D`, `7950X3D`, `9900X3D`, `9950X3D`) | `AuthenticAMD`, `X3D`, `>= 12` cores, asymmetric `128 MB` L3 (`96 MB` CCD0 + `32 MB` CCD1) | **`Balanced` MANDATORY** (no `Best Performance` overlay block); `CPMINCORES1 = 0%`; `SHORTSCHEDPOLICY = 2` | **4-Pillar Sync:** BIOS `CPPC Dynamic Preferred Cores = Driver` (`ACPI\AMDI0101\0`) + `Global C-State = Enabled` + `amd3dvcacheSvc` (Session 0) & `amd3dvcacheUser.exe` (Session 1) + Game Bar KGL ON (`GameDVR_Enabled = 1`, `AppCaptureEnabled = 0`). Keep SMT ON (avoid *"X3D Turbo Mode"*). |
| **AMD Single-CCD X3D** (`5700X3D`, `5800X3D`, `7600X3D`, `7800X3D`, `9800X3D`) | `AuthenticAMD`, `X3D`, `<= 8` cores, unified `96 MB` L3 | **`Balanced`** recommended (enables LPI C-states & maximum PBO boost) | **Purge stale `amd3dvcache` drivers** on OS installs migrated from Dual-CCD CPUs (prevents false half-CPU core parking!). Keep `PBO Scalar = Auto` and `VSOC <= 1.30 V`. |
| **AMD Symmetric Ryzen** (`5600X`–`5950X`, `7600X`–`7950X`, `9600X`–`9950X`) | `AuthenticAMD`, non-`X3D`, symmetric `32/64 MB` L3 | `Balanced` (single-thread boost) or `High Performance` (all-core compute) | `CPPC Preferred Cores` active (`Event 55`), AM5 `UCLK = MEMCLK (1:1)` at `6000–6200 MT/s`, `MCR` + `Power Down` lockstep, `0` `WHEA-Logger` events. |
| **Intel Hybrid P+E** (`12th–14th Gen LGA1700`, `Core Ultra 200S LGA1851`) | `GenuineIntel`, heterogeneous `EfficiencyClass` (`0` = E-core, `1` = P-core) in `Event 55` | **`Balanced` MANDATORY** on Windows 11 (Intel Thread Director + DTT / Intel APO) | Latest microcode (`>= 0x12B` on 13th/14th Gen), Intel Default `ICCMax`/`PL1`/`PL2`, **`IA VR Voltage Limit <= 1.40 V`**, `IA CEP` matched to `AC/DC Loadline` (prevents CEP clock stretching), DDR5 `Gear 2`. |
| **Intel Monolithic** (`10th/11th Gen` & P-only SKUs) | `GenuineIntel`, uniform `EfficiencyClass == 0` | `Balanced` or `High Performance` | Clean `TSC` timer defaults, MSI mode enabled on PCI endpoints, XMP verified with `y-cruncher` + `WHEA == 0`. |

---

## GPU VF-Curve & Per-Core CPU/RAM Silicon Physics

SiliconForge codifies four non-obvious hardware physics laws proven through binary telemetry and crash forensics:

1. **The `P2 -> P0` GDDR6X/GDDR7 Guardband & ECC Throughput Gate:**
   NVIDIA drivers automatically downshift VRAM into `P2` (`-200 MHz` below 3D `P0`) whenever a CUDA compute context runs, and modern GDDR6X/GDDR7 memory masks early instability via link-level ECC retries before throwing pixel errors. SiliconForge measures 128-bit SplitMix `GB/s` bandwidth at every step (aborting immediately on `> 1.5 GB/s` throughput regression) and applies an automatic **`-400` to `-600 MHz` `P2 -> P0` thermal guardband** for sustained 3D Vulkan/DX12 stability.
2. **Zero-Stretch Horizontal Undervolt Plateau (No Negative NAFLL Cliffs):**
   Flattening an NVIDIA VF curve by placing steep negative offsets (`-1000 MHz`) on voltage points above `cap_mv` causes the **Noise-Aware Frequency Locked Loop (NAFLL)** to engage aggressive droop-adaptive clock stretching — collapsing measured ALU/SFU throughput by **~24%** even while `nvidia-smi` reports unstretched `3100+ MHz` clocks! SiliconForge programs an exact horizontal plateau (`delta = target_mhz - base_mhz` for `v >= cap_mv`) and verifies real `work_units/sec` retention.
3. **Partial-Load 3D Boost Ceiling Clamp (`fracture_mhz - 90 MHz`):**
   Under 100% compute torture, power (`SwPowerCap`) and temperature hold a GPU around middle voltage bins (`~1.04 V`). During light 20–50% 3D scenes (Unreal Engine 5 menus, skyboxes, loading transitions), low power draw lets GPU Boost jump to upper factory voltage bins (`1.06+ V`), where a uniform `+375 MHz` slider overshoots the silicon Vmin wall (`VK_ERROR_DEVICE_LOST`). SiliconForge builds a 3-zone curve (`0 MHz` below `770 mV` idle decode, smooth ramp `770..795 mV`, full boost across `800..1000 mV`, and a smooth horizontal `fracture_mhz - 90 MHz` ceiling clamp across `>= 1015 mV`).
4. **The Paradoxical Per-Core Binning Law & Dual-Rank AGESA `1:2` UCLK Fix:**
   - **Per-Core CO (AMD Ryzen / X3D):** Factory-fused top preferred cores (`SP 125`, `5.725+ GHz`) and shared-rail minimum-VID cores (`1.048 V` on `CCD0`) already operate right against physical Vmin and tolerate the *smallest* negative Curve Optimizer offsets (`0` to `-7`), whereas mid-frequency higher-VID cores tolerate `-13` to `-15` — equalizing the shared CCD SVI3 rail without single-core transient resets.
   - **Dual-Rank DDR5 `UCLK 1:1` & Thermal `tREFI`:** Fixes AGESA's silent `UCLK 1:2` (`1500 MHz`) fallback on `2x32 GiB` Dual-Rank DDR5-6000 by synchronizing `UCLK = MEMCLK (3000 MHz 1:1)` across `OCMR` + `AOD`, enforcing `MCR == Power Down` lockstep, and capping `tREFI <= 50000` (`32768` when GPU exhaust pushes DIMM SPD `> 58–60 °C`).

---

## The Forbidden Snake-Oil Blacklist

SiliconForge enforces hard guardrails against cargo-cult tweaks with proven negative impact:

| Forbidden Anti-Pattern | Actual Hardware / Kernel Failure Mechanism |
| :--- | :--- |
| `bcdedit /set useplatformclock true` / `disabledynamictick yes` | Forces Windows off fast user-mode invariant `TSC` (~20–30 cycles) onto slow MMIO HPET reads (~1,000+ cycles + ring transition), severely degrading 1% low FPS and DPC latency. |
| `Ultimate Performance` or `GameDVR_Enabled = 0` on Dual-CCD X3D | Blocks `CPMINCORES1 = 0%` and kills Xbox Game Bar KGL game detection, disabling `amd3dvcache.sys` CCD1 parking and forcing games across the Infinity Fabric interconnect. |
| Disabling `SysMain` outright to "stop SSD wear" | Terminates kernel `Memory Compression`, causing commit exhaustion and heavy SSD pagefile thrashing under multitasking or `<= 16–32 GB` RAM. Decouple via `Disable-MMAgent -ApplicationLaunchPrefetching` instead. |
| Disabling `\Microsoft\Windows\Defrag\ScheduledDefrag` | Windows Storage Optimizer uses `ScheduledDefrag` to execute periodic **NVMe/SATA SSD TRIM (`Retrim`)** — disabling it degrades SSD write amplification and sustained latency. |
| Disabling `pagefile.sys` (even on `64+ GB` RAM) | Breaks virtual-memory commit reservations for DirectX 12, Rust/LLVM builds, WSL2, and crash dumps (`Resource-Exhaustion-Detector` Event `2004`). |
| Disabling VBS / HVCI when Riot Vanguard (`vgk`) is installed | Triggers `VAN: RESTRICTION` boot/launch blocks on Windows 11. SiliconForge detects `vgk` automatically and locks HVCI ON. |
| Manual USB/GPU IRQ affinity pinning (`AssignmentSetOverride`) to CCD1 on X3D | Forces `8000 Hz` xHCI or GPU interrupts onto cores that `amd3dvcache.sys` parks into deep C-states during gameplay, causing severe C-state wake and cross-CCD IPI spikes. |
| User-mode affinity pollers (`CPUSetSetter`, Process Lasso) on anti-cheat games | Kernel anti-cheats (`ObRegisterCallbacks`) strip `PROCESS_SET_INFORMATION` handle rights, causing user-mode `SetProcessDefaultCpuSets` calls to fail silently while burning background CPU. |
| Global `PowerThrottlingOff = 1` or random `Win32PrioritySeparation` hex values | Disables Windows **EcoQoS**, allowing background Electron/browser tabs to steal cache and thermal headroom from foreground MMCSS game threads. |
| Disabling Windows Defender Real-Time Protection (`WinDefend`) | Exposes workstation/trading systems to malware and triggers Security Center faults; use `ScanAvgCPULoadFactor = 25` + scoped high-I/O directory exclusions instead. |
| Setting TCP/UDP dynamic ports to `start=16384` without port checks | Allows Hyper-V/WinNAT/HNS exclusion blocks to reserve local proxy/trading (`18080`) and Steam (`27000–27050`) ports; always start dynamic pools at `32768` (`num=32768`). |
| Negative VF-curve cliffs (`-1000 MHz`) or `PBO Scalar 10x` on X3D | Negative NVIDIA VF cliffs cause ~24% NAFLL clock stretching; elevated PBO Scalar raises sustained FIT voltage on thermally sensitive 3D V-Cache silicon. |

---

## Repository Layout

```text
SiliconForge/
├── assets/
│   ├── banner.svg                          # 1280x360 GitHub hero vector banner
│   ├── logo.svg                            # 512x512 SiliconForge vector emblem
│   └── logo.png                            # 512x512 4x-supersampled raster emblem
├── .claude-plugin/
│   └── plugin.json                         # Claude Code plugin manifest
├── plugin.json                             # Google Antigravity plugin manifest
├── README.md                               # Flagship English documentation
├── README.ru.md                            # Flagship Russian documentation
├── LICENSE                                 # MIT License + Hardware & Firmware Safety Notice
└── skills/
    └── silicon-forge/                      # Pure Agent Skill package (quick_validate.py clean)
        ├── SKILL.md                        # Core orchestrator & progressive-disclosure router
        ├── agents/
        │   └── openai.yaml                 # Codex / OpenAI agent UI metadata
        ├── assets/
        │   ├── logo.svg                    # Vector skill icon
        │   ├── icon-small.png              # 400x400 raster skill icon
        │   ├── MouseDiagCollector.cs       # Anti-cheat-safe passive 8000 Hz Raw Input C# sink
        │   └── UsbMouseDpc.wprp            # 72 MB RAM-only circular WPR kernel ETW profile
        ├── references/
        │   ├── cpu-topology-matrix.md      # X3D 1-CCD/2-CCD, Ryzen & Intel Hybrid rules
        │   ├── bios-uefi-rea-pipeline.md   # Tier 1 .CMO/.CMOS, Tier 2 REA DXE & 10 Fail-Closed Gates
        │   ├── overclocking-cpu-ram.md     # AMD PBO/CO SP-VID laws, Intel CEP/V-F & DDR5/DDR4 rules
        │   ├── overclocking-gpu.md         # NVIDIA NVAPI VF physics, Afterburner & AMD/Intel GPUs
        │   └── windows-workload-latency.md # SysMain decoupling, SSD/USB topology & Snake-Oil Blacklist
        └── scripts/
            ├── audit_hardware.py           # Zero-dep read-only hardware, topology & workload recon
            ├── windows_optimizer.ps1       # Transactional DryRun / Apply / Rollback / ModeSwitcher
            ├── latency_diag.ps1            # PCI-to-USB xHCI hop audit, HID power scan & flight recorder
            ├── bios_firmware_hii.py        # AMI Aptio V LZMA FV unpacker, DXE extractor & HII/IFR parser
            ├── bios_cmo_tool.py            # Offline ASUS .CMO/.CMOS EfiCompress & 10-gate patcher
            ├── gpu_nvidia_oc.py            # NVAPI 127-pt VF controller + inline nvcuda PTX watchdog
            ├── afterburner_profile.py      # Blank-line-free latin1 CRLF MSI Afterburner serializer
            └── stress_orchestrator.py      # OCCT crash-JSON core locator, headless y-cruncher & WHEA gate
```

---

## Safety Notice & License

> [!CAUTION]
> **Fail-Closed Hardware & Firmware Safety:** SiliconForge never flashes modified UEFI firmware capsules (`.CAP` / `.ROM`) to SPI flash, never writes raw setup blobs directly to live UEFI NVRAM from Windows, and never mutates OS, BIOS, or GPU states without a read-only reconnaissance pass, user confirmation, and an immutable stock backup (`state_backup_<ts>.json`, `stock_nvapi_backup.json`, untouched stock `.CMO` on FAT32 USB). Always verify adequate cooling, PSU stability, and `0` `WHEA-Logger` / compute errors before promoting any tuning profile to daily startup.

Released under the **[MIT License](./LICENSE)** — Copyright © 2026 [decoded-brain](https://github.com/decoded-brain).
