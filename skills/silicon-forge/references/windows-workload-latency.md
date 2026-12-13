# Windows Workload Adaptation, Storage Health, USB/xHCI Latency & Snake-Oil Blacklist

## Table of Contents
1. [Workload Profiles & Zero-Reboot `Work <-> Gaming` Switching](#1-workload-profiles--zero-reboot-work---gaming-switching)
2. [`SysMain` Decoupling (`MemoryCompression` vs Disk Prefetch) & Pagefile Invariant](#2-sysmain-decoupling-memorycompression-vs-disk-prefetch--pagefile-invariant)
3. [Storage Health, Shared `RaidPort0` Bus Resets, TRIM & Samsung RAPID](#3-storage-health-shared-raidport0-bus-resets-trim--samsung-rapid)
4. [USB/xHCI Hop Topology, 2.4 GHz RF Isolation & 4-Layer Power Lockdown](#4-usbxhci-hop-topology-24-ghz-rf-isolation--4-layer-power-lockdown)
5. [DPC/ISR Triage, Resident Hooks, MSI Afterburner Residency & Flight Recorder](#5-dpcisr-triage-resident-hooks-msi-afterburner-residency--flight-recorder)
6. [Riot Vanguard, VBS/HVCI, HAGS `D3DKMT` & Boot Diagnostics](#6-riot-vanguard-vbshvci-hags-d3dkmt--boot-diagnostics)
7. [Complete Snake-Oil Blacklist with Technical Proofs](#7-complete-snake-oil-blacklist-with-technical-proofs)

---

## 1. Workload Profiles & Zero-Reboot `Work <-> Gaming` Switching

Generic "gaming debloat" scripts assume a single-purpose offline PC and routinely break WSL2/Docker builds, kernel anti-cheats, trading terminals, and wireless headsets. `scripts/windows_optimizer.ps1` adapts every rule to one of four explicit profiles:

| Profile | Target Use Case | Power & Core Parking | WSL2 / Hyper-V / Anti-Cheat | USB / PCIe ASPM / Network |
| :--- | :--- | :--- | :--- | :--- |
| **`CompetitiveGaming`** | Dedicated low-latency esports & AAA gaming | `Balanced` (`381b4222-...`), overlay cleared, `CPMINCORES=100%`, X3D `CPMINCORES1=0%`, Game Bar KGL ON + DVR Capture OFF | Preserves VBS/HVCI when Riot Vanguard (`vgk`) is installed (`hvci_locked=true`) | Desktop AC `ASPM=Off`, 4-layer USB/HID idle-D3 lockdown, PCI `MSI=1` on GPU/HDA, ports `32768-65535`, MMCSS `Resp=10` |
| **`HybridDevGaming`** | Dual-purpose WSL2 / Docker / IDE / Trading + Gaming workstation | `Balanced` default + generates **`Switch-PcMode.ps1`** for zero-reboot `Work <-> Gaming` toggling | Keeps `WslService`, `vmcompute`, `vmms`, `hns` intact; preserves HVCI for Vanguard; excludes `.cargo`, `.rustup`, and WSL2 `.vhdx` dirs in Defender | Same low-latency desktop AC USB/ASPM/MSI rules; dynamic ports start at `32768` so `1024-32767` dev/trading proxies (`18080`) & Steam (`27000-27050`) never collide |
| **`ContentAI`** | 3D rendering, local LLM/CUDA inference, video production, compilation | `High Performance` on symmetric CPUs; `Balanced` (or `Switch-PcMode.ps1 -Action Work`) on Dual-CCD X3D / Intel Hybrid | Full Hyper-V/WSL2 active; `SysMain` `MemoryCompression=True` absorbs large commit spikes | Desktop AC `ASPM=Off`, 4-layer USB storage/UASP power-save lockdown, Defender scoped cache/build exclusions |
| **`QuietWorkstation`** | Low-noise desktop/laptop productivity & acoustic efficiency | `Balanced` (`CPMINCORES=5%`), full ACPI LPI C-state residency | Preserves all virtualization, VBS/HVCI, and background indexing services | Skips aggressive `ASPM=Off` and full USB sleep lockdown to minimize idle package power and fan noise (`MMCSS Resp=20`) |

### Zero-Reboot `Switch-PcMode.ps1` (`-Mode GenerateModeSwitcher`)
A hybrid developer + gaming rig has conflicting optimal states: compiling Rust/C++ inside WSL2 wants all physical cores unparked and `48 GB` allocated to `vmmemWSL`, whereas gaming on a Dual-CCD X3D wants `vmmemWSL` at `0 MB` and CCD1 parked under `Balanced`.
- **`Work` Mode**: Starts `vmcompute` and `WslService`, and activates `Ultimate` / `High Performance` so all cores stay unparked for parallel compilation.
- **`Gaming` Mode**: Runs `wsl --shutdown` until `vmmemWSL` exits completely (reclaiming tens of GBs of RAM), sets `WslService` / `vmcompute` / `com.docker.service` to `Manual` (so background agents cannot respawn `vmmemWSL` mid-match), restores **`Balanced`** (clearing any `Best Performance` overlay), and verifies `amd3dvcacheSvc` is running — **without touching `bcdedit` or VBS/HVCI, requiring zero reboot and remaining 100% Riot Vanguard compliant**.

---

## 2. `SysMain` Decoupling (`MemoryCompression` vs Disk Prefetch) & Pagefile Invariant

### Why Disabling `SysMain` Kills Windows Memory Compression
In Windows 10/11, the kernel `Memory Compression` (`MemCompression`) store is managed by **`SysMain`**. Setting `SysMain` to `Disabled` stops background disk prefetching, **but also terminates `Memory Compression`**.
- On `<= 16 GB` RAM systems (or `32–64 GB` hybrid machines running WSL2 + browsers + games), killing `Memory Compression` forces premature pagefile swapping to SSD and causes severe in-game stutters.
- **Diagnostic Traps**:
  1. `Get-MMAgent` throws `Access is denied` in non-elevated shells -> check `Get-Service SysMain` + `Get-Process -Name 'Memory Compression'` when non-elevated.
  2. PDH counters like `Get-Counter '\Memory\Compressed Page Count'` fail on non-English localized Windows builds because PDH paths are translated.

### Surgical "Memory-Compression-Only" Configuration (SSDs)
On NVMe/SATA SSD boot drives (`MediaType != HDD`), `windows_optimizer.ps1` keeps `SysMain` `Automatic` (`Running`) while decoupling disk prefetching:
```powershell
Set-Service -Name SysMain -StartupType Automatic
Start-Service -Name SysMain
Enable-MMAgent -MemoryCompression
Disable-MMAgent -ApplicationLaunchPrefetching -ApplicationPreLaunch
```
*(On mechanical `HDD` boot drives, `ApplicationLaunchPrefetching` is kept `True` because sequential prefetch hides mechanical seek latency.)*

### Virtual Memory (`pagefile.sys`) Commit Invariant
**Never disable `pagefile.sys`**, even with `64–128 GB` physical RAM. Windows memory management enforces virtual **commit-charge** limits (`Physical RAM + Pagefile`). DirectX 12 games, CUDA/LLM runtimes, `rustc`/`lld` linkers, and stress tools reserve large virtual commit blocks even when physical RAM is free; running without a pagefile triggers `Resource-Exhaustion-Detector` (`Event ID 2004`) and instant process crashes. Keep `AutomaticManagedPagefile = True` or a fixed `16–32 GB` pagefile on fast NVMe.

---

## 3. Storage Health, Shared `RaidPort0` Bus Resets, TRIM & Samsung RAPID

### 1. The `>= 15–20%` SSD Free-Space Rule & Shared SATA Controller Stutters
Every internal SSD (not just `C:` or the primary game drive) must maintain **`>= 15–20%` free space**:
- **Forensic Mechanism**: When a secondary DRAM-less SATA SSD drops below ~5–10% free space, background writes exhaust its pseudo-SLC cache and stall long enough for Windows to issue **`storahci` Event ID `129` (*Reset to device `\Device\RaidPort0`*)** paired with **`disk` Event ID `153` (*I/O retry*)**.
- Because all SATA ports on a chipset controller share `\Device\RaidPort0` (`Scsi Port 0`), a bus reset caused by a nearly full secondary content drive **freezes active game I/O on a completely separate, healthy gaming SATA SSD sharing the same controller**.

### 2. TRIM, `ScheduledDefrag`, NTFS `DisableLastAccess`, and Inbox Drivers
- **TRIM Verification**: `DisableDeleteNotify` under `HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem` (`fsutil behavior query DisableDeleteNotify`) must equal **`0`**.
- **Hard Guard — `\Microsoft\Windows\Defrag\ScheduledDefrag`**: **NEVER** disable `ScheduledDefrag`. Windows Storage Optimizer detects `MediaType == SSD` and executes periodic **SSD TRIM / Retrim** via this scheduled task, not mechanical defragmentation.
- **NTFS Metadata Write Reduction**: `fsutil behavior set DisableLastAccess 1` (`0x80000001`, User-Managed Disabled) eliminates redundant last-access timestamp writes across large game and compiler trees.
- **Storage Drivers**: Prefer Microsoft inbox **`stornvme`** (NVMe) and **`storahci`** (SATA) for lowest DPC latency. Never blindly toggle UEFI Intel VMD / IRST RAID modes on an installed OS without driver staging (`INACCESSIBLE_BOOT_DEVICE` BSOD risk).

### 3. Samsung RAPID Mode Reality & Boundaries
- **True Detection**: Having `SamsungMagician.exe` or `SamsungMagicianSVC` running does **not** mean RAPID Mode is active. RAPID Mode is active only when Ring-0 filter drivers `SamsungRapidDiskFltr.sys` / `SamsungRapidFSFltr.sys` are loaded and registered in DiskDrive/Volume `UpperFilters`/`LowerFilters`.
- **Hardware & OS Limits**:
  - Samsung restricts RAPID Mode strictly to compatible **internal SATA** SSDs (e.g., `860/870 EVO`), max 1 drive; **NVMe SSDs (`970 EVO Plus`, `980 PRO`, `990 PRO`) and external USB SSDs (`T5/T7/T9`) are unsupported**.
  - Injecting storage filter drivers under **HVCI (Memory Integrity)** carries driver-block/stability and power-loss write-back risks while offering minimal gaming benefit over Windows' native multi-gigabyte RAM Standby Cache.
  - **User Preference Rule**: When `audit_hardware.py` detects active RAPID filter drivers and the user wants RAPID retained, `SamsungRapidSvc` and `SamsungMagicianSVC` are automatically protected. Note that once RAPID is active in Ring 0, closing the `SamsungMagician.exe` Electron tray UI (~440 MB RAM + periodic USB/SMART polling) leaves the kernel cache active.

---

## 4. USB/xHCI Hop Topology, 2.4 GHz RF Isolation & 4-Layer Power Lockdown

### 1. 1-Hop CPU-Direct SoC xHCI vs 2-Hop Daisy-Chained Chipset xHCI
High-polling peripherals (`4000–8000 Hz` = `125–250 µs` USB microframe interval) and isochronous 2.4 GHz wireless audio dongles are acutely sensitive to PCI bridge depth and sibling bulk URB traffic:
- **1-Hop CPU-Direct SoC xHCI (`CPU_DIRECT_1HOP`, `<= 2` `#PCI(...)` segments — e.g., AMD AM5 `PCI\VEN_1022&DEV_15B6`, `DEV_15B7`, `DEV_15B8`)**: Integrated directly inside the CPU I/O die. **Always place 4K/8K mice, low-latency keyboards, and primary 2.4 GHz wireless audio dongles here.**
- **2-Hop Chipset xHCI (`CHIPSET_DAISY_2HOP`, `>= 3` `#PCI(...)` segments — e.g., AMD Promontory `PCI\VEN_1022&DEV_43F7`)**: Traverses Infinity Fabric + PCIe chipset link (and a second daisy-chained chipset hop on X670E/X870E). Sensitive to borderline `FCLK / VSOC / VDDG` timings even when `WHEA == 0`, and prone to URB scheduling jitter when shared with bulk storage.

### 2. Post-Mortem: Wireless Audio (`Audeze Maxwell`), 8K Dongles & USB 3.x RF Noise
1. **Controller Crowding & USB 3.x Broadband 2.4 GHz Interference**: Plugging an 8K mouse dongle and a 2.4 GHz wireless headset dongle (`Audeze Maxwell`) into the same chipset xHCI block alongside a USB 3.1 Gen 2 UASP SSD (`Samsung Portable SSD T5`) combines **bulk UAS bus contention** with **USB 3.x 5/10 Gbps broadband 2.4 GHz RF noise**, causing `Kernel-PnP` Event `1010/1011` surprise removals and audio/cursor dropouts. Move latency-critical dongles to CPU-direct rear ports and place 2.4 GHz receivers on a **shielded USB 2.0 desk extension cable** away from USB 3.x drives and Wi-Fi antennas.
2. **Privacy Policy Overreach**: Never set `ConsentStore\radios = Deny`, `DisableSensors = 1`, or `LetAppsSyncWithDevices = 2`. Those "privacy debloat" keys break wireless headset dongles, Bluetooth multipoint profiles, and peripheral companion tools.

### 3. The 4-Layer Desktop USB/HID Power-Saving Lockdown
Setting `USB Selective Suspend = Disabled` in the Windows Power Plan alone does **not** stop USB/HID idle sleep — Windows leaves per-interface composite (`&MI_xx`) D3 idle flags enabled. On desktop AC profiles, `windows_optimizer.ps1` locks down all four layers:
1. **Power Plan (`SUB_USB` `2a737441-1930-4402-8d77-b2bebba308a3`)**: `USB Selective Suspend` (`48e6b7a6-...`) = `0`, **`USB 3 Link Power Management`** (`d4e98f31-...`) = `0` (critical for UASP USB SSDs), and `Hub Selective Suspend Timeout` (`0853a681-...`) = `0`.
2. **Global USB Driver Parameters**: `HKLM:\SYSTEM\CurrentControlSet\Services\USB\DisableSelectiveSuspend = 1` and `USBHUB3\Parameters\DisableSelectiveSuspend = 1`.
3. **Per-Node `Device Parameters` (`Enum\USB`, `Enum\HID`, `Enum\USBSTOR`)**: `EnhancedPowerManagementEnabled = 0`, `AllowIdleIrpInD3 = 0`, `DeviceSelectiveSuspended = 0`, `SelectiveSuspendOn = 0` (checking `GetValueKind()` on `SelectiveSuspendEnabled` because drivers vary between `REG_BINARY` `[byte[]]@(0)` and `REG_DWORD` `0`).
4. **WMI Power Management**: `root\wmi:MSPower_DeviceEnable` -> `Enable = $false` on `USB\`, `HID\`, `USBSTOR\`, and `ROOT_HUB` instances.
*(Note: Chipset driver updates or USB port swaps re-enumerate nodes and reset `EnhancedPowerManagementEnabled = 1`; re-run `latency_diag.ps1 -AuditOnly` to detect drift.)*

---

## 5. DPC/ISR Triage, Resident Hooks, MSI Afterburner Residency & Flight Recorder

### 1. Static DPC/ISR, PCI MSI, Global Hooks & Network Port Checks
- **Idle DPC/ISR & CPU0 Saturation**: Sampled via locale-independent `Win32_PerfFormattedData_PerfOS_Processor`. Healthy desktop idle sits at `< 0.5%` Interrupt Time and `< 0.3%` DPC Time without extreme `Core 0` IRQ skew.
- **PCI MSI Mode (`MSISupported = 1`)**: Legacy line-based IRQs (`MSISupported = 0`, frequently found on PCI High Definition Audio controllers sharing a GPU root complex) cause shared-IRQ contention. Enable `MSISupported = 1` on legacy `MSI = 0` GPU/HDA PCI nodes — **never manually pin `AssignmentSetOverride` IRQ affinity onto CCD1 cores on Dual-CCD X3D**, because parked CCD1 cores incur deep C-state wake and cross-CCD IPI penalties.
- **Global `WH_MOUSE_LL` & `SetWinEventHook` Injectors**:
  - **PowerToys**: `FindMyMouse` (shake detector) and `MouseHighlighter` install global `WH_MOUSE_LL` hooks inspecting every cursor packet -> disable both for high-polling 4K/8K mice.
  - **TranslucentTB**: Dynamic window watchers (`visible_window`, `maximized_window`, `search_opened`, `task_view_opened`) install global `SetWinEventHook` callbacks; switching to static `clear` drops background hook CPU to `0.00%`.
  - **`SearchHost.exe` WebView2 Bloat**: Setting `DisableSearchBoxSuggestions = 1` stops 6 background `msedgewebview2.exe` processes (~500 MB RAM) without disabling local `WSearch` file indexing.
- **Ephemeral TCP/UDP Port Pool (`32768–65535`)**: Expanding dynamic ports via `start=32768 num=32768` (and removing restrictive legacy `MaxUserPort = 15000`) prevents `Tcpip` Event `4231/4266` exhaustion while keeping `1024–32767` 100% free from Hyper-V/WinNAT port-reservation collisions with local proxies (`18080`) and game ports (`27000–27050`).

### 2. MSI Afterburner Residency: Zero-DPC `-q` vs Stripped-Sensor `/s`
Leaving `MSIAfterburner.exe` resident with default settings polls 100–150+ `+` hardware sensors over PCIe/MMIO every 1000 ms, causing periodic GPU DPC spikes:
- **Case A — Firmware GPU Fan Control (`SwAutoFanControl = 0`)**: Apply the validated VF curve / memory offset at logon & wake-from-sleep and immediately exit (`MSIAfterburner.exe -Profile3 -q`) -> **zero resident process, zero MMIO polling, zero RTSS hooks**.
- **Case B — Custom Software Fan Curve Required (`SwAutoFanControl > 0`)**: Afterburner must remain resident (`/s`), so strip monitoring overhead inside `MSIAfterburner.cfg` and `Profiles\MSIAfterburner.cfg`: set `NormalizedTotalPowerMonitoring = 0`, `UnlockVoltageMonitoring = 0` (keeping `UnlockVoltageControl = 1`), flip unused `+` entries in `Sources=` to `-` (retaining only `GPU temperature`), clear `ShowInOSD`/`ShowInTray` flags, and disable `RTSS` autostart when OSD is unused.

### 3. Anti-Cheat-Safe Passive Flight Recorder (`MouseDiagCollector.cs` + `UsbMouseDpc.wprp`)
For intermittent in-game stutters, `latency_diag.ps1 -StartFlightRecorder` launches a zero-hook `HWND_MESSAGE` `RIDEV_INPUTSINK | RIDEV_DEVNOTIFY` Raw Input monitor + 10.0 ms `CreateWaitableTimerEx(CREATE_WAITABLE_TIMER_HIGH_RESOLUTION)` scheduler watchdog alongside `UsbMouseDpc.wprp` (72 MB WPR profile). Isolate root causes across four orthogonal signatures:

| Raw Input Gap (`>=80 ms`) | Keyboard Alive During Gap | Timer Watchdog Jitter | PnP / `USBXHCI` Event | Root-Cause Layer |
| :--- | :--- | :--- | :--- | :--- |
| **Yes** | **Yes** | `< 2 ms` (Normal) | `0` events | **2.4 GHz RF interference / wireless dongle link / mouse sensor stall** |
| **Yes** | Yes or No | Normal or Elevated | **`PNP_REMOVAL` / `1010` / `USBXHCI 50`** | **Physical USB port/hub dropout, idle-D3 suspend, or sibling USB device reset** |
| Yes or No | Delayed | **`>= 40 ms` (`TIMER_STALL`)** | `0` events | **Kernel driver DPC/ISR stall** -> inspect `.etl` (`xperf -a dpcisr`) for exact `.sys` module |
| **No** (Continuous 1K–8K Hz packets) | Yes | `< 2 ms` (Normal) | `0` events | **Bottleneck above Raw Input**: game thread stall, `WH_MOUSE_LL` hook, overlay, or SSD `storahci 129` freeze |

---

## 6. Riot Vanguard, VBS/HVCI, HAGS `D3DKMT` & Boot Diagnostics

1. **VBS / HVCI (`Win32_DeviceGuard`) 3-Case Rule**:
   - **Riot Vanguard Installed (`vgk.sys` -> `hvci_locked: true`)**: **HARD INVARIANT — NEVER DISABLE VBS OR HVCI.** Vanguard On-Demand mode on modern Windows 11 enforces VBS + HVCI + TPM 2.0 + Secure Boot (`VAN: RESTRICTION` if disabled).
   - **WSL2 / Docker Without Vanguard**: Keep `VirtualMachinePlatform` / Hypervisor ON; present HVCI (Memory Integrity, ~3–7% CPU-bound 1% low FPS cost) strictly as an explicit user security vs FPS choice.
   - **Offline Single-Player Only (No WSL2, No Vanguard)**: Optional user-approved HVCI toggle with clear kernel code-integrity explanation.
2. **True Kernel HAGS Verification (`D3DKMTQueryAdapterInfo`)**:
   - Clean Windows 11 installs enable Hardware-Accelerated GPU Scheduling (HAGS, required for DLSS 3/4 Frame Generation) **without** creating `HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers\HwSchMode`. Always verify live `dxgkrnl.sys` state via `gdi32.dll!D3DKMTQueryAdapterInfo` (`KMTQAITYPE_WDDM_2_7_CAPS = 70`, bit 0 `HwSchSupported`, bit 1 `HwSchEnabled`).
3. **False-Positive `Kernel-Power 41` & Device Manager `Code 22`**:
   - A `Kernel-Power` Event `41` with `BugcheckCode == 0` and zero minidumps after entering UEFI or cutting AC power is caused by Windows **Fast Startup (`HiberbootEnabled = 1`)** invalidating `hiberfil.sys`, not hardware OC instability.
   - In `Win32_PnPEntity`, `ConfigManagerErrorCode == 22` means **intentionally disabled by user** (e.g., disabled virtual audio/display adapters like `Parsec Virtual Display` or `NVIDIA Broadcast`) — never misreport `Code 22` as driver corruption.

---

## 7. Complete Snake-Oil Blacklist with Technical Proofs

SiliconForge enforces code-level blocks against popular cargo-cult tweaks that degrade frame pacing, break schedulers, or compromise stability:

| Forbidden Tweak | Exact Technical Failure Mechanism |
| :--- | :--- |
| **`bcdedit /set useplatformclock true` / `disabledynamictick yes` / `tscsyncpolicy` / disabling HPET in Device Manager** | Switches `QueryPerformanceCounter` away from fast invariant CPU TSC (`~20–30 cycles` in user mode) to slow MMIO HPET reads (`~1,000+ cycles` + kernel transition), causing severe frame-time regression and micro-stutter. |
| **`High Performance` or `Ultimate Performance` Power Plan on Dual-CCD X3D or Intel Hybrid (during gaming)** | Forces `CPMINCORES = 100%` across all efficiency classes, defeating `amd3dvcache` CCD1 parking (causing cross-CCD Infinity Fabric cache misses) and breaking Intel Thread Director E-core containment. |
| **`GameDVR_Enabled = 0`, `AllowGameDVR = 0`, or uninstalling `Microsoft.XboxGamingOverlay` on Dual-CCD X3D** | Breaks Xbox Game Bar KGL foreground game detection required by `amd3dvcacheSvc`, preventing CCD1 from parking during games. Disable `AppCaptureEnabled = 0` & `HistoricalCaptureEnabled = 0` instead. |
| **Manual IRQ CPU Affinity Pinning (`AssignmentSetOverride`) onto CCD1 on Dual-CCD X3D** | Pins 8000 Hz xHCI or GPU MSI interrupts onto cores that `amd3dvcache` parks into deep C-states during gameplay, adding wake latency and cross-CCD IPI jitter. Use `MSISupported = 1` with kernel steering. |
| **Disabling `pagefile.sys` on 32–128 GB RAM systems** | Causes virtual memory commit-charge exhaustion (`Event ID 2004`) and instant crashes in DX12 titles, compilers, and CUDA workloads even when gigabytes of physical RAM remain free. |
| **Disabling `\Microsoft\Windows\Defrag\ScheduledDefrag` on SSDs** | Stops Windows Storage Optimizer from running periodic **NVMe/SATA SSD TRIM / Retrim**, degrading sustained SSD write latency and wear-leveling. |
| **Disabling HAGS, MPO (`OverlayTestMode = 5`), or Fullscreen Optimizations (FSO) by default on Win11 24H2+ / RTX 40–50** | Breaks DLSS 3/4 Frame Generation (requires HAGS) and disables DirectFlip / Independent Flip zero-latency borderless presentation (`VRROptimizeEnable=1;SwapEffectUpgradeEnable=1`). |
| **Setting `PowerThrottlingOff = 1` or cargo-cult `Win32PrioritySeparation` hex values** | `PowerThrottlingOff = 1` disables Windows EcoQoS, letting background browser/Electron processes steal CPU/L3 budget from foreground games. Keep `PowerThrottlingOff = 0` and standard `Win32PrioritySeparation = 2` (`0x02`). |
| **Disabling Windows Defender Real-Time Protection (`WinDefend`) or Spectre/Meltdown (`FeatureSettingsOverride = 3`)** | Exposes connected/trading workstations to security compromise for ~0–1% difference on modern Zen 4/5 (`KvaShadowRequired = False`, hardware `AutoIBRS`). Use `ScanAvgCPULoadFactor = 25` + scoped folder exclusions instead. |
| **Disabling `W32Time`, `UsoSvc`, `PcaSvc`, `DPS`, `XboxGipSvc`, or force-stopping live NDIS kernel filter drivers** | Breaks TLS/exchange clock sync (`W32Time`), Windows Update/Store/anti-cheat servicing (`UsoSvc`/`PcaSvc`), Xbox Wireless Adapter hardware (`XboxGipSvc`), or causes network deadlocks/BSODs (unbind `INSECURE_NPCAP` cleanly instead). |
| **Setting Dynamic Ephemeral Ports starting at `1024` or `16384`** | Allows Hyper-V/WinNAT/HNS port exclusions to collide with local developer/trading proxies (`18080`) and Steam/game ports (`27000–27050`). Start ephemeral pools at **`32768` (`num=32768`, range `32768–65535`)**. |
