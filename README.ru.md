<p align="center">
  <img src="./assets/banner.svg" alt="SiliconForge — Hardware-Aware Windows, Low-Latency Trading/Gaming Network, UEFI/BIOS + REA &amp; Crash-Resilient Overclocking Skill" width="100%" />
</p>

<p align="center">
  <a href="./README.md"><strong>English (README.md)</strong></a> &nbsp;|&nbsp; <strong>Русский</strong>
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

**SiliconForge `v1.0.3`** (`silicon-forge`) — открытый кросс-агентный инженерный скилл и плагин, превращающий ИИ-агента (**OpenAI Codex**, **Claude Code**, **Google Antigravity**, **Cursor**) в **системного инженера по архитектуре ПК, сетевому стеку ультранизкой задержки для трейдинга и игр (`LowLatencyTrading`), прошивкам UEFI/BIOS, задержкам ядра Windows (DPC/ISR/USB) и отказоустойчивому разгону/андервольту CPU, RAM и GPU**.

Вместо слепых «игровых твикеров» и шаблонного сдвига ползунков частот SiliconForge сначала проводит строго read-only разведку топологии кристаллов процессора, разделов загрузки PCIe/NVMe, сетевого транспорта NIC/NDIS/TCP, дерева контроллеров USB xHCI, таблиц UEFI HII/IFR, следов повреждения ОС от чужих вредных твиков и активных рабочих нагрузок, после чего формирует транзакционные, полностью обратимые изменения с проверкой бит-точной математикой и стресс-тестами.

---

## Содержание

- [Почему обычные «твикеры ПК» вредят — и как работает SiliconForge](#почему-обычные-твикеры-пк-вредят--и-как-работает-siliconforge)
- [Установка в 1 команду и настройка REA MCP](#установка-в-1-команду-и-настройка-rea-mcp)
- [Архитектура системы (`v1.0.3`)](#архитектура-системы-v103)
- [5 инженерных конвейеров SiliconForge](#5-инженерных-конвейеров-siliconforge)
  - [1. Read-Only разведка железа, топологии, сети и вредных антипримеров](#1-read-only-разведка-железа-топологии-сети-и-вредных-антипримеров)
  - [2. Контекстная оптимизация Windows, переключение режимов и диагностика Input Lag](#2-контекстная-оптимизация-windows-переключение-режимов-и-диагностика-input-lag)
  - [3. Сетевой движок ультранизкой задержки для трейдинга и игр (`LowLatencyTrading`)](#3-сетевой-движок-ультранизкой-задержки-для-трейдинга-и-игр-lowlatencytrading)
  - [4. Офлайн-конвейер профилей UEFI / BIOS и мульти-вендорный анализ через REA (11 защитных гейтов)](#4-офлайн-конвейер-профилей-uefi--bios-и-мульти-вендорный-анализ-через-rea-11-защитных-гейтов)
  - [5. Отказоустойчивый разгон/андервольт GPU, CPU и RAM с Watchdog-стресс-тестами](#5-отказоустойчивый-разгонандервольт-gpu-cpu-и-ram-с-watchdog-стресс-тестами)
- [Матрица адаптации под топологию CPU](#матрица-адаптации-под-топологию-cpu)
- [Физика кремния: VF-кривая GPU, Per-Core CO и синхронизация памяти](#физика-кремния-vf-кривая-gpu-per-core-co-и-синхронизация-памяти)
- [Вредные антипримеры твиков (делают только хуже)](#вредные-антипримеры-твиков-делают-только-хуже)
- [Безопасное автообновление и откат (`auto_updater.py`)](#безопасное-автообновление-и-откат-auto_updaterpy)
- [Самоулучшение скилла (Opt-In вклад сообщества)](#самоулучшение-скилла-opt-in-вклад-сообщества)
- [Структура репозитория](#структура-репозитория)
- [Предупреждение о безопасности и лицензия](#предупреждение-о-безопасности-и-лицензия)

---

## Почему обычные «твикеры ПК» вредят — и как работает SiliconForge

Большинство публичных «оптимизаторов Windows», сетевых паков и гайдов по разгону применяют устаревшие рецепты, которые напрямую ломают современные планировщики ОС, открывают уязвимости уровня ядра или замораживают биржевые потоки:

- **Ломают парковку ядер на асимметричных процессорах:** Включение схемы `Ultimate Performance`, установка `GameDVR_Enabled = 0` или отключение `GameBarPresenceWriter` (`ActivationType = 0`) на двухчиплетных AMD 3D V-Cache (`7900X3D` / `7950X3D` / `9900X3D` / `9950X3D`) блокирует уведомления о переднем плане игры и `CPMINCORES1 = 0%`, из-за чего драйвер `amd3dvcache.sys` перестаёт парковать частотный чиплет CCD1 и игры получают статтеры на межчиплетной шине Infinity Fabric.
- **Скрыто разрушают подсистему памяти, SSD и целостность ФС:** Полное отключение службы `SysMain` убивает ядерное сжатие памяти (`Memory Compression`); установка `MaintenanceDisabled = 1` или отключение `\Microsoft\Windows\Defrag\ScheduledDefrag` скрыто отключает регулярный аппаратный **TRIM** на SSD; `CacheIsPowerProtected = 1` без ИБП отключает барьеры сброса кэша NVMe; а `bcdedit /set useplatformclock true` переводит таймер с быстрого инвариантного `TSC` (~25 тактов в user-mode) на медленный MMIO HPET (~1000+ тактов с переходом в ядро).
- **Саботируют WebSocket-трейдинг и защиту античитов:** Загрузка уязвимого драйвера прямого доступа к памяти (`RwDrv.sys` через `XHCI-IMOD-Interval.ps1`) с `VulnerableDriverBlocklistEnable = 0` открывает вектор BYOVD-руткитов и вызывает блокировку Riot Vanguard / FACEIT / EAC; урезание буферов NIC `*ReceiveBuffers` до `128/256` или отключение `AutoTuningLevel` / `RSS` вызывает потери пакетов и **замирания стакана на `+40–300 мс` из-за TCP Head-of-Line (HoL) блокировки**; а установка инвертированного флага Intel `*IdleRestriction = 0` на самом деле *разрешает* сетевой карте засыпать в RTD3 каждые 5 секунд.
- **Создают «фантомный» разгон или кирпич POST до старта Watchdog:** Резкий отрицательный обрыв VF-кривой (`-1000 МГц` выше точки андервольта) заставляет **NAFLL** на картах NVIDIA включать адаптивное растягивание тактов (*clock stretching*) с падением реальной скорости на ~24% при высоких МГц в мониторинге; равномерный сдвиг ядра `+375 МГц` роняет Unreal Engine 5 (`VK_ERROR_DEVICE_LOST`) на лёгкой 20–50% нагрузке; а ручное вмешательство в ранние параметры AM5 DDRPHY (`ARdPtrInitVal`, `Crosshair Tweak`, `Bank Swap = Swap APU` или `tRFC < 160 нс` по ошибочно прочитанному SPD) намертво вешает тренировку PMU *до* активации `Mem Over Clock Fail Count`, требуя физического `Clear CMOS`.

### 4 инженерных принципа SiliconForge

| Принцип | Инженерная гарантия |
| :--- | :--- |
| **1. Telemetry-First («Железный закон»)** | Ни одна настройка не меняется до выполнения read-only аудита топологии CPU, таблиц CPPC/LPI (`Event 55`), реального статуса HAGS в ядре (`D3DKMT`), раздельного загрузчика, процента TCP-ретрансляций и метрик VPN, регистров NIC WDF/NDIS, дерева хопов PCI-to-USB xHCI, свободного места на SSD, шимов Fault Tolerant Heap (`FTH`) и следов чужих вредных твиков. |
| **2. Уважение к рабочим нагрузкам** | Автоматический учёт ядерных античитов (`vgk` фиксирует HVCI включённым), WSL2/Docker/Hyper-V (сохранение `SVM`/`VMX` + `.wslconfig` `networkingMode=mirrored` и исключения VHDX), торговых WebSocket-терминалов (профиль `LowLatencyTrading` + бесконфликтный пул портов `32768–65535`), беспроводных 2.4 ГГц/USB-аудиоустройств, а также генерация переключателя `Switch-PcMode.ps1` с динамическим поиском GUID схемы питания (`Work <-> Gaming` без перезагрузки). |
| **3. Zero Snake-Oil и детектор повреждений** | Каждое изменение опирается на верифицируемый механизм ядра ОС, стека NDIS, шины или кремния. Деструктивные твики (`RwDrv.sys`/`XHCI-IMOD`, `VulnerableDriverBlocklistEnable=0`, `GameBarPresenceWriter=0`, `MaintenanceDisabled=1`, переименование системных файлов в `.exee`/`.dlll`, `useplatformclock`, `IDLEDISABLE=1`, отключение `RSS`/`AutoTuningLevel`/`ms_pacer`) заблокированы в коде и активно подсвечиваются при обнаружении в системе. |
| **4. Fail-Closed и транзакционный откат** | В Windows формируется Dry-Run план, точка восстановления, гарантированная запись `state_backup_<ts>.json` внутри блока `try/finally` (фиксация бэкапа ключа строго *после* успешной записи) и AST-проверенный скрипт `Rollback-SiliconForge.ps1`. В BIOS профиль `TUNED.CMO` проходит **11 защитных гейтов** без перезаписи стока и дополнен карантином сбойных профилей `quarantine-usb`. Разгон выполняется под надзором процесса-супервизора с аппаратным откатом и обязательным гейтом `OCCT` + `y-cruncher` + `WHEA == 0`. |

---

## Установка в 1 команду и настройка REA MCP

### Универсальная установка через `npx skills`

Установка скилла `silicon-forge` одной командой для поддерживаемых ИИ-агентов:

```bash
npx skills add decoded-brain/SiliconForge
```

### Установка под конкретный ИИ-агент

#### OpenAI Codex (`~/.agents/skills/silicon-forge`)

```powershell
git clone https://github.com/decoded-brain/SiliconForge.git "$env:TEMP\SiliconForge"
New-Item -ItemType Directory -Force "$HOME\.agents\skills" | Out-Null
Copy-Item -Recurse -Force "$env:TEMP\SiliconForge\skills\silicon-forge" "$HOME\.agents\skills\silicon-forge"
Remove-Item -Recurse -Force "$env:TEMP\SiliconForge"
```

#### Claude Code (`~/.claude/skills/silicon-forge` или плагин)

```powershell
git clone https://github.com/decoded-brain/SiliconForge.git "$env:TEMP\SiliconForge"
New-Item -ItemType Directory -Force "$HOME\.claude\skills" | Out-Null
Copy-Item -Recurse -Force "$env:TEMP\SiliconForge\skills\silicon-forge" "$HOME\.claude\skills\silicon-forge"
Remove-Item -Recurse -Force "$env:TEMP\SiliconForge"
```

*(В корне репозитория также расположен `.claude-plugin/plugin.json` (`v1.0.3`) для нативного подключения как плагина Claude Code.)*

#### Google Antigravity (`~/.gemini/config/skills/silicon-forge` или полный плагин)

```powershell
# Вариант А: Глобальный скилл
git clone https://github.com/decoded-brain/SiliconForge.git "$env:TEMP\SiliconForge"
New-Item -ItemType Directory -Force "$HOME\.gemini\config\skills" | Out-Null
Copy-Item -Recurse -Force "$env:TEMP\SiliconForge\skills\silicon-forge" "$HOME\.gemini\config\skills\silicon-forge"
Remove-Item -Recurse -Force "$env:TEMP\SiliconForge"

# Вариант Б: Полный плагин Antigravity (включает plugin.json v1.0.3, логотип и стартовые промпты)
git clone https://github.com/decoded-brain/SiliconForge.git "$HOME\.gemini\config\plugins\silicon-forge"
```

#### Cursor (`.cursor/skills/silicon-forge`)

```powershell
npx skills add decoded-brain/SiliconForge
```

---

### Установка компаньона REA (`reverse-engineer-anything`) MCP для бинарного анализа UEFI DXE

SiliconForge напрямую интегрируется с **[REA (`rea-agents`)](https://www.npmjs.com/package/rea-agents)** для декомпиляции и верификации UEFI DXE-модулей материнских плат (`Setup.efi`, `ProfileData`, загрузчиков профилей MSI `OcProfile` `.OCB`, Gigabyte и ASRock), извлечённых из официальных файлов прошивок `.CAP` / `.ROM`:

```bash
# Подключение REA MCP к вашему ИИ-клиенту:
npx -y rea-agents setup --client codex
npx -y rea-agents setup --client claude_code
npx -y rea-agents setup --client antigravity
npx -y rea-agents setup --client cursor

# Проверка готовности инструментов декомпиляции REA:
npx -y rea-agents doctor
```

**Зачем нужен REA в конвейере UEFI/BIOS:**
1. Скрипт `bios_firmware_hii.py` на чистом Python распаковывает LZMA-тома прошивок AMI Aptio V и извлекает базу строк/форм HII/IFR (включая точный `40 Б` размер `UINT16 String[20]` и сквозное наследование условий скрытия подменю `SuppressIf`) вместе с PE32+ DXE-драйверами (`Setup.efi` и модулями чтения профилей).
2. Через инструменты **REA MCP** (`open_binary`, `search_strings`, `find_xrefs_to_name`, `procedure_pseudo_code`, `trace_native_values`) агент декомпилирует таблицы масштабирования текстовых полей (`0x68`-байтные дескрипторы OCMR), привязки VarStore, алгоритмы сжатия и проверки контрольных сумм CRC/HMAC конкретной сборки BIOS. Это исключает угадывание смещений на любых платах и обеспечивает автоматический fail-closed переход к точным путям меню HII/IFR, если тестовая пересборка стокового профиля не даёт 100% побайтового совпадения и валидного CRC.

---

## Архитектура системы (`v1.0.3`)

```mermaid
flowchart TD
    User["Запрос пользователя (RU / EN)"] --> Skill["skills/silicon-forge/SKILL.md (v1.0.3)"]
    Skill --> AutoUpd["scripts/auto_updater.py (Кэш релизов 6ч, Staged --self-test и атомарный откат)"]
    AutoUpd --> Recon["scripts/audit_hardware.py --json (Топология, NIC/TCP, FTH и детектор антипримеров)"]
    Recon --> Gate["Профиль топологии, сети, нагрузок и безопасности"]

    Gate --> WinPipe["Конвейер Windows, сети трейдинга и Input Lag"]
    Gate --> BiosPipe["Конвейер UEFI / BIOS + REA (11 гейтов)"]
    Gate --> OcPipe["Конвейер разгона и стресс-валидации"]

    WinPipe --> WinOpt["scripts/windows_optimizer.ps1 (LowLatencyTrading / HybridDevGaming + транзакционный откат)"]
    WinPipe --> LatDiag["scripts/latency_diag.ps1 (TCP HoL + хопы USB xHCI + 8000 Гц Raw Input + 72 МБ WPR)"]

    BiosPipe --> FwHii["scripts/bios_firmware_hii.py (LZMA FV + PE32+ DXE + HII/IFR с SuppressIf)"]
    FwHii --> Tier1["Tier 1: scripts/bios_cmo_tool.py (11 гейтов схемы + Dual-Field патч + quarantine-usb)"]
    FwHii --> Tier2["Tier 2: REA MCP декомпиляция DXE (100% Byte/CRC Round-Trip -> бинарный профиль или карта HII)"]

    OcPipe --> GpuOc["scripts/gpu_nvidia_oc.py (NVAPI 127-точечная VF + FanCoolers + PTX Watchdog) + afterburner_profile.py"]
    OcPipe --> Stress["scripts/stress_orchestrator.py (OCCT cpu-core-cycle / gpu-3d-adaptive / gpu-vram + y-cruncher + WHEA == 0)"]

    WinOpt & Tier1 & Stress -. "Строго Opt-In после задачи" .-> Flywheel["scripts/contribute_finding.py (Очистка PII -> Auto-PR / Issue в 1 клик)"]
```

---

## 5 инженерных конвейеров SiliconForge

Все скрипты расположены в `skills/silicon-forge/scripts/` и не требуют сторонних pip-зависимостей (100% стандартная библиотека Python 3 + `ctypes` и штатные API PowerShell 5.1/7+).

### 1. Read-Only разведка железа, топологии, сети и вредных антипримеров

```powershell
python -B skills/silicon-forge/scripts/audit_hardware.py --json
```

- **Классификация CPU, планировщика и HVCI-безопасная телеметрия AMD SMU/IMC:** Определяет `Dual-CCD Asymmetric X3D`, `Single-CCD X3D`, `Symmetric Ryzen`, `Intel Hybrid P+E` или `Intel Monolithic`; проверяет `Logical == 2 * Cores` для отлова ловушки BIOS *«X3D Turbo Mode»* (отключающей SMT); читает таблицы `Kernel-Processor-Power` Event `55` (`HighestPerf` и LPI C-State); проверяет `amd3dvcacheSvc` (Session 0) и `amd3dvcacheUser.exe` (Session 1); а также находит совместимую с VBS/HVCI и Riot Vanguard библиотеку **`ZenStates-Core.dll` (`PawnIO`)** для разового read-only чтения таймингов UMC/PHY сразу по **обоим каналам памяти** (`Ch 0` и `Ch 0x100000`, выявляя перекос `tPHYRDL`, скрытый на одноканальных скриншотах), температуры DDR5 SPD5118 `TemperatureC` и поядерного CO из SMU (`RSMU 0xD5`).
- **Аудит TCP HoL-блокировки и регистров NIC/NDIS без прав администратора:** Мгновенно (без зависаний на обратных DNS PTR-запросах) считает `% TCP Retransmissions` через `Get-NetTCPStatistics`, сверяет `InterfaceMetric` и `NlMtu` активных VPN/WireGuard/TUN-туннелей с физическим Ethernet (`OutboundPacketErrors`), читает ключи класса NDIS физической сетевой карты и `Device Parameters\WDF\IdleInWorkingState`, `*IdleRestriction`, `PnPCapabilities`, `ITR`, `*ReceiveBuffers`, глобальные `RSC`/`RSS`/`PacketCoalescingFilter`/`AutoTuningLevel`, интерфейсные `TcpAckFrequency`/`TCPNoDelay`/`TcpDelAckTicks` и `networkingMode` в `.wslconfig`.
- **Блокировка раздельного загрузчика (`pcie_refclk_locked`), `D3DKMT` HAGS, FTH, детектор вреда и статус `skill_update`:** Сравнивает диски `IsSystem` (EFI) и `IsBoot` (`C:\Windows`), выставляя `pcie_refclk_locked: true` для защиты от ошибки загрузки `0xc000000f`; запрашивает реальный статус HAGS через `gdi32.dll!D3DKMTQueryAdapterInfo(KMTQAITYPE_WDDM_2_7_CAPS=70)`; проверяет свободное место на всех SSD, статус `FTH\Enabled` и список заторможенных шимом приложений в `FTH\State`, античиты (`vgk`); выводит в `anti_pattern_warnings` обнаруженные следы вредных твиков (`RwDrv.sys`, `VulnerableDriverBlocklistEnable == 0`, `GameBarPresenceWriter == 0`, `MaintenanceDisabled == 1`, отключённые `RSS`/`AutoTuningLevel`, отвязанный `ms_pacer`, `useplatformclock`); и добавляет неблокирующую кэшированную сводку доступных релизов `skill_update` через `auto_updater.py`.

---

### 2. Контекстная оптимизация Windows, переключение режимов и диагностика Input Lag

#### Укреплённый транзакционный оптимизатор Windows (`windows_optimizer.ps1`)

```powershell
# 1. Read-only аудит и план изменений для гибридного ПК (Dev+Игры) или низколатентного трейдинга
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/windows_optimizer.ps1 -Mode DryRun -Profile HybridDevGaming
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/windows_optimizer.ps1 -Mode DryRun -Profile LowLatencyTrading

# 2. Применение профиля (точка восстановления + try/finally state_backup_<ts>.json + Rollback-SiliconForge.ps1)
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/windows_optimizer.ps1 -Mode Apply -Profile HybridDevGaming
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/windows_optimizer.ps1 -Mode Apply -Profile LowLatencyTrading

# 3. Опциональные флаги: Minimal ITR ('32') для каналов >=2.5 Гбит/с и отключение неиспользуемого PCI HDA звука dGPU
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/windows_optimizer.ps1 -Mode Apply -Profile CompetitiveGaming -NicItrMode Minimal -DisableUnusedGpuHda

# 4. Генерация переключателя Work <-> Gaming без перезагрузки с динамическим поиском GUID схемы питания
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/windows_optimizer.ps1 -Mode GenerateModeSwitcher

# 5. Полный транзакционный откат в 1 клик по JSON-снимку
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/windows_optimizer.ps1 -Mode Rollback -BackupPath state_backup_<ts>.json
```

Ключевые механизмы `v1.0.3`:
- **Транзакционная защита манифеста отката (`try/finally` + запись после успеха):** `Invoke-ApplyOptimization` оборачивает весь конвейер в `try { ... } finally { & $SaveManifest }`, выполняет каждую запись внутри индивидуального `try/catch` (`-ErrorAction Stop`) и добавляет исходное значение в `$manifest` **строго после подтверждённого успеха мутации** — а ключи, перехваченные ядерными фильтрами (например, `Policies\Microsoft\Dsh` под защитой `ucpd.sys` в Windows 11 24H2/26300), фиксируются в `$manifest.SkippedOrProtected` без создания фантомных записей отката.
- **Синхронизация 4 столпов Dual-CCD X3D и Intel Hybrid:** Устанавливает схему `Balanced` (`381b4222-f694-41f0-9685-ff5bb260df2e`), снимает блокирующий парковку оверлей Windows 11 `Best Performance` (`ActiveOverlayAcPowerScheme`), проверяет `CPMINCORES1 = 0%` и `SHORTSCHEDPOLICY = 2`, защищает `GameBarPresenceWriter` (`ActivationType != 0`) и **разделяет детектор игр Xbox Game Bar (KGL) и фоновую видеозапись** (`GameDVR_Enabled = 1` + `AutoGameModeEnabled = 1` активны для парковки CCD1, `AppCaptureEnabled = 0` + `HistoricalCaptureEnabled = 0` отключают захват).
- **Отключение Fault Tolerant Heap (`FTH`) и 6-ключевая блокировка тихой перезаписи драйверов Windows Update:** Выставляет `HKLM:\SOFTWARE\Microsoft\FTH\Enabled = 0` (не давая Windows вешать медленный отладочный шим кучи `AcXtrnal.dll` на игры и терминалы после вылетов при поиске разгона) и применяет **пакет из 6 ключей защиты драйверов от Windows Update** (`ExcludeWUDriversInQualityUpdate = 1` в Policy и UX, `DriverSearching\SearchOrderConfig = 0`, `DontSearchWindowsUpdate = 1`, `PreventDeviceMetadataFromNetwork = 1`). Накопительные обновления безопасности ОС и базы Defender продолжают штатно приходить, но Windows Update больше не откатывает драйверы чипсета AMD (`amd3dvcache.sys`), сетевой карты Intel или GPU NVIDIA (что иначе сбрасывает `MSISupported=1`, ключи NIC `000X` и флаги сна USB HID).
- **Разделение `SysMain`, NTFS `8dot3`, Fast Startup и системная гигиена:** Сохраняет `SysMain` в `Automatic` со сжатием памяти `MemoryCompression`, отключая `ApplicationLaunchPrefetching`; принудительно выключает гибридный быстрый запуск `HiberbootEnabled = 0` на стационарных ПК (чистое холодное выключение `S5` без ложных событий `Kernel-Power 41`); отключает генерацию *новых* коротких DOS-имён `fsutil 8dot3name set 1` (с откатом по `$manifest.Ntfs8dot3Prior` и жёстким запретом опасного `fsutil 8dot3name strip` на живой ОС); отключает телеметрию `InventorySvc`; делает защиту `bthserv` условной (только при наличии физического Bluetooth-радиомодуля); безопасно очищает битовую маску всплывающего окна `StickyKeys\Flags` (`-band -bnot 0x0C`); по флагу `-DisableUnusedGpuHda` отключает неиспользуемый PCI HD Audio контроллер видеокарты (строго при `0` активных дочерних `AudioEndpoint` с откатом через `Enable-PnpDevice`); сохраняет Real-Time защиту Windows Defender включённой (`ScanAvgCPULoadFactor = 25` + исключения).
- **Динамический `Switch-PcMode.ps1` и блокировка энергосбережения во всех AC-схемах:** Динамически находит дублированный GUID схемы `Ultimate Performance` через `powercfg /list` (вместо зашитого шаблонного GUID) и блокирует засыпание шин (`PCIe ASPM = 0`, `USB Suspend / USB3 LPM / Hub Timeout = 0`, `Disk / Standby / Hybrid Sleep / Hibernate = 0`, `Wireless Power Save = 0`, а также **защитный `IDLEDISABLE = 0`** для сохранения однопоточного буста PBO Zen 4/5, не трогая таймаут отключения экрана `SUB_VIDEO` для защиты OLED-мониторов от выгорания) сразу во **всех схемах питания кроме `Power Saver`**.

#### Диагностика топологии USB/xHCI, транспорта TCP и Input Lag (`latency_diag.ps1`)

```powershell
# Read-only аудит хопов PCI-to-USB xHCI, TCP HoL/VPN/NIC, скрытого сна HID, FTH и базового DPC
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/latency_diag.ps1 -AuditOnly -Json

# Пассивный античит-безопасный самописец: 8000 Гц Raw Input + 72 МБ кольцевой буфер WPR ETW в ОЗУ
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/latency_diag.ps1 -StartFlightRecorder
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/latency_diag.ps1 -StopFlightRecorder
```

- **Карта хопов PCI-to-USB, радиопомех 2.4 ГГц и сетевых стопоров:** Отделяет **прямые процессорные контроллеры SoC xHCI (1 хоп)** (AMD `VEN_1022&DEV_15B6/15B7/15B8` — оптимальные порты для мышей `4000–8000 Гц` и беспроводных донглов) от **чипсетных хабов (2+ хопа)** (`DEV_43F7`), перегруженных USB 3.x UASP SSD; проверяет `EnhancedPowerManagementEnabled` / `AllowIdleIrpInD3` на всех `MI_xx`; проверяет `% TCP Retransmissions`, метрики/MTU VPN, статус `RSC`/WDF `IdleInWorkingState`, шимы FTH и свободные PCI HDA функции видеокарт.
- **Античит-безопасный «чёрный ящик» (`MouseDiagCollector.cs` + `UsbMouseDpc.wprp`):** Пассивный приёмник `RIDEV_INPUTSINK` Raw Input на `HWND_MESSAGE` (**ноль хуков `WH_MOUSE_LL`**, 100% совместимо с Vanguard/EAC/BattlEye/FACEIT) в связке с таймером джиттера планировщика `CreateWaitableTimerEx` и 72 МБ кольцевым буфером WPR в ОЗУ (`DPC`, `Interrupt`, `USBXHCI`, `USBHUB3`, `HIDCLASS`).

---

### 3. Сетевой движок ультранизкой задержки для трейдинга и игр (`LowLatencyTrading`)

В `v1.0.3` реализован полный стек **сетевой оптимизации для биржевых WebSocket-терминалов и соревновательных шутеров** (`-Profile LowLatencyTrading`, а сетевое ядро NIC/NDIS/TCP также автоматически активно в `CompetitiveGaming` и `HybridDevGaming`, поскольку **между TCP/TLS WebSocket-потоками и 64–128 тиковыми UDP-играми нет ни единого аппаратного или протокольного конфликта**):

| Уровень стека | Валидированный механизм и точная цель | Количественное доказательство по задержке и стабильности |
| :--- | :--- | :--- |
| **Приоритет №0: Триаж транспорта, ретрансляций TCP и VPN HoL-блокировки** | Мгновенный опрос `Get-NetTCPStatistics` (`netstat -s -n -p tcp` строго с `-n` без зависания DNS) + сверка `InterfaceMetric` и `NlMtu` (`1380–1400`) активного VPN (`WireGuard`/TUN) против физического Ethernet | В отличие от UDP-игр, WebSocket работает поверх TCP+TLS со строгим порядком сегментов: **потеря всего 1 пакета замораживает выдачу ВСЕХ последующих тиков биржевого стакана** до завершения Fast Retransmit / `MinRto` (`300 мс`), вызывая **фризы стакана на `+40–300 мс`**, которые перекрывают любые микросекундные твики NIC. |
| **Глобальное и адаптерное отключение `RSC` и `PacketCoalescingFilter`** | `rsc=disabled` + `Disable-NetAdapterRsc -IPv4 -IPv6` + `PacketCoalescingFilter=Disabled` при строгом сохранении **`RSS = Enabled`** (4+ очередей MSI-X) и **`AutoTuningLevel = normal`** | Убирает **`50–250 мкс`** джиттера склейки входящих TCP-сегментов (Receive Segment Coalescing), которая искусственно пачкует биржевые тики и вызывает микрофризы на виртуальных коммутаторах Hyper-V/WSL2/WireGuard. При этом `RSS` удерживает нагрузку DPC на уровне `< 0.01%` CPU в 128-тик UDP-играх и `~0.1–0.4%` на плотных WebSocket-лентах, а `AutoTuningLevel=normal` защищает от зажатия окна `RWIN` до `64 КБ`. |
| **Немедленный TCP ACK и обход алгоритма Нейгла на интерфейсе** | `Tcpip\Parameters\Interfaces\<Guid>`: `TcpAckFrequency = 1`, `TCPNoDelay = 1`, `TcpDelAckTicks = 0` (`REG_DWORD`) | Устраняет `40 мс` задержку `DelayedAckTimeout` + взаимодействие с Nagle в Windows 11 при отправке заявок, отменах ордеров, `ping`/`pong` и управлении потоком TLS-записей (*для чистых UDP-пакетов игр прозрачно — `0 мкс` влияния*). |
| **22-ключевая фиксация NIC и NetAdapterCx WDF в состоянии `D0`** | Строгое сохранение типов `REG_SZ` и `REG_DWORD` в ключе класса `000X` и PnP физического адаптера (`Intel e2fn.sys` I225/I226/Killer E3100 и стандартный NDIS): **`Device Parameters\WDF\IdleInWorkingState = 0`**, **инвертированный флаг Intel `*IdleRestriction = '1'`**, **`PnPCapabilities = 56` (`0x38`)**, `*InterruptModeration = '0'`, `ITR = '0'` (или `-NicItrMode Minimal` `'32'` для фоновых загрузок на каналах `>= 2.5 Гбит/с`), `TxIntDelay = '0'`, **`*ReceiveBuffers = '2048'`**, `*TransmitBuffers`, `*LsoV2IPv4/v6 = '0'`, `*FlowControl = '0'`, `DMACoalescing = '0'`, `*EEE = '0'`, `*SelectiveSuspend = '0'`, `*DeviceSleepOnDisconnect = '0'`, `EnableModernStandby = '0'`, `*ModernStandbyWoLMagicPacket = '0'`, `EnablePME = '0'`, WoL и `*PMARP`/`*PMNSOffload = '0'` (при сохранении аппаратного **TCP/UDP Checksum Offload `Rx & Tx`**) | Намертво фиксирует современные WDF/NetAdapterCx драйверы в полномощном состоянии `D0` (`*IdleRestriction = '1'` *блокирует* 5-секундный сон RTD3 на чипах Intel, тогда как `'0'` *включает* сон!), заменяет ошибочное интернет-значение `PnPCapabilities = 280` на точную битовую маску NDIS `56` (`0x20\|0x10\|0x08`), убирает `15–40 мкс` задержки пробуждения IRQ и EEE LPI, а пул из `2048` свободных DMA RX-дескрипторов (`0 мкс` задержки) поглощает биржевые всплески без единого дропа. |
| **Очистка L2-дискавери и NetBIOS** | Отвязка `ms_lldp`, `ms_lltdio`, `ms_rspndr` (с сохранением планировщика QoS **`ms_pacer`**); отключение `NetBIOS over TCP/IP` (`NetbiosOptions = 2` + `SetTcpipNetbios(2)` + `lmhosts` в Manual); пул портов `32768–65535` | Убирает фоновый L2-шум и слушателей портов `137–139` без поломки DSCP/QoS, DNS, SMB `445`, WSL2 и локальных торговых прокси. |
| **Флаги торговых терминалов (Chromium / Electron), ботов и WSL2** | Запуск браузерных/Electron-терминалов с флагами: `--disable-background-timer-throttling --disable-renderer-backgrounding --disable-features=CalculateNativeWinOcclusion,IntensiveWakeUpThrottling`; в нативных ботах — `TCP_NODELAY` + отключение WebSocket **`permessage-deflate`**; в `.wslconfig` — `networkingMode=mirrored`; локальность на `CCD0` X3D и предупреждение о фоновом сканировании неиспользуемого Wi-Fi | Запрещает Windows 11 (Window Occlusion и EcoQoS) замораживать обработку `onmessage` и отрисовку графиков TradingView/биржи при перекрытии окон, убирает CPU/GC-накладные расходы распаковки `zlib` на каждом тике, обходит NAT-трансляцию Hyper-V и `~60–80 нс` межчиплетные промахи кэша. |

---

### 4. Офлайн-конвейер профилей UEFI / BIOS и мульти-вендорный анализ через REA (11 защитных гейтов)

SiliconForge маршрутизирует настройку BIOS по **3 отказоустойчивым уровням (Tiers)** — никогда не прошивая модифицированные `.CAP` образы в SPI-флеш и не вызывая `SetFirmwareEnvironmentVariable` для недокументированных NVRAM-структур из-под Windows:

```powershell
# Распаковка прошивки AMI Aptio V (.CAP/.ROM): извлечение PE32+ DXE-драйверов (для REA) и базы HII/IFR JSON
python -B skills/silicon-forge/scripts/bios_firmware_hii.py extract-dxe --firmware CX670EG.CAP --out scratch_extract/dxe
python -B skills/silicon-forge/scripts/bios_firmware_hii.py extract-hii --firmware CX670EG.CAP --out scratch_extract/hii.json
python -B skills/silicon-forge/scripts/bios_firmware_hii.py search-hii --hii scratch_extract/hii.json --query "UCLK DIV1"

# Tier 1: Инспекция, верификация C-схемы, 11-гейтовый патч, сравнение и карантин сбойного профиля на USB
python -B skills/silicon-forge/scripts/bios_cmo_tool.py inspect --input 123.CMO
python -B skills/silicon-forge/scripts/bios_cmo_tool.py verify-schema --input 123.CMO
python -B skills/silicon-forge/scripts/bios_cmo_tool.py patch --input 123.CMO --spec patch_spec.json --output TUNED.CMO
python -B skills/silicon-forge/scripts/bios_cmo_tool.py diff --base 123.CMO --target TUNED.CMO
python -B skills/silicon-forge/scripts/bios_cmo_tool.py quarantine-usb --path E:\TUNED_BAD.CMO
```

| Уровень | Платы и входные файлы | Конвейер и гарантии 11 гейтов Fail-Closed |
| :--- | :--- | :--- |
| **Tier 1** | **ASUS AMI Aptio V** (USB-бэкап `.CMO` / `.CMOS` + текстовый дамп `1_setting.txt` + соответствующий файл `.CAP`) | Прозрачный загрузчик `load_cmo_profile()` (`EFI_STANDARD_COMPRESSION`, `PBIT=4`, окно 8 КиБ); проверка 72-байтного заголовка `$ProfileData` v4 и токена сборки BIOS; **100% совпадение размеров `#pragma pack(1)` C-структур** со всеми секциями VarStore; извлечение из `Setup.efi` `0x68`-байтных дескрипторов масштабирования для атомарного обновления **пар «бинарное поле + точная `40 Б` UTF-16LE строка `UINT16 String[20]`»** (`PPT = W + 1`, шаг ЦАП `3.9 мВ` для `VDDIO`, инвертированные `BCLK1`/`BCLK2` на AM5); синхронизация переключателей `OCMR` ↔ `CBS` ↔ `AOD` (`UCLK=MEMCLK 1:1`, связка `MCR == Power Down`, `DDR5 Nitro 1-2-1`) с защитой от **конфликта `<Timing>Ctrl = 0` и расхождения единиц PBO `OCMR` (`Вт`/`А`) против `CBS`/`AOD` (`мВт`/`мА`)**; потолок `VSOC <= 1.30 В` на X3D; **Защитный Гейт 11 (защита от раннего зависания PMU до старта Watchdog и ловушки SPD5118 M-Die/A-Die)** + подкоманда **`quarantine-usb`** (удаление/карантин сбойного `.CMO` с принудительным `os.fsync` после `Clear CMOS`); упаковка каноническим кодом Хаффмана `EfiCompress` в отдельный `TUNED.CMO` с обратной проверкой SHA-256 для визуального контроля по `F10` в BIOS. |
| **Tier 2** | **MSI (`.OCB`), Gigabyte, ASRock и нестандартные сборки UEFI** (официальный образ `.CAP` / `.ROM` / `.Fxx` + опционально USB-профиль) | `bios_firmware_hii.py extract-dxe` распаковывает тома `LZMA_CUSTOM_DECOMPRESS` (`ee4e5898-3914-4259-9d6e-dc7bd79403cf`) и передаёт DXE-драйвер профилей и `Setup` в **REA MCP** (`open_binary`, `procedure_pseudo_code`, `trace_native_values`) для восстановления формата сжатия, смещений VarStore и алгоритма CRC/HMAC. Бинарный профиль собирается **только** при 100% побайтовом и CRC round-trip совпадении стока; иначе система **автоматически переходит в fail-closed режим** `search-hii` (с учётом наследования `SuppressIf` на родительских `EFI_IFR_REF`, отсекающего скрытые для данного семейства CPU формы), выдавая точные пути меню для поиска в BIOS (`F9` ASUS, `Ctrl+F` MSI, `Alt+F` Gigabyte, `F4` ASRock). |
| **Tier 3** | **Любая материнская плата (без файлов BIOS)** | Формирует точную матрицу параметров BIOS по телеметрии SMBIOS/ACPI из `audit_hardware.py` (включая проверенные настройки AM5: `Mem Over Clock Fail Count = 2`, `Core Tunings for Gaming = Level 2`, `SoC/Uncore OC Mode = Enabled` при `DF Cstates = Auto`, `SMEE = Disable`, `AVX512` + все 6 аппаратных L1/L2 префетчеров `Enable`, фазы DIGI+ VRM `Extreme` / `500–600 КГц` при `CPU LLC = Auto`) и валидирует результат через `ZenTimings` / `ZenStates-Core`, `WHEA == 0` и стресс-тесты. |

> [!IMPORTANT]
> **Зачем введён Защитный Гейт 11 BIOS (Закон раннего зависания AM5 PMU и неоднозначности SPD5118 M-Die / A-Die):**
> Аппаратный разбор показал, что настройки памяти AM5 делятся на два совершенно разных этапа инициализации прошивки:
> - **Класс 1 (Ранние переопределения DDRPHY и адресации PMU — заблокированы по умолчанию в Гейте 11):** Ручной `ARdPtrInitVal` (принудительное выравнивание `tPHYRDL`), скрытые таблицы сопротивлений ODT (`Crosshair Tweak`), `Bank Swap Mode = Swap APU` на двухранговых комплектах `>= 64 ГБ`, а также **`tRFC < 160 нс` без явного подтверждения `--confirm-physical-adie`**. Поскольку **программный дамп DDR5 SPD5118 физически не может отличить 16-гигабитные чипы SK Hynix M-die от A-die** (оба ревизии отдают идентичные поля `DramStepping = 0` и `295/160/130 нс` даже на модулях 2024+ года с `PMIC5100`), установка `tRFC = 140 нс` (`420` при DDR5-6000) на бинах `30-40-40-96` или ручной `ARdPtrInitVal` вешает микрокод PMU *до* взведения счётчика `Mem Over Clock Fail Count` — вызывая чёрный экран, требующий физического `Clear CMOS` и немедленного карантина файла на флешке через `bios_cmo_tool.py quarantine-usb --path <bad_cmo>`.
> - **Класс 2 (Вторичные тайминги UMC под защитой Watchdog):** Обычные субтайминги контроллера памяти (`tREFI = 65535` при температуре SPD под нагрузкой `<= 50 °C`, `*Sd/*Dd = 7`, `tCCD_L / tCCD_L_WR = 8 / 48` с учётом шага `step=4` в `Setup.efi`, `SCL = 4/4`) разрешаются Гейтом 11 строго при **`Mem Over Clock Fail Count <= 2`** и пошаговой изоляции по одной группе за итерацию для гарантированного автовосстановления POST.

---

### 5. Отказоустойчивый разгон/андервольт GPU, CPU и RAM с Watchdog-стресс-тестами

```powershell
# 1. Поиск установленных инструментов валидации (OCCT, y-cruncher, MSI Afterburner, ZenTimings)
python -B skills/silicon-forge/scripts/stress_orchestrator.py check-tools

# 2. Телеметрия NVIDIA GPU (включая NVAPI FanCoolers), бэкап NVAPI, поиск лимитов VRAM/Core и возврат авто-вентиляторов VBIOS
python -B skills/silicon-forge/scripts/gpu_nvidia_oc.py telemetry
python -B skills/silicon-forge/scripts/gpu_nvidia_oc.py backup --out stock_nvapi_backup.json
python -B skills/silicon-forge/scripts/gpu_nvidia_oc.py sweep-vram --backup stock_nvapi_backup.json
python -B skills/silicon-forge/scripts/gpu_nvidia_oc.py sweep-core --backup stock_nvapi_backup.json
python -B skills/silicon-forge/scripts/gpu_nvidia_oc.py restore-fan-auto

# 3. Запись откалиброванной VF-кривой и профиля вентиляторов с полной очисткой сенсорного опроса (zero-DPC) в Profile3 / Profile4
python -B skills/silicon-forge/scripts/afterburner_profile.py inspect
python -B skills/silicon-forge/scripts/afterburner_profile.py write-profile --slot Profile3 --offset-mhz 330 --fracture-mhz 3330 --mem-offset-mhz 2400 --power-limit-pct 105 --strip-sensor-polling

# 4. Поъядерный CPU и раздельные GPU 3D-Adaptive / GPU-VRAM профили OCCT, парсер краш-JSON, y-cruncher и гейт WHEA == 0
python -B skills/silicon-forge/scripts/stress_orchestrator.py occt-core-cycle-config --profile cpu-core-cycle --physical-cores 16
python -B skills/silicon-forge/scripts/stress_orchestrator.py occt-core-cycle-config --profile gpu-3d-adaptive
python -B skills/silicon-forge/scripts/stress_orchestrator.py occt-core-cycle-config --profile gpu-vram --vram-percent 85
python -B skills/silicon-forge/scripts/stress_orchestrator.py parse-occt-crash
python -B skills/silicon-forge/scripts/stress_orchestrator.py ycruncher-cmd
python -B skills/silicon-forge/scripts/stress_orchestrator.py parse-ycruncher-log --logfile ycruncher_stress.log
python -B skills/silicon-forge/scripts/stress_orchestrator.py check-whea
```

- **Архитектура Supervisor / Worker и прямое управление NVAPI `FanCoolers` (`gpu_nvidia_oc.py`):** Процесс-супервизор программирует 127-точечную таблицу `ClockBoostTable` и поддерживает прямое чтение/управление кулерами через `nvapi64.dll` (`FanCoolersGetInfo` `0xFB85B01E`, `FanCoolersGetControl` `0x814B209F`, `FanCoolersSetControl` `0xA58971A5`, включая `restore-fan-auto` для возврата управления прошивке VBIOS), а изолированный дочерний процесс (`--worker`) гоняет встроенные PTX-ядра через `nvcuda.dll` (128-битный тест пропускной способности и чётности VRAM SplitMix, FP32 FMA + SFU + INT32 эталонный хэш и транзиентный `dI/dt` удар просадки напряжения) с мгновенным откатом к `stock_nvapi_backup.json` при любом TDR или таймауте.
- **Мост к MSI Afterburner с полной очисткой DPC-поллинга сенсоров (`afterburner_profile.py`):** Точный сериализатор `VEN_*.cfg` (`3224 Б` `VFCurve`, `256 Б` 3-узловая кривая `SwAutoFanControlCurve`) и `MSIAfterburner.cfg` (с резервной копией `.bak`). Сохраняет профили в `Profile3` / `Profile4` до переноса в `[Startup]`, разделяя **режим нулевого DPC (`-Profile3 -q`)** и **резидентный режим `/s`** с полной реализацией `--strip-sensor-polling` (`HwPollPeriod=2000`, `StartMinimized=1`, `NormalizedTotalPowerMonitoring=0`, `UnlockVoltageMonitoring=0` и отключение опроса не-GPU источников в `Sources=` при сохранении датчика температуры GPU).
- **Раздельные и комбинированные профили OCCT + сходимость CPU/RAM после ребутов (`stress_orchestrator.py`):** Генерирует расписания `cpu-core-cycle` (`CycleActiveCoreInterval = 1`, `NumThreadsPerGroup = 1`, `Variable`), изолированный **`gpu-3d-adaptive`** (проверка VF-кривой под переменной нагрузкой UE5 Vulkan), изолированный **`gpu-vram`** (`80–90%` видеобуфера для тепловой и битовой проверки GDDR6X/GDDR7) и комбинированный `gpu-3d-vram`; читает `%TEMP%\OCCT\State\schedule_execution0..4.json` даже после мгновенного сброса питания `Kernel-Power 41`, определяя точное сбойное ядро `physical core #N`; рассчитывает объём `y-cruncher` (`VT3 FFTv4 N63 SVT SNT BKT`) по формуле `clamp(floor(FreeRAM * 0.80), 16, 46)` ГиБ и требует строгого `Microsoft-Windows-WHEA-Logger == 0`.

---

## Матрица адаптации под топологию CPU

| Класс архитектуры CPU | Сигнатура детекции (`audit_hardware.py`) | Схема питания и политика планировщика Windows | Критические инварианты BIOS, сети и игровых движков |
| :--- | :--- | :--- | :--- |
| **AMD Dual-CCD Asymmetric X3D** (`7900X3D`, `7950X3D`, `9900X3D`, `9950X3D`) | `AuthenticAMD`, `X3D`, `>= 12` ядер, асимметричный L3 `128 МБ` (`96 МБ` CCD0 + `32 МБ` CCD1) | **Строго `Balanced`** (без оверлея `Best Performance`); `CPMINCORES1 = 0%`; `SHORTSCHEDPOLICY = 2`; `IDLEDISABLE = 0` | **Синхронизация 4 столпов:** BIOS `CPPC Dynamic Preferred Cores = Driver` + `Global C-State = Enabled` (`DF Cstates = Auto` + `SoC/Uncore OC Mode = Enabled`) + `amd3dvcacheSvc` и `amd3dvcacheUser.exe` + активный `GameBarPresenceWriter` (`GameDVR_Enabled = 1`, `AppCaptureEnabled = 0`). Ограничивать пул потоков рендера игр `RendererWorkerCount = 7..8` (по числу физических ядер `CCD0`) и не привязывать прерывания NIC к паркуемому `CCD1`. |
| **AMD Single-CCD X3D** (`5700X3D`, `5800X3D`, `7600X3D`, `7800X3D`, `9800X3D`) | `AuthenticAMD`, `X3D`, `<= 8` ядер, единый `96 МБ` L3 | Рекомендуется **`Balanced`** (активирует LPI C-States и максимальный буст PBO); `IDLEDISABLE = 0` | **Очистка остаточного драйвера `amd3dvcache`** при переносе Windows с двухчиплетного CPU (исключает ошибочную парковку половины ядер!). `PBO Scalar = Auto`, `CPU LLC = Auto`, `VSOC <= 1.30 В`. |
| **AMD Symmetric Ryzen** (`5600X`–`5950X`, `7600X`–`7950X`, `9600X`–`9950X`) | `AuthenticAMD`, без `X3D`, симметричный `32/64 МБ` L3 | `Balanced` (однопоточный буст) или `High/Ultimate Performance` (строго с `IDLEDISABLE = 0`!) | Активный `CPPC Preferred Cores` (`Event 55`), на AM5 `UCLK = MEMCLK (1:1)` при `6000–6200 МТ/с`, синхронная связка `MCR == Power Down`, защита Гейта 11 от ранних сбоев PHY, `0` ошибок `WHEA-Logger`. |
| **Intel Hybrid P+E** (`12–14 поколение LGA1700`, `Core Ultra 200S LGA1851`) | `GenuineIntel`, гетерогенные `EfficiencyClass` (`0` = E-ядра, `1` = P-ядра) в `Event 55` | **Строго `Balanced`** в Windows 11 (Intel Thread Director + DTT / Intel APO) | Актуальный микрокод (`>= 0x12B` на 13/14 Gen; запрещено переименовывать `mcupdate_GenuineIntel.dll`), лимиты Intel Default `ICCMax`/`PL1`/`PL2`, **`IA VR Voltage Limit <= 1.40 В`**, согласование `IA CEP` с `AC/DC Loadline`, DDR5 `Gear 2`. |
| **Intel Monolithic** (`10/11 Gen` и P-only модели) | `GenuineIntel`, однородный `EfficiencyClass == 0` | `Balanced` или `High Performance` | Чистый системный таймер `TSC`, режим прерываний MSI на PCI-устройствах, `RSC = Disabled` + фиксация NIC в WDF `D0`, проверка XMP через `y-cruncher` + `WHEA == 0`. |

---

## Физика кремния: VF-кривая GPU, Per-Core CO и синхронизация памяти

SiliconForge кодифицирует пять фундаментальных физических законов кремния, доказанных телеметрией и анализом дампов сбоев:

1. **Защитный зазор `P2 -> P0` для GDDR6X/GDDR7 (`-400..-600 МГц`) и контроль ECC-ретраев:**
   При запуске любого вычислительного контекста CUDA драйвер NVIDIA автоматически переводит видеопамять в состояние `P2` (`-200 МГц` относительно игрового 3D-режима `P0`, если принудительно не отключён `CUDA - Force P2 State`), а память GDDR6X/GDDR7 скрывает раннюю нестабильность аппаратными повторами коррекции ошибок ECC до появления артефактов. SiliconForge измеряет реальную пропускную способность 128-битного потока SplitMix в `ГБ/с` на каждом шаге (немедленно откатываясь при падении скорости `> 1.5 ГБ/с`), вычитает **`400–600 МГц` запаса `P2 -> P0`** и проверяет весь видеобуфер изолированным профилем `OCCT gpu-vram` (`85%`).
2. **Истинное горизонтальное плато андервольта (защита от NAFLL Clock Stretching):**
   Попытка «срезать» VF-кривую NVIDIA резким отрицательным смещением (`-1000 МГц`) правее точки `cap_mv` заставляет петлю **Noise-Aware Frequency Locked Loop (NAFLL)** включать агрессивное растягивание тактов при микросекундных просадках напряжения: реальная производительность шейдеров падает на **~24%**, хотя мониторинг продолжает показывать высокие мегагерцы! SiliconForge строит строго горизонтальное плато (`delta = target_mhz - base_mhz` для `v >= cap_mv`) и проверяет сохранение реального `work_units/sec`.
3. **Ограничение верхнего потолка частоты для лёгких 3D-нагрузок (`fracture_mhz - 90 МГц`):**
   Под 100% нагрузкой лимит мощности (`SwPowerCap`) и температура удерживают видеокарту на средних точках напряжения (`~1.04 В`). Но в лёгких сценах с загрузкой 20–50% (меню игр на Unreal Engine 5, экраны загрузки, взгляд в небо) низкое энергопотребление позволяет GPU Boost прыгнуть в верхние заводские бины напряжения (`1.06+ В`), где равномерный сдвиг `+375 МГц` пробивает физический потолок Vmin кристалла (`VK_ERROR_DEVICE_LOST`). SiliconForge формирует 3-зонную кривую (`0 МГц` ниже `770 мВ`, плавный вход `770..795 мВ`, полный буст на `800..1000 мВ` и горизонтальный потолок `fracture_mhz - 90 МГц` на всех точках `>= 1015 мВ`) с проверкой изолированным профилем `OCCT gpu-3d-adaptive`.
4. **Парадоксальный закон биннинга ядер + правило слабого ядра-аутсайдера с минимальным `SP`:**
   - **Пиковые и минимальные по VID ядра:** Самые быстрые «золотые» ядра (`SP 125`, буст `5.725+ ГГц`) и ядра с минимальным заводским напряжением VID на общей шине чиплета (`1.048 В` на `CCD0`) с завода работают вплотную к порогу Vmin и выдерживают *наименьший* отрицательный CO (`0 .. -7`), тогда как среднечастотные ядра с повышенным заводским VID стабильно держат `-13 .. -15`.
   - **Аутсайдер с самым низким `SP` на кристалле:** Если оценка качества кремния ядра (`SP`) отстаёт от медианы чиплета на **`>= 3` балла** (например, `SP 118` против `SP 120–125` на `CCD1`), его высокий заводской VID (`1.356 В`) компенсирует реально слабые/токоутекающие транзисторы, а не избыточный заводской запас — такому ядру требуются консервативные значения CO (`-8 .. -10`), как и пиковым Vmin-ядрам!
5. **Двухранговая DDR5 `UCLK 1:1`, двухканальная реальность `tPHYRDL` и температурный порог `tREFI`:**
   Устраняет скрытый сброс AGESA в режим `UCLK 1:2` (`1500 МГц` вместо `3000 МГц`) на комплектах `2x32 ГиБ` Dual-Rank DDR5-6000 синхронной записью `UCLK = MEMCLK (1:1)` во все дублирующие VarStore (`OCMR` + `CBS` + `AOD`), соблюдает неразрывную связку `MCR == Power Down`, проверяет **оба канала памяти** (`Ch 0` и `Ch 0x100000`) через `ZenStates-Core.dll` без опасных попыток насильно выровнять естественную разницу задержек дорожек Dual-Rank платы (`tPHYRDL 34 против 36`) через `ARdPtrInitVal`, и масштабирует `tREFI` (`50000` базово; `65535` только при температуре SPD под нагрузкой `<= 50 °C`; `32768`, если горячий выхлоп GPU нагревает SPD выше `58–60 °C`).

---

## Вредные антипримеры твиков (делают только хуже)

В `SiliconForge v1.0.3` все перечисленные ниже популярные «оптимизации» **жёстко заблокированы на уровне кода** (`windows_optimizer.ps1` / `bios_cmo_tool.py`), а их присутствие после чужих твикеров **автоматически детектируется при read-only аудите** (`audit_hardware.py` `anti_pattern_warnings` и `latency_diag.ps1`):

| Вредный антипример (НЕ ПРИМЕНЯТЬ) | Точное аппаратное, ядерное, сетевое или античит-доказательство вреда |
| :--- | :--- |
| **`XHCI-IMOD-Interval.ps1` (`RwDrv.sys` MMIO `IMODI = 0x0`) + `VulnerableDriverBlocklistEnable = 0`** | Загружает уязвимый драйвер прямого доступа к физической памяти/MMIO `RwDrv.sys` (`RW-Everything`) и отключает чёрный список уязвимых драйверов Microsoft — **открывая дыру в ядре под BYOVD-руткиты**, вызывая **мгновенную блокировку или бан в Riot Vanguard (`vgk`), FACEIT, EAC и BattlEye**, рискуя зависанием шины xHCI и давая **ноль выигрыша**, так как в Windows 11 `usbxhci.sys` с завода использует интервал IMOD **`50 мкс` (`20 000 IRQ/с`)**, что уже в `2.5 раза` быстрее опроса мыши `8000 Гц` (`125 мкс`; лимит `1 мс` существовал только в Windows 7). |
| **Отключение `GameBarPresenceWriter` (`ActivationType = 0` или переименование файла), `GameDVR_Enabled = 0` или `Ultimate Performance` на Dual-CCD X3D** | Установка `Windows.Gaming.GameBar.PresenceServer.Internal.PresenceWriter\ActivationType = 0` убивает уведомления об активном игровом окне для `amd3dvcacheUser.exe` / `amd3dvcache.sys` — **полностью ломая парковку частотного чиплета CCD1 на `7900X3D`/`7950X3D`/`9900X3D`/`9950X3D` даже при включённом `GameDVR_Enabled = 1`** и вызывая статтеры на шине Infinity Fabric. |
| **`MaintenanceDisabled = 1` (`Schedule\Maintenance`) или отключение `\Microsoft\Windows\Defrag\ScheduledDefrag`** | Установка `MaintenanceDisabled = 1` останавливает координатор автоматического обслуживания Windows и **скрыто убивает периодический аппаратный TRIM (`Retrim`) на всех NVMe/SATA SSD, даже когда сама задача `ScheduledDefrag` в Планировщике выглядит включённой (`Ready`)** — вызывая деградацию записи и рост задержек SSD. |
| **Вайп служб по белому списку (`service-list-builder`), переименование системных файлов через `NSudo` (`.exee` / `.dlll` / `mcupdate_*.dll`) и снос фильтров классов** | Массовое отключение всех не внесённых в белый список служб, удаление `UpperFilters`/`LowerFilters` и переименование бинарников в `System32` (`*.exee`, `*.dlll`, `mcupdate_AuthenticAMD.dll` / `mcupdate_GenuineIntel.dll`) игнорирует динамические RPC/COM/WNF-связи — ломая WSL2, Hyper-V, VPN, Vanguard, X3D Game Bar, критические патчи микрокода CPU (`0x12B` / SMU) и обслуживание `SFC`/`DISM`/Windows Update ради `0%` прироста FPS (спящие `Manual`-службы потребляют `0.0%` DPC). |
| **`CacheIsPowerProtected = 1` (отключение сброса буфера кэша записи диска) без ИБП и `fsutil 8dot3name strip` на живой ОС** | `CacheIsPowerProtected = 1` подавляет команды `FLUSH_CACHE` / FUA, из-за чего любой TDR/BSOD/`Kernel-Power 41` при настройке разгона разрушает журнал NTFS, git-репозитории и `ext4.vhdx` диски WSL2; а запуск `fsutil 8dot3name strip` на установленной живой Windows ломает пути MSI-инсталляторов и деинсталляторов (безопасно только `fsutil 8dot3name set 1` для *новых* файлов). |
| **Глобальный `DisableDynamicPstate = 1` (принудительный P-State 0 на GPU) и отрицательные обрывы VF (`-1000 МГц`)** | `DisableDynamicPstate = 1` запрещает видеокарте сбрасывать частоты в `P8` на рабочем столе (`~20 Вт` превращаются в `60–90 Вт` постоянного нагрева в простое) и провоцирует вылеты в верхних бинах Vmin (вместо этого используйте профиль *Prefer Maximum Performance* для конкретных игр + 3-зонный потолок VF); ступеньки `-1000 МГц` вызывают **~24% падение скорости из-за NAFLL clock stretching**. |
| **`Curve Shaper` на Zen 4 через `SMUDebugTool` (`CMD_REJECTED_PREREQ 0xFD`), автозагрузка `SMUDebugTool` и ранние PHY-твики AM5** | Микрокод SMU на Zen 4 (`Ryzen 7000 / 7950X3D`) отвергает команды `RSMU 0x84/0xA6` с кодом **`CMD_REJECTED_PREREQ (0xFD)`** (`SMUDebugTool` рисует обманчивую нулевую вкладку из-за наследования `Zen5Settings : Zen4Settings` в C#), а автозагрузка SMU-профилей из Windows создаёт риск циклического зависания при входе по сравнению с UEFI `.CMO`; ручные `ARdPtrInitVal`, `Crosshair Tweak`, `Bank Swap = Swap APU` на 64 ГБ Dual-Rank и неподтверждённый `tRFC < 160 нс` вешают PMU до старта Watchdog (`Clear CMOS`). |
| **Отключение `RSS`, аппаратного `TCP/UDP Checksum Offload`, `ms_pacer` или `AutoTuningLevel`; урезание `*ReceiveBuffers` до `128/256`; или Intel `*IdleRestriction = '0'`** | Отключение `RSS` сваливает 100% сетевых DPC на ядро CPU0; отключение потокового MAC Checksum Offload тратит такты CPU в `tcpip.sys` и ухудшает хэширование очередей RSS; отвязка `ms_pacer` ломает DSCP/QoS (по умолчанию он резервирует `0%` канала); `autotuninglevel=disabled` зажимает окно TCP `RWIN` до `64 КБ`, тормозя биржевые потоки; урезание `*ReceiveBuffers` вызывает потерю пакетов на всплесках стакана и **стопоры TCP HoL на `+40–300 мс`** (`2048` свободных слотов DMA дают `0 мкс` задержки); а Intel **`*IdleRestriction = '0'`** — инвертированный булев флаг, *включающий* засыпание чипа в RTD3 каждые 5 секунд! |
| **`bcdedit /set useplatformclock true` / `disabledynamictick yes` и запрет простоя ядер `IDLEDISABLE = 1`** | `useplatformclock` переводит таймер с ~25-тактового пользовательского `TSC` на ~1000+ тактовый MMIO `HPET` (обрушивая 1% low FPS и таймстампинг тиков); `SUB_PROCESSOR\IDLEDISABLE = 1` ломает алгоритм однопоточного буста AMD Zen 4/5 Precision Boost 2, роняя частоту с `5.25–5.7 ГГц` до базовой. |
| **Полное отключение `SysMain`, отключение `pagefile.sys` или выключение VBS / HVCI при наличии Riot Vanguard (`vgk`)** | Отключение `SysMain` убивает ядерное сжатие памяти `Memory Compression` (отключать нужно только префетч через `Disable-MMAgent -ApplicationLaunchPrefetching`); удаление `pagefile.sys` вызывает краши `Event 2004` в DX12/Rust/WSL2; выключение VBS/HVCI блокирует игры с ошибкой Vanguard `VAN: RESTRICTION`. |
| **Ручной пиннинг IRQ (`AssignmentSetOverride`), `ReservedCpuSets` (`RealTime = 1`), `AutoGpuAffinity`, эксплойты дескрипторов `Process Hacker` и `msisadrv` (`Start = 4`)** | Ручной пиннинг направляет прерывания `8000 Гц` USB/GPU/NIC на спящие ядра `CCD1`; `ReservedCpuSets` помечает ядра флагом `RealTime = 1`, парадоксально притягивая потоки реального времени на медленные E-ядра/CCD1; обход защищённых дескрипторов (`ObRegisterCallbacks`) ведёт к бану античита; отключение `msisadrv` ломает мост ISA/EC. |
| **Глобальный `PowerThrottlingOff = 1`, отключение Defender (`WinDefend`) / Exploit Protection (`DEP/CFG/ASLR`) или порты `start=16384`** | `PowerThrottlingOff = 1` выключает **EcoQoS**, отдавая кэш и лимит мощности фоновым вкладкам браузера; отключение Defender или `CFG`/`DEP` ломает античиты и открывает торговую станцию для RCE; старт динамических портов с `16384` сталкивает Hyper-V/WinNAT с торговыми прокси (`18080`) и Steam (`27000–27050`) вместо безопасного диапазона `32768–65535`. |

---

## Безопасное автообновление и откат (`auto_updater.py`)

В `SiliconForge v1.0.3` встроен автономный движок безопасного автообновления и отката без сторонних зависимостей ([`skills/silicon-forge/scripts/auto_updater.py`](./skills/silicon-forge/scripts/auto_updater.py)), который поддерживает установленные копии скилла в актуальном состоянии во всех ИИ-агентах, исключая поломку рабочих скриптов или перезапись локальных правок разработчика:

- **6-часовой кэш проверки GitHub Releases и работа офлайн без сбоев:** Проверяет `https://api.github.com/repos/decoded-brain/SiliconForge/releases/latest` с локальным кэшем `21600 с` (`6 ч`) в `%LOCALAPPDATA%\SiliconForge\update_cache.json`. При отсутствии интернета или таймауте API команда завершается штатно (`"ok": true, "offline": true, "update_available": false`), никогда не блокируя работу агента.
- **Защита цепочки поставок (Supply-Chain) и обязательный Staged `--self-test`:** Разрешает загрузку только по `https://` с белого списка доменов GitHub (`api.github.com`, `github.com`, `codeload.github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`), жёстко блокирует атаки **Zip-Slip** (обход путей `..`, абсолютные пути, буквы дисков и внешние симлинки) при распаковке во временную директорию, валидирует YAML-фронтматтер `SKILL.md` (`name: silicon-forge`, `< 380` строк, совпадение `metadata.version` с тегом релиза) и **обязательно прогоняет `--self-test` на каждом скрипте `scripts/*.py` внутри staging-копии** до замены рабочих файлов. Если хотя бы один тест падает, обновление отменяется без единого изменения живых файлов.
- **Синхронное обновление всех агентов и защита `.git`-репозиториев:** Атомарно синхронизирует установленные копии скилла для **Google Antigravity** (`~/.gemini/config/skills/silicon-forge`), **OpenAI Codex** (`~/.agents/skills/silicon-forge`) и **Claude Code** (`~/.claude/skills/silicon-forge`) через безопасную для Windows запись `.tmp` + `os.replace` (`0` артефактов `__pycache__`/`.pyc`). Автопоиск целей не затирает рабочие `.git`-клоны разработчиков, а любой `.git`-каталог с незакоммиченными правками (`git status --porcelain`) автоматически пропускается (`"skipped_dirty_git": true`).
- **Политики `SILICONFORGE_AUTO_UPDATE` и атомарный откат в 1 команду (`rollback`):** Поддерживает режимы `SILICONFORGE_AUTO_UPDATE=auto|check|off` (а также `--policy` и фиксацию версии `--pin`) и перед каждым обновлением сохраняет резервную копию с контрольными суммами SHA-256 в `%LOCALAPPDATA%\SiliconForge\backups\` (`latest_backup.json`) для мгновенного отката:

```powershell
# Запуск из каталога скилла (skills/silicon-forge или установленной директории агента):
python scripts/auto_updater.py ensure-latest --json
python scripts/auto_updater.py check --force --json
python scripts/auto_updater.py update --force --json
python scripts/auto_updater.py rollback --json
```

---

## Самоулучшение скилла (Opt-In вклад сообщества)

В `SiliconForge v1.0.3` встроен **движок самоулучшения со строгим согласием пользователя и автоматической очисткой PII** ([`skills/silicon-forge/scripts/contribute_finding.py`](./skills/silicon-forge/scripts/contribute_finding.py) + [`references/self-improvement.md`](./skills/silicon-forge/references/self-improvement.md) + [`CONTRIBUTING.md`](./CONTRIBUTING.md)), позволяющий усиливать базу знаний реальными инженерными находками без ущерба для приватности:

- **4 квалифицируемые универсальные категории (без «кремниевой лотереи»):** Принимаются только воспроизводимые общие механизмы — `script-bugfix` (исправления скриптов, особенностей сборок Windows или локалей), `uefi-rea-map` (проверенные через REA схемы профилей UEFI DXE и карты HII новых плат), `hardware-driver-quirk` (подтверждённые телеметрией особенности драйверов NIC, GPU, CPU, NVMe и USB xHCI) и `harmful-antipattern` (доказанно вредные сторонние «твики»). Индивидуальные цифры кремниевой лотереи конкретного экземпляра чипа (например, личные `-20` CO или `+350 МГц` по ядру GPU) строго отклоняются.
- **Многоуровневая очистка PII и Fail-Closed подтверждение:** Скрипт `contribute_finding.py` **никогда** не отправляет фоновую телеметрию. Команда `prepare` локально вычищает `USERNAME` и `COMPUTERNAME`, домашние пути Windows/POSIX (`<USER_HOME>`), MAC-адреса (`<REDACTED_MAC>`), не-loopback IP (`<REDACTED_IP>`), серийные номера/`MachineGuid`, email, имена сетей Wi-Fi `SSID`, профили `VPN`/`WireGuard` и API/GitHub-токены (сохраняя публичные архитектурные GUID, такие как схема `Balanced` `381b4222-f694-41f0-9685-ff5bb260df2e` и том UEFI LZMA `ee4e5898-3914-4259-9d6e-dc7bd79403cf`). Команда `submit` повторно проверяет отсутствие PII и **аварийно завершается (код `2`), если не передан флаг явного согласия `--confirm-send`** после визуальной проверки пользователем:

```powershell
# 1. Локальная очистка PII и вывод полного превью капсулы для проверки человеком (0 сетевых запросов)
python -B skills/silicon-forge/scripts/contribute_finding.py prepare --category hardware-driver-quirk --title "Intel I226-V e2fn 2.1.4.x WDF IdleInWorkingState RTD3 wake stall" --hardware "AMD Ryzen 9 7950X3D | X670E | Intel I226-V (e2fn 2.1.4.3) | Windows 11 24H2 (26100)" --evidence "Before: IdleInWorkingState=1 caused 48 ms WebSocket stalls after 5 s idle. After: IdleInWorkingState=0 + *IdleRestriction='1' eliminated wake stalls (0% TCP retransmissions)." --proposal "Lock Device Parameters\WDF\IdleInWorkingState=0 alongside *IdleRestriction='1' on NetAdapterCx Intel NICs." --out finding_capsule.json

# 2. Отправка ТОЛЬКО после явного одобрения пользователем (автокаскад: gh Fork+PR -> GitHub Issue Form в 1 клик + копия в буфер обмена)
python -B skills/silicon-forge/scripts/contribute_finding.py submit --capsule finding_capsule.json --channel auto --confirm-send
```

---

## Структура репозитория

```text
SiliconForge/
├── .github/
│   ├── workflows/
│   │   └── ci.yml                          # Windows CI Gatekeeper (4 гейта: SKILL.md, 8 self-test, PS AST/WPR/C#, 3-way версии и PII)
│   ├── ISSUE_TEMPLATE/
│   │   └── community-finding.yml           # Форма GitHub Issue с автозаполнением из contribute_finding.py
│   └── PULL_REQUEST_TEMPLATE.md            # Шаблон Evidence Card и чек-лист верификации для PR
├── assets/
│   ├── banner.svg                          # Векторный hero-баннер GitHub (1280x360)
│   ├── logo.svg                            # Векторная эмблема SiliconForge (512x512)
│   └── logo.png                            # Растровая эмблема 4x supersampled (512x512)
├── .claude-plugin/
│   └── plugin.json                         # Манифест плагина для Claude Code (v1.0.3)
├── plugin.json                             # Манифест плагина для Google Antigravity (v1.0.3)
├── CONTRIBUTING.md                         # Руководство по Opt-In самоулучшению, автообновлению и Zero-PII вкладу
├── README.md                               # Документация на английском языке (v1.0.3)
├── README.ru.md                            # Документация на русском языке (v1.0.3)
├── LICENSE                                 # Лицензия MIT + уведомление о безопасности железа и прошивок
└── skills/
    └── silicon-forge/                      # Чистый пакет скилла (проходит quick_validate.py)
        ├── SKILL.md                        # Главный оркестратор и маршрутизатор сценариев (v1.0.3)
        ├── agents/
        │   └── openai.yaml                 # UI-метаданные для Codex / OpenAI
        ├── assets/
        │   ├── logo.svg                    # Векторная иконка скилла
        │   ├── icon-small.png              # Растровая иконка скилла (400x400)
        │   ├── MouseDiagCollector.cs       # Античит-безопасный C# приёмник 8000 Гц Raw Input
        │   └── UsbMouseDpc.wprp            # Профиль WPR ETW с кольцевым буфером 72 МБ в ОЗУ
        ├── references/
        │   ├── cpu-topology-matrix.md      # Правила для X3D 1-CCD/2-CCD, RendererWorkerCount, Ryzen и Intel Hybrid
        │   ├── bios-uefi-rea-pipeline.md   # Спецификация .CMO/.CMOS, REA DXE и 11 Fail-Closed гейтов
        │   ├── overclocking-cpu-ram.md     # Законы PBO/CO (включая Weakest-SP), PawnIO dual-UMC, CEP и DDR5
        │   ├── overclocking-gpu.md         # Физика VF NVAPI + FanCoolers, очистка сенсоров Afterburner и AMD/Intel GPU
        │   ├── self-improvement.md         # Жизненный цикл автообновления + протокол Opt-In Zero-PII самоулучшения
        │   └── windows-workload-latency.md # Стек LowLatencyTrading NIC/TCP, блокировки FTH/WU и антипримеры
        └── scripts/
            ├── auto_updater.py             # Безопасное автообновление из GitHub Releases, staged --self-test и откат
            ├── audit_hardware.py           # Read-only разведка топологии, сети NIC/TCP, FTH и вредных твиков
            ├── windows_optimizer.ps1       # Транзакционный движок DryRun / Apply / Rollback / динамический ModeSwitcher
            ├── latency_diag.ps1            # Аудит TCP HoL, дерева USB xHCI, сна HID и самописец задержек
            ├── bios_firmware_hii.py        # Распаковщик LZMA FV, экстрактор PE32+ DXE и парсер HII/IFR
            ├── bios_cmo_tool.py            # Офлайн-инспектор, 11-гейтовый патчер ASUS .CMO/.CMOS и quarantine-usb
            ├── gpu_nvidia_oc.py            # Контроллер 127-точечной VF + FanCoolers NVAPI + nvcuda PTX Watchdog
            ├── afterburner_profile.py      # Сериализатор MSI Afterburner (latin1 CRLF) + полная очистка сенсоров
            ├── stress_orchestrator.py      # Профили OCCT CPU/GPU-3D-Adaptive/GPU-VRAM, краш-парсер, y-cruncher и WHEA
            └── contribute_finding.py       # Многоуровневая очистка PII и публикация Auto-PR / Issue-URL / Bundle
```

---

## Предупреждение о безопасности и лицензия

> [!CAUTION]
> **Fail-Closed безопасность оборудования и прошивок:** SiliconForge никогда не прошивает модифицированные капсулы прошивок (`.CAP` / `.ROM`) в SPI-флеш, никогда не пишет сырые структуры напрямую в живую память UEFI NVRAM из-под Windows, никогда не загружает уязвимые BYOVD-драйверы прямого доступа к памяти (`RwDrv.sys`) и не вносит изменений в ОС, сетевой стек, BIOS или GPU без предварительного read-only аудита, подтверждения пользователя и создания верифицированной транзакционной резервной копии (`state_backup_<ts>.json`, `stock_nvapi_backup.json`, нетронутый стоковый `.CMO` на FAT32 USB-накопителе с карантином `quarantine-usb` при откате). Всегда проверяйте достаточность охлаждения, стабильность блока питания и отсутствие ошибок (`WHEA-Logger == 0`, `0` ошибок вычислений) перед переводом любого профиля в автозагрузку.

Распространяется под лицензией **[MIT License](./LICENSE)** — Copyright © 2026 [decoded-brain](https://github.com/decoded-brain).
