<p align="center">
  <img src="./assets/banner.svg" alt="SiliconForge — Hardware-Aware Windows, UEFI/BIOS + REA, Latency &amp; Crash-Resilient Overclocking Skill" width="100%" />
</p>

<p align="center">
  <a href="./README.md"><strong>English (README.md)</strong></a> &nbsp;|&nbsp; <strong>Русский</strong>
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-00F0FF?style=flat-square&labelColor=0B0F17" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/Agents-Codex%20%7C%20Claude%20Code%20%7C%20Antigravity%20%7C%20Cursor-00F0FF?style=flat-square&labelColor=0B0F17" alt="Cross-Agent Compatible" />
  <a href="https://www.npmjs.com/package/rea-agents"><img src="https://img.shields.io/badge/UEFI%20DXE%20Analysis-REA--Powered-FFB020?style=flat-square&labelColor=0B0F17" alt="REA Powered" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20x64-38BDF8?style=flat-square&labelColor=0B0F17" alt="Windows 10/11 x64" />
  <img src="https://img.shields.io/badge/Policy-Telemetry--First%20%26%20Fail--Closed-10B981?style=flat-square&labelColor=0B0F17" alt="Telemetry-First & Fail-Closed" />
</p>

---

**SiliconForge** (`silicon-forge`) — открытый кросс-агентный инженерный скилл и плагин, превращающий ИИ-агента (**OpenAI Codex**, **Claude Code**, **Google Antigravity**, **Cursor**) в **системного инженера по архитектуре ПК, прошивкам UEFI/BIOS, задержкам ядра Windows (DPC/ISR/USB) и отказоустойчивому разгону/андервольту CPU, RAM и GPU**.

Вместо слепых «игровых твикеров» и шаблонного сдвига ползунков частот SiliconForge сначала проводит строго read-only разведку топологии кристаллов процессора, разделов загрузки PCIe/NVMe, дерева контроллеров USB xHCI, таблиц UEFI HII/IFR и активных рабочих нагрузок пользователя, после чего формирует транзакционные, полностью обратимые изменения с проверкой бит-точной математикой и стресс-тестами.

---

## Содержание

- [Почему обычные «твикеры ПК» вредят — и как работает SiliconForge](#почему-обычные-твикеры-пк-вредят--и-как-работает-siliconforge)
- [Установка в 1 команду и настройка REA MCP](#установка-в-1-команду-и-настройка-rea-mcp)
- [Архитектура системы](#архитектура-системы)
- [4 инженерных конвейера SiliconForge](#4-инженерных-конвейера-siliconforge)
  - [1. Read-Only разведка железа, топологии и рабочих нагрузок](#1-read-only-разведка-железа-топологии-и-рабочих-нагрузок)
  - [2. Контекстная оптимизация Windows, переключение режимов и диагностика Input Lag](#2-контекстная-оптимизация-windows-переключение-режимов-и-диагностика-input-lag)
  - [3. Офлайн-конвейер профилей UEFI / BIOS и мульти-вендорный анализ через REA](#3-офлайн-конвейер-профилей-uefi--bios-и-мульти-вендорный-анализ-через-rea)
  - [4. Отказоустойчивый разгон/андервольт GPU, CPU и RAM с Watchdog-стресс-тестами](#4-отказоустойчивый-разгонандервольт-gpu-cpu-и-ram-с-watchdog-стресс-тестами)
- [Матрица адаптации под топологию CPU](#матрица-адаптации-под-топологию-cpu)
- [Физика кремния: VF-кривая GPU, Per-Core CO и синхронизация памяти](#физика-кремния-vf-кривая-gpu-per-core-co-и-синхронизация-памяти)
- [Чёрный список вредных «Snake-Oil» твиков](#чёрный-список-вредных-snake-oil-твиков)
- [Структура репозитория](#структура-репозитория)
- [Предупреждение о безопасности и лицензия](#предупреждение-о-безопасности-и-лицензия)

---

## Почему обычные «твикеры ПК» вредят — и как работает SiliconForge

Большинство публичных «оптимизаторов Windows» и гайдов по разгону применяют устаревшие рецепты, которые напрямую ломают современные планировщики ОС, накопители и рабочие процессы:

- **Ломают парковку ядер на асимметричных процессорах:** Включение схемы `Ultimate Performance` («Максимальная производительность») или установка `GameDVR_Enabled = 0` на двухчиплетных AMD 3D V-Cache (`7900X3D` / `7950X3D` / `9900X3D` / `9950X3D`) блокирует `CPMINCORES1 = 0%` и детектор игр Xbox Game Bar (KGL), из-за чего драйвер `amd3dvcache.sys` перестаёт парковать частотный чиплет CCD1 и игры получают статтеры на межчиплетной шине Infinity Fabric.
- **Скрыто деградируют подсистему памяти и SSD:** Полное отключение службы `SysMain` убивает ядерное сжатие памяти Windows (`Memory Compression`); отключение задачи `\Microsoft\Windows\Defrag\ScheduledDefrag` ломает регулярный аппаратный **TRIM** на NVMe/SATA SSD; а принудительный `bcdedit /set useplatformclock true` переводит таймер с быстрого инвариантного `TSC` (~25 тактов в user-mode) на медленный MMIO HPET (~1000+ тактов с переходом в ядро).
- **Конфликтуют с античитами, WSL2 и торговыми терминалами:** Слепое отключение VBS/HVCI вызывает блокировку `VAN: RESTRICTION` в Riot Vanguard; пользовательские утилиты привязки ядер (`CPUSetSetter`, Process Lasso) получают `ACCESS_DENIED` из-за перехвата дескрипторов `ObRegisterCallbacks` ядерными античитами; а сдвиг динамических TCP/UDP портов к `16384` приводит к захвату локальных портов прокси/терминалов и Steam службой Hyper-V/WinNAT.
- **Создают «фантомный» разгон с потерей производительности или вылетами в простое:** Резкий отрицательный обрыв VF-кривой (`-1000 МГц` выше точки андервольта) заставляет **NAFLL** на видеокартах NVIDIA включать адаптивное растягивание тактов (*clock stretching*) с падением реальной вычислительной производительности на ~24% при высоких цифрах МГц в мониторинге; а равномерный сдвиг частоты ядра `+375 МГц`, проходящий 100% стресс-тест CUDA, роняет Unreal Engine 5 (`VK_ERROR_DEVICE_LOST`) на лёгкой 20–50% нагрузке, когда холодный чип бустит в верхние бины напряжения выше физического порога Vmin.

### 4 инженерных принципа SiliconForge

| Принцип | Инженерная гарантия |
| :--- | :--- |
| **1. Telemetry-First («Железный закон»)** | Ни одна настройка не меняется до выполнения read-only аудита топологии CPU, таблиц CPPC/LPI (`Event 55`), реального статуса HAGS в ядре (`D3DKMT`), раздельной схемы загрузочных дисков, дерева хопов PCI-to-USB xHCI, свободного места на SSD и активного софта. |
| **2. Уважение к рабочим нагрузкам** | Автоматический учёт ядерных античитов (`vgk` фиксирует HVCI включённым), WSL2/Docker/Hyper-V (сохранение `SVM`/`VMX` + настройка `.wslconfig` и исключений VHDX), торговых терминалов и локальных прокси (бесконфликтный пул портов `32768–65535`), беспроводных 2.4 ГГц/USB-аудиоустройств, а также генерация переключателя `Switch-PcMode.ps1` (`Work <-> Gaming` без перезагрузки). |
| **3. Zero Snake-Oil** | Каждое изменение опирается на верифицируемый механизм ядра ОС, шины или кремния. Вредные мифы (`useplatformclock`, `PowerThrottlingOff=1`, ручной пиннинг прерываний на X3D, отключение `pagefile.sys` или `ScheduledDefrag`) жёстко заблокированы в коде. |
| **4. Fail-Closed и 100% обратимость** | В Windows формируется Dry-Run таблица, точка восстановления, JSON-снимок исходных типов/значений реестра и AST-проверенный скрипт отката `Rollback-SiliconForge.ps1`. В BIOS профиль `TUNED.CMO` собирается отдельно через 10 защитных проверок без перезаписи стокового бэкапа. Разгон выполняется под надзором процесса-супервизора с аппаратным откатом по таймауту и обязательной проверкой `OCCT` + `y-cruncher` + `WHEA == 0`. |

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

*(В корне репозитория также расположен `.claude-plugin/plugin.json` для нативного подключения как плагина Claude Code.)*

#### Google Antigravity (`~/.gemini/config/skills/silicon-forge` или полный плагин)

```powershell
# Вариант А: Глобальный скилл
git clone https://github.com/decoded-brain/SiliconForge.git "$env:TEMP\SiliconForge"
New-Item -ItemType Directory -Force "$HOME\.gemini\config\skills" | Out-Null
Copy-Item -Recurse -Force "$env:TEMP\SiliconForge\skills\silicon-forge" "$HOME\.gemini\config\skills\silicon-forge"
Remove-Item -Recurse -Force "$env:TEMP\SiliconForge"

# Вариант Б: Полный плагин Antigravity (включает plugin.json, логотип и стартовые промпты)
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
1. Скрипт `bios_firmware_hii.py` на чистом Python распаковывает LZMA-тома прошивок AMI Aptio V и извлекает базу строк/форм HII/IFR вместе с PE32+ DXE-драйверами (`Setup.efi` и модулями чтения профилей).
2. Через инструменты **REA MCP** (`open_binary`, `search_strings`, `find_xrefs_to_name`, `procedure_pseudo_code`, `trace_native_values`) агент декомпилирует таблицы масштабирования текстовых полей (`0x68`-байтные дескрипторы OCMR), привязки VarStore, алгоритмы сжатия и проверки контрольных сумм CRC/HMAC конкретной сборки BIOS. Это исключает угадывание смещений на любых платах и обеспечивает автоматический fail-closed переход к точным путям меню HII/IFR, если тестовая пересборка стокового профиля не даёт 100% побайтового совпадения и валидного CRC.

---

## Архитектура системы

```mermaid
flowchart TD
    User["Запрос пользователя (RU / EN)"] --> Skill["skills/silicon-forge/SKILL.md"]
    Skill --> Recon["scripts/audit_hardware.py --json (Read-Only разведка железа и софта)"]
    Recon --> Gate["Профиль топологии, нагрузок и ограничений безопасности"]

    Gate --> WinPipe["Конвейер Windows и Input Lag"]
    Gate --> BiosPipe["Конвейер UEFI / BIOS + REA"]
    Gate --> OcPipe["Конвейер разгона и стресс-валидации"]

    WinPipe --> WinOpt["scripts/windows_optimizer.ps1 (DryRun -> Restore Point + JSON -> Apply / Rollback / Switch-PcMode.ps1)"]
    WinPipe --> LatDiag["scripts/latency_diag.ps1 + assets/MouseDiagCollector.cs + assets/UsbMouseDpc.wprp"]

    BiosPipe --> FwHii["scripts/bios_firmware_hii.py (LZMA FV + PE32+ DXE + HII/IFR JSON)"]
    FwHii --> Tier1["Tier 1: scripts/bios_cmo_tool.py (ASUS .CMO/.CMOS: 10 гейтов схемы и Dual-Field патч -> TUNED.CMO)"]
    FwHii --> Tier2["Tier 2: REA MCP декомпиляция DXE (100% Byte/CRC Round-Trip -> бинарный профиль или карта меню HII)"]

    OcPipe --> GpuOc["scripts/gpu_nvidia_oc.py (NVAPI 127-точечная VF + встроенный nvcuda PTX Watchdog) + afterburner_profile.py"]
    OcPipe --> Stress["scripts/stress_orchestrator.py (Парсер краш-JSON OCCT по ядрам + y-cruncher + гейт WHEA == 0)"]
```

---

## 4 инженерных конвейера SiliconForge

Все скрипты расположены в `skills/silicon-forge/scripts/` и не требуют сторонних pip-зависимостей (100% стандартная библиотека Python 3 + `ctypes` и штатные API PowerShell 5.1/7+).

### 1. Read-Only разведка железа, топологии и рабочих нагрузок

```powershell
python skills/silicon-forge/scripts/audit_hardware.py --json
```

- **Классификация CPU и планировщика:** Определяет `Dual-CCD Asymmetric X3D`, `Single-CCD X3D`, `Symmetric Ryzen`, `Intel Hybrid P+E` или `Intel Monolithic`; проверяет `Logical == 2 * Cores` для отлова ловушки BIOS *«X3D Turbo Mode»* (отключающей SMT); читает загрузочные таблицы `Kernel-Processor-Power` Event `55` (ранги `HighestPerf` и состояния LPI C-State); проверяет службу `amd3dvcacheSvc` в Session 0 и процесс `amd3dvcacheUser.exe` в пользовательской Session 1, а также журнал `Provisioning-Diagnostics-Provider` (события `10/11/20`).
- **Детектор раздельного загрузчика и блокировка опорной частоты PCIe (`pcie_refclk_locked`):** Сравнивает физические диски разделов `IsSystem` (EFI System Partition) и `IsBoot` (`C:\Windows`). Если EFI расположен на SATA SSD, а система — на NVMe SSD (особенно PCIe Gen 3), выставляется флаг `pcie_refclk_locked: true`, запрещающий асинхронный `eCLK`/`BCLK` и отключение `PCIe ASPM` в BIOS (предотвращает ошибку загрузки `0xc000000f` из-за срыва тренировки линка M.2).
- **Проверка HAGS через ядро, здоровье SSD и античиты:** Запрашивает реальный статус HAGS напрямую у `dxgkrnl.sys` через `gdi32.dll!D3DKMTQueryAdapterInfo(KMTQAITYPE_WDDM_2_7_CAPS=70)` (устраняя ложноотрицательное отсутствие ключа `HwSchMode` в чистой Windows 11), проверяет линии PCIe и Resizable BAR, долю свободного места на **всех** SSD (защита от исчерпания SLC-кэша на безбуферных дисках и сбросов общей шины `RaidPort0` `storahci 129`), флаги `MMAgent`, фильтр-драйверы `SamsungRapid*.sys`, наличие Riot Vanguard (`vgk`), EAC/BattlEye/FACEIT, WSL2/Docker и стресс-утилит (`OCCT`, `y-cruncher`, `MSI Afterburner`, `ZenTimings`).

---

### 2. Контекстная оптимизация Windows, переключение режимов и диагностика Input Lag

#### Транзакционный оптимизатор Windows (`windows_optimizer.ps1`)

```powershell
# 1. Read-only аудит и таблица предлагаемых изменений (ничего не меняет в системе)
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/windows_optimizer.ps1 -Mode DryRun

# 2. Применение согласованного профиля (точка восстановления + state_backup_<ts>.json + Rollback-SiliconForge.ps1)
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/windows_optimizer.ps1 -Mode Apply -Profile HybridDevGaming

# 3. Генерация переключателя Work <-> Gaming без перезагрузки для гибридных ПК (Dev/WSL2/Трейдинг + Игры)
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/windows_optimizer.ps1 -Mode GenerateModeSwitcher

# 4. Полный транзакционный откат в 1 клик по JSON-снимку
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/windows_optimizer.ps1 -Mode Rollback -BackupPath state_backup_<ts>.json
```

Ключевые механизмы:
- **Синхронизация 4 столпов Dual-CCD X3D и Intel Hybrid:** Устанавливает схему `Balanced` (`381b4222-f694-41f0-9685-ff5bb260df2e`), снимает блокирующий парковку ядер оверлей питания Windows 11 `Best Performance` (`ActiveOverlayAcPowerScheme`), проверяет `CPMINCORES1 = 0%` и `SHORTSCHEDPOLICY = 2`, а также **разделяет детектор игр Xbox Game Bar (KGL) и фоновую видеозапись** (`GameDVR_Enabled = 1` и `AutoGameModeEnabled = 1` остаются включёнными для парковки CCD1, тогда как `AppCaptureEnabled = 0` и `HistoricalCaptureEnabled = 0` полностью отключают захват экрана).
- **Разделение `SysMain` и сжатия памяти:** Оставляет службу `SysMain` в режиме `Automatic` с `Enable-MMAgent -MemoryCompression`, отключая дисковый префетч `ApplicationLaunchPrefetching` и `ApplicationPreLaunch` — система сохраняет быстрое LZ4/Xpress-сжатие страниц в ОЗУ для тяжёлой работы с WSL2/IDE/браузером без фонового чтения с SSD.
- **Гигиена накопителей, Defender, MSI и сетевых портов:** Защищает `\Microsoft\Windows\Defrag\ScheduledDefrag` (TRIM), включает `fsutil behavior set DisableLastAccess 1`, убирает фоновый расход ~550 МБ ОЗУ процессами WebView2 в `SearchHost` (`DisableSearchBoxSuggestions = 1`), сохраняет Real-Time защиту Windows Defender включённой при `ScanAvgCPULoadFactor = 25` с точечными исключениями для папок игр, кэшей шейдеров (`DXCache`/`GLCache`), `.cargo`/`.rustup` и `.vhdx` дисков WSL2, переводит звуковые/GPU PCI-устройства со старых прерываний в режим `MSISupported = 1`, а динамический пул TCP/UDP портов задаёт в диапазоне `32768–65535` (исключая конфликты с локальными портами `1024–32767`).
- **Мгновенный переключатель `Switch-PcMode.ps1` (`Work <-> Gaming`):** Без перезагрузки переключает гибридный ПК между **Work Mode** (все ядра распаркованы, активны WSL2/Docker и рабочие сервисы) и **Gaming Mode** (`wsl --shutdown` с освобождением десятков ГБ `vmmemWSL`, перевод `WslService`/`vmcompute` в `Manual` без отключения HVCI для совместимости с Riot Vanguard, возврат `Balanced` + `amd3dvcacheSvc`).

#### Диагностика топологии USB/xHCI и Input Lag (`latency_diag.ps1`)

```powershell
# Read-only аудит дерева хопов PCI-to-USB xHCI, скрытых флагов энергосбережения HID, MSI и базового DPC
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/latency_diag.ps1 -AuditOnly -Json

# Пассивный античит-безопасный самописец: 8000 Гц Raw Input + 72 МБ кольцевой буфер WPR ETW в ОЗУ
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/latency_diag.ps1 -StartFlightRecorder
powershell -ExecutionPolicy Bypass -File skills/silicon-forge/scripts/latency_diag.ps1 -StopFlightRecorder
```

- **Карта хопов PCI-to-USB и радиопомех 2.4 ГГц:** Строит цепочки `DEVPKEY_Device_Parent`, отделяя **прямые процессорные контроллеры SoC xHCI (1 хоп)** (например, AMD `VEN_1022&DEV_15B6/15B7/15B8` — идеальные порты для мышей `4000–8000 Гц` с микрофреймом `125–250 мкс` и беспроводных аудио-донглов) от **чипсетных хабов (2+ хопа)** (`DEV_43F7`), перегруженных внешними USB 3.x UASP SSD (источник сбросов шины и радиопомех в диапазоне 2.4 ГГц).
- **4-уровневая проверка сна USB/HID и кластеризация отвалов PnP:** Сканирует индивидуальные интерфейсы `MI_xx` в `Device Parameters` на скрытые флаги `EnhancedPowerManagementEnabled = 1` и `AllowIdleIrpInD3 = 1` (остающиеся активными даже при отключённом USB Selective Suspend в схеме питания) и группирует события `Kernel-PnP 1010/1011` и `USBXHCI 50` в окнах `±30 с`.
- **Античит-безопасный «чёрный ящик» (`MouseDiagCollector.cs` + `UsbMouseDpc.wprp`):** Использует пассивный приёмник `RIDEV_INPUTSINK` Raw Input на `HWND_MESSAGE` (**ноль глобальных хуков `WH_MOUSE_LL`**, 100% безопасно для Vanguard/EAC/BattlEye/FACEIT), высокоточный таймер контроля джиттера планировщика `CreateWaitableTimerEx` и 72 МБ кольцевой буфер WPR в оперативной памяти (`DPC`, `Interrupt`, `USBXHCI`, `USBHUB3`, `HIDCLASS`), однозначно разделяя радиопомехи 2.4 ГГц, сбросы USB-порта, DPC-спайки конкретных `.sys` драйверов и пользовательские перехватчики (PowerToys `FindMyMouse`, динамические хуки TranslucentTB, опрос 154 сенсоров MSI Afterburner).

---

### 3. Офлайн-конвейер профилей UEFI / BIOS и мульти-вендорный анализ через REA

SiliconForge маршрутизирует настройку BIOS по **3 отказоустойчивым уровням (Tiers)** — никогда не прошивая модифицированные `.CAP` образы в SPI-флеш и не вызывая `SetFirmwareEnvironmentVariable` для недокументированных NVRAM-структур из-под Windows:

```powershell
# Распаковка прошивки AMI Aptio V (.CAP/.ROM): извлечение PE32+ DXE-драйверов (для REA) и базы HII/IFR JSON
python skills/silicon-forge/scripts/bios_firmware_hii.py extract-dxe --firmware CX670EG.CAP --out scratch_extract/dxe
python skills/silicon-forge/scripts/bios_firmware_hii.py extract-hii --firmware CX670EG.CAP --out scratch_extract/hii.json
python skills/silicon-forge/scripts/bios_firmware_hii.py search-hii --hii scratch_extract/hii.json --query "UCLK DIV1"

# Tier 1: Инспекция, верификация C-схемы, сравнение и сборка профиля ASUS .CMO / .CMOS
python skills/silicon-forge/scripts/bios_cmo_tool.py inspect --input 123.CMO
python skills/silicon-forge/scripts/bios_cmo_tool.py verify-schema --input 123.CMO
python skills/silicon-forge/scripts/bios_cmo_tool.py patch --input 123.CMO --spec patch_spec.json --output TUNED.CMO
python skills/silicon-forge/scripts/bios_cmo_tool.py diff --base 123.CMO --target TUNED.CMO
```

| Уровень | Платы и входные файлы | Конвейер и гарантии Fail-Closed |
| :--- | :--- | :--- |
| **Tier 1** | **ASUS AMI Aptio V** (USB-бэкап `.CMO` / `.CMOS` + текстовый дамп `1_setting.txt` + соответствующий файл `.CAP`) | Распаковывает `EFI_STANDARD_COMPRESSION` (`PBIT=4`, окно 8 КиБ); проверяет 72-байтный заголовок `$ProfileData` v4 и токен сборки BIOS; подтверждает **100% совпадение размеров `#pragma pack(1)` C-структур** со всеми секциями VarStore; извлекает из `Setup.efi` `0x68`-байтные дескрипторы масштабирования для атомарного обновления **пар «бинарное поле + 40-байтная UTF-16LE строка `String[20]`»** (`PPT = W + 1`, шаг ЦАП `3.9 мВ` для `VDDIO`, инвертированные `BCLK1`/`BCLK2` на AM5); синхронизирует дублирующиеся меню `OCMR` ↔ `CBS` ↔ `AOD` (`UCLK=MEMCLK 1:1`, связка `MCR` + `Power Down`, `DDR5 Nitro 1-2-1`); ограничивает `VSOC <= 1.30 В` на X3D; сохраняет разметку строк `(strlen(line)+1)/3`; сжимает каноническим кодом Хаффмана `EfiCompress` в новый файл `TUNED.CMO` с обратной проверкой SHA-256 с диска для визуального контроля diff-окна по `F10` в BIOS. |
| **Tier 2** | **MSI (`.OCB`), Gigabyte, ASRock и нестандартные сборки UEFI** (официальный образ `.CAP` / `.ROM` / `.Fxx` + опционально USB-профиль) | `bios_firmware_hii.py extract-dxe` распаковывает тома `LZMA_CUSTOM_DECOMPRESS` (`ee4e5898-3914-4259-9d6e-dc7bd79403cf`) и передаёт DXE-драйвер профилей и `Setup` в **REA MCP** (`open_binary`, `procedure_pseudo_code`, `trace_native_values`) для восстановления формата сжатия, смещений VarStore и алгоритма CRC/HMAC. Генерация бинарного профиля разрешается **только** при 100% побайтовом и CRC round-trip совпадении неизменённого стокового профиля; при малейшей неопределённости система **автоматически уходит в fail-closed режим** `search-hii`, выдавая точные пути меню и названия пунктов для встроенного поиска BIOS (`F9` ASUS, `Ctrl+F` MSI, `Alt+F` Gigabyte, `F4` ASRock). |
| **Tier 3** | **Любая материнская плата (без файлов BIOS)** | Формирует точную таблицу целевых параметров BIOS по данным SMBIOS/ACPI из `audit_hardware.py`, даёт инструкцию по экспорту бэкапа на FAT32 USB и валидирует настройки после загрузки через `ZenTimings`, `WHEA == 0` и стресс-тесты. |

---

### 4. Отказоустойчивый разгон/андервольт GPU, CPU и RAM с Watchdog-стресс-тестами

```powershell
# 1. Поиск установленных инструментов валидации (OCCT, y-cruncher, MSI Afterburner, ZenTimings)
python skills/silicon-forge/scripts/stress_orchestrator.py check-tools

# 2. Телеметрия NVIDIA GPU, бэкап стоковой таблицы NVAPI и поиск лимитов VRAM / Core под защитой Watchdog
python skills/silicon-forge/scripts/gpu_nvidia_oc.py telemetry
python skills/silicon-forge/scripts/gpu_nvidia_oc.py backup --out stock_nvapi_backup.json
python skills/silicon-forge/scripts/gpu_nvidia_oc.py sweep-vram --backup stock_nvapi_backup.json
python skills/silicon-forge/scripts/gpu_nvidia_oc.py sweep-core --backup stock_nvapi_backup.json

# 3. Запись откалиброванной VF-кривой и 3-узловой кривой вентиляторов в резервные слоты Afterburner (Profile3 / Profile4)
python skills/silicon-forge/scripts/afterburner_profile.py inspect
python skills/silicon-forge/scripts/afterburner_profile.py write-profile --slot 3 --offset-mhz 330 --fracture-mhz 3330 --mem-offset-mhz 2400 --power-limit-pct 105

# 4. Поъядерный конфиг OCCT, парсер упавшего физического ядра после ребута, headless y-cruncher и гейт WHEA == 0
python skills/silicon-forge/scripts/stress_orchestrator.py occt-core-cycle-config --physical-cores 16
python skills/silicon-forge/scripts/stress_orchestrator.py parse-occt-crash
python skills/silicon-forge/scripts/stress_orchestrator.py ycruncher-cmd
python skills/silicon-forge/scripts/stress_orchestrator.py parse-ycruncher-log --logfile ycruncher_stress.log
python skills/silicon-forge/scripts/stress_orchestrator.py check-whea
```

- **Архитектура Supervisor / Worker для GPU (`gpu_nvidia_oc.py`):** Процесс-супервизор программирует 127-точечную таблицу `ClockBoostTable` через `nvapi64.dll`, а изолированный дочерний процесс (`--worker`) запускает встроенные PTX-ядра через `nvcuda.dll` (128-битный тест пропускной способности и чётности VRAM SplitMix, FP32 FMA + SFU + INT32 тест эталонного хэша и транзиентный `dI/dt` удар просадки напряжения). При любом зависании или TDR-сбросе драйвера супервизор мгновенно возвращает стоковые частоты из `stock_nvapi_backup.json`.
- **Мост к MSI Afterburner (`afterburner_profile.py`):** Точный сериализатор `VEN_*.cfg` в кодировке `latin1` с CRLF без пустых строк (`3224 Б` `VFCurve`, `256 Б` 3-узловая кривая вентиляторов `SwAutoFanControlCurve`, разблокировка кнопок профилей). Сохраняет профили в `Profile3` (максимальная проверенная производительность) и `Profile4` (тихий андервольт) до переноса в `[Startup]`, корректно разделяя **режим нулевого DPC (`-Profile3 -q` — применил и вышел)** при штатном управлении вентиляторами VBIOS и **резидентный режим `/s` с отключённым опросом 154 сенсоров** при использовании кастомной программной кривой охлаждения.
- **Гибридные сценарии для AMD Radeon и Intel Arc:** Объединяют универсальную валидацию `OCCT 3D Adaptive (UE5 Vulkan Variable 20% -> 100%)` + `OCCT VRAM` с правилами управления `ADLX`/Adrenalin и `IGCL` (ограничение максимальной частоты RDNA параллельно со снижением mV для защиты от вылетов на лёгкой нагрузке, контроль Hotspot `<= 100 °C` и детекция ECC-деградации пропускной способности VRAM).
- **Сходимость разгона CPU и RAM при жёстких перезагрузках (`stress_orchestrator.py`):** Генерирует расписание `OCCT Core Cycling` (`CycleActiveCoreInterval = 1`, `NumThreadsPerGroup = 1`, `Variable`), чтобы проверить все 16+ физических ядер в рамках окна OCCT Personal; читает кольцевой буфер `%TEMP%\OCCT\State\schedule_execution0..4.json` даже после мгновенного выключения питания `Kernel-Power 41`, точно определяя сбойное физическое ядро `physical core #N` и шаг коррекции Curve Optimizer / V-F; рассчитывает безопасный объём памяти `y-cruncher` `clamp(floor(FreeRAM * 0.80), 16, 46)` ГиБ для набора `VT3 FFTv4 N63 SVT SNT BKT` (сравнивая скорость итераций `FFTv4` для отлова скрытых ретраев шины FCLK/IMC) и требует строгого `Microsoft-Windows-WHEA-Logger == 0`.

---

## Матрица адаптации под топологию CPU

| Класс архитектуры CPU | Сигнатура детекции (`audit_hardware.py`) | Схема питания и политика планировщика Windows | Критические инварианты BIOS и драйверов |
| :--- | :--- | :--- | :--- |
| **AMD Dual-CCD Asymmetric X3D** (`7900X3D`, `7950X3D`, `9900X3D`, `9950X3D`) | `AuthenticAMD`, `X3D`, `>= 12` ядер, асимметричный L3 `128 МБ` (`96 МБ` CCD0 + `32 МБ` CCD1) | **Строго `Balanced`** (без оверлея `Best Performance`); `CPMINCORES1 = 0%`; `SHORTSCHEDPOLICY = 2` | **Синхронизация 4 столпов:** BIOS `CPPC Dynamic Preferred Cores = Driver` (`ACPI\AMDI0101\0`) + `Global C-State = Enabled` + `amd3dvcacheSvc` (Session 0) и `amd3dvcacheUser.exe` (Session 1) + Game Bar KGL (`GameDVR_Enabled = 1`, `AppCaptureEnabled = 0`). Сохранять SMT включённым (не включать *«X3D Turbo Mode»*). |
| **AMD Single-CCD X3D** (`5700X3D`, `5800X3D`, `7600X3D`, `7800X3D`, `9800X3D`) | `AuthenticAMD`, `X3D`, `<= 8` ядер, единый `96 МБ` L3 | Рекомендуется **`Balanced`** (активирует LPI C-States и максимальный буст PBO) | **Очистка остаточного драйвера `amd3dvcache`** при переносе Windows с двухчиплетного CPU (исключает ошибочную парковку половины ядер!). `PBO Scalar = Auto`, `VSOC <= 1.30 В`. |
| **AMD Symmetric Ryzen** (`5600X`–`5950X`, `7600X`–`7950X`, `9600X`–`9950X`) | `AuthenticAMD`, без `X3D`, симметричный `32/64 МБ` L3 | `Balanced` (однопоточный буст) или `High Performance` (рендер/компиляция) | Активный `CPPC Preferred Cores` (`Event 55`), на AM5 `UCLK = MEMCLK (1:1)` при `6000–6200 МТ/с`, синхронная пара `MCR` + `Power Down`, `0` ошибок `WHEA-Logger`. |
| **Intel Hybrid P+E** (`12–14 поколение LGA1700`, `Core Ultra 200S LGA1851`) | `GenuineIntel`, гетерогенные `EfficiencyClass` (`0` = E-ядра, `1` = P-ядра) в `Event 55` | **Строго `Balanced`** в Windows 11 (Intel Thread Director + DTT / Intel APO) | Актуальный микрокод (`>= 0x12B` на 13/14 Gen), лимиты Intel Default `ICCMax`/`PL1`/`PL2`, **`IA VR Voltage Limit <= 1.40 В`**, согласование `IA CEP` с `AC/DC Loadline` (защита от CEP clock stretching), DDR5 `Gear 2`. |
| **Intel Monolithic** (`10/11 Gen` и P-only модели) | `GenuineIntel`, однородный `EfficiencyClass == 0` | `Balanced` или `High Performance` | Чистый системный таймер `TSC`, режим прерываний MSI на PCI-устройствах, проверка XMP через `y-cruncher` + `WHEA == 0`. |

---

## Физика кремния: VF-кривая GPU, Per-Core CO и синхронизация памяти

SiliconForge кодифицирует четыре фундаментальных физических правила, доказанных телеметрией и анализом дампов сбоев:

1. **Защитный зазор `P2 -> P0` для GDDR6X/GDDR7 (`-400..-600 МГц`) и контроль ECC-ретраев:**
   При запуске любого вычислительного контекста CUDA драйвер NVIDIA автоматически переводит видеопамять в состояние `P2` (`-200 МГц` относительно игрового 3D-режима `P0`), а память GDDR6X/GDDR7 скрывает раннюю нестабильность аппаратными повторами коррекции ошибок ECC до появления артефактов. SiliconForge измеряет реальную пропускную способность 128-битного потока SplitMix в `ГБ/с` на каждом шаге (немедленно откатываясь при падении скорости `> 1.5 ГБ/с`) и вычитает **`400–600 МГц` запаса `P2 -> P0`** для 100% стабильности в тяжёлых играх на Vulkan/DX12.
2. **Истинное горизонтальное плато андервольта (защита от NAFLL Clock Stretching):**
   Попытка «срезать» VF-кривую NVIDIA резким отрицательным смещением (`-1000 МГц`) правее точки `cap_mv` заставляет петлю **Noise-Aware Frequency Locked Loop (NAFLL)** включать агрессивное растягивание тактов при микросекундных просадках напряжения: реальная производительность шейдеров падает на **~24%**, хотя мониторинг продолжает показывать высокие мегагерцы! SiliconForge строит строго горизонтальное плато (`delta = target_mhz - base_mhz` для `v >= cap_mv`) и проверяет сохранение реального `work_units/sec`.
3. **Ограничение верхнего потолка частоты для лёгких 3D-нагрузок (`fracture_mhz - 90 МГц`):**
   Под 100% нагрузкой лимит мощности (`SwPowerCap`) и температура удерживают видеокарту на средних точках напряжения (`~1.04 В`). Но в лёгких сценах с загрузкой 20–50% (меню игр на Unreal Engine 5, экраны загрузки, взгляд в небо) низкое энергопотребление позволяет GPU Boost прыгнуть в верхние заводские бины напряжения (`1.06+ В`), где равномерный сдвиг `+375 МГц` пробивает физический потолок Vmin кристалла (`VK_ERROR_DEVICE_LOST`). SiliconForge формирует 3-зонную кривую: `0 МГц` ниже `770 мВ` (защита декодера видео и простоя), плавный вход `770..795 мВ`, полный буст на `800..1000 мВ` и горизонтальный потолок `fracture_mhz - 90 МГц` на всех точках `>= 1015 мВ`.
4. **Парадоксальный закон биннинга ядер (SP / P0 VID) и исправление делителя AGESA `1:2` UCLK:**
   - **Per-Core Curve Optimizer (AMD Ryzen / X3D):** Самые быстрые «золотые» ядра (`SP 125`, буст `5.725+ ГГц`) и ядра с минимальным заводским напряжением VID на общей шине чиплета (`1.048 В` на `CCD0`) с завода работают вплотную к порогу Vmin и выдерживают *наименьший* отрицательный CO (`0 .. -7`), тогда как среднечастотные ядра с повышенным заводским VID стабильно держат `-13 .. -15`, выравнивая общее напряжение шины SVI3 без внезапных ребутов на однопоточных пиках.
   - **Двухранговая DDR5 `UCLK 1:1` и температурный порог `tREFI`:** Устраняет скрытый сброс AGESA в режим `UCLK 1:2` (`1500 МГц` вместо `3000 МГц`) на комплектах `2x32 ГиБ` Dual-Rank DDR5-6000 синхронной записью `UCLK = MEMCLK (1:1)` во все дублирующие VarStore (`OCMR` + `AOD`), соблюдает неразрывную связку `MCR == Power Down` и ограничивает `tREFI <= 50000` (со снижением до `32768`, если горячий выхлоп видеокарты нагревает датчики SPD выше `58–60 °C`).

---

## Чёрный список вредных «Snake-Oil» твиков

SiliconForge жёстко блокирует популярные мифы и деструктивные настройки с доказанным вредом:

| Запрещённый анти-паттерн | Реальный механизм деградации железа или ядра ОС |
| :--- | :--- |
| `bcdedit /set useplatformclock true` / `disabledynamictick yes` | Переключает Windows с быстрого пользовательского чтения инвариантного `TSC` (~20–30 тактов) на медленные MMIO-обращения к HPET (~1000+ тактов с системным вызовом), обрушивая 1% low FPS и увеличивая DPC-задержки. |
| Схема `Ultimate Performance` или `GameDVR_Enabled = 0` на Dual-CCD X3D | Запрещает `CPMINCORES1 = 0%` и отключает детектор игр Xbox Game Bar (KGL), ломая парковку частотного чиплета CCD1 драйвером `amd3dvcache.sys` и вызывая межчиплетные статтеры. |
| Полное отключение службы `SysMain` «ради экономии ресурса SSD» | Уничтожает ядерное сжатие памяти `Memory Compression`, вызывая нехватку commit-памяти и фризы из-за интенсивного свопинга на SSD. Вместо этого отключается только префетч через `Disable-MMAgent -ApplicationLaunchPrefetching`. |
| Отключение задачи `\Microsoft\Windows\Defrag\ScheduledDefrag` | Оптимизатор дисков Windows использует эту задачу для регулярной отправки команд **TRIM (`Retrim`)** на NVMe/SATA SSD — её отключение ведёт к падению скорости записи и росту задержек накопителя. |
| Отключение файла подкачки `pagefile.sys` (даже при `64+ ГБ` ОЗУ) | Приводит к вылетам DirectX 12 игр, компиляторов Rust/LLVM, WSL2 и срыву записи дампов при пиковых резервированиях виртуальной памяти (`Resource-Exhaustion-Detector` Event `2004`). |
| Отключение VBS / HVCI при установленном Riot Vanguard (`vgk`) | Вызывает блокировку запуска игр с ошибкой `VAN: RESTRICTION` на Windows 11. SiliconForge автоматически распознаёт `vgk` и сохраняет HVCI активным. |
| Ручная привязка прерываний USB/GPU (`AssignmentSetOverride`) к CCD1 на X3D | Принудительно направляет прерывания `8000 Гц` мыши или видеокарты на ядра CCD1, которые во время игры уводятся в глубокий сон C-State драйвером `amd3dvcache.sys`, создавая спайки пробуждения и межчиплетные IPI. |
| Пользовательские утилиты привязки ядер (`CPUSetSetter`, Process Lasso) в играх с античитом | Ядерные античиты через `ObRegisterCallbacks` урезают права `PROCESS_SET_INFORMATION`, из-за чего вызовы `SetProcessDefaultCpuSets` тихо завершаются отказом, впустую нагружая CPU фоновым опросом процессов. |
| Глобальный `PowerThrottlingOff = 1` или случайные hex-значения `Win32PrioritySeparation` | Отключает механизм **EcoQoS**, позволяя фоновым вкладкам браузеров и Electron-приложениям отнимать кэш и тепловой пакет у приоритетных игровых потоков MMCSS. |
| Полное отключение Real-Time защиты Windows Defender (`WinDefend`) | Оставляет рабочую/торговую станцию без защиты; правильное решение — `ScanAvgCPULoadFactor = 25` и точечные исключения для проверенных высоконагруженных директорий. |
| Установка динамических TCP/UDP портов с `start=16384` без проверки слушателей | Позволяет Hyper-V/WinNAT резервировать блоки портов поверх локальных торговых прокси (`18080`) и портов Steam (`27000–27050`); безопасный пул всегда начинается с `32768` (`num=32768`). |
| Отрицательные обрывы VF-кривой (`-1000 МГц`) или `PBO Scalar 10x` на X3D | Отрицательные ступеньки VF вызывают ~24% потерю скорости из-за NAFLL clock stretching, а завышенный PBO Scalar поднимает длительное напряжение FIT на чувствительном кристалле 3D V-Cache. |

---

## Структура репозитория

```text
SiliconForge/
├── assets/
│   ├── banner.svg                          # Векторный hero-баннер GitHub (1280x360)
│   ├── logo.svg                            # Векторная эмблема SiliconForge (512x512)
│   └── logo.png                            # Растровая эмблема 4x supersampled (512x512)
├── .claude-plugin/
│   └── plugin.json                         # Манифест плагина для Claude Code
├── plugin.json                             # Манифест плагина для Google Antigravity
├── README.md                               # Документация на английском языке
├── README.ru.md                            # Документация на русском языке
├── LICENSE                                 # Лицензия MIT + уведомление о безопасности железа и прошивок
└── skills/
    └── silicon-forge/                      # Чистый пакет скилла (проходит quick_validate.py)
        ├── SKILL.md                        # Главный оркестратор и маршрутизатор сценариев
        ├── agents/
        │   └── openai.yaml                 # UI-метаданные для Codex / OpenAI
        ├── assets/
        │   ├── logo.svg                    # Векторная иконка скилла
        │   ├── icon-small.png              # Растровая иконка скилла (400x400)
        │   ├── MouseDiagCollector.cs       # Античит-безопасный C# приёмник 8000 Гц Raw Input
        │   └── UsbMouseDpc.wprp            # Профиль WPR ETW с кольцевым буфером 72 МБ в ОЗУ
        ├── references/
        │   ├── cpu-topology-matrix.md      # Правила для X3D 1-CCD/2-CCD, Ryzen и Intel Hybrid
        │   ├── bios-uefi-rea-pipeline.md   # Спецификация .CMO/.CMOS, REA DXE и 10 Fail-Closed гейтов
        │   ├── overclocking-cpu-ram.md     # Законы PBO/CO SP-VID, Intel CEP/V-F и тайминги DDR5/DDR4
        │   ├── overclocking-gpu.md         # Физика VF-кривой NVIDIA NVAPI, Afterburner и AMD/Intel GPU
        │   └── windows-workload-latency.md # Разделение SysMain, топология SSD/USB и Snake-Oil Blacklist
        └── scripts/
            ├── audit_hardware.py           # Read-only разведка железа, топологии и рабочих нагрузок
            ├── windows_optimizer.ps1       # Транзакционный движок DryRun / Apply / Rollback / ModeSwitcher
            ├── latency_diag.ps1            # Аудит дерева USB xHCI, сна HID и запуск самописца задержек
            ├── bios_firmware_hii.py        # Распаковщик LZMA FV, экстрактор PE32+ DXE и парсер HII/IFR
            ├── bios_cmo_tool.py            # Офлайн-инспектор и 10-гейтовый патчер ASUS .CMO/.CMOS
            ├── gpu_nvidia_oc.py            # Контроллер 127-точечной VF NVAPI + nvcuda PTX Watchdog
            ├── afterburner_profile.py      # Сериализатор профилей MSI Afterburner (latin1 CRLF)
            └── stress_orchestrator.py      # Парсер краш-логов OCCT по ядрам, y-cruncher и гейт WHEA
```

---

## Предупреждение о безопасности и лицензия

> [!CAUTION]
> **Fail-Closed безопасность оборудования и прошивок:** SiliconForge никогда не прошивает модифицированные капсулы прошивок (`.CAP` / `.ROM`) в SPI-флеш, никогда не пишет сырые структуры напрямую в живую память UEFI NVRAM из-под Windows и не вносит изменений в ОС, BIOS или GPU без предварительного read-only аудита, подтверждения пользователя и создания неизменяемой резервной копии (`state_backup_<ts>.json`, `stock_nvapi_backup.json`, нетронутый стоковый `.CMO` на FAT32 USB-накопителе). Всегда проверяйте достаточность охлаждения, стабильность блока питания и отсутствие ошибок (`WHEA-Logger == 0`, `0` ошибок вычислений) перед переводом любого профиля в автозагрузку.

Распространяется под лицензией **[MIT License](./LICENSE)** — Copyright © 2026 [decoded-brain](https://github.com/decoded-brain).
