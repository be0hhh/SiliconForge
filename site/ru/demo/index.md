# Интерактивное демо диагностики ПК

[SiliconForge · v1.0.4](https://siliconforge.tech/ru/demo/)

Сравните выводы SiliconForge на шести примерах. Узнайте, как Docker, объём сетевого трафика и сведения о загрузочном диске влияют на результат.

Результаты заранее рассчитаны в SiliconForge v1.0.4 на учебных данных. Демо не сканирует ПК и не меняет настройки.

## Один ПК. Два профиля.

Игра подвисает. Как изменится рекомендация, если вы ещё и пишете код на этом ПК?

Аудит обнаружил Docker?

### Нет

Предварительный профиль · `CompetitiveGaming`

Признаков WSL и Docker нет. Дискретная видеокарта указывает на игровой сценарий.

```json
{
  "has_dgpu": true,
  "workloads_section": {
    "wslconfig": {
      "exists": false
    },
    "wsl2_vmmem_running": false,
    "docker_installed": false,
    "anti_cheat": {
      "riot_vanguard_present": false,
      "easy_anti_cheat": "NotDetected",
      "battleye": "NotDetected"
    }
  },
  "suggested_profile": "CompetitiveGaming"
}
```

### Да

Предварительный профиль · `HybridDevGaming`

Видеокарта та же, но установлен Docker. Скрипт предлагает профиль для разработки и игр.

```json
{
  "has_dgpu": true,
  "workloads_section": {
    "wslconfig": {
      "exists": false
    },
    "wsl2_vmmem_running": false,
    "docker_installed": true,
    "anti_cheat": {
      "riot_vanguard_present": false,
      "easy_anti_cheat": "NotDetected",
      "battleye": "NotDetected"
    }
  },
  "suggested_profile": "HybridDevGaming"
}
```

[audit_hardware.py · L2026-L2045](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/scripts/audit_hardware.py#L2026-L2045)

В обоих примерах есть дискретная видеокарта. Античит, файл .wslconfig и активный процесс памяти WSL2 не обнаружены.

### Что уточнить

Docker может быть установлен и простаивать. До настройки важно спросить, какие программы должны работать во время игры.

### Запрос для ИИ-агента

> Проверь мой ПК с Windows через SiliconForge. Игры подвисают, а по работе мне нужен Docker. Уточни, что должно остаться запущенным. Отдели наблюдения от гипотез и предложи одно сравнение. Не меняй настройки и не запускай стресс-тесты.

[Все семь запросов ↗](https://siliconforge.tech/ru/?case=games#cases)

## О чём говорит 1%?

В двух отчётах одинаковая доля повторных передач TCP. Можно ли по ним сделать одинаковый вывод?

Повторно отправлено / всего

### 1 / 100

Ответ скрипта · `low_sample`

Отправлено меньше 500 сегментов. Выборка слишком мала, чтобы оценить риск задержек.

```json
{
  "segments_sent": 100,
  "segments_retransmitted": 1,
  "retransmit_percent": 1.0,
  "sample_sufficient": false,
  "status": "low_sample",
  "hol_blocking_risk": false
}
```

### 100 / 10 000

Ответ скрипта · `critical_hol_blocking`

Объёма выборки хватает. При доле выше 0,5% это правило в v1.0.4 отмечает риск задержек.

```json
{
  "segments_sent": 10000,
  "segments_retransmitted": 100,
  "retransmit_percent": 1.0,
  "sample_sufficient": true,
  "status": "critical_hol_blocking",
  "hol_blocking_risk": true
}
```

[audit_hardware.py · L532-L559](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/scripts/audit_hardware.py#L532-L559)

В обоих примерах доля составляет 1%. Порог задан в конкретном правиле SiliconForge.

### Что уточнить

Это счётчики всего ПК. Сам флаг риска не объясняет, какое приложение зависло и почему.

### Запрос для ИИ-агента

> Сравни два снимка счётчиков TCP через SiliconForge. Объясни, достаточно ли данных, какой фоновый трафик мог повлиять и что нужно для проверки конкретного приложения. Не меняй настройки сети.

[Все семь запросов ↗](https://siliconforge.tech/ru/?case=network#cases)

## Что означает false?

Значение флага в двух отчётах совпадает. Но в обоих ли случаях известно, где лежит загрузочный раздел?

Где находится раздел EFI?

### Диск 0

Причина в ответе · `Unified boot topology on Disk 0 (NVMe).`

И EFI, и Windows находятся на диске 0 с интерфейсом NVMe.

```json
{
  "esp_disk_number": 0,
  "esp_bus_type": "NVMe",
  "boot_disk_number": 0,
  "boot_bus_type": "NVMe",
  "split_boot_detected": false,
  "cross_bus_boot": false,
  "pcie_refclk_locked": false,
  "reason": "Unified boot topology on Disk 0 (NVMe)."
}
```

### Неизвестно

Причина в ответе · `partition_mapping_unavailable`

Номер диска с EFI неизвестен. В ответе есть отдельное пояснение о нехватке данных.

```json
{
  "esp_disk_number": null,
  "esp_bus_type": null,
  "boot_disk_number": 0,
  "boot_bus_type": "NVMe",
  "split_boot_detected": false,
  "cross_bus_boot": false,
  "pcie_refclk_locked": false,
  "reason": "partition_mapping_unavailable"
}
```

[audit_hardware.py · L453-L497](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/scripts/audit_hardware.py#L453-L497)

В обоих примерах Windows находится на диске 0 NVMe, а `pcie_refclk_locked` равен `false`.

### Что уточнить

Смотрите на причину рядом с флагом. Если данных не хватает, расположение разделов остаётся неизвестным и оснований менять частоты нет.

### Запрос для ИИ-агента

> Через SiliconForge проверь, находятся ли Windows и раздел EFI на одном диске. Покажи основания для вывода и прямо отметь пробелы в данных. Не меняй настройки BIOS, частот и накопителей.

[Все семь запросов ↗](https://siliconforge.tech/ru/?case=firmware#cases)
