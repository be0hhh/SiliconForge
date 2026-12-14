# Подойдёт ли SiliconForge для моего ПК?

[SiliconForge · v1.0.4](https://siliconforge.tech/ru/docs/compatibility/)

SiliconForge рассчитан на ПК с Windows 10 или 11 x64. Нужен ИИ-агент, который может локально читать файлы и выполнять команды. Список доступных проверок зависит от оборудования, драйверов и разрешений.

## Сначала проверьте окружение

В примерах используются Codex, Claude Code, Antigravity и Cursor. Онлайн-чат без подключения к компьютеру может объяснить готовый отчёт, но сам не выполнит локальную диагностику. Скриптам нужны Python 3 и Windows PowerShell 5.1 либо PowerShell 7+.

## Уточните конфигурацию оборудования

Проверки планировщика учитывают устройство процессора. В документации отдельно рассмотрены AMD Ryzen, модели X3D с одним и двумя чиплетами и гибридные процессоры Intel. Рекомендации для одной архитектуры могут не подойти другой.

Если программа использует AVX-512, аудит поможет проверить, включена ли в Windows поддержка нужных регистров процессора. Если запрос завершился ошибкой, совместимость остаётся под вопросом.

Для NVIDIA предусмотрен сценарий на базе NVAPI. Для AMD Radeon и Intel Arc есть отдельные инструкции. Если показания датчика недоступны или интерфейс не поддерживается, этот параметр остаётся неизвестным.

В случае с прошивкой важны точная модель платы, сборка BIOS и формат экспорта. В другой версии прошивки поля профиля могут располагаться иначе.

## Когда нужны дополнительные программы

Для базового сбора сведений достаточно скриптов из комплекта. Для подробного анализа прошивки может потребоваться REA, а для проверки стабильности — отдельные программы, например OCCT или y-cruncher. Сначала определите, на какой вопрос должен ответить инструмент.

## Запрос для ИИ-агента

> С помощью SiliconForge определи, какие проверки подходят для моей сборки Windows, процессора, видеокарты и платы. Отметь всё, что пока нельзя подтвердить. Ничего не устанавливай и не меняй.

## Что учесть

Даже неполная диагностика бывает полезна. Сохраните список пропущенных проверок. По одному отчёту о конфигурации нельзя судить о стабильности оборудования.

## Исходный код и документация

- [SKILL.md](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/SKILL.md)
- [cpu-topology-matrix.md](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/references/cpu-topology-matrix.md)
- [overclocking-gpu.md](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/references/overclocking-gpu.md)
- [bios-uefi-rea-pipeline.md](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/references/bios-uefi-rea-pipeline.md)
- [audit_hardware.py](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/scripts/audit_hardware.py)

## По теме

- [Как оптимизировать ПК с Windows с помощью ИИ?](https://siliconforge.tech/ru/guides/ai-pc-optimization/)
- [Как установить SiliconForge?](https://siliconforge.tech/ru/docs/installation/)
- [Что SiliconForge может изменить на ПК?](https://siliconforge.tech/ru/docs/)
