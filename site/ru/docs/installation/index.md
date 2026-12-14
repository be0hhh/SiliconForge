# Как установить SiliconForge?

[SiliconForge · v1.0.4](https://siliconforge.tech/ru/docs/installation/)

Установите SiliconForge через Skills CLI на компьютере, который собираетесь проверить. Выберите своего ИИ-агента, откройте новый сеанс и попросите найти навык `silicon-forge`. Сам сайт не получает доступ к компьютеру.

## Выберите способ установки

Подойдёт агент с локальным доступом к компьютеру, например Codex, Claude Code, Antigravity или Cursor. Проверьте, что в терминале доступны Node.js и `npx`. Скриптам диагностики нужны Python 3 и PowerShell 5.1 или 7+.

Выполните команду в терминале. Когда установщик предложит выбрать агента и область установки, укажите, где вы будете пользоваться навыком.

`npx skills add decoded-brain/SiliconForge`

Команда устанавливает навык из основной ветки репозитория. В этом руководстве описан релиз v1.0.4.

## Проверьте, что загрузил агент

Попросите показать путь к `SKILL.md` и значение `metadata.version`. Рядом с файлом должны лежать каталоги `scripts` и `references`. Если агент нашёл несколько копий, перед обновлением уточните, с какой из них работает текущий сеанс.

Навык, установленный в отдельном проекте, может быть доступен только внутри него. Если агент не видит SiliconForge, проверьте открытый проект, перезапустите агент и посмотрите список навыков.

## Как сохранить конкретную версию

Для воспроизводимой установки возьмите каталог `skills/silicon-forge` целиком из нужного тега релиза. Сохраните структуру подкаталогов. Чтобы просматривать обновления перед установкой, задайте значение `check` переменной `SILICONFORGE_AUTO_UPDATE` в окружении, из которого запускаете агента.

## Запрос для ИИ-агента

> Найди навык silicon-forge. Покажи его версию и путь к каталогу. Объясни, что стоит проверить на этом ПК в первую очередь. Не меняй настройки и не устанавливай программы.

## Что учесть

Прежде чем предоставить доступ к ПК, изучите исходный код. Некоторым операциям нужны права администратора. Попросите объяснить, для чего нужен каждый инструмент и запрашиваемое разрешение.

## Исходный код и документация

- [SKILL.md](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/SKILL.md)
- [openai.yaml](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/skills/silicon-forge/agents/openai.yaml)
- [Claude Code · plugin.json](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/.claude-plugin/plugin.json)
- [Antigravity · plugin.json](https://github.com/decoded-brain/SiliconForge/blob/v1.0.4/plugin.json)
- [Skills CLI · vercel-labs](https://github.com/vercel-labs/skills/blob/main/docs/commands.md)

## По теме

- [Как оптимизировать ПК с Windows с помощью ИИ?](https://siliconforge.tech/ru/guides/ai-pc-optimization/)
- [Подойдёт ли SiliconForge для моего ПК?](https://siliconforge.tech/ru/docs/compatibility/)
- [Что SiliconForge может изменить на ПК?](https://siliconforge.tech/ru/docs/)
