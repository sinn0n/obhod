# Obhod

> Бесплатное лёгкое ПК-приложение для Windows 10/11 (на Rust), объединяющее прямой локальный DPI-обход (`zapret2 / winws2`) для **Discord**, **Apex Legends**, **YouTube** и пользовательских игр/сайтов с изолированным точечным маршрутом для **Google Antigravity** — **без VPN и без повышения пинга**.

---

## Главные особенности

* **Нулевой рост пинга (`+0 мс`):** игровой и голосовой трафик идёт напрямую к серверам через вашего провайдера. Фильтр `zapret2` обрабатывает только первые 2–3 пакета рукопожатия (`--out-range=-n2/-n3`), а основной игровой поток проходит нетронутым.
* **Два независимых контура:**
  1. **Контур игр и голоса (`winws2.exe` + `WinDivert`)** — Discord (текст + голос UDP), Apex Legends (узкий IPSet `loaded` без поломки остальных сайтов + исключение доменов античита EAC), YouTube и пользовательские списки.
  2. **Контур Antigravity (Windows NRPT + локальный Smart-DNS + HTTP CONNECT прокси)** — маршрутизирует строго 3 рабочих домена Google (`cloudcode-pa.googleapis.com`, `daily-cloudcode-pa.googleapis.com`, `aicode.googleapis.com`) без установки своих сертификатов и без вмешательства в чужие файлы.
* **100% бесплатно (без своих серверов):** никаких платных VPS — для Antigravity используется пул бесплатных Smart-DNS с автоматической проверкой и переключением (плюс запасное поле для своего прокси).
* **Автофикс и защита матча:** автоматический подбор рабочей стратегии под провайдера, самолечение при запуске и защита запущенного матча Apex Legends от случайного разрыва (`Game-Safe Guard`).
* **Лёгкость и чистота:** нативный Rust без Electron, проверка SHA-256 всех файлов `zapret2`, безопасная правка `hosts` с сохранением кодировок и «Полный откат» в 1 клик.

Подробная архитектура описана в [ARCHITECTURE.md](ARCHITECTURE.md).

---

## Статус этапов разработки

| Этап | Содержание | Статус | Ветка бэкапа |
|---|---|---|---|
| **Этап 1** | Cargo workspace, SHA-256 проверка `zapret2`, компилятор стратегий из JSON, безопасный `hosts`, чистая выгрузка `WinDivert` | Выполнено | `backup/stage-1-dpi-core` |
| **Этап 2** | Автоподбор стратегии под провайдера, замер пинга, автофикс при включении, фоновый Watchdog + `Game-Safe Guard` | В работе | `backup/stage-2-autofix` |
| **Этап 3** | Селективный Geo-роутер для Antigravity (Windows NRPT, локальный Smart-DNS форвардер, HTTP CONNECT прокси, совместимость с AI Unlocker) | Запланировано | `backup/stage-3-antigravity` |
| **Этап 4** | Фоновая служба Windows (SCM), Named Pipe IPC, нативное окно на `eframe/egui` и системный трей | Запланировано | `backup/stage-4-gui-tray` |
| **Этап 5** | Горячие обновления конфигов с GitHub + зеркало CDN, автообновление бинарников по SHA-256 и установщик `Inno Setup` | Запланировано | `backup/stage-5-release` |

---

## Предупреждение об антивирусах

Для работы локального DPI-обхода используется официальный драйвер `WinDivert64.sys` и утилита `winws2.exe` из оригинальных сборок [bol-van/zapret2](https://github.com/bol-van/zapret2) и [Flowseal/zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube).

Некоторые антивирусы относят `WinDivert` к классу `RiskTool.WinDivert` / PUA. Перед каждым запуском `Obhod` автоматически сверяет **SHA-256** всех 37 файлов из [bundle/zapret/checksums.sha256](bundle/zapret/checksums.sha256). Если антивирус удалил драйвер, добавьте папку программы в исключения Windows Defender.

---

## Быстрый старт (из исходников / консольный режим)

### Требования
* Windows 10 (1903+) или Windows 11 (x64)
* Для сборки из исходников: Rust (`x86_64-pc-windows-gnu` + MinGW-w64 **или** `x86_64-pc-windows-msvc` + Visual Studio Build Tools)

### Команды для работы и проверки

Клонируйте репозиторий и откройте его в терминале:

```powershell
git clone https://github.com/sinn0n/obhod.git
cd obhod
```

Используйте готовый скрипт `run.cmd`:

```cmd
:: Проверить целостность SHA-256 бандла и компиляцию всех стратегий (права админа не нужны)
.\run.cmd verify

:: Посмотреть список всех доступных стратегий
.\run.cmd list

:: Посмотреть, какие флаги winws2.exe соберутся (без запуска драйвера)
.\run.cmd dry-run alt4

:: Посмотреть текущее состояние winws2, WinDivert, hosts и TCP Timestamps
.\run.cmd status

:: Запустить обход в консоли (запросит права администратора; Ctrl+C чисто выгрузит WinDivert и откатит hosts)
.\run.cmd run
.\run.cmd run alt11

:: Полный откат всех изменений (остановка winws2, выгрузка WinDivert, очистка блока hosts, сброс DNS)
.\run.cmd rollback

:: Прогнать все автотесты
.\run.cmd test
```

### Пользовательские списки

После первого запуска автоматически создаётся папка `data\user_lists\`:
* `user-domains.txt` — свои домены для обхода (поддомены учитываются автоматически).
* `user-ipset.txt` — свои IP и CIDR-подсети для игр.
* `user-exclude-domains.txt` — домены, которые обход никогда не трогает.
* `user-exclude-ips.txt` — IP/подсети-исключения (например, сервер с лучшим прямым пингом).

---

## Структура репозитория

```text
obhod/
├── Cargo.toml                  # Rust workspace
├── ARCHITECTURE.md             # Полная архитектура и схемы
├── CHANGELOG.md                # История изменений по этапам
├── run.cmd / dev.ps1           # Быстрый запуск сборки, тестов и CLI
├── crates/
│   ├── obhod-ipc/              # Общие типы настроек, статусов и IPC-протокола
│   ├── obhod-core/             # Ядро: конфиги, SHA-256, hosts, стратегии, автотест, NRPT, апдейтер
│   ├── obhod-service/          # Фоновая служба Windows + DPI-движок + прокси/DNS
│   └── obhod-ui/               # Нативный GUI (eframe/egui) и значок в трее (Этап 4)
├── bundle/
│   ├── zapret/                 # Официальные winws2.exe, WinDivert64.sys, lua/, bin/*.bin + checksums.sha256
│   └── configs/                # strategies.json, profiles/{discord,apex,youtube}.json, lists/
└── installer/                  # Скрипт установщика Inno Setup (Этап 5)
```

---

## Модель веток и публикаций

* `main` — всегда рабочая, проверенная ветка (`cargo clippy -- -D warnings` + `cargo test --workspace`).
* `backup/stage-N-*` — замороженные резервные ветки после завершения каждого этапа.
* Теги `v0.X.0-stageN` и релизы `v1.0.0` — фиксированные точки для скачивания и автообновления.

---

## Благодарности и лицензия

* DPI-движок `zapret2` (`winws2.exe`, `WinDivert`, Lua-библиотеки): [bol-van/zapret2](https://github.com/bol-van/zapret2)
* Проверенные пресеты стратегий и списков: [Flowseal/zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube)
* Архитектурные идеи селективной NRPT/Smart-DNS маршрутизации и отказоустойчивого GUI на Rust: [confeden/Antigravity](https://github.com/confeden/Antigravity)

Распространяется по лицензии [MIT](LICENSE).
