# Changelog

Все заметные изменения проекта `Obhod` фиксируются в этом файле по этапам разработки.

## [1.0.2] - 2026-12-19

### Исправлено
* Исправлена ошибка запуска `winws2.exe` с кодом `87` (`desync function 'wssize_fixer' does not exist`): профиль `GooglevideoWS` приведён в точное соответствие с поставляемым релизом `Flowseal/zapret2 2.0.0` (`--lua-init=@wssize-compensate.lua` + `--lua-init=@wssize-retry.lua`, функции `wssize_first_retry` + `wssize_compensate` + `wssize:wsize=1:scale=1`).
* Добавлен постоянный автотест `every_lua_desync_function_and_blob_exists_in_bundled_zapret_lua`, который проверяет существование каждой Lua-функции и каждого blob-файла во всех 6 стратегиях × 4 режимах YouTube WS.

## [1.0.1] - 2026-12-19

### Добавлено и улучшено (Логотип, Zero-Config, HTTP/2 DoH и Установщик `.exe`)
* Создан фирменный логотип `Obhod` (`assets/logo.png`, `assets/icon_64.png`, `assets/icon.ico`), встроен в `obhod-ui.exe`, `obhod-service.exe`, заголовок окна, системный трей (со статус-индикатором) и установщик `Obhod_setup.exe`.
* Реализован нативный **HTTP/2 DoH-клиент** через Windows WinHTTP (`smart_dns.rs`) и добавлен бесплатный провайдер `dns.dns-ai.ru` в `bundle/configs/smart-dns-pool.json` для работы маршрута Antigravity прямо из коробки.
* Реализован запуск **«Установить и включить (1 клик)»** прямо с главной кнопки `obhod-ui.exe`, а также кнопка 1-клик добавления папки в исключения Windows Defender (`add-defender-exclusion`).
* Собран полноценный Windows-установщик **`Obhod_setup.exe`** (Inno Setup 6) с автоматическим добавлением исключения Defender, установкой службы `ObhodService`, автозапуском в трее и полным откатом при удалении.
* Полностью переработана главная страница `README.md`: добавлены логотип, большая кнопка прямого скачивания `Obhod_setup.exe` (`assets/download-button.svg`) и простая пошаговая инструкция для друзей.

## [1.0.0] - 2026-12-19

### Добавлено (Этап 5 — Автообновления, сборка релиза и установщик)
* Реализован бесплатный двухуровневый апдейтер `updater.rs`:
  * **Горячие обновления конфигов** (`strategies.json`, `smart-dns-pool.json`, профили Discord/Apex/YouTube и списки) напрямую с GitHub с автоматическим резервным зеркалом `cdn.jsdelivr.net`, предварительной валидацией JSON и сохранением `.backup`.
  * **Проверка обновлений программы** через GitHub Releases API с локальным `ETag`-кэшем (не упирается в лимит 60 req/час) и проверкой `SHA-256`.
* Подключены кнопки «Обновить конфиги с GitHub» и «Проверить обновления программы» в `obhod-ui` и CLI-команды `update-configs` / `check-updates`.
* Создан скрипт установщика **Inno Setup** (`installer/setup.iss`) с установкой службы Windows, автозапуском в трее и чистым откатом (`rollback` + `uninstall-service`) при удалении.
* Создан скрипт релизной упаковки (`installer/build-release.ps1`) для сборки портативного архива `Obhod-v1.0.0-win64-portable.zip` и файла контрольных сумм `SHA256SUMS.txt`.

## [0.4.0-stage4] - 2026-12-19

### Добавлено (Этап 4 — Служба Windows, Named Pipe IPC, нативный GUI и трей)
* Реализован защищённый локальный Named Pipe сервер (`\\.\pipe\obhod-ipc`) с SDDL-правами для обычного пользователя (без UAC при каждом открытии окна) и блокировкой сетевых подключений (`PIPE_REJECT_REMOTE_CLIENTS`).
* Реализована интеграция с Windows Service Control Manager (`ObhodService`: `install-service`, `uninstall-service`, `service-run`, `daemon`) и центральный оркестратор `ServiceDaemon` с фоновым Watchdog и 1-клик паузой для EAC.
* Создан нативный интерфейс `obhod-ui` на `eframe/egui` (`glow`) с тёмной темой, 4 вкладками (**Главная**, **Мои игры и сайты**, **Диагностика**, **Настройки**), карточками Discord / Apex Legends / Antigravity / YouTube, живым пингом, инспектором процессов и изолированным запуском Antigravity с локальным `HTTPS_PROXY`.
* Добавлена иконка в системном трее (`tray-icon`) с быстрым меню (вкл/выкл, пауза DPI для EAC, сворачивание в трей), защитой от повторного запуска (`SingleInstanceGuard`) и переключателем автозапуска Windows (`HKCU\...\Run`).

## [0.3.0-stage3] - 2026-12-19

### Добавлено (Этап 3 — Селективный Geo-роутер Antigravity)
* Добавлен обновляемый пул бесплатных Smart-DNS (`bundle/configs/smart-dns-pool.json`).
* Реализован RFC 1035 парсер/сборщик DNS-пакетов (`dns_wire.rs`) с ограничением TTL для неподменённых ответов.
* Реализован менеджер тегированных правил Windows **NRPT** (`nrpt.rs`, тег `OBHOD_NRPT_V1`) строго для 3 доменов Antigravity.
* Реализован верификатор Smart-DNS (`smart_dns.rs`): сверка с эталонным DNS + проверка живого TLS-рукопожатия.
* Реализована таблица маршрутов с failover, cooldown и поддержкой пользовательского HTTP CONNECT / SOCKS5 прокси (`route_table.rs`).
* Реализованы локальный UDP DNS-форвардер (`127.0.0.53:53`) и локальный HTTP CONNECT прокси без расшифровки TLS (`127.0.0.1:53129`, запасные `43129-48129`).
* Реализована автоматическая совместимость с внешним `AI Unlocker` (`antigravity_router.rs`) — мягкая уступка портов без конфликта.
* Добавлена CLI-команда `test-smart-dns` (`.\run.cmd smart-dns`) и очистка NRPT в `rollback`.

## [0.2.0-stage2] - 2026-12-19

### Добавлено (Этап 2 — Автоподбор, Автофикс и Game-Safe Watchdog)
* Добавлен модуль сетевого контекста `netif.rs` (отпечаток сети по шлюзу/интерфейсу, определение физического интерфейса провайдера и активных VPN-адаптеров).
* Добавлен модуль `ping.rs` с реальной проверкой **TLS ClientHello (SNI)** против ТСПУ/DPI, проверкой **UDP STUN** для голоса Discord и замером медианного RTT/джиттера.
* Добавлен модуль 7-точечной самодиагностики `diagnostics.rs` (целостность SHA-256, конфликтные обходчики, VPN, WinHTTP, `hosts`, статус Apex Legends, очистка кэша Discord, инспектор активных процессов и редактор пользовательских списков).
* Реализован автоматический подбор стратегии под провайдера (`auto_tester.rs`) с привязкой победителя к отпечатку сети.
* Реализован автофикс при включении (`autofix.rs`) с быстрой проверкой Smoke Check и автопереключением на резервную стратегию.
* Реализован фоновый `watchdog.rs` с автоперезапуском `winws2.exe` и **Game-Safe Guard** (блокирует смену стратегий, пока запущен `r5apex.exe` / `r5apex_dx12.exe`).
* Добавлены CLI-команды `diagnose`, `ping`, `processes`, `clear-discord-cache`, `auto-test`.

## [0.1.0-stage1] - 2026-12-19

### Добавлено (Этап 1 — Каркас и DPI-ядро)
* Создан Rust workspace (`obhod-ipc`, `obhod-core`, `obhod-service`).
* Добавлена проверка целостности **SHA-256** всех 37 файлов официального бандла `zapret2 2.0.0` (`winws2.exe`, `WinDivert64.sys`, `lua/`, `bin/*.bin`) с детектом удаления антивирусом.
* Реализован компилятор аргументов `winws2.exe` из декларативных JSON-стратегий (`general`, `alt`, `alt4`, `alt11`, `fake-tls-auto`, `simple-fake`) и профилей (`discord`, `apex`, `youtube`, пользовательские списки).
* Реализован безопасный редактор Windows `hosts` с сохранением кодировок `UTF-8`, `ANSI/CP1251` и `UTF-16` и изолированным блоком `# OBHOD_HOSTS_BEGIN`..`# OBHOD_HOSTS_END`.
* Реализован запуск `winws2.exe` в Windows Job Object (`KILL_ON_JOB_CLOSE`) и чистая остановка/выгрузка драйвера `WinDivert`/`WinDivert14`.
* Добавлены CLI-команды `verify`, `list-strategies`, `dry-run`, `status`, `run`, `stop`, `rollback` и обёртки `run.cmd` / `dev.ps1`.
