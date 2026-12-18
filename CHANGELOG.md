# Changelog

Все заметные изменения проекта `Obhod` фиксируются в этом файле по этапам разработки.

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
* Настроен репозиторий GitHub, `.gitattributes`, `LICENSE`, `README.md` и GitHub Actions CI.
