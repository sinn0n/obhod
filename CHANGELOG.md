# Changelog

Все заметные изменения проекта `Obhod` фиксируются в этом файле по этапам разработки.

## [0.1.0-stage1] - 2026-12-19

### Добавлено (Этап 1 — Каркас и DPI-ядро)
* Создан Rust workspace (`obhod-ipc`, `obhod-core`, `obhod-service`).
* Добавлена проверка целостности **SHA-256** всех 37 файлов официального бандла `zapret2 2.0.0` (`winws2.exe`, `WinDivert64.sys`, `lua/`, `bin/*.bin`) с детектом удаления антивирусом.
* Реализован компилятор аргументов `winws2.exe` из декларативных JSON-стратегий (`general`, `alt`, `alt4`, `alt11`, `fake-tls-auto`, `simple-fake`) и профилей (`discord`, `apex`, `youtube`, пользовательские списки).
* Реализован безопасный редактор Windows `hosts` с сохранением кодировок `UTF-8`, `ANSI/CP1251` и `UTF-16` и изолированным блоком `# OBHOD_HOSTS_BEGIN`..`# OBHOD_HOSTS_END`.
* Реализован запуск `winws2.exe` в Windows Job Object (`KILL_ON_JOB_CLOSE`) и чистая остановка/выгрузка драйвера `WinDivert`/`WinDivert14`.
* Добавлены CLI-команды `verify`, `list-strategies`, `dry-run`, `status`, `run`, `stop`, `rollback` и обёртки `run.cmd` / `dev.ps1`.
* Настроен репозиторий GitHub, `.gitattributes`, `LICENSE`, `README.md` и GitHub Actions CI.
