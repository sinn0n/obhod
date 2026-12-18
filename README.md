# Obhod

> Полностью бесплатное, лёгкое ПК-приложение для Windows 10/11 (на Rust), объединяющее локальный прямой DPI-обход (`zapret2 / winws2`) для **Discord**, **Apex Legends**, **YouTube** и пользовательских игр/сайтов с изолированным сетевым маршрутом для **Google Antigravity** — **без VPN и без повышения пинга**.

---

## Главные возможности

* **Нулевой рост пинга (`+0 мс`):** игровой и голосовой трафик идёт **напрямую** через вашего провайдера без VPN-туннеля. Движок `zapret2` модифицирует только первые 2–3 пакета рукопожатия (`--out-range=-n2/-n3`), а сам игровой UDP-поток остаётся нетронутым.
* **Два независимых контура:**
  1. **Игры и голос (`winws2.exe` + `WinDivert`):** Discord (чат + голос UDP + `hosts`), Apex Legends (узкий IPSet `loaded` на 33 336 подсетей + исключение доменов античита EAC), YouTube (с профилем `YouTube WS`) и пользовательские списки игр/сайтов.
  2. **Google Antigravity (Windows NRPT + локальный Smart-DNS `127.0.0.53:53` + HTTP CONNECT прокси `127.0.0.1:53129`):** маршрутизирует строго 3 адреса Google (`cloudcode-pa.googleapis.com`, `daily-cloudcode-pa.googleapis.com`, `aicode.googleapis.com`) без расшифровки TLS и без установки своих сертификатов. Автоматически уступает порты внешнему `AI Unlocker`, если он уже запущен.
* **Автофикс при включении + защита матча (`Game-Safe Guard`):**
  * Автоподбор рабочей стратегии под провайдера с сохранением по отпечатку сети (дом / мобильный интернет).
  * При включении автоматически сбрасывает залипший `WinDivert`, включает TCP Timestamps, обновляет `hosts` + DNS-кэш и проверяет доступность сервисов (при отказе сам переключается на резервную стратегию).
  * Пока запущен **Apex Legends** (`r5apex.exe` / `r5apex_dx12.exe`), фоновый Watchdog **не дёргает стратегии**, чтобы не выкинуть вас из матча.
* **Простой интерфейс и системный трей:** нативный Rust (`eframe/egui`), < 15 МБ ОЗУ в свёрнутом состоянии, фоновая служба Windows (без окон UAC при ежедневном запуске), инспектор запущенных игр и 7-точечная самодиагностика.
* **Бесплатные обновления прямо с GitHub:** «горячее» обновление стратегий, списков и пула Smart-DNS (с резервным зеркалом jsDelivr CDN) + проверка новых релизов с контролем SHA-256.

Подробная архитектура описана в [ARCHITECTURE.md](ARCHITECTURE.md).

---

## Статус этапов разработки

| Этап | Содержание | Статус | Ветка бэкапа | Тег |
|---|---|---|---|---|
| **Этап 1** | Cargo workspace, SHA-256 проверка `zapret2`, компилятор стратегий из JSON, безопасный `hosts`, чистая выгрузка `WinDivert` | Выполнено | `backup/stage-1-dpi-core` | `v0.1.0-stage1` |
| **Этап 2** | Автоподбор стратегии под провайдера, TLS-SNI/STUN замер пинга, автофикс при включении, фоновый Watchdog + `Game-Safe Guard` | Выполнено | `backup/stage-2-autofix` | `v0.2.0-stage2` |
| **Этап 3** | Селективный Geo-роутер для Antigravity (Windows NRPT, локальный Smart-DNS, HTTP CONNECT прокси без MITM, совместимость с AI Unlocker) | Выполнено | `backup/stage-3-antigravity` | `v0.3.0-stage3` |
| **Этап 4** | Фоновая служба Windows (SCM), Named Pipe IPC, нативное окно на `eframe/egui`, системный трей и автозапуск | Выполнено | `backup/stage-4-gui-tray` | `v0.4.0-stage4` |
| **Этап 5** | Горячие обновления конфигов с GitHub + зеркало CDN, проверка релизов по SHA-256, скрипт установщика Inno Setup и релиз `v1.0.0` | Выполнено | `backup/stage-5-release` | `v1.0.0` |

---

## Установка и запуск (для друзей — самый простой способ)

1. Скачайте последний архив `Obhod-v1.0.0-win64-portable.zip` (или установщик `Obhod_setup-1.0.0.exe`) на странице [GitHub Releases](https://github.com/sinn0n/obhod/releases/latest).
2. Распакуйте архив в папку без кириллицы (например, `C:\Obhod`).
3. При необходимости добавьте папку `C:\Obhod` в исключения **Windows Defender** (см. раздел про антивирусы ниже).
4. Запустите **`obhod-ui.exe`** (или `Start-Obhod.cmd`).
5. При первом запуске нажмите сверху **«Установить службу (1 раз)»** (однократно подтвердите запрос UAC) — после этого программа будет работать без ежедневных запросов прав администратора.
6. Нажмите большую кнопку **«ВКЛЮЧИТЬ ОБХОД»** или **«Подобрать режим под мой интернет»** (15–30 секунд под вашего провайдера).

### Советы по использованию
* **Apex Legends и античит (EAC):** если на конкретном ПК Easy Anti-Cheat выдаёт ошибку при запуске, нажмите правой кнопкой по значку щита в трее → **«Пауза DPI (для античита EAC)»** (драйвер `WinDivert` чисто выгрузится), а после входа можно вернуть обратно.
* **Google Antigravity:** Obhod маршрутизирует сетевые запросы Antigravity чисто, **не изменяя** файлы самой IDE. Вкладка **Настройки** позволяет указать свой HTTP/SOCKS5-прокси или Smart-DNS. Если ваш Google-аккаунт привязан к РФ и Google возвращает `403 Not Eligible`, используйте отдельный аккаунт с поддерживаемым регионом — либо оставьте включённой опцию «Уступать порты внешнему AI Unlocker» для мирной совместной работы.
* **Полный откат:** вкладка **Диагностика** → **«Полный откат всех правил»** (или `obhod-service.exe rollback`) полностью выгружает `WinDivert`, очищает блок в `hosts` и удаляет правила `NRPT`.

---

## Предупреждение об антивирусах

Для локального DPI-обхода используются официальные `WinDivert64.sys` и `winws2.exe` из оригинальных релизов [bol-van/zapret2](https://github.com/bol-van/zapret2) и [Flowseal/zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube).

Некоторые антивирусы отмечают драйвер как `RiskTool.WinDivert` / PUA. Перед каждым запуском `Obhod` автоматически проверяет **SHA-256** всех 37 файлов по [bundle/zapret/checksums.sha256](bundle/zapret/checksums.sha256).

---

## Сборка из исходников и CLI-команды (для разработчика)

### Требования
* Windows 10 (1903+) / Windows 11 (x64)
* Rust (`x86_64-pc-windows-gnu` + MinGW-w64 **или** `x86_64-pc-windows-msvc` + Visual Studio Build Tools)

```powershell
git clone https://github.com/sinn0n/obhod.git
cd obhod
```

Все основные действия доступны через `run.cmd`:

```cmd
.\run.cmd test            :: Прогнать все unit и integration тесты
.\run.cmd verify          :: Проверить SHA-256 всех 37 файлов zapret2 и 6 стратегий
.\run.cmd ui              :: Запустить графическое окно и иконку в трее
.\run.cmd daemon          :: Запустить локальную службу IPC в консоли (с UAC)
.\run.cmd diagnose        :: Запустить 7-точечную самодиагностику и замер пинга
.\run.cmd ping            :: Замерить TCP RTT и джиттер до Apex/EA, CF, Discord, YouTube
.\run.cmd smart-dns       :: Проверить пул бесплатных Smart-DNS для Antigravity
.\run.cmd auto-test       :: Автоподбор стратегии под вашего провайдера
.\run.cmd update-configs  :: Подтянуть свежие стратегии и списки с GitHub / jsDelivr
.\run.cmd check-updates   :: Проверить новый релиз на GitHub Releases
.\run.cmd rollback        :: Полный откат (WinDivert + hosts + NRPT + DNS)
```

### Сборка релиза для друзей

```powershell
powershell -ExecutionPolicy Bypass -File .\installer\build-release.ps1 -Version 1.0.0
```

Скрипт соберёт оптимизированные release-бинарники, упакует `dist\Obhod-v1.0.0-win64-portable.zip`, посчитает `dist\SHA256SUMS.txt` и (если установлен Inno Setup 6) соберёт установщик `dist\Obhod_setup-1.0.0.exe`.

---

## Модель веток и публикаций на GitHub

* `main` — всегда стабильная, проверенная ветка (`cargo clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace`).
* `backup/stage-1-dpi-core` .. `backup/stage-5-release` — параллельные резервные ветки на конец каждого этапа.
* Аннотированные теги `v0.1.0-stage1` .. `v0.4.0-stage4` и релиз `v1.0.0`.
* Шаблон GitHub Actions CI лежит в [docs/ci.yml.example](docs/ci.yml.example) (при необходимости скопируйте в `.github/workflows/ci.yml`).

---

## Благодарности и лицензия

* DPI-движок `zapret2` (`winws2.exe`, `WinDivert`, Lua-библиотеки): [bol-van/zapret2](https://github.com/bol-van/zapret2)
* Пресеты стратегий и списки: [Flowseal/zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube)
* Архитектурные идеи селективного NRPT/Smart-DNS и нативного Rust GUI: [confeden/Antigravity](https://github.com/confeden/Antigravity)

Лицензия: [MIT](LICENSE).
