<div align="center">

<img src="assets/logo.png" width="136" height="136" alt="Obhod Logo" />

# Obhod

**Discord (чат + голос), Apex Legends, YouTube и Google Antigravity из России**  
*Полностью бесплатно · Без VPN · Нулевой рост пинга (`+0 мс`) · Всё настроено «из коробки»*

<br/>

<a href="https://github.com/sinn0n/obhod/releases/latest/download/Obhod_setup.exe">
  <img src="assets/download-button.svg" alt="Скачать Obhod для Windows" width="380" />
</a>

<br/><br/>

[Портативная версия (.zip, без установки)](https://github.com/sinn0n/obhod/releases/latest/download/Obhod-win64-portable.zip) · [Все релизы и SHA-256](https://github.com/sinn0n/obhod/releases/latest) · [Архитектура](ARCHITECTURE.md) · [История версий](CHANGELOG.md)

</div>

---

## Установка за 1 минуту (ничего донастраивать не нужно)

1. Нажмите большую кнопку **«Скачать Obhod для Windows»** выше — сразу начнётся загрузка `Obhod_setup.exe`.
2. Запустите `Obhod_setup.exe` и нажимайте **«Далее → Установить»**.  
   Установщик сам сделает всё необходимое:
   * добавит папку `Obhod` в исключения Windows Defender (чтобы антивирус не удалил драйвер),
   * установит фоновую службу `ObhodService` (дальше программа работает **без ежедневных окон прав администратора**),
   * включит иконку в трее и сразу запустит обход.
3. Готово! Можно сразу открывать **Discord**, **Apex Legends**, **YouTube** и **Antigravity**.  
   *Если у вашего провайдера что-то не открылось с первого раза — нажмите в окне одну кнопку **«Подобрать режим под мой интернет»** (15–30 секунд), программа сама найдёт и запомнит лучшую настройку.*

> **Если выбрали портативный `.zip` вместо установщика:** распакуйте архив в папку без русских букв (например, `C:\Obhod`), запустите `obhod-ui.exe` и нажмите большую синюю кнопку **«УСТАНОВИТЬ И ВКЛЮЧИТЬ (1 КЛИК)»**.

---

## Почему не растёт пинг и как это работает

| Сервис | Как работает внутри `Obhod` | Влияние на пинг |
|---|---|---|
| **Apex Legends** | Прямое соединение через вашего провайдера (`zapret2 / winws2`). Обрабатываются только первые 2–3 пакета подключения (`--out-range=-n2/-n3`) и только нужные подсети EA/Cloudflare/AWS. Во время запущенного матча работает **Game-Safe Guard** (не даёт перезапускать сеть посреди игры). | **`+0 мс`** |
| **Discord** | Прямой маршрут для чата, картинок и голосовых каналов UDP + безопасное обновление нужных записей в `hosts`. | **`+0 мс`** |
| **YouTube и свои игры** | Прямой обход + профиль `YouTube WS`. Во вкладке **«Мои игры и сайты»** можно выбрать любую запущенную игру и в 1 клик добавить её в обход или в исключения. | **`+0 мс`** |
| **Google Antigravity** | Изолированный сетевой контур (Windows NRPT + бесплатный HTTP/2 DoH Smart-DNS `dns.dns-ai.ru` + локальный прокси `127.0.0.1:53129` без расшифровки TLS). Идёт **только 3 домена Google** — игры и Discord туда вообще не попадают. | **`+0 мс` для игр** |

* **Все российские сервисы** (банки, Госуслуги, Ozon, WB, Яндекс, VK и загрузки Steam) уже добавлены в исключения — ничего не сломается и не затормозит.
* **Автофикс при каждом включении:** если вчерашняя стратегия перестала пробивать провайдера или залип драйвер `WinDivert`, программа сама это заметит и починит при старте.
* **Минимум ресурсов:** нативное приложение на Rust (без Electron), свёрнутое в трей ест **< 15 МБ ОЗУ** и не снижает FPS в играх.

---

## Частые вопросы (FAQ)

### Антивирус ругается на `WinDivert64.sys` — это вирус?
Нет. `WinDivert64.sys` и `winws2.exe` — официальные открытые компоненты из [bol-van/zapret2](https://github.com/bol-van/zapret2) и [Flowseal/zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube). Перед каждым запуском `Obhod` автоматически сверяет **SHA-256** всех 37 файлов по [checksums.sha256](bundle/zapret/checksums.sha256). Если антивирус всё же удалил файл, нажмите во вкладке **«Диагностика» → «Добавить папку в исключения Windows Defender»** или добавьте папку программы в исключения вручную.

### В Apex Legends ругается античит (Easy Anti-Cheat)
1. Домены античита уже исключены из фильтрации по умолчанию.
2. Если EAC всё равно закапризничал на конкретном ПК — нажмите правой кнопкой по значку щита в трее → **«Пауза DPI (для античита EAC)»** (`WinDivert` полностью выгрузится из памяти Windows).

### В Discord бесконечная загрузка или не пускает в голос
Нажмите в карточке **Discord → «Очистить кэш Discord»** или во вкладке **«Главная» → «Подобрать режим под мой интернет»**.

### Ошибка `403 Not Eligible` в Google Antigravity
`Obhod` обеспечивает чистый сетевой маршрут без изменения файлов самой программы Antigravity. Если Google отклоняет сам **российский аккаунт Google** (`403 Not Eligible`), используйте отдельный аккаунт Google с поддерживаемым регионом — либо оставьте включённой опцию «Уступать порты внешнему AI Unlocker» (в настройках включена по умолчанию) для мирной совместной работы.

### Как полностью удалить программу и вернуть сеть как было?
Откройте **«Параметры Windows → Приложения → Obhod → Удалить»** (деинсталлятор сам выполнит полный откат: остановит и удалит `WinDivert`, почистит наш блок в `hosts` и удалит наши правила `NRPT`). То же самое делает кнопка **«Полный откат всех правил»** на вкладке «Диагностика».

---

## Статус этапов и резервные ветки

| Этап | Содержание | Статус | Резервная ветка | Тег |
|---|---|---|---|---|
| **Этап 1** | Cargo workspace, SHA-256 проверка `zapret2`, компилятор стратегий, безопасный `hosts`, выгрузка `WinDivert` | Готово | `backup/stage-1-dpi-core` | `v0.1.0-stage1` |
| **Этап 2** | Автоподбор под провайдера, TLS-SNI/STUN пинг, 7-точечная диагностика, автофикс и `Game-Safe Guard` | Готово | `backup/stage-2-autofix` | `v0.2.0-stage2` |
| **Этап 3** | Контур Antigravity (Windows NRPT, HTTP/2 DoH Smart-DNS, HTTP CONNECT прокси без MITM, совместимость с AI Unlocker) | Готово | `backup/stage-3-antigravity` | `v0.3.0-stage3` |
| **Этап 4** | Фоновая служба Windows (SCM), Named Pipe IPC, нативное окно `eframe/egui`, иконка в трее и автозапуск | Готово | `backup/stage-4-gui-tray` | `v0.4.0-stage4` |
| **Этап 5** | Горячие обновления с GitHub + зеркало jsDelivr CDN, установщик `Obhod_setup.exe`, логотип и нулевая настройка | Готово | `backup/stage-5-release` | `v1.0.2` |

---

<details>
<summary><b>Для разработчиков: сборка из исходников, CLI-команды и структура проекта</b></summary>

### Требования для сборки
* Windows 10/11 (x64)
* Rust (`x86_64-pc-windows-gnu` + MinGW-w64 **или** `x86_64-pc-windows-msvc` + Visual Studio Build Tools)
* Опционально: Inno Setup 6 (`ISCC.exe`) для компиляции `Obhod_setup.exe`

```powershell
git clone https://github.com/sinn0n/obhod.git
cd obhod
```

### Основные команды (`run.cmd`)

```cmd
.\run.cmd test            :: Все unit и integration тесты
.\run.cmd verify          :: Проверка SHA-256 всех 37 файлов zapret2 и 6 стратегий
.\run.cmd ui              :: Запуск окна и трея (dev-сборка)
.\run.cmd daemon          :: Запуск локального IPC-демона (с UAC)
.\run.cmd diagnose        :: 7-точечная самодиагностика и замер пинга
.\run.cmd smart-dns       :: Проверка пула Smart-DNS (HTTP/2 DoH + UDP)
.\run.cmd auto-test       :: Автоподбор стратегии под провайдера
.\run.cmd update-configs  :: Горячее обновление стратегий и списков с GitHub / jsDelivr
.\run.cmd check-updates   :: Проверка нового релиза (с ETag-кэшем)
.\run.cmd rollback        :: Полный откат (WinDivert + hosts + NRPT + DNS)
```

### Сборка релиза (`Obhod_setup.exe` + `Obhod-win64-portable.zip`)

```powershell
powershell -ExecutionPolicy Bypass -File .\installer\build-release.ps1 -Version 1.0.1
```

Шаблон GitHub Actions CI лежит в [docs/ci.yml.example](docs/ci.yml.example).

</details>

---

### Благодарности и лицензия

* DPI-движок `zapret2`: [bol-van/zapret2](https://github.com/bol-van/zapret2)
* Пресеты стратегий и списки: [Flowseal/zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube)
* Архитектурные идеи селективной маршрутизации NRPT/DoH: [confeden/Antigravity](https://github.com/confeden/Antigravity)

Распространяется по лицензии [MIT](LICENSE).
