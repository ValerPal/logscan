# logscan

Сканер логов сервера. Извлекает IPv4, IPv6 и SHA256 из лог-файлов, фильтрует их по локальной базе (доверенные диапазоны, уже проверенные, системные приложения) и отправляет оставшиеся индикаторы в VirusTotal. Формирует отчёт в CSV или JSON. Управление — через CLI или Telegram-бота.

```text
лог ──► parse ──► local_check ──► VirusTotal ──► report
         IPv4/IPv6/    trusted?      4 req/min    CSV/JSON
         SHA256        already?      500/day
                       system?
```

При исчерпании дневной квоты Public API key VirusTotal непроверенные индикаторы сохраняются в сессию и **автоматически** проверяются после 00:05 UTC — пользователю приходит обновлённый отчёт. Сессия подхватывается и вручную: повторный запуск с тем же `--log-file` не перечитывает лог, а добивает остатки.

## Возможности

- **Извлечение индикаторов** — IPv4, IPv6 (с валидацией `ipaddress`), SHA256. Отсекаются версии пакетов (`v1.2.3.4`, `release: 1.2.3.4`), MAC-адреса, приватные диапазоны (RFC1918, loopback, link-local, CGNAT, multicast, ULA).
- **Локальная проверка** — доверенные диапазоны AWS/Google/Cloudflare (обновляются фоново), уже проверенные IP/хэши (с TTL), SHA256 системных приложений из `data/system_hashes.txt`.
- **VirusTotal** — бесплатный ключ (4 запроса/мин, 500/день), потокобезопасный rate limiter, ретраи с `Retry-After`, обработка `QuotaExceededError`, UTC-сброс квоты.
- **Отчёты** — CSV (`;`-разделитель + BOM, дружелюбен к Excel на Windows) или JSON (полный `raw_response`).
- **Telegram-бот** — `/scan`, загрузка файла, `/status`, `/cancel`, `/help`, авто-возобновление, прогресс в сообщении.
- **Crash-safe** — атомарная запись JSON и отчётов (tmp → fsync → replace), межпроцессный файловый лок.
- **Тесты** — `unittest`, 300+ кейсов, без сети.
- **Логирование** — по умолчанию в `stderr`; с `--log` — дополнительно в файл (ротация 10 МБ × 5).

## Установка

Требования: **python 3.10+**.

```bash
git clone <repo>
cd logscan

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

`.env` нужен **только для режима бота**. Для CLI можно сразу переходить к запуску, передав `--api-key` аргументом. Если планируете бота — скопируйте шаблон:

```bash
cp .env.example .env
# отредактируйте .env — TG_BOT_TOKEN и TG_ADMIN_ID
```

`.env` и `.venv/` в `.gitignore` — секреты и окружение не коммитятся.

### Ключ VirusTotal

Ключ **не хранится** в `.env`. Передаётся аргументом `--api-key`:

- Бесплатный ключ: https://www.virustotal.com → профиль → API key.
- Для offline-тестов: `--api-key mock` (сеть не используется).

## CLI

```bash
python3 main.py --log-file /var/log/app.log \
               --api-key <VT_KEY> \
               --output output/report.csv \
               --format csv
```

| Аргумент              | По умолчанию  | Описание                                                             |
| --------------------- | ------------- | -------------------------------------------------------------------- |
| `--log-file PATH`     | —             | Путь к лог-файлу (обязательно в CLI-режиме; в боте не нужен)         |
| `--api-key KEY`       | —             | Ключ VT или `mock` (обязательно в обоих режимах)                     |
| `--output PATH`       | —             | Файл отчёта или `-` для stdout (обязательно в CLI-режиме)            |
| `--format {csv,json}` | `csv`         | Формат отчёта                                                        |
| `--vt-limit N`        | `480`         | Мягкий лимит VT за прогон; `0` — без лимита                          |
| `--verbose`           | —             | DEBUG-логи                                                           |
| `--tgbot`             | —             | Режим Telegram-бота вместо сканирования                              |
| `--log [PATH]`        | — (выключено) | Дублировать логи в файл. Без `PATH`: `logs/YYMMDD_HH_MM_logscan.log` |

> **Путь в `--log`** может быть относительным (от текущего рабочего
> каталога, CWD) или абсолютным. Для `systemd`/`cron` указывайте
> абсолютный — иначе лог уйдёт в `$HOME` или `/`.

Пример с `stdout`:

```bash
python3 main.py --log-file serv.log --api-key mock --output - --format json | jq .
```

### Коды возврата

| Код   | Значение                                             |
| ----- | ---------------------------------------------------- |
| `0`   | Успех (даже если есть `quota_exceeded` — это штатно) |
| `1`   | Ошибка выполнения (файл не найден, VT упал)          |
| `2`   | Ошибка аргументов                                    |
| `130` | Прервано (`Ctrl+C`)                                  |

## Telegram-бот

```bash
python3 main.py --tgbot --api-key <VT_KEY>
```

Перед первым запуском: `cp .env.example .env` и заполнить
`TG_BOT_TOKEN` (у [@BotFather](https://t.me/BotFather) → `/newbot`) и
`TG_ADMIN_ID` (у [@userinfobot](https://t.me/userinfobot) → `/start`).

### Команды

| Команда        | Описание                                          |
| -------------- | ------------------------------------------------- |
| `/start`       | Приветствие                                       |
| `/help`        | Список команд                                     |
| `/scan <path>` | Сканировать файл на сервере                       |
| *(файл)*       | Загрузить и сканировать лог (до 20 МБ)            |
| `/status`      | Активное сканирование или список ожидающих сессий |
| `/cancel`      | Прервать текущее сканирование                     |

### Whitelist

Доступ — **только** для `TG_ADMIN_ID` из `.env`. Другие пользователи получают отказ с указанием их `user_id` (отправьте `/start` боту **@userinfobot**, чтобы узнать свой).

### Авто-возобновление

Если за прогон часть индикаторов не проверилась из-за квоты VT:

1. Бот отправляет **частичный** отчёт + сообщение: «N не проверено, обновлённый отчёт придёт после <дата> 00:05 UTC».
2. В 00:05 UTC бот автоматически дозапускает проверку и присылает **полный** отчёт.
3. Если сессия не завершилась (бот упал, ключ отозван), она живёт  в `LocalStore` 7 дней и подхватится:
   - ботом при следующем старте (`list_sessions`);
   - вручную: `python3 main.py --log-file <тот же файл> ...` — лог не перечитывается, только добиваются остатки.

## Как это работает

### Локальная база (`data/local_store.json`)

Единый JSON-файл, атомарная запись под файловым локом:

```json
{
  "version": 1,
  "trusted_ranges": {
    "aws": {"updated_at": "…", "networks": ["52.94.0.0/22", …]}
  },
  "checked_ips":    {"8.8.8.8": {"verdict": "clean", "last_seen": "…", …}},
  "checked_hashes": {"a3f5…":   {"verdict": "malicious", …}},
  "system_hashes":  {"e3b0…":   {"app_name": "ls", "notes": "coreutils"}},
  "sessions":       {"abc123":  {"log_file": "/var/log/serv.log", …}}
}
```

**TTL / GC** — записи чистятся при старте:

| Тип              | TTL      | Почему                                       |
| ---------------- | -------- | -------------------------------------------- |
| `checked_ips`    | 30 дней  | IP перекупаются, C2 переезжает               |
| `checked_hashes` | 180 дней | Хэш привязан к содержимому, вердикт стабилен |
| `sessions`       | 7 дней   | После этого авто-resume уже не случится      |

### Доверенные диапазоны

AWS / Google Cloud / Cloudflare CIDR обновляются фоновым потоком раз в 24 часа. Первый запуск — из сети, дальше из кеша. При старте без сети — используются последние сохранённые. Проверка — через bisect по предвычисленным `(start, end)` (~11 сравнений на ~1500 диапазонов).

### Системные хэши (`data/system_hashes.txt`)

Plain-text, по строке на файл:

```text
# <sha256> <app_name> [<notes>...]
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  ls    coreutils
275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f  bash
```

- **Нет файла** → таблица не меняется.
- **Пустой файл** → таблица очищается (фильтр `system_app` отключён).
- **Есть содержимое** → полностью заменяет таблицу (файл — источник истины).

### Вердикты VT

На основе `last_analysis_stats`:

| Условие                                                       | Вердикт          |
| ------------------------------------------------------------- | ---------------- |
| `malicious >= 3`                                              | `malicious`      |
| `malicious >= 1` или `suspicious >= 2`                        | `suspicious`     |
| `malicious == 0`, `suspicious == 0`, есть harmless/undetected | `clean`          |
| HTTP 404                                                      | `not_found`      |
| Квота исчерпана                                               | `quota_exceeded` |
| Иная ошибка после ретраев                                     | `error`          |
| Отменено пользователем                                        | `cancelled`      |

Порог `malicious >= 3` снижает ложные срабатывания одиночных AV-движков.

## Отчёты

### CSV

- Разделитель `;` — дефолт Excel в русской/европейской локали.
- UTF-8 BOM (`utf-8-sig`) — чтобы Excel на Windows не портил кириллицу.
- 16 колонок: `indicator, indicator_type, status, verdict, malicious, suspicious, harmless, undetected, vt_last_analysis_date, log_timestamp, file_path, file_inode,  app_name, notes, error, raw_line`.
- `raw_response` в CSV **не пишется** (для JSON — пишется целиком).

### JSON

```json
{
  "version": 1,
  "scanner": "logscan",
  "generated_at": "2026-12-10T12:00:00+00:00",
  "summary": {
    "total_findings": 550,
    "by_status": {"clean": 400, "malicious": 5, "quota_exceeded": 50},
    "by_indicator_type": {"ipv4": 500, "sha256": 50},
    "local_check": {"pending": 550, "trusted": 0, "already_checked": 0, "system_app": 0}
  },
  "findings": [
    {
      "indicator": "45.155.205.233",
      "indicator_type": "ipv4",
      "status": "malicious",
      "verdict": "malicious",
      "malicious": 57,
      "suspicious": 3,
      "harmless": 4,
      "undetected": 6,
      "raw_line": "…",
      "raw_response": {"data": {"attributes": {…}}}
    }
  ]
}
```

**Сортировка** — по severity: `malicious > suspicious > error >
quota_exceeded > not_found > clean > unknown > system_app >
already_checked > trusted`. Для `already_checked` приоритет берётся
от `last_verdict`, чтобы старый «malicious» не утонул среди «clean».

**Дубли сохраняются**: один и тот же IP из разных файлов — разные
строки с разными `raw_line` и `file_path` (форензика).

## Логи

По умолчанию — только `stderr` (терминал, `journalctl`, окно `tmux`).
Флаг `--log` добавляет файл:

```bash
python3 main.py ... --log                    # logs/YYMMDD_HH_MM_logscan.log
python3 main.py ... --log /var/log/scan.log  # абсолютный путь
```

- Путь относительный — от текущего рабочего каталога (CWD), а не от
  `main.py`. В `systemd`/`cron` используйте абсолютный путь.
- Файл ротируется: 10 МБ × 5 бэкапов (`scan.log.1` … `.5`).
- Родительские каталоги создаются автоматически.

## Тесты

```bash
python3 -m unittest discover tests -v
```

Или по модулям:

```bash
python3 -m unittest tests.test_log_parser -v
python3 -m unittest tests.test_local_check -v
python3 -m unittest tests.test_virustotal -v
python3 -m unittest tests.test_report_generator -v
python3 -m unittest tests.test_scanner -v
python3 -m unittest tests.test_tgbot -v
python3 -m unittest tests.test_main -v
python3 -m unittest tests.test_get_log -v
```

Сеть не используется: `requests.Session.get` и `VirusTotalClient`
замоканы, тесты бота — на `MagicMock(spec=Message)`, `LocalStore`
живёт в `tempfile.mkdtemp`.

## Структура проекта

```text
logscan/
├── main.py                      # точка входа: argparse, CLI/бот, сводка
├── requirements.txt
├── .env.example                 # шаблон настроек бота
├── .gitignore                   # .env, .venv/, data/local_store.json, output/*, logs/*
├── README.md
│
├── modules/
│   ├── __init__.py
│   ├── log_parser.py            # IPv4/IPv6/SHA256 + timestamp + версии/приватные
│   ├── local_check.py           # LocalStore, TrustedRangesManager, LocalChecker
│   ├── virustotal.py            # клиент VT: rate limit, ретраи, UTC-reset
│   ├── report_generator.py      # CSV/JSON, merge, sort, атомарная запись
│   ├── scanner.py               # run_scan: orchestration + resume + cancel
│   ├── tgbot.py                 # aiogram 3: middleware, /scan, авто-resume
│   └── get_log.py               # настройка логирования (--log)
│
├── tests/
│   ├── __init__.py
│   ├── test_log_parser.py
│   ├── test_local_check.py
│   ├── test_virustotal.py
│   ├── test_report_generator.py
│   ├── test_scanner.py
│   ├── test_tgbot.py
│   ├── test_main.py
│   └── test_get_log.py
│
├── samples/
│   └── sample.log               # пример лога для проверки
│
├── data/
│   ├── local_store.json         # создаётся при первом запуске (gitignored)
│   └── system_hashes.txt        # опционально, вручную
│
├── logs/                        # runtime-логи сканера (gitignored)
│   └── .gitkeep
│
└── output/                      # runtime-отчёты (gitignored)
    └── .gitkeep
```

## Известные ограничения

- **Публичный ключ VT** — 4 запроса/мин, 500/день. 100 индикаторов
  ≈ 25 минут. Ускорить нельзя без Premium-ключа.
- **`LocalStore` — JSON, а не SQLite.** При 50k+ записей файл растёт
  до десятков МБ. Переход на SQLite — замена одного класса
  (`LocalStore`), интерфейс `get_*/upsert_*/is_*` сохранён намеренно.
- **Одновременная запись из двух процессов** — last-writer-wins
  на уровне `flush()`. Для `trusted_ranges` идемпотентно; для
  `checked_*` под нагрузкой бот+CLI может теряться `check_count`
  (не вердикт). Файловый лок защищает от порчи JSON, не от lost update.
- **`.gz` и ротация** (`serv.log.1`) не поддерживаются в `log_parser`.
  Glob и разворачивание архивов — задача `main.py` / внешних скриптов.
- **IPv6 не нормализуется** через `ipaddress.IPv6Address.compressed` —
  хранится как в логе (`2001:db8::1`). Для дедупликации используется
  `.lower()`, не каноническая форма.
- **`--log` относительно CWD.** Если запускаете бота из `systemd` или
  `cron`, указывайте абсолютный путь — иначе файл уйдёт в `$HOME` или `/`.

## Лицензия

MIT — используйте и модифицируйте свободно.
