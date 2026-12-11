"""Log scanner — точка входа.

Два режима:
  CLI   — python main.py -log-file <path> -api-key <key> -output <file>
                            [-format csv|json] [-vt-limit N] [-verbose]
  Бот   — python main.py --tgbot -api-key <key> [-verbose]

Вся работа со сканером — в modules/scanner.run_scan(). Здесь — только
argparse, логирование, сборка зависимостей и печать сводки.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
import time
from pathlib import Path

log = logging.getLogger('logscan')


def configure_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        stream=sys.stderr,
        format='%(asctime)s %(levelname)s %(name)s: %(message)s',
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog='logscan',
        description='Сканер логов: IPv4/IPv6/SHA256 → локальная база → '
                    'VirusTotal → отчёт (CSV/JSON) или Telegram-бот.',
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        '--log-file', dest='log_file', type=Path,
        help='Путь к лог-файлу сервера для сканирования (CLI-режим)',
    )
    parser.add_argument(
        '--api-key', dest='api_key', type=str, default=None,
        help="Ключ VirusTotal или 'mock' для offline-режима",
    )
    parser.add_argument(
        '--output', dest='output', type=str, default=None,
        help="Путь к файлу отчёта или '-' для stdout (CLI-режим)",
    )
    parser.add_argument(
        '--format', dest='fmt', choices=('csv', 'json'), default='csv',
        help='Формат отчёта (CLI-режим)',
    )
    parser.add_argument(
        '--vt-limit', dest='vt_limit', type=int, default=480,
        help='Мягкий лимит проверок VirusTotal за прогон (CLI-режим). '
             '0 — без лимита (не рекомендуется на public-ключе)',
    )
    parser.add_argument(
        '--verbose', dest='verbose', action='store_true',
        help='Подробный вывод (уровень DEBUG)',
    )
    parser.add_argument(
        '--tgbot', dest='tgbot', action='store_true',
        help='Запустить Telegram-бота вместо CLI-сканирования',
    )
    return parser.parse_args(argv)


def _require(args: argparse.Namespace, name: str, hint: str) -> None:
    if getattr(args, name) in (None, ''):
        print(f'❌ Не задан --{name.replace("_", "-")}: {hint}',
              file=sys.stderr)
        sys.exit(2)


def _print_summary(result, output: str) -> None:
    """Печать сводки CLI-прогона в stdout."""
    stats = result.filtered.get('stats', {})
    by: dict[str, int] = {}
    for r in result.vt_results:
        by[r['verdict']] = by.get(r['verdict'], 0) + 1

    print('', file=sys.stderr)
    print('─' * 60, file=sys.stderr)
    print('📊 Итоги сканирования', file=sys.stderr)
    print('─' * 60, file=sys.stderr)
    print(
        f"  Находок по базе:  pending={stats.get('pending', 0)}, "
        f"trusted={stats.get('trusted', 0)}, "
        f"already={stats.get('already_checked', 0)}, "
        f"system={stats.get('system_app', 0)}",
        file=sys.stderr,
    )
    print(
        f"  VirusTotal:       malicious={by.get('malicious', 0)}, "
        f"suspicious={by.get('suspicious', 0)}, "
        f"clean={by.get('clean', 0)}, "
        f"not_found={by.get('not_found', 0)}, "
        f"quota_exceeded={by.get('quota_exceeded', 0)}, "
        f"error={by.get('error', 0)}, "
        f"cancelled={by.get('cancelled', 0)}",
        file=sys.stderr,
    )
    if result.report_path is not None and output != '-':
        print(f'  Отчёт:            {result.report_path}', file=sys.stderr)

    if result.pending_count > 0 and result.resume_at is not None:
        print(
            f'\n⚠️  {result.pending_count} индикаторов не проверено '
            f'(квота VT).\n'
            f'   Сессия сохранена, будет подхвачена при повторном запуске\n'
            f'   той же команды после {result.resume_at:%Y-%m-%d %H:%M} UTC.',
            file=sys.stderr,
        )
    print('─' * 60, file=sys.stderr)


def _make_cli_progress():
    """Progress_cb для CLI: печатает стадии и прогресс VT в stderr."""
    last_emit = {'t': 0.0}

    def cb(stage: str, done: int = 0, total: int = 0,
           extra: dict | None = None) -> None:
        now = time.monotonic()
        if stage == 'parsing':
            print('🔍 Парсинг лога…', file=sys.stderr)
            last_emit['t'] = now
        elif stage == 'local_check':
            if extra:
                print(
                    f"🔎 Локальная проверка: pending={extra.get('pending', 0)}, "
                    f"trusted={extra.get('trusted', 0)}, "
                    f"already={extra.get('already_checked', 0)}, "
                    f"system={extra.get('system_app', 0)}",
                    file=sys.stderr,
                )
            last_emit['t'] = now
        elif stage == 'vt':
            if now - last_emit['t'] >= 5.0 or done == total:
                print(f'🌐 VirusTotal: {done}/{total}', file=sys.stderr)
                last_emit['t'] = now
        elif stage == 'report':
            print('📝 Генерация отчёта…', file=sys.stderr)
            last_emit['t'] = now

    return cb


def run_cli(args: argparse.Namespace) -> int:
    # --- зависимости ---
    from modules.local_check import (
        LocalStore, TrustedRangesManager, load_system_hashes_from_file,
    )
    from modules.scanner import run_scan, ScanCancelled

    # --- валидация CLI-аргументов ---
    _require(args, 'api_key', "укажите ключ VT или 'mock'")
    _require(args, 'log_file', 'путь к лог-файлу сервера')
    _require(args, 'output', "путь к файлу отчёта или '-' для stdout")

    log_file = Path(args.log_file)
    # Файл может не существовать при resume — там читается только ключ сессии.
    # Проверяем наличие только в первом прогоне; если файла нет и сессии нет,
    # run_scan поднимет FileNotFoundError.
    if not log_file.is_file():
        log.warning(
            'Файл %s не найден — попробуем найти незавершённую сессию',
            log_file,
        )

    store = LocalStore(Path('data/local_store.json'))
    load_system_hashes_from_file(store)

    trusted = TrustedRangesManager(store)
    trusted.start()

    progress_cb = _make_cli_progress() if not args.verbose else _make_cli_progress()
    # (в verbose-режиме логи DEBUG и так подробные; прогресс оставляем
    #  тем же, чтобы видеть этапы без разбора логов)

    try:
        result = run_scan(
            log_file=log_file,
            api_key=args.api_key,
            output=args.output,
            fmt=args.fmt,
            store=store,
            trusted=trusted,
            vt_limit=None if args.vt_limit == 0 else args.vt_limit,
            progress_cb=progress_cb,
        )
    except FileNotFoundError as exc:
        log.error('Лог-файл не найден и незавершённой сессии нет: %s', exc)
        return 1
    except ValueError as exc:
        log.error('Ошибка конфигурации: %s', exc)
        return 2
    except ScanCancelled:
        log.warning('Сканирование отменено')
        return 130
    except KeyboardInterrupt:
        log.warning('Прервано пользователем')
        return 130
    finally:
        trusted.stop()

    _print_summary(result, args.output)
    return 0


def run_tgbot_mode(args: argparse.Namespace) -> int:
    if not args.api_key:
        print("❌ Не задан --api-key: укажите ключ VT или 'mock'",
              file=sys.stderr)
        return 2

    from modules.tgbot import config_from_env, run_bot

    try:
        config = config_from_env(args.api_key)
    except SystemExit as exc:
        # config_from_env уже напечатал инструкцию
        return int(exc.code) if isinstance(exc.code, int) else 1

    try:
        asyncio.run(run_bot(config))
    except KeyboardInterrupt:
        log.info('Бот остановлен пользователем')
    return 0


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    configure_logging(args.verbose)

    # .env подгружаем, если установлен python-dotenv
    try:
        from dotenv import load_dotenv
        load_dotenv()
    except ImportError:
        pass

    if args.tgbot:
        return run_tgbot_mode(args)
    return run_cli(args)


if __name__ == '__main__':
    sys.exit(main())