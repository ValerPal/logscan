"""Модуль настройки логирования.

Два режима:
- только stderr (по умолчанию, --log не задан);
- stderr + файл (--log [PATH]).

Если --log указан без пути, имя генерируется как
logs/YYMMDD_HH_MM_logscan.log. Файл ротируется (10 МБ × 5).
"""

from __future__ import annotations

import argparse
import logging
import sys
from datetime import datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path

# Каталог по умолчанию для автогенерируемых логов.
# Если нужен другой (например, 'log'), поменяйте здесь.
DEFAULT_LOG_DIR = Path('logs')
LOG_PREFIX = 'logscan'

MAX_BYTES = 10 * 1024 * 1024   # 10 МБ
BACKUP_COUNT = 5

LOG_FORMAT = '%(asctime)s %(levelname)s %(name)s: %(message)s'
LOG_DATEFMT = '%Y-%m-%d %H:%M:%S'

# Sentinel: означает "--log без значения" (argparse const).
AUTO = '__AUTO__'


def _generate_log_path(log_dir: Path) -> Path:
    """logs/YYMMDD_HH_MM_logscan.log"""
    ts = datetime.now().strftime('%y%m%d_%H_%M')
    return log_dir / f'{ts}_{LOG_PREFIX}.log'


def resolve_log_path(log_spec: str | None) -> Path | None:
    """
    Превращает значение --log в конкретный путь.

    None   -> None (файл не нужен)
    AUTO   -> logs/YYMMDD_HH_MM_logscan.log
    'PATH' -> Path(PATH)
    """
    if log_spec is None:
        return None
    if log_spec == AUTO:
        return _generate_log_path(DEFAULT_LOG_DIR)
    return Path(log_spec)


def setup_logging(
    verbose: bool = False,
    log_spec: str | None = None,
) -> Path | None:
    """
    Настраивает корневой логгер.

    Всегда добавляет StreamHandler(stderr).
    Если log_spec не None — добавляет RotatingFileHandler
    (родительские каталоги создаются автоматически).

    Возвращает путь к лог-файлу (для печати пользователю) или None.
    """
    level = logging.DEBUG if verbose else logging.INFO
    formatter = logging.Formatter(LOG_FORMAT, LOG_DATEFMT)

    handlers: list[logging.Handler] = []

    console = logging.StreamHandler(sys.stderr)
    console.setFormatter(formatter)
    handlers.append(console)

    log_path = resolve_log_path(log_spec)
    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(
            log_path,
            maxBytes=MAX_BYTES,
            backupCount=BACKUP_COUNT,
            encoding='utf-8',
        )
        file_handler.setFormatter(formatter)
        handlers.append(file_handler)

    # force=True: заменить уже установленные хендлеры (важно для тестов
    # и для повторного вызова main()).
    logging.basicConfig(level=level, handlers=handlers, force=True)
    return log_path


def add_log_argument(parser: argparse.ArgumentParser) -> None:
    """Добавляет --log к существующему ArgumentParser."""
    parser.add_argument(
        '--log',
        nargs='?',
        const=AUTO,
        default=None,
        metavar='PATH',
        help=(
            'Дублировать логи в файл. Без PATH: '
            f'{DEFAULT_LOG_DIR}/YYMMDD_HH_MM_{LOG_PREFIX}.log'
        ),
    )