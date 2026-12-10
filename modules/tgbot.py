"""Telegram-бот — интерфейс управления сканером.

Гибридное получение лога:
  - /scan <path>     — файл на сервере;
  - отправка файла   — загружается во временный каталог и сканируется.

Доступ — один администратор, TG_ADMIN_ID в .env.
Логика скана — в modules/scanner.py (общая с CLI).

Запуск: python main.py --tgbot --api-key <VT_API_KEY>
"""

from __future__ import annotations

import asyncio
import logging
import os
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from aiogram import BaseMiddleware, Bot, Dispatcher, F, Router
from aiogram.client.default import DefaultBotProperties
from aiogram.enums import ParseMode
from aiogram.filters import Command, CommandObject
from aiogram.types import FSInputFile, Message

from .local_check import LocalStore, TrustedRangesManager
from .scanner import (
    run_scan, next_midnight_utc, ScanResult, ScanCancelled,
)

log = logging.getLogger(__name__)


# --- Конфигурация ---------------------------------------------------------

@dataclass
class BotConfig:
    token: str
    admin_id: int
    api_key: str                  # приходит из --api-key (main.py)
    store: LocalStore
    trusted: TrustedRangesManager
    vt_limit: int = 480
    output_dir: Path = Path('output')
    fmt: str = 'csv'
    progress_interval: float = 5.0
    max_resume_attempts: int = 5
    max_upload_mb: int = 20


def config_from_env(api_key: str) -> BotConfig:
    """
    Собирает BotConfig из переменных окружения.

    api_key — обязательный аргумент, передаётся из main.py
    (значение --api-key). В .env его нет.
    """
    token = (os.getenv('TG_BOT_TOKEN') or '').strip()
    admin_raw = (os.getenv('TG_ADMIN_ID') or '').strip()

    errors: list[str] = []
    if not token:
        errors.append('TG_BOT_TOKEN не задан (получить у @BotFather: /newbot)')
    if not admin_raw:
        errors.append(
            'TG_ADMIN_ID не задан\n'
            '     Узнать свой user_id: отправьте /start боту @userinfobot'
        )
    if not api_key:
        errors.append(
            'API-ключ VirusTotal не передан\n'
            '     Передайте --api-key <ключ> или --api-key mock'
        )

    if errors:
        raise SystemExit(
            '❌ Не удалось загрузить конфигурацию:\n\n  - '
            + '\n  - '.join(errors)
            + '\n\n📄 Создайте .env (кроме --api-key):\n'
              '   cp .env.example .env\n'
              '   и заполните значения.\n'
        )

    try:
        admin_id = int(admin_raw)
    except ValueError:
        raise SystemExit(
            f'❌ TG_ADMIN_ID должен быть числом, получено: {admin_raw!r}'
        )

    store = LocalStore(Path(os.getenv('LOCAL_STORE_PATH', 'data/local_store.json')))
    return BotConfig(
        token=token,
        admin_id=admin_id,
        api_key=api_key,
        store=store,
        trusted=TrustedRangesManager(store),
        vt_limit=int(os.getenv('VT_LIMIT', '480')),
        output_dir=Path(os.getenv('OUTPUT_DIR', 'output')),
        fmt=os.getenv('REPORT_FORMAT', 'csv').lower(),
    )


# --- Активные задачи ------------------------------------------------------

@dataclass
class ActiveScan:
    chat_id: int
    log_file: str
    status_msg_id: int
    cancel: threading.Event = field(default_factory=threading.Event)
    task: asyncio.Task | None = None


_active: dict[int, ActiveScan] = {}
_resume_attempts: dict[str, int] = {}


def _is_active(chat_id: int) -> bool:
    a = _active.get(chat_id)
    return a is not None and a.task is not None and not a.task.done()


def _new_output(config: BotConfig, prefix: str = 'report') -> Path:
    config.output_dir.mkdir(parents=True, exist_ok=True)
    return config.output_dir / f"{prefix}_{int(time.time())}.{config.fmt}"


def _format_progress(stage: str, done: int = 0, total: int = 0, extra: dict | None = None,) -> str:
    if stage == 'parsing':
        return '🔍 Парсинг лога…'
    if stage == 'local_check':
        if extra:
            return (
                f"🔎 Проверка по базе: pending={extra.get('pending', 0)}, "
                f"trusted={extra.get('trusted', 0)}, "
                f"already={extra.get('already_checked', 0)}"
            )
        return '🔎 Проверка по базе…'
    if stage == 'vt':
        return f'🌐 VirusTotal: {done}/{total}' if total else '🌐 VirusTotal…'
    if stage == 'report':
        return '📝 Генерация отчёта…'
    return f'⏳ {stage}'


# --- Ядро: run_scan с прогрессом и отменой --------------------------------

async def _run_scan_with_progress(
    bot: Bot,
    chat_id: int,
    log_file: str,
    status_msg_id: int,
    config: BotConfig,
    cancel: threading.Event,
    output: Path,
) -> ScanResult:
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue = asyncio.Queue()

    def progress_cb(stage, done=0, total=0, extra=None):
        loop.call_soon_threadsafe(queue.put_nowait, (stage, done, total, extra))

    scan_future = asyncio.to_thread(
        run_scan,
        log_file=log_file, api_key=config.api_key,
        output=output, fmt=config.fmt,
        store=config.store, trusted=config.trusted,
        vt_limit=config.vt_limit,
        cancel_event=cancel, progress_cb=progress_cb,
    )

    async def consume():
        last_edit = 0.0
        while True:
            try:
                item = await asyncio.wait_for(queue.get(), timeout=1.0)
            except asyncio.TimeoutError:
                continue
            if item is None:
                return
            stage, done, total, extra = item
            now = time.monotonic()
            if now - last_edit >= config.progress_interval:
                try:
                    await bot.edit_message_text(
                        _format_progress(stage, done, total, extra),
                        chat_id=chat_id, message_id=status_msg_id,
                    )
                except Exception:
                    pass
                last_edit = now

    consumer = asyncio.create_task(consume())
    try:
        return await scan_future
    finally:
        queue.put_nowait(None)
        try:
            await asyncio.wait_for(consumer, timeout=2.0)
        except asyncio.TimeoutError:
            consumer.cancel()


# --- Middleware whitelist -------------------------------------------------

class WhitelistMiddleware(BaseMiddleware):
    def __init__(self, admin_id: int):
        self.admin_id = admin_id

    async def __call__(self, handler, event, data):
        user = data.get('event_from_user')
        if user is None:
            return await handler(event, data)
        if user.id != self.admin_id:
            if isinstance(event, Message):
                try:
                    await event.answer(
                        f"⛔ Доступ закрыт.\nВаш ID: <code>{user.id}</code>\n"
                        f"Добавьте его в TG_ADMIN_ID в .env",
                        parse_mode=ParseMode.HTML,
                    )
                except Exception:
                    pass
            return None
        return await handler(event, data)


# --- Хендлеры -------------------------------------------------------------

def _make_router(config: BotConfig) -> Router:
    router = Router()
    router.message.middleware(WhitelistMiddleware(config.admin_id))

    @router.message(Command('start'))
    async def cmd_start(msg: Message):
        await msg.answer(
            '👋 Привет!\n\n'
            'Отправьте /help для списка команд.\n'
            'Пример: <code>/scan /var/log/app.log</code>',
            parse_mode=ParseMode.HTML,
        )

    @router.message(Command('help'))
    async def cmd_help(msg: Message):
        await msg.answer(
            '📚 <b>Доступные команды:</b>\n\n'
            '<b>Сканирование:</b>\n'
            '  /scan &lt;путь&gt; — анализ файла на сервере\n'
            '  Отправьте файл документом — загружу и обработаю\n\n'
            '  /status — статус активного сканирования\n'
            '  /cancel — прервать сканирование\n\n'
            '<b>Прочее:</b>\n'
            '  /help — эта справка\n'
            '  /start — начало работы',
            parse_mode=ParseMode.HTML,
        )

    @router.message(Command('scan'))
    async def cmd_scan(msg: Message, command: CommandObject):
        if _is_active(msg.chat.id):
            await msg.answer('⚠️ Сканирование уже идёт. /status, /cancel')
            return
        if not command.args:
            await msg.answer(
                '📄 Использование:\n'
                '  /scan &lt;путь к логу&gt;\n'
                'Или отправьте файл документом.',
                parse_mode=ParseMode.HTML,
            )
            return
        path = Path(command.args.strip())
        if not path.is_file():
            await msg.answer(f'❌ Файл не найден: <code>{path}</code>',
                             parse_mode=ParseMode.HTML)
            return
        await _start_scan(msg, str(path.resolve()), config)

    @router.message(Command('status'))
    async def cmd_status(msg: Message):
        active = _active.get(msg.chat.id)
        if active is None or active.task is None or active.task.done():
            sessions = config.store.list_sessions()
            if sessions:
                lines = [
                    f"  • <code>{s['id']}</code> — "
                    f"{Path(s['log_file']).name} (осталось {s['remaining']})"
                    for s in sessions
                ]
                await msg.answer(
                    'ℹ️ Активного сканирования нет.\n\n'
                    '📋 Незавершённые сессии (возобновятся в 00:05 UTC):\n'
                    + '\n'.join(lines),
                    parse_mode=ParseMode.HTML,
                )
            else:
                await msg.answer('ℹ️ Активного сканирования нет.')
            return
        await msg.answer(
            f"🔍 Активное сканирование:\n"
            f"  Файл: <code>{active.log_file}</code>\n"
            f"  Отмена: /cancel",
            parse_mode=ParseMode.HTML,
        )

    @router.message(Command('cancel'))
    async def cmd_cancel(msg: Message):
        active = _active.get(msg.chat.id)
        if active is None or active.task is None or active.task.done():
            await msg.answer('ℹ️ Нет активного сканирования.')
            return
        active.cancel.set()
        await msg.answer('🚫 Отмена запрошена, останавливаюсь после текущих запросов…')

    @router.message(F.document)
    async def on_document(msg: Message):
        if _is_active(msg.chat.id):
            await msg.answer('⚠️ Сканирование уже идёт.')
            return
        doc = msg.document
        if doc is None:
            return
        if doc.file_size and doc.file_size > config.max_upload_mb * 1024 * 1024:
            await msg.answer(f'❌ Файл больше {config.max_upload_mb} МБ.')
            return

        tmp_dir = Path(tempfile.mkdtemp(prefix='logscan_'))
        dest = tmp_dir / (doc.file_name or 'uploaded.log')

        status = await msg.answer(f'📥 Скачиваю {doc.file_name}…')
        try:
            await msg.bot.download(doc, destination=dest)
        except Exception as exc:
            log.exception('download failed')
            try:
                await msg.bot.edit_message_text(
                    f'❌ Ошибка скачивания: {exc}',
                    chat_id=msg.chat.id, message_id=status.message_id,
                )
            except Exception:
                pass
            return

        try:
            await _start_scan(msg, str(dest), config,
                              pre_msg_id=status.message_id)
        finally:
            try:
                dest.unlink()
                tmp_dir.rmdir()
            except OSError:
                pass

    return router


async def _start_scan(
    msg: Message,
    log_file: str,
    config: BotConfig,
    pre_msg_id: int | None = None,
):
    chat_id = msg.chat.id
    output = _new_output(config)

    if pre_msg_id is not None:
        status_msg_id = pre_msg_id
        try:
            await msg.bot.edit_message_text(
                f"⏳ Запускаю анализ: <code>{Path(log_file).name}</code>",
                chat_id=chat_id, message_id=status_msg_id,
                parse_mode=ParseMode.HTML,
            )
        except Exception:
            pass
    else:
        m = await msg.answer(
            f"⏳ Запускаю анализ: <code>{Path(log_file).name}</code>",
            parse_mode=ParseMode.HTML,
        )
        status_msg_id = m.message_id

    cancel = threading.Event()
    active = ActiveScan(
        chat_id=chat_id, log_file=log_file,
        status_msg_id=status_msg_id, cancel=cancel,
    )
    active.task = asyncio.current_task()
    _active[chat_id] = active

    try:
        result = await _run_scan_with_progress(
            bot=msg.bot, chat_id=chat_id, log_file=log_file,
            status_msg_id=status_msg_id, config=config,
            cancel=cancel, output=output,
        )
    except ScanCancelled:
        try:
            await msg.bot.edit_message_text(
                '🚫 Сканирование отменено.',
                chat_id=chat_id, message_id=status_msg_id,
            )
        except Exception:
            pass
        return
    except Exception as exc:
        log.exception('scan failed')
        try:
            await msg.bot.edit_message_text(
                f'❌ Ошибка: {exc}',
                chat_id=chat_id, message_id=status_msg_id,
            )
        except Exception:
            pass
        return
    finally:
        _active.pop(chat_id, None)

    # Итоговая сводка
    by: dict[str, int] = {}
    for r in result.vt_results:
        by[r['verdict']] = by.get(r['verdict'], 0) + 1
    stats = result.filtered.get('stats', {})
    try:
        await msg.bot.edit_message_text(
            f"✅ <b>Готово</b>\n\n"
            f"pending={stats.get('pending', 0)}, "
            f"trusted={stats.get('trusted', 0)}, "
            f"already={stats.get('already_checked', 0)}, "
            f"system={stats.get('system_app', 0)}\n\n"
            f"VT: malicious={by.get('malicious', 0)}, "
            f"suspicious={by.get('suspicious', 0)}, "
            f"clean={by.get('clean', 0)}, "
            f"not_found={by.get('not_found', 0)}, "
            f"quota={by.get('quota_exceeded', 0)}, "
            f"error={by.get('error', 0)}",
            chat_id=chat_id, message_id=status_msg_id,
            parse_mode=ParseMode.HTML,
        )
    except Exception:
        pass

    if output.is_file():
        try:
            await msg.bot.send_document(chat_id, FSInputFile(output))
        except Exception:
            log.exception('send_document failed')

    if result.pending_count > 0 and result.session_id:
        attempts = _resume_attempts.get(result.session_id, 1)
        if attempts >= config.max_resume_attempts:
            await msg.answer(
                f"⚠️ {result.pending_count} не проверено. Лимит "
                f"авто-возобновлений ({config.max_resume_attempts}). "
                f"Запустите /scan позже."
            )
        else:
            resume_at = result.resume_at or next_midnight_utc()
            await msg.answer(
                f"⏳ {result.pending_count} не проверено (квота VT).\n"
                f"Обновлённый отчёт придёт после {resume_at:%Y-%m-%d %H:%M} UTC."
            )
            asyncio.create_task(_schedule_resume(
                bot=msg.bot, chat_id=chat_id, log_file=log_file,
                resume_at=resume_at, config=config, attempt=attempts + 1,
            ))


# --- Auto-resume ----------------------------------------------------------

async def _schedule_resume(
    bot: Bot,
    chat_id: int,
    log_file: str,
    resume_at: datetime,
    config: BotConfig,
    attempt: int,
):
    delay = max(5.0, (resume_at - datetime.now(timezone.utc)).total_seconds())
    log.info('resume %s через %.0f сек (attempt=%d)', log_file, delay, attempt)
    await asyncio.sleep(delay)

    if _is_active(chat_id):
        log.info('resume пропущен: пользователь сканирует вручную')
        return

    output = _new_output(config, prefix='report_resume')
    try:
        result = await asyncio.to_thread(
            run_scan,
            log_file=log_file, api_key=config.api_key,
            output=output, fmt=config.fmt,
            store=config.store, trusted=config.trusted,
            vt_limit=config.vt_limit,
        )
    except Exception as exc:
        log.exception('resume failed')
        try:
            await bot.send_message(chat_id, f'❌ Ошибка auto-resume: {exc}')
        except Exception:
            pass
        return

    if output.is_file():
        try:
            await bot.send_document(chat_id, FSInputFile(output))
        except Exception:
            log.exception('send_document failed')

    if result.pending_count > 0 and result.session_id:
        if attempt >= config.max_resume_attempts:
            await bot.send_message(
                chat_id,
                f"⚠️ Осталось {result.pending_count} не проверено. "
                f"Лимит авто-возобновлений исчерпан."
            )
        else:
            _resume_attempts[result.session_id] = attempt
            await bot.send_message(
                chat_id,
                f"⏳ Осталось {result.pending_count}, следующая попытка "
                f"завтра в 00:05 UTC (attempt {attempt + 1})."
            )
            asyncio.create_task(_schedule_resume(
                bot=bot, chat_id=chat_id, log_file=log_file,
                resume_at=next_midnight_utc(),
                config=config, attempt=attempt + 1,
            ))
    else:
        await bot.send_message(chat_id, '✅ Все индикаторы проверены.')


async def _resume_sessions_on_startup(bot: Bot, config: BotConfig):
    """После рестарта бота — восстановить запланированные resume."""
    sessions = config.store.list_sessions()
    if not sessions:
        return
    log.info('Найдено %d незавершённых сессий, планирую resume', len(sessions))
    resume_at = next_midnight_utc()
    for s in sessions:
        asyncio.create_task(_schedule_resume(
            bot=bot, chat_id=config.admin_id,
            log_file=s['log_file'], resume_at=resume_at,
            config=config, attempt=1,
        ))


# --- Точка входа ----------------------------------------------------------

async def run_bot(config: BotConfig):
    bot = Bot(
        token=config.token,
        default=DefaultBotProperties(parse_mode=ParseMode.HTML),
    )
    dp = Dispatcher()
    dp.include_router(_make_router(config))

    config.trusted.start()
    try:
        log.info('Бот запущен, admin_id=%d', config.admin_id)
        asyncio.create_task(_resume_sessions_on_startup(bot, config))
        await dp.start_polling(bot)
    finally:
        config.trusted.stop()
        await bot.session.close()