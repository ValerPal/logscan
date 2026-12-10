"""Тесты для modules.tgbot.

Не требует ни сети, ни реального aiogram-бота: Message/Bot — MagicMock,
asyncio.sleep патчится, LocalStore живёт в tmp-каталоге.
"""

from __future__ import annotations

import asyncio
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

try:
    import aiogram  # noqa: F401
    HAS_AIOGRAM = True
except ImportError:
    HAS_AIOGRAM = False

if HAS_AIOGRAM:
    from modules import tgbot as tgbot_mod
    from modules.tgbot import (
        ActiveScan,
        BotConfig,
        WhitelistMiddleware,
        _format_progress,
        _is_active,
        _new_output,
        _resume_attempts,
        _resume_sessions_on_startup,
        _schedule_resume,
        config_from_env,
    )


# --- Хелперы --------------------------------------------------------------

def _make_msg(user_id: int, chat_id: int = 100, text: str = '') -> MagicMock:
    msg = MagicMock()
    msg.from_user = MagicMock(id=user_id)
    msg.chat = MagicMock(id=chat_id)
    msg.text = text
    msg.answer = AsyncMock(return_value=MagicMock(message_id=1))
    msg.bot = MagicMock()
    msg.bot.edit_message_text = AsyncMock()
    msg.bot.send_message = AsyncMock()
    msg.bot.send_document = AsyncMock()
    return msg


# --- config_from_env -----------------------------------------------------

@unittest.skipUnless(HAS_AIOGRAM, 'aiogram not installed')
class TestConfigFromEnv(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='tgbot_cfg_'))
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        for p in self.tmp.rglob('*'):
            try:
                p.unlink()
            except OSError:
                pass
        for p in sorted(self.tmp.rglob('*'), reverse=True):
            try:
                p.rmdir()
            except OSError:
                pass
        try:
            self.tmp.rmdir()
        except OSError:
            pass

    def _base_env(self) -> dict:
        return {
            'TG_BOT_TOKEN': '123:ABC',
            'TG_ADMIN_ID': '987654321',
            'LOCAL_STORE_PATH': str(self.tmp / 'store.json'),
        }

    def test_missing_token(self):
        env = self._base_env()
        env.pop('TG_BOT_TOKEN')
        with patch.dict(os.environ, env, clear=True):
            with self.assertRaises(SystemExit) as ctx:
                config_from_env('mock')
        self.assertIn('TG_BOT_TOKEN', str(ctx.exception.code))

    def test_missing_admin(self):
        env = self._base_env()
        env.pop('TG_ADMIN_ID')
        with patch.dict(os.environ, env, clear=True):
            with self.assertRaises(SystemExit) as ctx:
                config_from_env('mock')
        self.assertIn('TG_ADMIN_ID', str(ctx.exception.code))

    def test_missing_api_key(self):
        with patch.dict(os.environ, self._base_env(), clear=True):
            with self.assertRaises(SystemExit) as ctx:
                config_from_env('')
        self.assertIn('--api-key', str(ctx.exception.code))

    def test_non_int_admin(self):
        env = self._base_env()
        env['TG_ADMIN_ID'] = 'not-a-number'
        with patch.dict(os.environ, env, clear=True):
            with self.assertRaises(SystemExit) as ctx:
                config_from_env('mock')
        self.assertIn('TG_ADMIN_ID', str(ctx.exception.code))

    def test_success(self):
        with patch.dict(os.environ, self._base_env(), clear=True):
            cfg = config_from_env('real-key')
        self.assertEqual(cfg.token, '123:ABC')
        self.assertEqual(cfg.admin_id, 987654321)
        self.assertEqual(cfg.api_key, 'real-key')
        self.assertTrue(cfg.store.path == self.tmp / 'store.json')

    def test_optional_env(self):
        env = self._base_env()
        env['VT_LIMIT'] = '100'
        env['OUTPUT_DIR'] = str(self.tmp / 'out')
        env['REPORT_FORMAT'] = 'JSON'
        with patch.dict(os.environ, env, clear=True):
            cfg = config_from_env('mock')
        self.assertEqual(cfg.vt_limit, 100)
        self.assertEqual(cfg.output_dir, self.tmp / 'out')
        self.assertEqual(cfg.fmt, 'json')

    def test_defaults(self):
        with patch.dict(os.environ, self._base_env(), clear=True):
            cfg = config_from_env('mock')
        self.assertEqual(cfg.vt_limit, 480)
        self.assertEqual(cfg.fmt, 'csv')
        self.assertEqual(cfg.output_dir, Path('output'))

    def test_api_key_not_from_env(self):
        """VT_API_KEY в env игнорируется — ключ приходит аргументом."""
        env = self._base_env()
        env['VT_API_KEY'] = 'should-be-ignored'
        with patch.dict(os.environ, env, clear=True):
            cfg = config_from_env('from-arg')
        self.assertEqual(cfg.api_key, 'from-arg')


# --- _format_progress ----------------------------------------------------

@unittest.skipUnless(HAS_AIOGRAM, 'aiogram not installed')
class TestFormatProgress(unittest.TestCase):
    def test_parsing(self):
        self.assertIn('Парсинг', _format_progress('parsing', 0, 0, None))

    def test_local_check_with_extra(self):
        text = _format_progress('local_check', 0, 0, {
            'pending': 10, 'trusted': 5,
            'already_checked': 3, 'system_app': 2,
        })
        self.assertIn('pending=10', text)
        self.assertIn('trusted=5', text)
        self.assertIn('already=3', text)

    def test_local_check_without_extra(self):
        self.assertIn('Проверка по базе', _format_progress('local_check'))

    def test_vt_with_total(self):
        self.assertEqual(
            _format_progress('vt', 5, 100, None),
            '🌐 VirusTotal: 5/100',
        )

    def test_vt_without_total(self):
        self.assertIn('VirusTotal', _format_progress('vt', 0, 0, None))

    def test_report(self):
        self.assertIn('отчёт', _format_progress('report'))

    def test_unknown_stage(self):
        self.assertIn('custom', _format_progress('custom-stage'))


# --- _new_output ---------------------------------------------------------

@unittest.skipUnless(HAS_AIOGRAM, 'aiogram not installed')
class TestNewOutput(unittest.TestCase):
    def test_creates_dir_and_file(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: [p.unlink() for p in tmp.iterdir()] and tmp.rmdir())
        cfg = MagicMock(output_dir=tmp / 'reports', fmt='csv')
        path = _new_output(cfg)
        self.assertTrue(cfg.output_dir.is_dir())
        self.assertTrue(path.name.startswith('report_'))
        self.assertEqual(path.suffix, '.csv')

    def test_prefix(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: [p.unlink() for p in tmp.iterdir()] and tmp.rmdir())
        cfg = MagicMock(output_dir=tmp, fmt='json')
        path = _new_output(cfg, prefix='resume')
        self.assertTrue(path.name.startswith('resume_'))
        self.assertEqual(path.suffix, '.json')


# --- _is_active ----------------------------------------------------------

@unittest.skipUnless(HAS_AIOGRAM, 'aiogram not installed')
class TestIsActive(unittest.TestCase):
    def setUp(self):
        tgbot_mod._active.clear()
        self.addCleanup(tgbot_mod._active.clear)

    def test_not_active_if_no_entry(self):
        self.assertFalse(_is_active(1))

    def test_not_active_if_task_none(self):
        tgbot_mod._active[1] = ActiveScan(
            chat_id=1, log_file='x', status_msg_id=1,
        )
        self.assertFalse(_is_active(1))

    def test_active_if_task_alive(self):
        async def fake():
            await asyncio.sleep(10)
        loop = asyncio.new_event_loop()
        self.addCleanup(loop.close)
        task = loop.create_task(fake())
        self.addCleanup(task.cancel)
        tgbot_mod._active[1] = ActiveScan(
            chat_id=1, log_file='x', status_msg_id=1, task=task,
        )
        self.assertTrue(_is_active(1))

    def test_inactive_if_task_done(self):
        async def fake():
            return 1
        loop = asyncio.new_event_loop()
        self.addCleanup(loop.close)
        task = loop.create_task(fake())
        loop.run_until_complete(task)
        tgbot_mod._active[1] = ActiveScan(
            chat_id=1, log_file='x', status_msg_id=1, task=task,
        )
        self.assertFalse(_is_active(1))


# --- ActiveScan ----------------------------------------------------------

@unittest.skipUnless(HAS_AIOGRAM, 'aiogram not installed')
class TestActiveScan(unittest.TestCase):
    def test_default_cancel_is_unique(self):
        a = ActiveScan(chat_id=1, log_file='x', status_msg_id=1)
        b = ActiveScan(chat_id=1, log_file='x', status_msg_id=1)
        self.assertIsNot(a.cancel, b.cancel)
        self.assertFalse(a.cancel.is_set())

    def test_cancel_set(self):
        a = ActiveScan(chat_id=1, log_file='x', status_msg_id=1)
        a.cancel.set()
        self.assertTrue(a.cancel.is_set())


# --- WhitelistMiddleware -------------------------------------------------

@unittest.skipUnless(HAS_AIOGRAM, 'aiogram not installed')
class TestWhitelistMiddleware(unittest.IsolatedAsyncioTestCase):
    async def test_no_user_passes_through(self):
        mw = WhitelistMiddleware(admin_id=1)
        handler = AsyncMock(return_value='ok')
        result = await mw(handler, event=MagicMock(), data={})
        self.assertEqual(result, 'ok')
        handler.assert_awaited_once()

    async def test_admin_passes_through(self):
        mw = WhitelistMiddleware(admin_id=1)
        handler = AsyncMock(return_value='ok')
        data = {'event_from_user': MagicMock(id=1)}
        result = await mw(handler, event=MagicMock(), data=data)
        self.assertEqual(result, 'ok')
        handler.assert_awaited_once()

    async def test_non_admin_message_gets_reply(self):
        mw = WhitelistMiddleware(admin_id=1)
        handler = AsyncMock(return_value='ok')
        msg = _make_msg(user_id=999)
        data = {'event_from_user': MagicMock(id=999)}
        result = await mw(handler, event=msg, data=data)
        self.assertIsNone(result)
        handler.assert_not_awaited()
        msg.answer.assert_awaited_once()
        self.assertIn('999', msg.answer.call_args.args[0])

    async def test_non_admin_silently_dropped(self):
        """Non-Message events (например CallbackQuery) — без ответа."""
        from aiogram.types import CallbackQuery
        mw = WhitelistMiddleware(admin_id=1)
        handler = AsyncMock(return_value='ok')
        callback = MagicMock(spec=CallbackQuery)
        data = {'event_from_user': MagicMock(id=999)}
        result = await mw(handler, event=callback, data=data)
        self.assertIsNone(result)
        handler.assert_not_awaited()


# --- _schedule_resume ----------------------------------------------------

@unittest.skipUnless(HAS_AIOGRAM, 'aiogram not installed')
class TestScheduleResume(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tgbot_mod._active.clear()
        tgbot_mod._resume_attempts.clear()
        self.addCleanup(tgbot_mod._active.clear)
        self.addCleanup(tgbot_mod._resume_attempts.clear)

    async def test_future_resume_sleeps_delay(self):
        bot = MagicMock()
        bot.send_message = AsyncMock()
        bot.send_document = AsyncMock()
        cfg = MagicMock(vt_limit=480, fmt='csv', api_key='mock',
                        output_dir=Path('/tmp'), store=MagicMock(),
                        trusted=MagicMock())
        future = datetime.now(timezone.utc) + timedelta(seconds=100)

        with patch('modules.tgbot.asyncio.sleep', new=AsyncMock()) as mock_sleep, \
             patch('modules.tgbot.run_scan') as mock_scan, \
             patch('modules.tgbot._new_output',
                   return_value=Path('/tmp/report.csv')), \
             patch('modules.tgbot.FSInputFile', MagicMock()):
            mock_scan.return_value = MagicMock(
                pending_count=0, session_id=None,
            )
            await _schedule_resume(
                bot=bot, chat_id=1, log_file='/var/log/x.log',
                resume_at=future, config=cfg, attempt=1,
            )
        mock_sleep.assert_awaited_once()
        delay = mock_sleep.call_args.args[0]
        self.assertGreater(delay, 90)
        self.assertLess(delay, 110)

    async def test_past_resume_sleeps_minimum(self):
        bot = MagicMock()
        bot.send_message = AsyncMock()
        bot.send_document = AsyncMock()
        cfg = MagicMock(vt_limit=480, fmt='csv', api_key='mock',
                        output_dir=Path('/tmp'), store=MagicMock(),
                        trusted=MagicMock())
        past = datetime.now(timezone.utc) - timedelta(hours=1)

        with patch('modules.tgbot.asyncio.sleep', new=AsyncMock()) as mock_sleep, \
             patch('modules.tgbot.run_scan') as mock_scan, \
             patch('modules.tgbot._new_output',
                   return_value=Path('/tmp/report.csv')), \
             patch('modules.tgbot.FSInputFile', MagicMock()):
            mock_scan.return_value = MagicMock(pending_count=0, session_id=None)
            await _schedule_resume(
                bot=bot, chat_id=1, log_file='/x', resume_at=past,
                config=cfg, attempt=1,
            )
        # минимум 5 секунд, даже если resume уже давно прошёл
        self.assertEqual(mock_sleep.call_args.args[0], 5.0)

    async def test_skipped_when_active(self):
        bot = MagicMock()
        bot.send_message = AsyncMock()
        cfg = MagicMock()
        past = datetime.now(timezone.utc)

        # имитируем активную сессию
        loop = asyncio.get_running_loop()
        fut = loop.create_future()
        task = loop.create_task(asyncio.sleep(10))
        self.addCleanup(task.cancel)
        tgbot_mod._active[1] = ActiveScan(
            chat_id=1, log_file='/x', status_msg_id=1, task=task,
        )

        with patch('modules.tgbot.asyncio.sleep', new=AsyncMock()), \
             patch('modules.tgbot.run_scan') as mock_scan:
            await _schedule_resume(
                bot=bot, chat_id=1, log_file='/x', resume_at=past,
                config=cfg, attempt=1,
            )
        mock_scan.assert_not_called()

    async def test_all_done_sends_message(self):
        bot = MagicMock()
        bot.send_message = AsyncMock()
        bot.send_document = AsyncMock()
        cfg = MagicMock(vt_limit=480, fmt='csv', api_key='mock',
                        output_dir=Path('/tmp'), store=MagicMock(),
                        trusted=MagicMock())
        past = datetime.now(timezone.utc)

        with patch('modules.tgbot.asyncio.sleep', new=AsyncMock()), \
             patch('modules.tgbot.run_scan') as mock_scan, \
             patch('modules.tgbot._new_output',
                   return_value=Path('/tmp/report.csv')), \
             patch('modules.tgbot.FSInputFile', MagicMock()), \
             patch('pathlib.Path.is_file', return_value=True):
            mock_scan.return_value = MagicMock(pending_count=0, session_id=None)
            await _schedule_resume(
                bot=bot, chat_id=1, log_file='/x', resume_at=past,
                config=cfg, attempt=1,
            )
        bot.send_document.assert_awaited_once()
        bot.send_message.assert_awaited_once()
        self.assertIn('Все индикаторы', bot.send_message.call_args.args[1])


# --- _resume_sessions_on_startup ----------------------------------------

@unittest.skipUnless(HAS_AIOGRAM, 'aiogram not installed')
class TestResumeSessionsOnStartup(unittest.IsolatedAsyncioTestCase):
    async def test_empty_no_tasks(self):
        bot = MagicMock()
        cfg = MagicMock(store=MagicMock())
        cfg.store.list_sessions.return_value = []
        with patch('modules.tgbot.asyncio.create_task') as mock_create:
            await _resume_sessions_on_startup(bot, cfg)
        mock_create.assert_not_called()

    async def test_schedules_each_session(self):
        bot = MagicMock()
        cfg = MagicMock(store=MagicMock())
        cfg.store.list_sessions.return_value = [
            {'id': 'abc', 'log_file': '/a', 'remaining': 5, 'attempts': 1},
            {'id': 'def', 'log_file': '/b', 'remaining': 2, 'attempts': 2},
        ]

        with patch('modules.tgbot._schedule_resume',
                   new=AsyncMock()) as mock_sched, \
             patch('modules.tgbot.asyncio.create_task') as mock_create:
            await _resume_sessions_on_startup(bot, cfg)

        self.assertEqual(mock_create.call_count, 2)
        # _schedule_resume вызывается дважды с правильными log_file
        self.assertEqual(mock_sched.await_count, 2)
        calls = [c.kwargs['log_file'] for c in mock_sched.await_args_list]
        self.assertEqual(sorted(calls), ['/a', '/b'])


if __name__ == '__main__':
    unittest.main()