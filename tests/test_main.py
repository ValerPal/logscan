"""Тесты для main.py.

Стратегия:
- run_scan, LocalStore, TrustedRangesManager, TrustedRangesManager.start
  и config_from_env/run_bot подменяются через unittest.mock;
- stderr/stdout перехватываются contextlib.redirect_*;
- time.monotonic патчится там, где нужен троттлинг прогресса;
- dotenv-тест помечается skip, если пакет не установлен.
"""

from __future__ import annotations

import argparse
import asyncio
import io
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch
from modules.get_log import AUTO

import main as main_mod
from main import (
    _make_cli_progress,
    _print_summary,
    _require,
    main,
    parse_args,
    run_cli,
    run_tgbot_mode,
)

try:
    import dotenv  # noqa: F401
    HAS_DOTENV = True
except ImportError:
    HAS_DOTENV = False

from modules.scanner import ScanCancelled, ScanResult


# --- Хелперы --------------------------------------------------------------

def _make_scan_result(pending_count: int = 0,
                      report_path: Path | None = Path('/tmp/r.csv'),
                      resume_at: datetime | None = None,
                      vt_results: list | None = None) -> ScanResult:
    return ScanResult(
        report_path=report_path,
        filtered={
            'pending': [], 'skipped': [],
            'stats': {
                'pending': 0, 'trusted': 0,
                'already_checked': 0, 'system_app': 0,
            },
        },
        vt_results=vt_results or [],
        session_id=None,
        resume_at=resume_at,
        pending_count=pending_count,
        resumed=False,
    )


def _make_args(**overrides) -> argparse.Namespace:
    base = dict(
        log_file=Path('/var/log/app.log'),
        api_key='real-key',
        output='/tmp/out.csv',
        fmt='csv',
        vt_limit=480,
        verbose=False,
        tgbot=False,
    )
    base.update(overrides)
    return argparse.Namespace(**base)


# --- parse_args ---------------------------------------------------------

class TestParseArgs(unittest.TestCase):
    def test_defaults(self):
        args = parse_args([
            '--log-file', 'x.log',
            '--api-key', 'abc',
            '--output', 'out.csv',
        ])
        self.assertEqual(args.log_file, Path('x.log'))
        self.assertEqual(args.api_key, 'abc')
        self.assertEqual(args.output, 'out.csv')
        self.assertEqual(args.fmt, 'csv')
        self.assertEqual(args.vt_limit, 480)
        self.assertFalse(args.verbose)
        self.assertFalse(args.tgbot)

    def test_tgbot_flag(self):
        args = parse_args(['--tgbot', '--api-key', 'mock'])
        self.assertTrue(args.tgbot)
        # CLI-аргументы не обязательны в режиме бота
        self.assertIsNone(args.log_file)
        self.assertIsNone(args.output)

    def test_format_choices(self):
        args = parse_args([
            '--log-file', 'x', '--api-key', 'k', '--output', 'o',
            '--format', 'json',
        ])
        self.assertEqual(args.fmt, 'json')

    def test_format_invalid(self):
        with self.assertRaises(SystemExit):
            parse_args([
                '--log-file', 'x', '--api-key', 'k', '--output', 'o',
                '--format', 'xml',
            ])

    def test_vt_limit_int(self):
        args = parse_args([
            '--log-file', 'x', '--api-key', 'k', '--output', 'o',
            '--vt-limit', '100',
        ])
        self.assertEqual(args.vt_limit, 100)

    def test_verbose(self):
        args = parse_args([
            '--log-file', 'x', '--api-key', 'k', '--output', 'o', '--verbose',
        ])
        self.assertTrue(args.verbose)
    def test_log_flag_no_value(self):
        args = parse_args([
            '--log-file', 'x', '--api-key', 'k', '--output', 'o', '--log',
        ])
        self.assertEqual(args.log, AUTO)

    def test_log_with_path(self):
        args = parse_args([
            '--log-file', 'x', '--api-key', 'k', '--output', 'o',
            '--log', '/tmp/mylog.log',
        ])
        self.assertEqual(args.log, '/tmp/mylog.log')

    def test_log_absent(self):
        args = parse_args([
            '--log-file', 'x', '--api-key', 'k', '--output', 'o',
        ])
        self.assertIsNone(args.log)

# --- _require ------------------------------------------------------------

class TestRequire(unittest.TestCase):
    def test_present_no_exit(self):
        args = _make_args(api_key='abc')
        buf = io.StringIO()
        with redirect_stderr(buf):
            _require(args, 'api_key', 'hint')
        self.assertEqual(buf.getvalue(), '')

    def test_none_exits_2(self):
        args = _make_args(api_key=None)
        buf = io.StringIO()
        with redirect_stderr(buf), self.assertRaises(SystemExit) as ctx:
            _require(args, 'api_key', 'укажите ключ')
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn('api-key', buf.getvalue())

    def test_empty_exits_2(self):
        args = _make_args(api_key='')
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            _require(args, 'api_key', 'x')
        self.assertEqual(ctx.exception.code, 2)


# --- _print_summary ------------------------------------------------------

class TestPrintSummary(unittest.TestCase):
    def _run(self, result, output: str = '/tmp/out.csv') -> str:
        buf = io.StringIO()
        with redirect_stderr(buf):
            _print_summary(result, output)
        return buf.getvalue()

    def test_basic_stats(self):
        out = self._run(_make_scan_result())
        self.assertIn('Итоги сканирования', out)
        self.assertIn('pending=0', out)
        self.assertIn('malicious=0', out)

    def test_vt_breakdown(self):
        vt = [
            {'indicator': 'x', 'indicator_type': 'ipv4', 'verdict': 'malicious'},
            {'indicator': 'y', 'indicator_type': 'ipv4', 'verdict': 'clean'},
            {'indicator': 'z', 'indicator_type': 'ipv4', 'verdict': 'clean'},
        ]
        out = self._run(_make_scan_result(vt_results=vt))
        self.assertIn('malicious=1', out)
        self.assertIn('clean=2', out)

    def test_report_path_printed(self):
        out = self._run(_make_scan_result(report_path=Path('/tmp/x.csv')))
        self.assertIn('/tmp/x.csv', out)

    def test_report_path_stdout_not_printed(self):
        out = self._run(
            _make_scan_result(report_path=None), output='-',
        )
        self.assertNotIn('Отчёт:', out)

    def test_pending_warning(self):
        future = datetime(2099, 1, 1, tzinfo=timezone.utc)
        out = self._run(
            _make_scan_result(pending_count=50, resume_at=future),
        )
        self.assertIn('50 индикаторов не проверено', out)
        self.assertIn('2099-01-01', out)

    def test_no_pending_warning_when_zero(self):
        out = self._run(_make_scan_result(pending_count=0))
        self.assertNotIn('не проверено', out)


# --- _make_cli_progress --------------------------------------------------

class TestMakeCliProgress(unittest.TestCase):
    def test_parsing_prints(self):
        cb = _make_cli_progress()
        buf = io.StringIO()
        with redirect_stderr(buf):
            cb('parsing')
        self.assertIn('Парсинг', buf.getvalue())

    def test_local_check_prints_stats(self):
        cb = _make_cli_progress()
        buf = io.StringIO()
        with redirect_stderr(buf):
            cb('local_check', extra={
                'pending': 10, 'trusted': 5,
                'already_checked': 3, 'system_app': 2,
            })
        text = buf.getvalue()
        self.assertIn('pending=10', text)
        self.assertIn('trusted=5', text)

    def test_vt_throttled(self):
        """Между вызовами <5 с — только первая строка печатается."""
        cb = _make_cli_progress()
        now = {'t': 1000.0}

        def fake_monotonic():
            return now['t']

        buf = io.StringIO()
        with patch('main.time.monotonic', fake_monotonic), \
             redirect_stderr(buf):
            cb('vt', 1, 100)
            now['t'] = 1000.5
            cb('vt', 2, 100)
            now['t'] = 1001.0
            cb('vt', 3, 100)
        lines = [ln for ln in buf.getvalue().splitlines() if 'VirusTotal' in ln]
        self.assertEqual(len(lines), 1)
        self.assertIn('1/100', lines[0])

    def test_vt_final_always_printed(self):
        cb = _make_cli_progress()
        buf = io.StringIO()
        with redirect_stderr(buf):
            cb('vt', 1, 2)    # первая — печатается
            cb('vt', 2, 2)    # done == total — печатается даже без задержки
        self.assertEqual(buf.getvalue().count('VirusTotal'), 2)

    def test_report_prints(self):
        cb = _make_cli_progress()
        buf = io.StringIO()
        with redirect_stderr(buf):
            cb('report')
        self.assertIn('отчёт', buf.getvalue())


# --- run_cli -------------------------------------------------------------

class TestRunCli(unittest.TestCase):
    def _patch_deps(self, run_scan_return=None, run_scan_side_effect=None):
        """Патчит зависимости run_cli (импортируются внутри функции)."""
        store_mock = MagicMock()
        trusted_mock = MagicMock()
        trusted_mock.start = MagicMock()
        trusted_mock.stop = MagicMock()

        patches = [
            patch('modules.local_check.LocalStore', return_value=store_mock),
            patch('modules.local_check.TrustedRangesManager',
                  return_value=trusted_mock),
            patch('modules.local_check.load_system_hashes_from_file',
                  return_value=0),
        ]
        if run_scan_side_effect is not None:
            patches.append(patch('modules.scanner.run_scan',
                                 side_effect=run_scan_side_effect))
        else:
            patches.append(patch(
                'modules.scanner.run_scan',
                return_value=run_scan_return or _make_scan_result(),
            ))
        return patches, trusted_mock

    def test_missing_api_key_exits_2(self):
        args = _make_args(api_key=None)
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            run_cli(args)
        self.assertEqual(ctx.exception.code, 2)

    def test_missing_log_file_exits_2(self):
        args = _make_args(log_file=None)
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            run_cli(args)
        self.assertEqual(ctx.exception.code, 2)

    def test_missing_output_exits_2(self):
        args = _make_args(output=None)
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            run_cli(args)
        self.assertEqual(ctx.exception.code, 2)

    def test_success_returns_zero(self):
        patches, trusted = self._patch_deps()
        args = _make_args()
        with redirect_stderr(io.StringIO()):
            for p in patches:
                p.start()
            try:
                code = run_cli(args)
            finally:
                for p in patches:
                    p.stop()
        self.assertEqual(code, 0)
        trusted.start.assert_called_once()
        trusted.stop.assert_called_once()

    def test_run_scan_kwargs(self):
        patches, _ = self._patch_deps()
        args = _make_args(vt_limit=100, fmt='json')
        with redirect_stderr(io.StringIO()):
            for p in patches:
                p.start()
            try:
                run_cli(args)
            finally:
                for p in patches:
                    p.stop()
        call = patches[3]._mock if hasattr(patches[3], '_mock') else None
        # более надёжно — проверим через патч с observe
        # (перезапускаем с новой обвязкой)
        with patch('modules.local_check.LocalStore'), \
             patch('modules.local_check.TrustedRangesManager') as TRM, \
             patch('modules.local_check.load_system_hashes_from_file'), \
             patch('modules.scanner.run_scan') as mock_run, \
             redirect_stderr(io.StringIO()):
            mock_run.return_value = _make_scan_result()
            TRM.return_value = MagicMock()
            run_cli(args)
        kwargs = mock_run.call_args.kwargs
        self.assertEqual(kwargs['api_key'], 'real-key')
        self.assertEqual(kwargs['fmt'], 'json')
        self.assertEqual(kwargs['vt_limit'], 100)

    def test_vt_limit_zero_becomes_none(self):
        args = _make_args(vt_limit=0)
        with patch('modules.local_check.LocalStore'), \
             patch('modules.local_check.TrustedRangesManager') as TRM, \
             patch('modules.local_check.load_system_hashes_from_file'), \
             patch('modules.scanner.run_scan') as mock_run, \
             redirect_stderr(io.StringIO()):
            mock_run.return_value = _make_scan_result()
            TRM.return_value = MagicMock()
            run_cli(args)
        self.assertIsNone(mock_run.call_args.kwargs['vt_limit'])

    def test_file_not_found_returns_1(self):
        patches, _ = self._patch_deps(
            run_scan_side_effect=FileNotFoundError('missing'),
        )
        args = _make_args()
        with redirect_stderr(io.StringIO()):
            for p in patches:
                p.start()
            try:
                code = run_cli(args)
            finally:
                for p in patches:
                    p.stop()
        self.assertEqual(code, 1)

    def test_value_error_returns_2(self):
        patches, _ = self._patch_deps(
            run_scan_side_effect=ValueError('bad config'),
        )
        args = _make_args()
        with redirect_stderr(io.StringIO()):
            for p in patches:
                p.start()
            try:
                code = run_cli(args)
            finally:
                for p in patches:
                    p.stop()
        self.assertEqual(code, 2)

    def test_scan_cancelled_returns_130(self):
        patches, _ = self._patch_deps(
            run_scan_side_effect=ScanCancelled('cancel'),
        )
        args = _make_args()
        with redirect_stderr(io.StringIO()):
            for p in patches:
                p.start()
            try:
                code = run_cli(args)
            finally:
                for p in patches:
                    p.stop()
        self.assertEqual(code, 130)

    def test_keyboard_interrupt_returns_130(self):
        patches, _ = self._patch_deps(
            run_scan_side_effect=KeyboardInterrupt(),
        )
        args = _make_args()
        with redirect_stderr(io.StringIO()):
            for p in patches:
                p.start()
            try:
                code = run_cli(args)
            finally:
                for p in patches:
                    p.stop()
        self.assertEqual(code, 130)


# --- run_tgbot_mode ------------------------------------------------------

class TestRunTgbotMode(unittest.TestCase):
    def test_missing_api_key_returns_2(self):
        args = _make_args(api_key=None)
        buf = io.StringIO()
        with redirect_stderr(buf):
            code = run_tgbot_mode(args)
        self.assertEqual(code, 2)
        self.assertIn('api-key', buf.getvalue())

    def test_config_error_returns_code(self):
        args = _make_args(api_key='mock')
        with patch('modules.tgbot.config_from_env',
                   side_effect=SystemExit(3)):
            code = run_tgbot_mode(args)
        self.assertEqual(code, 3)

    def test_config_error_non_int_code(self):
        args = _make_args(api_key='mock')
        with patch('modules.tgbot.config_from_env',
                   side_effect=SystemExit('message')):
            code = run_tgbot_mode(args)
        self.assertEqual(code, 1)

    def test_success_runs_bot(self):
        args = _make_args(api_key='mock')
        cfg = MagicMock()

        async def fake_run_bot(config):
            return None

        with patch('modules.tgbot.config_from_env', return_value=cfg), \
             patch('modules.tgbot.run_bot', fake_run_bot):
            code = run_tgbot_mode(args)
        self.assertEqual(code, 0)

    def test_keyboard_interrupt_returns_zero(self):
        args = _make_args(api_key='mock')
        cfg = MagicMock()

        async def raising_run_bot(config):
            raise KeyboardInterrupt()

        with patch('modules.tgbot.config_from_env', return_value=cfg), \
             patch('modules.tgbot.run_bot', raising_run_bot):
            code = run_tgbot_mode(args)
        self.assertEqual(code, 0)


# --- main ----------------------------------------------------------------

class TestMain(unittest.TestCase):
    def test_tgbot_routes_to_bot_mode(self):
        with patch('main.run_tgbot_mode', return_value=0) as mock_bot, \
             patch('main.run_cli') as mock_cli, \
             redirect_stderr(io.StringIO()):
            code = main(['--tgbot', '--api-key', 'mock'])
        self.assertEqual(code, 0)
        mock_bot.assert_called_once()
        mock_cli.assert_not_called()

    def test_cli_routes_to_cli_mode(self):
        with patch('main.run_tgbot_mode') as mock_bot, \
             patch('main.run_cli', return_value=0) as mock_cli, \
             redirect_stderr(io.StringIO()):
            code = main([
                '--log-file', 'x', '--api-key', 'k', '--output', 'o',
            ])
        self.assertEqual(code, 0)
        mock_cli.assert_called_once()
        mock_bot.assert_not_called()

    @unittest.skipUnless(HAS_DOTENV, 'python-dotenv not installed')
    def test_load_dotenv_called(self):
        with patch('dotenv.load_dotenv') as mock_load, \
             patch('main.run_cli', return_value=0), \
             redirect_stderr(io.StringIO()):
            main(['--log-file', 'x', '--api-key', 'k', '--output', 'o'])
        mock_load.assert_called_once()

    def test_verbose_sets_debug(self):
        with patch('main.run_cli', return_value=0), \
            patch('main.setup_logging') as mock_log, \
            redirect_stderr(io.StringIO()):
            main(['--log-file', 'x', '--api-key', 'k', '--output', 'o', '--verbose'])
        mock_log.assert_called_once()
        self.assertTrue(
            mock_log.call_args.kwargs.get('verbose')
            or mock_log.call_args.args[0]
        )


if __name__ == '__main__':
    unittest.main()