"""Тесты для modules.get_log."""

from __future__ import annotations

import logging
import shutil
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from modules.get_log import (
    AUTO,
    LOG_PREFIX,
    resolve_log_path,
    setup_logging,
)


class TestResolveLogPath(unittest.TestCase):
    def test_none(self):
        self.assertIsNone(resolve_log_path(None))

    def test_auto_generates_name(self):
        path = resolve_log_path(AUTO)
        self.assertIsNotNone(path)
        self.assertEqual(path.parent, Path('logs'))
        # YYMMDD_HH_MM_logscan.log
        prefix = datetime.now().strftime('%y%m%d_%H_%M')
        self.assertEqual(path.name, f'{prefix}_{LOG_PREFIX}.log')

    def test_explicit_path(self):
        p = resolve_log_path('/var/log/custom.log')
        self.assertEqual(p, Path('/var/log/custom.log'))


class TestSetupLogging(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='get_log_'))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        # между тестами сбрасываем корневой логгер
        self.addCleanup(logging.shutdown)

    def test_no_file_returns_none(self):
        result = setup_logging(verbose=False, log_spec=None)
        self.assertIsNone(result)

    def test_file_created(self):
        log_path = self.tmp / 'sub' / 'test.log'
        result = setup_logging(verbose=False, log_spec=str(log_path))
        self.assertEqual(result, log_path)
        self.assertTrue(log_path.is_file())

    def test_message_goes_to_file(self):
        log_path = self.tmp / 'test.log'
        setup_logging(verbose=False, log_spec=str(log_path))
        logging.getLogger('logscan.test').info('hello from test')
        content = log_path.read_text(encoding='utf-8')
        self.assertIn('hello from test', content)
        self.assertIn('INFO', content)

    def test_verbose_sets_debug(self):
        log_path = self.tmp / 'test.log'
        setup_logging(verbose=True, log_spec=str(log_path))
        logging.getLogger('logscan.test').debug('debug line')
        self.assertIn('debug line', log_path.read_text(encoding='utf-8'))

    def test_second_call_replaces_handlers(self):
        """Повторный setup не дублирует хендлеры (force=True)."""
        setup_logging(verbose=False, log_spec=None)
        root_handlers_before = len(logging.getLogger().handlers)
        setup_logging(verbose=False, log_spec=None)
        root_handlers_after = len(logging.getLogger().handlers)
        self.assertEqual(root_handlers_before, root_handlers_after)


if __name__ == '__main__':
    unittest.main()