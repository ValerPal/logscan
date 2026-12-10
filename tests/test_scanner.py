"""Тесты для modules.scanner.run_scan — оркестрации пайплайна.

Подход:
- LocalStore — настоящий, в tempfile.mkdtemp (сессии и rollback
  проверяются по-настоящему);
- parse_log_file, LocalChecker, VirusTotalClient, generate_report
  замоканы (их собственная логика покрыта в своих test_*);
- cancel/progress проверяются через реальные threading.Event и
  запись вызовов progress_cb в список.
"""

from __future__ import annotations

import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

from modules.local_check import LocalStore
from modules.scanner import (
    ScanCancelled,
    ScanResult,
    _merge_results,
    next_midnight_utc,
    run_scan,
)


# --- Хелперы --------------------------------------------------------------

def _finding(indicator: str, itype: str = 'ipv4') -> dict:
    return {
        'indicator': indicator,
        'indicator_type': itype,
        'raw_line': f'raw {indicator}',
        'timestamp': None,
        'file_path': '/var/log/app.log',
        'file_inode': 1,
        'file_mtime': None,
        'status': 'pending',
    }


def _vt_result(indicator: str, itype: str = 'ipv4',
               verdict: str = 'clean') -> dict:
    return {
        'indicator': indicator,
        'indicator_type': itype,
        'verdict': verdict,
        'malicious': 0,
        'suspicious': 0,
        'harmless': 10,
        'undetected': 0,
        'last_analysis_date': None,
        'raw_response': None,
        'error': None,
    }


def _filtered(pending=None, skipped=None, stats=None) -> dict:
    return {
        'pending': pending or [],
        'skipped': skipped or [],
        'stats': stats or {
            'pending': 0, 'trusted': 0,
            'already_checked': 0, 'system_app': 0,
        },
    }


class ScannerTestCase(unittest.TestCase):
    """Базовый: реальный LocalStore в изолированном каталоге."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix='scanner_test_'))
        self.addCleanup(self._cleanup)
        self.store = LocalStore(self.tmp / 'store.json')
        self.trusted = MagicMock()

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

    def _patch_deps(
        self,
        *,
        parsed=None,
        filtered=None,
        vt_results=None,
        parse_side=None,
        check_side=None,
        vt_side=None,
        report_side=None,
    ):
        """Патчит четыре зависимости run_scan. Возвращает моки."""
        p_parse = patch('modules.scanner.parse_log_file')
        p_checker = patch('modules.scanner.LocalChecker')
        p_vt = patch('modules.scanner.VirusTotalClient')
        p_report = patch('modules.scanner.generate_report')

        m_parse = p_parse.start()
        m_checker_cls = p_checker.start()
        m_vt_cls = p_vt.start()
        m_report = p_report.start()
        for p in (p_parse, p_checker, p_vt, p_report):
            self.addCleanup(p.stop)

        if parse_side is not None:
            m_parse.side_effect = parse_side
        else:
            m_parse.return_value = parsed or {
                'findings': [], 'ipv4': [], 'ipv6': [], 'sha256': [],
            }

        m_checker_instance = MagicMock()
        m_checker_cls.return_value = m_checker_instance
        if check_side is not None:
            m_checker_instance.check.side_effect = check_side
        else:
            m_checker_instance.check.return_value = filtered or _filtered()

        vt_instance = MagicMock()
        vt_cm = MagicMock()
        vt_cm.__enter__ = MagicMock(return_value=vt_instance)
        vt_cm.__exit__ = MagicMock(return_value=None)
        m_vt_cls.return_value = vt_cm
        if vt_side is not None:
            vt_instance.check_batch.side_effect = vt_side
        else:
            vt_instance.check_batch.return_value = vt_results or []

        if report_side is not None:
            m_report.side_effect = report_side
        else:
            m_report.return_value = Path('/tmp/report.csv')

        return {
            'parse': m_parse,
            'checker': m_checker_instance,
            'vt_cls': m_vt_cls,
            'vt': vt_instance,
            'report': m_report,
        }

    def _run(self, **kwargs):
        defaults = dict(
            log_file='/var/log/app.log',
            api_key='mock',
            output='/tmp/report.csv',
            fmt='csv',
            store=self.store,
            trusted=self.trusted,
            vt_limit=480,
        )
        defaults.update(kwargs)
        return run_scan(**defaults)


# --- next_midnight_utc ---------------------------------------------------

class TestNextMidnightUtc(unittest.TestCase):
    def test_returns_future(self):
        self.assertGreater(next_midnight_utc(), datetime.now(timezone.utc))

    def test_utc_tz(self):
        self.assertEqual(next_midnight_utc().tzinfo, timezone.utc)

    def test_time_is_0005(self):
        n = next_midnight_utc()
        self.assertEqual((n.hour, n.minute, n.second), (0, 5, 0))

    def test_custom_buffer(self):
        n = next_midnight_utc(buffer_minutes=10)
        self.assertEqual(n.minute, 10)

    def test_within_24h(self):
        now = datetime.now(timezone.utc)
        self.assertLess(next_midnight_utc() - now, timedelta(days=1, minutes=10))


# --- _merge_results ------------------------------------------------------

class TestMergeResults(unittest.TestCase):
    def test_both_empty(self):
        self.assertEqual(_merge_results([], []), [])

    def test_only_prior(self):
        prior = [_vt_result('8.8.8.8')]
        self.assertEqual(_merge_results(prior, []), prior)

    def test_only_new(self):
        new = [_vt_result('1.1.1.1')]
        self.assertEqual(_merge_results([], new), new)

    def test_new_overwrites_prior(self):
        prior = [_vt_result('8.8.8.8', verdict='quota_exceeded')]
        new = [_vt_result('8.8.8.8', verdict='clean')]
        merged = _merge_results(prior, new)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]['verdict'], 'clean')

    def test_order_by_first_appearance(self):
        prior = [_vt_result('8.8.8.8'), _vt_result('1.1.1.1')]
        new = [_vt_result('2.2.2.2'), _vt_result('8.8.8.8')]
        merged = _merge_results(prior, new)
        inds = [r['indicator'] for r in merged]
        self.assertEqual(inds, ['8.8.8.8', '1.1.1.1', '2.2.2.2'])

    def test_different_types_not_merged(self):
        prior = [_vt_result('x', itype='ipv4')]
        new = [_vt_result('x', itype='sha256')]
        merged = _merge_results(prior, new)
        self.assertEqual(len(merged), 2)


# --- run_scan: новый прогон ---------------------------------------------

class TestRunScanNewRun(ScannerTestCase):
    def test_calls_parse_and_checker(self):
        m = self._patch_deps(
            parsed={'findings': [_finding('8.8.8.8')],
                    'ipv4': ['8.8.8.8'], 'ipv6': [], 'sha256': []},
            filtered=_filtered(pending=[_finding('8.8.8.8')]),
            vt_results=[_vt_result('8.8.8.8', verdict='clean')],
        )
        self._run()
        m['parse'].assert_called_once()
        m['checker'].check.assert_called_once()

    def test_vt_receives_pending(self):
        pending = [_finding('8.8.8.8'), _finding('1.1.1.1')]
        m = self._patch_deps(
            filtered=_filtered(pending=pending),
            vt_results=[_vt_result('8.8.8.8', 'clean'),
                        _vt_result('1.1.1.1', 'clean')],
        )
        self._run()
        args, kwargs = m['vt'].check_batch.call_args
        self.assertEqual(args[0], pending)

    def test_report_called_with_merged(self):
        m = self._patch_deps(
            filtered=_filtered(pending=[_finding('8.8.8.8')]),
            vt_results=[_vt_result('8.8.8.8', verdict='malicious')],
        )
        self._run()
        args = m['report'].call_args.args
        # (filtered, merged_results, output, fmt)
        self.assertEqual(args[0]['pending'][0]['indicator'], '8.8.8.8')
        self.assertEqual(args[1][0]['verdict'], 'malicious')
        self.assertEqual(args[2], '/tmp/report.csv')
        self.assertEqual(args[3], 'csv')

    def test_result_fields(self):
        self._patch_deps(
            filtered=_filtered(pending=[_finding('8.8.8.8')]),
            vt_results=[_vt_result('8.8.8.8', verdict='clean')],
        )
        result = self._run()
        self.assertIsInstance(result, ScanResult)
        self.assertFalse(result.resumed)
        self.assertEqual(result.pending_count, 0)
        self.assertIsNone(result.session_id)
        self.assertIsNone(result.resume_at)
        self.assertEqual(len(result.vt_results), 1)

    def test_no_session_created_when_done(self):
        self._patch_deps(
            filtered=_filtered(pending=[_finding('8.8.8.8')]),
            vt_results=[_vt_result('8.8.8.8', verdict='clean')],
        )
        self._run()
        self.assertEqual(self.store.list_sessions(), [])

    def test_no_parse_when_no_pending(self):
        m = self._patch_deps(filtered=_filtered(), vt_results=[])
        self._run()
        m['vt'].check_batch.assert_called_once_with(
            [], limit=480, cancel_event=None, progress_cb=ANY_CB,
        )


# ANY_CB — плейсхолдер: проверяем, что параметр существует,
# без привязки к конкретному callable.
class _AnyCallable:
    def __eq__(self, other):
        return callable(other)
    def __repr__(self):
        return '<callable>'


ANY_CB = _AnyCallable()


# --- run_scan: создание сессии при quota --------------------------------

class TestRunScanSession(ScannerTestCase):
    def test_session_created_when_still_pending(self):
        pending = [_finding('8.8.8.8'), _finding('1.1.1.1')]
        self._patch_deps(
            filtered=_filtered(pending=pending),
            vt_results=[
                _vt_result('8.8.8.8', verdict='clean'),
                _vt_result('1.1.1.1', verdict='quota_exceeded'),
            ],
        )
        result = self._run(log_file='/var/log/app.log')
        self.assertIsNotNone(result.session_id)
        self.assertEqual(result.pending_count, 1)
        self.assertIsNotNone(result.resume_at)
        session = self.store.get_session(result.session_id)
        self.assertEqual(len(session['remaining_indicators']), 1)
        self.assertEqual(
            session['remaining_indicators'][0]['indicator'], '1.1.1.1',
        )

    def test_session_key_is_resolved(self):
        """Session хранится под абсолютным путём."""
        self._patch_deps(
            filtered=_filtered(pending=[_finding('8.8.8.8')]),
            vt_results=[_vt_result('8.8.8.8', verdict='quota_exceeded')],
        )
        result = self._run(log_file='relative/path.log')
        session = self.store.get_session(result.session_id)
        self.assertTrue(Path(session['log_file']).is_absolute())


# --- run_scan: progress_cb ----------------------------------------------

class TestRunScanProgress(ScannerTestCase):
    def test_stages_in_order(self):
        calls: list[tuple] = []
        self._patch_deps(
            filtered=_filtered(
                pending=[_finding('8.8.8.8')],
                stats={'pending': 1, 'trusted': 0,
                       'already_checked': 0, 'system_app': 0},
            ),
            vt_results=[_vt_result('8.8.8.8', verdict='clean')],
        )
        self._run(progress_cb=lambda s, d=0, t=0, e=None: calls.append((s, d, t)))
        stages = [c[0] for c in calls]
        self.assertEqual(stages, ['parsing', 'local_check', 'report'])

    def test_vt_progress_passthrough(self):
        calls: list[tuple] = []

        def vt_side(pending, limit=None, cancel_event=None, progress_cb=None):
            if progress_cb:
                progress_cb(1, 2)
                progress_cb(2, 2)
            return [_vt_result('8.8.8.8', verdict='clean'),
                    _vt_result('1.1.1.1', verdict='clean')]

        self._patch_deps(
            filtered=_filtered(pending=[_finding('8.8.8.8'), _finding('1.1.1.1')]),
            vt_side=vt_side,
        )
        self._run(progress_cb=lambda s, d=0, t=0, e=None: calls.append((s, d, t)))
        vt_stages = [c for c in calls if c[0] == 'vt']
        self.assertEqual(len(vt_stages), 2)
        self.assertEqual(vt_stages[0][1:], (1, 2))
        self.assertEqual(vt_stages[1][1:], (2, 2))

    def test_extra_passed_to_local_check(self):
        calls: list[tuple] = []
        stats = {'pending': 5, 'trusted': 2,
                 'already_checked': 1, 'system_app': 0}
        self._patch_deps(filtered=_filtered(stats=stats))
        self._run(progress_cb=lambda s, d=0, t=0, e=None: calls.append((s, e)))
        local_check_calls = [c for c in calls if c[0] == 'local_check']
        self.assertEqual(local_check_calls[0][1], stats)

    def test_no_progress_cb_ok(self):
        self._patch_deps()
        # не должно упасть
        self._run(progress_cb=None)


# --- run_scan: resume ----------------------------------------------------

class TestRunScanResume(ScannerTestCase):
    def _make_session(self, prior_results=None, pending=None):
        pending = pending or [_finding('8.8.8.8')]
        session_id = self.store.create_session(
            log_file=str(Path('/var/log/app.log').resolve()),
            filtered=_filtered(pending=pending),
            vt_results=prior_results or [],
            remaining=[{'indicator': '8.8.8.8', 'indicator_type': 'ipv4'}],
        )
        return session_id

    def test_parse_not_called(self):
        self._make_session()
        m = self._patch_deps(
            vt_results=[_vt_result('8.8.8.8', verdict='clean')],
        )
        self._run()
        m['parse'].assert_not_called()

    def test_resumed_flag(self):
        self._make_session()
        self._patch_deps(vt_results=[_vt_result('8.8.8.8', verdict='clean')])
        result = self._run()
        self.assertTrue(result.resumed)

    def test_only_remaining_sent_to_vt(self):
        pending = [
            _finding('8.8.8.8'),
            _finding('1.1.1.1'),
            _finding('2.2.2.2'),
        ]
        self._make_session(pending=pending)
        m = self._patch_deps(
            vt_results=[_vt_result('8.8.8.8', verdict='clean')],
        )
        self._run()
        # В VT должен уйти только 8.8.8.8 (в remaining_indicators)
        vt_args = m['vt'].check_batch.call_args.args[0]
        self.assertEqual(len(vt_args), 1)
        self.assertEqual(vt_args[0]['indicator'], '8.8.8.8')

    def test_merged_results_includes_prior(self):
        prior = [_vt_result('1.1.1.1', verdict='quota_exceeded')]
        pending = [_finding('8.8.8.8'), _finding('1.1.1.1')]
        self._make_session(prior_results=prior, pending=pending)
        m = self._patch_deps(
            vt_results=[
                _vt_result('8.8.8.8', verdict='clean'),
                _vt_result('1.1.1.1', verdict='clean'),
            ],
        )
        self._run()
        merged = m['report'].call_args.args[1]
        self.assertEqual(len(merged), 2)
        verdicts = {r['indicator']: r['verdict'] for r in merged}
        self.assertEqual(verdicts['1.1.1.1'], 'clean')

    def test_old_session_deleted(self):
        old_id = self._make_session()
        self._patch_deps(
            vt_results=[_vt_result('8.8.8.8', verdict='clean')],
        )
        self._run()
        self.assertIsNone(self.store.get_session(old_id))

    def test_log_file_may_not_exist(self):
        # Создаём сессию с несуществующим путём
        self.store.create_session(
            log_file=str(Path('/nonexistent/rotated.log').resolve()),
            filtered=_filtered(pending=[_finding('8.8.8.8')]),
            vt_results=[],
            remaining=[{'indicator': '8.8.8.8', 'indicator_type': 'ipv4'}],
        )
        m = self._patch_deps(
            vt_results=[_vt_result('8.8.8.8', verdict='clean')],
        )
        self._run(log_file='/nonexistent/rotated.log')
        m['parse'].assert_not_called()

    def test_new_session_created_when_still_pending(self):
        old_id = self._make_session(pending=[_finding('8.8.8.8')])
        self._patch_deps(
            vt_results=[_vt_result('8.8.8.8', verdict='quota_exceeded')],
        )
        result = self._run()
        self.assertIsNotNone(result.session_id)
        self.assertNotEqual(result.session_id, old_id)
        self.assertIsNone(self.store.get_session(old_id))
        self.assertIsNotNone(self.store.get_session(result.session_id))


# --- run_scan: cancel ----------------------------------------------------

class TestRunScanCancel(ScannerTestCase):
    def test_cancel_before_parse(self):
        cancel = threading.Event()
        cancel.set()
        m = self._patch_deps()
        with self.assertRaises(ScanCancelled):
            self._run(cancel_event=cancel)
        m['parse'].assert_not_called()
        m['report'].assert_not_called()

    def test_cancel_during_vt_creates_session(self):
        cancel = threading.Event()

        def vt_side(pending, limit=None, cancel_event=None, progress_cb=None):
            cancel_event.set()
            return [
                {**f, **_vt_result(f['indicator'], verdict='cancelled')}
                for f in pending
            ]

        pending = [_finding('8.8.8.8'), _finding('1.1.1.1')]
        self._patch_deps(
            filtered=_filtered(pending=pending),
            vt_side=vt_side,
        )
        with self.assertRaises(ScanCancelled):
            self._run(cancel_event=cancel)
        # сессия создана с остатками
        sessions = self.store.list_sessions()
        self.assertEqual(len(sessions), 1)
        self.assertEqual(sessions[0]['remaining'], 2)

    def test_cancel_during_vt_no_report(self):
        cancel = threading.Event()

        def vt_side(pending, limit=None, cancel_event=None, progress_cb=None):
            cancel_event.set()
            return [_vt_result('8.8.8.8', verdict='cancelled')]

        m = self._patch_deps(
            filtered=_filtered(pending=[_finding('8.8.8.8')]),
            vt_side=vt_side,
        )
        with self.assertRaises(ScanCancelled):
            self._run(cancel_event=cancel)
        m['report'].assert_not_called()

    def test_cancel_during_resume_deletes_old(self):
        old_id = self.store.create_session(
            log_file=str(Path('/var/log/app.log').resolve()),
            filtered=_filtered(pending=[_finding('8.8.8.8')]),
            vt_results=[],
            remaining=[{'indicator': '8.8.8.8', 'indicator_type': 'ipv4'}],
        )
        cancel = threading.Event()

        def vt_side(pending, limit=None, cancel_event=None, progress_cb=None):
            cancel_event.set()
            return [_vt_result('8.8.8.8', verdict='cancelled')]

        self._patch_deps(vt_side=vt_side)
        with self.assertRaises(ScanCancelled):
            self._run(cancel_event=cancel)
        self.assertIsNone(self.store.get_session(old_id))


# --- run_scan: rollback при падении отчёта -----------------------------

class TestRunScanReportFailure(ScannerTestCase):
    def test_new_session_rolled_back(self):
        self._patch_deps(
            filtered=_filtered(pending=[_finding('8.8.8.8')]),
            vt_results=[_vt_result('8.8.8.8', verdict='quota_exceeded')],
            report_side=RuntimeError('disk full'),
        )
        with self.assertRaises(RuntimeError):
            self._run()
        # сессия была создана, потом откачена
        self.assertEqual(self.store.list_sessions(), [])

    def test_resume_old_session_preserved(self):
        old_id = self.store.create_session(
            log_file=str(Path('/var/log/app.log').resolve()),
            filtered=_filtered(pending=[_finding('8.8.8.8')]),
            vt_results=[],
            remaining=[{'indicator': '8.8.8.8', 'indicator_type': 'ipv4'}],
        )
        self._patch_deps(
            vt_results=[_vt_result('8.8.8.8', verdict='quota_exceeded')],
            report_side=RuntimeError('disk full'),
        )
        with self.assertRaises(RuntimeError):
            self._run()
        # старая сессия жива, новая откачена
        self.assertIsNotNone(self.store.get_session(old_id))
        self.assertEqual(len(self.store.list_sessions()), 1)


# --- run_scan: падение VT -----------------------------------------------

class TestRunScanVtFailure(ScannerTestCase):
    def test_exception_propagates(self):
        self._patch_deps(
            filtered=_filtered(pending=[_finding('8.8.8.8')]),
            vt_side=RuntimeError('VT exploded'),
        )
        with self.assertRaises(RuntimeError):
            self._run()

    def test_old_session_preserved(self):
        old_id = self.store.create_session(
            log_file=str(Path('/var/log/app.log').resolve()),
            filtered=_filtered(pending=[_finding('8.8.8.8')]),
            vt_results=[],
            remaining=[{'indicator': '8.8.8.8', 'indicator_type': 'ipv4'}],
        )
        self._patch_deps(vt_side=RuntimeError('VT exploded'))
        with self.assertRaises(RuntimeError):
            self._run()
        self.assertIsNotNone(self.store.get_session(old_id))


# --- run_scan: limit -----------------------------------------------------

class TestRunScanLimit(ScannerTestCase):
    def test_limit_passed_to_vt(self):
        m = self._patch_deps()
        self._run(vt_limit=100)
        kwargs = m['vt'].check_batch.call_args.kwargs
        self.assertEqual(kwargs['limit'], 100)

    def test_limit_none(self):
        m = self._patch_deps()
        self._run(vt_limit=None)
        kwargs = m['vt'].check_batch.call_args.kwargs
        self.assertIsNone(kwargs['limit'])


# --- ScanResult ---------------------------------------------------------

class TestScanResult(unittest.TestCase):
    def test_required_fields(self):
        r = ScanResult(
            report_path=Path('/tmp/x.csv'),
            filtered={'pending': [], 'skipped': [], 'stats': {}},
            vt_results=[],
        )
        self.assertEqual(r.pending_count, 0)
        self.assertIsNone(r.session_id)
        self.assertIsNone(r.resume_at)
        self.assertFalse(r.resumed)

    def test_all_fields(self):
        future = datetime.now(timezone.utc) + timedelta(hours=1)
        r = ScanResult(
            report_path=Path('/tmp/x.csv'),
            filtered={},
            vt_results=[{'v': 1}],
            session_id='abc',
            resume_at=future,
            pending_count=5,
            resumed=True,
        )
        self.assertEqual(r.pending_count, 5)
        self.assertEqual(r.session_id, 'abc')
        self.assertEqual(r.resume_at, future)
        self.assertTrue(r.resumed)


if __name__ == '__main__':
    unittest.main()