"""Тесты для modules.report_generator.

Стратегия:
- всё через реальные временные каталоги (tempfile.mkdtemp);
- stdout перехватывается через contextlib.redirect_stdout;
- JSON парсится обратно и проверяется по структуре, а не по подстроке.
"""

from __future__ import annotations

import csv
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from modules.report_generator import (
    CSV_COLUMNS,
    SCANNER_NAME,
    STATUS_PRIORITY,
    _atomic_write_text,
    _finalize_finding,
    _merge,
    _render_csv,
    _render_json,
    _sort_key,
    _summary,
    generate_report,
)


# --- Хелперы --------------------------------------------------------------

def _finding(
    indicator: str,
    itype: str = 'ipv4',
    status: str = 'pending',
    **extra,
) -> dict:
    base = {
        'indicator': indicator,
        'indicator_type': itype,
        'status': status,
        'raw_line': f'raw {indicator}',
        'timestamp': '2024-01-15T10:30:45+00:00',
        'file_path': '/var/log/app.log',
        'file_inode': 42,
        'file_mtime': '2024-01-15T10:35:00+00:00',
    }
    base.update(extra)
    return base


def _vt_result(indicator: str, itype: str = 'ipv4',
               verdict: str = 'malicious', **extra) -> dict:
    base = {
        'indicator': indicator,
        'indicator_type': itype,
        'verdict': verdict,
        'malicious': 5,
        'suspicious': 1,
        'harmless': 60,
        'undetected': 4,
        'last_analysis_date': '2024-01-14T00:00:00+00:00',
        'raw_response': {'data': {'attributes': {}}},
        'error': None,
    }
    base.update(extra)
    return base


def _filtered(pending=None, skipped=None, stats=None) -> dict:
    return {
        'pending': pending or [],
        'skipped': skipped or [],
        'stats': stats or {
            'pending': 0, 'trusted': 0,
            'already_checked': 0, 'system_app': 0,
        },
    }


# --- _finalize_finding ---------------------------------------------------

class TestFinalizeFinding(unittest.TestCase):
    def test_skipped_trusted(self):
        f = _finding('52.94.1.1', status='trusted')
        row = _finalize_finding(f, None)
        self.assertEqual(row['status'], 'trusted')
        self.assertIsNone(row['verdict'])
        self.assertIsNone(row['error'])
        self.assertIsNone(row['raw_response'])
        self.assertEqual(row['indicator'], '52.94.1.1')

    def test_skipped_already_checked_uses_last_verdict(self):
        f = _finding('8.8.8.8', status='already_checked',
                     last_verdict='clean', last_seen='2024-01-01T00:00:00+00:00')
        row = _finalize_finding(f, None)
        self.assertEqual(row['status'], 'already_checked')
        self.assertEqual(row['verdict'], 'clean')

    def test_skipped_system_app(self):
        f = _finding('a' * 64, itype='sha256', status='system_app',
                     app_name='ls', notes='coreutils')
        row = _finalize_finding(f, None)
        self.assertEqual(row['status'], 'system_app')
        self.assertEqual(row['app_name'], 'ls')
        self.assertEqual(row['notes'], 'coreutils')

    def test_pending_with_vt_result(self):
        f = _finding('1.1.1.1')
        vt = _vt_result('1.1.1.1', verdict='malicious')
        row = _finalize_finding(f, vt)
        self.assertEqual(row['status'], 'malicious')
        self.assertEqual(row['verdict'], 'malicious')
        self.assertEqual(row['malicious'], 5)
        self.assertEqual(row['suspicious'], 1)
        self.assertEqual(row['harmless'], 60)
        self.assertEqual(row['undetected'], 4)
        self.assertEqual(row['vt_last_analysis_date'],
                         '2024-01-14T00:00:00+00:00')
        self.assertIsNotNone(row['raw_response'])

    def test_pending_without_vt_result_is_error(self):
        f = _finding('1.1.1.1')
        row = _finalize_finding(f, None)
        self.assertEqual(row['status'], 'error')
        self.assertEqual(row['error'], 'no VT result')

    def test_pending_with_quota_verdict(self):
        f = _finding('1.1.1.1')
        vt = _vt_result('1.1.1.1', verdict='quota_exceeded',
                        malicious=0, suspicious=0, harmless=0, undetected=0,
                        last_analysis_date=None,
                        raw_response=None,
                        error='quota exceeded')
        row = _finalize_finding(f, vt)
        self.assertEqual(row['status'], 'quota_exceeded')
        self.assertEqual(row['error'], 'quota exceeded')

    def test_row_has_all_csv_columns(self):
        f = _finding('8.8.8.8')
        row = _finalize_finding(f, _vt_result('8.8.8.8'))
        for col in CSV_COLUMNS:
            self.assertIn(col, row)


# --- _merge --------------------------------------------------------------

class TestMerge(unittest.TestCase):
    def test_merges_skipped_and_pending(self):
        filtered = _filtered(
            pending=[_finding('1.1.1.1'), _finding('2.2.2.2')],
            skipped=[_finding('52.94.1.1', status='trusted')],
        )
        vt = [_vt_result('1.1.1.1', verdict='malicious'),
              _vt_result('2.2.2.2', verdict='clean', malicious=0,
                         suspicious=0, harmless=60, undetected=10)]
        rows = _merge(filtered, vt)
        self.assertEqual(len(rows), 3)

    def test_pending_without_vt_becomes_error(self):
        filtered = _filtered(pending=[_finding('1.1.1.1')])
        rows = _merge(filtered, [])
        self.assertEqual(rows[0]['status'], 'error')
        self.assertEqual(rows[0]['error'], 'no VT result')

    def test_duplicates_across_files_preserved(self):
        # Один и тот же IP в двух файлах — две строки
        f1 = _finding('8.8.8.8', file_path='/var/log/a.log', raw_line='A')
        f2 = _finding('8.8.8.8', file_path='/var/log/b.log', raw_line='B')
        filtered = _filtered(pending=[f1, f2])
        vt = [_vt_result('8.8.8.8', verdict='clean')]
        rows = _merge(filtered, vt)
        self.assertEqual(len(rows), 2)
        self.assertEqual({r['raw_line'] for r in rows}, {'A', 'B'})
        self.assertEqual({r['file_path'] for r in rows},
                         {'/var/log/a.log', '/var/log/b.log'})

    def test_sorted_by_severity(self):
        filtered = _filtered(pending=[
            _finding('1.1.1.1'),
            _finding('2.2.2.2'),
            _finding('3.3.3.3'),
            _finding('4.4.4.4'),
        ], skipped=[
            _finding('52.94.1.1', status='trusted'),
        ])
        vt = [
            _vt_result('1.1.1.1', verdict='clean', malicious=0,
                       suspicious=0, harmless=10, undetected=0),
            _vt_result('2.2.2.2', verdict='malicious'),
            _vt_result('3.3.3.3', verdict='suspicious', malicious=1,
                       suspicious=3),
            _vt_result('4.4.4.4', verdict='not_found', malicious=0,
                       suspicious=0, harmless=0, undetected=0,
                       last_analysis_date=None, raw_response=None),
        ]
        rows = _merge(filtered, vt)
        statuses = [r['status'] for r in rows]
        self.assertEqual(
            statuses,
            ['malicious', 'suspicious', 'not_found', 'clean', 'trusted'],
        )


# --- _sort_key -----------------------------------------------------------

class TestSortKey(unittest.TestCase):
    def test_already_checked_uses_last_verdict(self):
        # already_checked с last_verdict='malicious' должен сортироваться
        # как malicious (0), а не как already_checked (8)
        row = {'status': 'already_checked', 'verdict': 'malicious',
               'indicator_type': 'ipv4', 'indicator': '8.8.8.8'}
        self.assertEqual(_sort_key(row)[0], STATUS_PRIORITY['malicious'])

    def test_already_checked_without_verdict(self):
        row = {'status': 'already_checked', 'verdict': None,
               'indicator_type': 'ipv4', 'indicator': '8.8.8.8'}
        self.assertEqual(_sort_key(row)[0], STATUS_PRIORITY['already_checked'])

    def test_unknown_status_goes_last(self):
        row = {'status': 'some-new-status', 'indicator_type': 'ipv4',
               'indicator': '1.1.1.1'}
        self.assertEqual(_sort_key(row)[0], 99)

    def test_tie_breaker(self):
        a = {'status': 'malicious', 'indicator_type': 'ipv4',
             'indicator': '2.2.2.2'}
        b = {'status': 'malicious', 'indicator_type': 'ipv4',
             'indicator': '1.1.1.1'}
        self.assertLess(_sort_key(b), _sort_key(a))


# --- _summary ------------------------------------------------------------

class TestSummary(unittest.TestCase):
    def test_counts(self):
        rows = [
            {'status': 'malicious', 'indicator_type': 'ipv4'},
            {'status': 'malicious', 'indicator_type': 'ipv4'},
            {'status': 'clean', 'indicator_type': 'ipv4'},
            {'status': 'clean', 'indicator_type': 'sha256'},
        ]
        filtered = _filtered(stats={'pending': 2, 'trusted': 1,
                                    'already_checked': 0, 'system_app': 0})
        s = _summary(rows, filtered)
        self.assertEqual(s['total_findings'], 4)
        self.assertEqual(s['by_status'], {'clean': 2, 'malicious': 2})
        self.assertEqual(s['by_indicator_type'], {'ipv4': 3, 'sha256': 1})
        self.assertEqual(s['local_check'], filtered['stats'])

    def test_empty(self):
        s = _summary([], _filtered())
        self.assertEqual(s['total_findings'], 0)
        self.assertEqual(s['by_status'], {})


# --- _render_csv ---------------------------------------------------------

class TestRenderCsv(unittest.TestCase):
    def _rows(self):
        filtered = _filtered(
            pending=[_finding('1.1.1.1')],
            skipped=[_finding('52.94.1.1', status='trusted')],
        )
        vt = [_vt_result('1.1.1.1', verdict='malicious')]
        return _merge(filtered, vt)

    def test_delimiter_semicolon(self):
        out = _render_csv(self._rows())
        header = out.splitlines()[0]
        self.assertEqual(header, ';'.join(CSV_COLUMNS))

    def test_raw_response_excluded(self):
        self.assertNotIn('raw_response', CSV_COLUMNS)
        out = _render_csv(self._rows())
        self.assertNotIn('raw_response', out)

    def test_parses_back(self):
        out = _render_csv(self._rows())
        reader = csv.DictReader(io.StringIO(out), delimiter=';')
        rows = list(reader)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]['indicator'], '1.1.1.1')
        self.assertEqual(rows[0]['malicious'], '5')

    def test_semicolon_inside_raw_line_quoted(self):
        f = _finding('8.8.8.8', raw_line='a;b;c')
        filtered = _filtered(pending=[f])
        vt = [_vt_result('8.8.8.8', verdict='clean', malicious=0,
                         suspicious=0, harmless=10, undetected=0)]
        out = _render_csv(_merge(filtered, vt))
        # csv модуль экранирует `;` через кавычки
        self.assertIn('"a;b;c"', out)
        # и парсится обратно как одно поле
        reader = csv.DictReader(io.StringIO(out), delimiter=';')
        row = next(reader)
        self.assertEqual(row['raw_line'], 'a;b;c')

    def test_column_count(self):
        out = _render_csv(self._rows())
        header = out.splitlines()[0]
        self.assertEqual(len(header.split(';')), len(CSV_COLUMNS))


# --- _render_json --------------------------------------------------------

class TestRenderJson(unittest.TestCase):
    def _rows(self):
        filtered = _filtered(
            pending=[_finding('1.1.1.1')],
            skipped=[_finding('52.94.1.1', status='trusted')],
        )
        vt = [_vt_result('1.1.1.1', verdict='malicious')]
        return _merge(filtered, vt), filtered

    def test_structure(self):
        rows, filtered = self._rows()
        payload = json.loads(_render_json(rows, filtered))
        self.assertEqual(payload['version'], 1)
        self.assertEqual(payload['scanner'], SCANNER_NAME)
        self.assertIn('generated_at', payload)
        self.assertIn('summary', payload)
        self.assertIn('findings', payload)
        self.assertEqual(len(payload['findings']), 2)

    def test_raw_response_included(self):
        rows, filtered = self._rows()
        payload = json.loads(_render_json(rows, filtered))
        malicious_row = next(
            r for r in payload['findings'] if r['status'] == 'malicious'
        )
        self.assertIsNotNone(malicious_row['raw_response'])

    def test_unicode_preserved(self):
        f = _finding('8.8.8.8', raw_line='вход кириллицей')
        filtered = _filtered(pending=[f])
        vt = [_vt_result('8.8.8.8', verdict='clean', malicious=0,
                         suspicious=0, harmless=10, undetected=0)]
        out = _render_json(_merge(filtered, vt), filtered)
        self.assertIn('вход кириллицей', out)


# --- _atomic_write_text --------------------------------------------------

class TestAtomicWriteText(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='report_atomic_'))
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        for p in self.tmp.iterdir():
            try:
                p.unlink()
            except OSError:
                pass
        try:
            self.tmp.rmdir()
        except OSError:
            pass

    def test_writes(self):
        p = self.tmp / 'a' / 'b' / 'file.txt'
        _atomic_write_text(p, 'hello')
        self.assertEqual(p.read_text(), 'hello')

    def test_no_tmp_left(self):
        p = self.tmp / 'file.txt'
        _atomic_write_text(p, 'x')
        self.assertEqual({c.name for c in self.tmp.iterdir()}, {'file.txt'})

    def test_overwrites(self):
        p = self.tmp / 'file.txt'
        _atomic_write_text(p, 'old')
        _atomic_write_text(p, 'new')
        self.assertEqual(p.read_text(), 'new')


# --- generate_report -----------------------------------------------------

class TestGenerateReport(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='report_test_'))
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

    def _filtered(self):
        return _filtered(
            pending=[_finding('1.1.1.1')],
            skipped=[_finding('52.94.1.1', status='trusted')],
        )

    def _vt(self):
        return [_vt_result('1.1.1.1', verdict='malicious')]

    def test_invalid_format_raises(self):
        with self.assertRaises(ValueError):
            generate_report(self._filtered(), self._vt(),
                            self.tmp / 'x.csv', 'xml')

    def test_csv_writes_file(self):
        out = self.tmp / 'out.csv'
        result = generate_report(self._filtered(), self._vt(),
                                 out, 'csv')
        self.assertEqual(result, out)
        self.assertTrue(out.is_file())

    def test_csv_has_utf8_bom(self):
        out = self.tmp / 'out.csv'
        generate_report(self._filtered(), self._vt(), out, 'csv')
        raw = out.read_bytes()
        self.assertTrue(raw.startswith(b'\xef\xbb\xbf'))

    def test_json_no_bom(self):
        out = self.tmp / 'out.json'
        generate_report(self._filtered(), self._vt(), out, 'json')
        raw = out.read_bytes()
        self.assertFalse(raw.startswith(b'\xef\xbb\xbf'))
        json.loads(raw)  # валидный JSON

    def test_json_writes_file(self):
        out = self.tmp / 'out.json'
        generate_report(self._filtered(), self._vt(), out, 'json')
        self.assertTrue(out.is_file())

    def test_stdout(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            result = generate_report(self._filtered(), self._vt(),
                                     '-', 'json')
        self.assertIsNone(result)
        self.assertIn('"findings"', buf.getvalue())

    def test_creates_parent_dirs(self):
        out = self.tmp / 'deep' / 'nested' / 'out.csv'
        generate_report(self._filtered(), self._vt(), out, 'csv')
        self.assertTrue(out.is_file())

    def test_format_case_insensitive(self):
        out = self.tmp / 'out.CSV'
        generate_report(self._filtered(), self._vt(), out, 'CSV')
        self.assertTrue(out.is_file())

    def test_empty_filtered_and_vt(self):
        out = self.tmp / 'out.json'
        generate_report(_filtered(), [], out, 'json')
        data = json.loads(out.read_text(encoding='utf-8'))
        self.assertEqual(data['findings'], [])
        self.assertEqual(data['summary']['total_findings'], 0)


if __name__ == '__main__':
    unittest.main()