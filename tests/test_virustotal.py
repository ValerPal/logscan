"""Тесты для modules.virustotal.

Никакой сети: requests.Session.get подменяется mock-функцией.
RateLimiter тестируется с подменой time.monotonic/time.sleep,
UTC-reset — через patch('modules.virustotal._today_utc').
"""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from datetime import date, datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

from modules.local_check import LocalStore
from modules.virustotal import (
    DAILY_WARN_AT,
    MALICIOUS_MIN,
    SUSPICIOUS_MIN,
    QuotaExceeded,
    RateLimiter,
    VTError,
    VirusTotalClient,
    _today_utc,
)


# --- Хелперы --------------------------------------------------------------

def _resp(status: int, json_body=None, headers=None, text='') -> MagicMock:
    r = MagicMock(spec=requests.Response)
    r.status_code = status
    r.headers = headers or {}
    r.text = text
    if json_body is None:
        r.json.side_effect = ValueError('no json')
    else:
        r.json.return_value = json_body
    return r


def _vt_payload(stats: dict, last_analysis_date: int | None = 1700000000) -> dict:
    return {
        'data': {
            'attributes': {
                'last_analysis_stats': stats,
                'last_analysis_date': last_analysis_date,
            }
        }
    }


class TestTodayUtc(unittest.TestCase):
    def test_returns_date(self):
        self.assertIsInstance(_today_utc(), date)

    def test_matches_utc_now(self):
        self.assertEqual(_today_utc(), datetime.now(timezone.utc).date())


# --- RateLimiter ----------------------------------------------------------

class TestRateLimiter(unittest.TestCase):
    def test_allows_per_minute_then_blocks(self):
        """3 вызова сразу — все проходят; 4-й вынуждает sleep."""
        rl = RateLimiter(per_minute=3)
        now = {'t': 1000.0}
        sleeps: list[float] = []

        def fake_monotonic():
            return now['t']

        def fake_sleep(sec):
            sleeps.append(sec)
            now['t'] += sec

        with patch('modules.virustotal.time.monotonic', fake_monotonic), \
             patch('modules.virustotal.time.sleep', fake_sleep):
            rl.acquire()
            rl.acquire()
            rl.acquire()
            rl.acquire()  # должен заснуть, пока первый не выйдет из окна
        self.assertEqual(len(sleeps), 1)
        self.assertGreater(sleeps[0], 0)

    def test_minimum_one(self):
        rl = RateLimiter(per_minute=0)
        self.assertEqual(rl.per_minute, 1)

    def test_thread_safety(self):
        """4 потока по 5 вызовов при per_minute=100 — все проходят."""
        rl = RateLimiter(per_minute=1000)
        counter = {'n': 0}
        lock = threading.Lock()

        def worker():
            for _ in range(5):
                rl.acquire()
                with lock:
                    counter['n'] += 1

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        self.assertEqual(counter['n'], 20)


# --- __init__ -------------------------------------------------------------

class TestInit(unittest.TestCase):
    def test_none_key_raises(self):
        with self.assertRaises(ValueError):
            VirusTotalClient(None)

    def test_empty_key_raises(self):
        with self.assertRaises(ValueError):
            VirusTotalClient('')

    def test_mock_mode(self):
        client = VirusTotalClient('mock')
        self.assertTrue(client._mock)
        self.assertNotIn('x-apikey', client._session.headers)

    def test_real_key_sets_header(self):
        client = VirusTotalClient('abc123')
        self.assertFalse(client._mock)
        self.assertEqual(client._session.headers['x-apikey'], 'abc123')


# --- _classify ------------------------------------------------------------

class TestClassify(unittest.TestCase):
    def _c(self, **kw):
        return VirusTotalClient._classify(kw)

    def test_empty(self):
        self.assertEqual(VirusTotalClient._classify(None), 'unknown')
        self.assertEqual(VirusTotalClient._classify({}), 'unknown')

    def test_malicious_at_threshold(self):
        self.assertEqual(self._c(malicious=MALICIOUS_MIN), 'malicious')

    def test_malicious_above(self):
        self.assertEqual(self._c(malicious=50), 'malicious')

    def test_below_malicious_threshold(self):
        # 1-2 malicious → suspicious, не malicious
        self.assertEqual(self._c(malicious=1), 'suspicious')
        self.assertEqual(self._c(malicious=2), 'suspicious')

    def test_suspicious_threshold(self):
        self.assertEqual(self._c(suspicious=SUSPICIOUS_MIN), 'suspicious')

    def test_clean(self):
        self.assertEqual(self._c(harmless=60, undetected=10), 'clean')

    def test_unknown_when_zero_zero_zero_zero(self):
        # нечего классифицировать
        self.assertEqual(self._c(harmless=0, undetected=0), 'unknown')


# --- _normalize -----------------------------------------------------------

class TestNormalize(unittest.TestCase):
    def setUp(self):
        self.client = VirusTotalClient('mock')

    def test_not_found(self):
        r = self.client._normalize('8.8.8.8', 'ipv4', None)
        self.assertEqual(r['verdict'], 'not_found')
        self.assertEqual(r['indicator'], '8.8.8.8')
        self.assertEqual(r['indicator_type'], 'ipv4')
        self.assertEqual(r['malicious'], 0)
        self.assertIsNone(r['raw_response'])

    def test_full_payload(self):
        payload = _vt_payload({
            'malicious': 5, 'suspicious': 1,
            'harmless': 60, 'undetected': 4,
        })
        r = self.client._normalize('8.8.8.8', 'ipv4', payload)
        self.assertEqual(r['verdict'], 'malicious')
        self.assertEqual(r['malicious'], 5)
        self.assertEqual(r['suspicious'], 1)
        self.assertEqual(r['harmless'], 60)
        self.assertEqual(r['undetected'], 4)
        self.assertEqual(r['raw_response'], payload)
        self.assertIsNotNone(r['last_analysis_date'])

    def test_missing_attributes(self):
        r = self.client._normalize('8.8.8.8', 'ipv4', {})
        self.assertEqual(r['verdict'], 'unknown')
        self.assertEqual(r['malicious'], 0)
        self.assertIsNone(r['last_analysis_date'])

    def test_no_last_analysis_date(self):
        payload = _vt_payload({'malicious': 5, 'suspicious': 0,
                               'harmless': 0, 'undetected': 0},
                              last_analysis_date=None)
        r = self.client._normalize('8.8.8.8', 'ipv4', payload)
        self.assertIsNone(r['last_analysis_date'])


# --- UTC reset ------------------------------------------------------------

class TestResetIfNewDay(unittest.TestCase):
    def test_resets_counter_and_flag(self):
        client = VirusTotalClient('mock')
        client._requests_today = 100
        client._requests_date = date(2026, 1, 1)
        client._quota_exceeded_date = date(2026, 1, 1)

        with patch('modules.virustotal._today_utc',
                   return_value=date(2026, 1, 2)):
            client._reset_if_new_day()

        self.assertEqual(client._requests_today, 0)
        self.assertEqual(client._requests_date, date(2026, 1, 2))
        self.assertIsNone(client._quota_exceeded_date)

    def test_same_day_noop(self):
        client = VirusTotalClient('mock')
        client._requests_today = 42
        client._requests_date = date(2026, 1, 1)

        with patch('modules.virustotal._today_utc',
                   return_value=date(2026, 1, 1)):
            client._reset_if_new_day()

        self.assertEqual(client._requests_today, 42)

    def test_older_quota_flag_cleared_on_new_day(self):
        client = VirusTotalClient('mock')
        client._quota_exceeded_date = date(2026, 1, 1)
        client._requests_date = date(2026, 1, 1)

        with patch('modules.virustotal._today_utc',
                   return_value=date(2026, 1, 5)):
            client._reset_if_new_day()

        self.assertIsNone(client._quota_exceeded_date)


# --- _error_code / _retry_after ------------------------------------------

class TestErrorCode(unittest.TestCase):
    def test_valid(self):
        r = _resp(429, json_body={'error': {'code': 'QuotaExceededError'}})
        self.assertEqual(VirusTotalClient._error_code(r), 'QuotaExceededError')

    def test_missing(self):
        r = _resp(429, json_body={})
        self.assertEqual(VirusTotalClient._error_code(r), '')

    def test_not_json(self):
        r = _resp(429)
        self.assertEqual(VirusTotalClient._error_code(r), '')


class TestRetryAfter(unittest.TestCase):
    def test_header_digits(self):
        r = _resp(429, headers={'Retry-After': '30'})
        self.assertEqual(VirusTotalClient._retry_after(r, attempt=0), 30.0)

    def test_fallback(self):
        r = _resp(429, headers={})
        self.assertEqual(VirusTotalClient._retry_after(r, attempt=0), 60.0)
        self.assertEqual(VirusTotalClient._retry_after(r, attempt=1), 120.0)


# --- _request -------------------------------------------------------------

class TestRequestMockMode(unittest.TestCase):
    def test_mock_ip_does_not_hit_network(self):
        client = VirusTotalClient('mock')
        with patch.object(client._session, 'get') as mock_get:
            result = client.get_ip_report('8.8.8.8')
        mock_get.assert_not_called()
        self.assertEqual(result['verdict'], 'not_found')

    def test_mock_file_does_not_hit_network(self):
        client = VirusTotalClient('mock')
        with patch.object(client._session, 'get') as mock_get:
            result = client.get_file_report('a' * 64)
        mock_get.assert_not_called()
        self.assertEqual(result['verdict'], 'not_found')


class TestRequestErrors(unittest.TestCase):
    def setUp(self):
        self.client = VirusTotalClient('real-key')
        # ускоряем тесты: sleep не нужен
        self.client._limiter.acquire = lambda: None

    def test_401_raises(self):
        with patch.object(self.client._session, 'get',
                          return_value=_resp(401)):
            with self.assertRaises(VTError):
                self.client._request('/ip_addresses/1.1.1.1')

    def test_403_raises(self):
        with patch.object(self.client._session, 'get',
                          return_value=_resp(403)):
            with self.assertRaises(VTError):
                self.client._request('/ip_addresses/1.1.1.1')

    def test_404_returns_none(self):
        with patch.object(self.client._session, 'get',
                          return_value=_resp(404)):
            self.assertIsNone(self.client._request('/ip_addresses/1.1.1.1'))

    def test_200_returns_json(self):
        body = {'data': {}}
        with patch.object(self.client._session, 'get',
                          return_value=_resp(200, json_body=body)):
            self.assertEqual(
                self.client._request('/ip_addresses/1.1.1.1'), body,
            )

    def test_500_retried_then_ok(self):
        responses = [_resp(500), _resp(500), _resp(200, json_body={'ok': 1})]
        with patch.object(self.client._session, 'get', side_effect=responses), \
             patch('modules.virustotal.time.sleep'):
            result = self.client._request('/x')
        self.assertEqual(result, {'ok': 1})

    def test_500_exhausts_retries(self):
        with patch.object(self.client._session, 'get',
                          return_value=_resp(500)), \
             patch('modules.virustotal.time.sleep'):
            with self.assertRaises(VTError):
                self.client._request('/x')

    def test_429_quota_sets_flag_and_raises(self):
        body = {'error': {'code': 'QuotaExceededError'}}
        with patch.object(self.client._session, 'get',
                          return_value=_resp(429, json_body=body)):
            with self.assertRaises(QuotaExceeded):
                self.client._request('/x')
        self.assertEqual(self.client._quota_exceeded_date, _today_utc())

    def test_quota_flag_shortcircuits_before_network(self):
        self.client._quota_exceeded_date = _today_utc()
        with patch.object(self.client._session, 'get') as mock_get:
            with self.assertRaises(QuotaExceeded):
                self.client._request('/x')
            mock_get.assert_not_called()

    def test_network_exception_retried(self):
        with patch.object(self.client._session, 'get',
                          side_effect=[requests.ConnectionError('x'),
                                       _resp(200, json_body={'ok': 1})]), \
             patch('modules.virustotal.time.sleep'):
            self.assertEqual(self.client._request('/x'), {'ok': 1})


# --- get_ip_report / get_file_report -------------------------------------

class TestGetIpReport(unittest.TestCase):
    def test_mock_returns_not_found(self):
        r = VirusTotalClient('mock').get_ip_report('8.8.8.8')
        self.assertEqual(r['verdict'], 'not_found')
        self.assertEqual(r['indicator_type'], 'ipv4')

    def test_mock_ipv6_detected(self):
        r = VirusTotalClient('mock').get_ip_report('2001:db8::1')
        self.assertEqual(r['indicator_type'], 'ipv6')

    def test_quota_returns_quota_verdict(self):
        client = VirusTotalClient('real')
        client._limiter.acquire = lambda: None
        with patch.object(client._session, 'get',
                          return_value=_resp(429, json_body={
                              'error': {'code': 'QuotaExceededError'}})):
            r = client.get_ip_report('8.8.8.8')
        self.assertEqual(r['verdict'], 'quota_exceeded')

    def test_error_returns_error_verdict(self):
        client = VirusTotalClient('real')
        client._limiter.acquire = lambda: None
        with patch.object(client._session, 'get', return_value=_resp(401)):
            r = client.get_ip_report('8.8.8.8')
        self.assertEqual(r['verdict'], 'error')
        self.assertIn('401', r['error'])


class TestGetFileReport(unittest.TestCase):
    def test_mock_returns_not_found(self):
        r = VirusTotalClient('mock').get_file_report('a' * 64)
        self.assertEqual(r['indicator_type'], 'sha256')
        self.assertEqual(r['verdict'], 'not_found')


# --- check_batch ---------------------------------------------------------

class TestCheckBatch(unittest.TestCase):
    def _pending(self, items):
        return [
            {'indicator': ind, 'indicator_type': t, 'status': 'pending'}
            for t, ind in items
        ]

    def test_empty(self):
        self.assertEqual(VirusTotalClient('mock').check_batch([]), [])

    def test_mock_returns_all(self):
        client = VirusTotalClient('mock')
        pending = self._pending([
            ('ipv4', '8.8.8.8'), ('ipv4', '1.1.1.1'),
            ('sha256', 'a' * 64),
        ])
        results = client.check_batch(pending)
        self.assertEqual(len(results), 3)
        self.assertTrue(all(r['verdict'] == 'not_found' for r in results))

    def test_dedup(self):
        client = VirusTotalClient('mock')
        pending = self._pending([
            ('ipv4', '8.8.8.8'), ('ipv4', '8.8.8.8'),
        ])
        results = client.check_batch(pending)
        self.assertEqual(len(results), 1)

    def test_limit_creates_synthetic_quota(self):
        client = VirusTotalClient('mock')
        pending = self._pending([
            ('ipv4', '8.8.8.8'), ('ipv4', '1.1.1.1'), ('ipv4', '2.2.2.2'),
        ])
        results = client.check_batch(pending, limit=1)
        self.assertEqual(len(results), 3)
        real = [r for r in results if r['verdict'] != 'quota_exceeded']
        synthetic = [r for r in results if r['verdict'] == 'quota_exceeded']
        self.assertEqual(len(real), 1)
        self.assertEqual(len(synthetic), 2)
        self.assertTrue(all('--vt-limit' in r['error'] for r in synthetic))

    def test_progress_cb_called(self):
        client = VirusTotalClient('mock')
        pending = self._pending([('ipv4', '8.8.8.8'), ('ipv4', '1.1.1.1')])
        calls: list[tuple[int, int]] = []
        client.check_batch(pending, progress_cb=lambda d, t: calls.append((d, t)))
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[-1], (2, 2))

    def test_cancel_event_shortcircuits(self):
        client = VirusTotalClient('mock')
        cancel = threading.Event()
        cancel.set()
        pending = self._pending([('ipv4', '8.8.8.8')])
        results = client.check_batch(pending, cancel_event=cancel)
        self.assertEqual(results[0]['verdict'], 'cancelled')
        self.assertIn('cancel', results[0]['error'])

    def test_progress_cb_exception_swallowed(self):
        client = VirusTotalClient('mock')
        pending = self._pending([('ipv4', '8.8.8.8')])

        def boom(d, t):
            raise RuntimeError('cb failed')

        # не должно поднять исключение наружу
        results = client.check_batch(pending, progress_cb=boom)
        self.assertEqual(len(results), 1)


# --- _persist ------------------------------------------------------------

class TestPersist(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='vt_persist_'))
        self.store = LocalStore(self.tmp / 'store.json')

    def tearDown(self):
        for p in self.tmp.iterdir():
            try:
                p.unlink()
            except OSError:
                pass
        try:
            self.tmp.rmdir()
        except OSError:
            pass

    def test_ip_persisted(self):
        client = VirusTotalClient('mock', store=self.store)
        pending = [{'indicator': '8.8.8.8', 'indicator_type': 'ipv4',
                    'status': 'pending'}]
        client.check_batch(pending)
        entry = self.store.get_checked_ip('8.8.8.8')
        self.assertIsNotNone(entry)
        self.assertEqual(entry['verdict'], 'not_found')

    def test_error_not_persisted(self):
        client = VirusTotalClient('mock', store=self.store)
        results = [{
            'indicator': '8.8.8.8', 'indicator_type': 'ipv4',
            'verdict': 'error', 'raw_response': None,
        }]
        client._persist(results)
        self.assertIsNone(self.store.get_checked_ip('8.8.8.8'))

    def test_quota_not_persisted(self):
        client = VirusTotalClient('mock', store=self.store)
        client._persist([{
            'indicator': '8.8.8.8', 'indicator_type': 'ipv4',
            'verdict': 'quota_exceeded', 'raw_response': None,
        }])
        self.assertIsNone(self.store.get_checked_ip('8.8.8.8'))

    def test_cancelled_not_persisted(self):
        client = VirusTotalClient('mock', store=self.store)
        client._persist([{
            'indicator': '8.8.8.8', 'indicator_type': 'ipv4',
            'verdict': 'cancelled', 'raw_response': None,
        }])
        self.assertIsNone(self.store.get_checked_ip('8.8.8.8'))

    def test_hash_persisted(self):
        client = VirusTotalClient('mock', store=self.store)
        client._persist([{
            'indicator': 'a' * 64, 'indicator_type': 'sha256',
            'verdict': 'clean', 'raw_response': None,
        }])
        self.assertIsNotNone(self.store.get_checked_hash('a' * 64))


# --- context manager ------------------------------------------------------

class TestContextManager(unittest.TestCase):
    def test_close_on_exit(self):
        client = VirusTotalClient('mock')
        with patch.object(client._session, 'close') as mock_close:
            with client:
                pass
        mock_close.assert_called_once()


if __name__ == '__main__':
    unittest.main()