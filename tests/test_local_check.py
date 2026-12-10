"""Тесты для modules.local_check.

Стратегия:
- никакой сети: requests-лоадеры заменяются на lambda-моки;
- никакого файла в cwd: каждое хранилище пишется в tempfile.mkdtemp;
- GC проверяется через инъекцию старых timestamps (не через sleep).
"""

from __future__ import annotations

import copy
import json
import os
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from modules.local_check import (
    LocalChecker,
    LocalStore,
    TrustedRangesManager,
    _build_ranges_index,
    _in_ranges,
    atomic_write_json,
    file_lock,
    load_system_hashes_from_file,
)
import shutil


# --- Хелперы --------------------------------------------------------------

def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _iso_days_ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()


class TempStoreCase(unittest.TestCase):
    """Базовый класс: LocalStore в изолированном каталоге."""

    def setUp(self) -> None:
        self.tmpdir = Path(tempfile.mkdtemp(prefix='local_check_test_'))
        self.addCleanup(shutil.rmtree, self.tmpdir, ignore_errors=True)

    def make_store(self, name: str = 'store.json', **kwargs) -> LocalStore:
        return LocalStore(self.tmpdir / name, **kwargs)


# --- atomic_write_json ---------------------------------------------------
class TestAtomicWriteJson(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp(prefix='atomic_test_'))
        self.addCleanup(shutil.rmtree, self.tmpdir, ignore_errors=True)

    def test_writes_file(self):
        path = self.tmpdir / 'a' / 'b' / 'file.json'
        atomic_write_json(path, {'x': 1})
        self.assertTrue(path.is_file())
        self.assertEqual(json.loads(path.read_text()), {'x': 1})

    def test_creates_parent_dirs(self):
        path = self.tmpdir / 'deep' / 'nested' / 'file.json'
        atomic_write_json(path, {})
        self.assertTrue(path.is_file())

    def test_overwrites_atomically(self):
        path = self.tmpdir / 'file.json'
        atomic_write_json(path, {'v': 1})
        atomic_write_json(path, {'v': 2})
        self.assertEqual(json.loads(path.read_text()), {'v': 2})

    def test_no_tmp_left_behind(self):
        path = self.tmpdir / 'file.json'
        atomic_write_json(path, {'x': 1})
        names = {p.name for p in self.tmpdir.iterdir()}
        self.assertEqual(names, {'file.json'})


# --- LocalStore basics ---------------------------------------------------

class TestLocalStoreInit(TempStoreCase):
    def test_creates_new(self):
        store = self.make_store()
        self.assertEqual(store._data['checked_ips'], {})
        self.assertIn('sessions', store._data)
        self.assertEqual(store._data['version'], LocalStore.SCHEMA_VERSION)

    def test_loads_existing(self):
        path = self.tmpdir / 'store.json'
        atomic_write_json(path, {
            'version': 1,
            'trusted_ranges': {},
            'checked_ips': {'8.8.8.8': {'verdict': 'clean', 'last_seen': _now_iso()}},
            'checked_hashes': {},
            'system_hashes': {},
            'sessions': {},
        })
        store = LocalStore(path)
        self.assertIn('8.8.8.8', store._data['checked_ips'])

    def test_corrupted_json_starts_empty(self):
        path = self.tmpdir / 'store.json'
        path.write_text('{this is not json')
        store = LocalStore(path)
        self.assertEqual(store._data['checked_ips'], {})

    def test_missing_keys_backfilled(self):
        path = self.tmpdir / 'store.json'
        atomic_write_json(path, {'version': 1, 'checked_ips': {}})
        store = LocalStore(path)
        for key in ('trusted_ranges', 'checked_hashes', 'system_hashes', 'sessions'):
            self.assertIn(key, store._data)


class TestLocalStoreCheckedIps(TempStoreCase):
    def test_upsert_new(self):
        store = self.make_store()
        store.upsert_checked_ip('8.8.8.8', 'clean', {'raw': 1})
        entry = store.get_checked_ip('8.8.8.8')
        self.assertEqual(entry['verdict'], 'clean')
        self.assertEqual(entry['ip_version'], 4)
        self.assertEqual(entry['check_count'], 1)
        self.assertEqual(entry['last_response'], {'raw': 1})
        self.assertEqual(entry['first_seen'], entry['last_seen'])

    def test_upsert_existing_increments_count(self):
        store = self.make_store()
        store.upsert_checked_ip('8.8.8.8', 'clean')
        store.upsert_checked_ip('8.8.8.8', 'malicious')
        entry = store.get_checked_ip('8.8.8.8')
        self.assertEqual(entry['verdict'], 'malicious')
        self.assertEqual(entry['check_count'], 2)

    def test_upsert_ipv6(self):
        store = self.make_store()
        store.upsert_checked_ip('2001:db8::1', 'clean')
        entry = store.get_checked_ip('2001:db8::1')
        self.assertEqual(entry['ip_version'], 6)

    def test_get_missing(self):
        self.assertIsNone(self.make_store().get_checked_ip('1.1.1.1'))

    def test_returned_dict_is_copy(self):
        store = self.make_store()
        store.upsert_checked_ip('8.8.8.8', 'clean')
        entry = store.get_checked_ip('8.8.8.8')
        entry['verdict'] = 'tampered'
        self.assertEqual(store.get_checked_ip('8.8.8.8')['verdict'], 'clean')


class TestLocalStoreCheckedHashes(TempStoreCase):
    def test_case_insensitive(self):
        store = self.make_store()
        store.upsert_checked_hash('A' * 64, 'clean')
        self.assertIsNotNone(store.get_checked_hash('a' * 64))

    def test_upsert_increments(self):
        store = self.make_store()
        store.upsert_checked_hash('a' * 64, 'clean')
        store.upsert_checked_hash('a' * 64, 'malicious')
        self.assertEqual(store.get_checked_hash('a' * 64)['check_count'], 2)


class TestLocalStoreSystemHashes(TempStoreCase):
    def test_add_and_get(self):
        store = self.make_store()
        store.add_system_hash('a' * 64, 'ls', 'coreutils')
        entry = store.get_system_hash('a' * 64)
        self.assertEqual(entry['app_name'], 'ls')
        self.assertEqual(entry['notes'], 'coreutils')
        self.assertTrue(store.is_system_hash('a' * 64))

    def test_is_missing(self):
        store = self.make_store()
        self.assertFalse(store.is_system_hash('a' * 64))

    def test_clear(self):
        store = self.make_store()
        store.add_system_hash('a' * 64, 'x')
        store.add_system_hash('b' * 64, 'y')
        n = store.clear_system_hashes()
        self.assertEqual(n, 2)
        self.assertFalse(store.is_system_hash('a' * 64))


class TestLocalStoreTrustedRanges(TempStoreCase):
    def test_replace_and_load(self):
        import ipaddress
        store = self.make_store()
        nets = [
            ipaddress.ip_network('52.94.0.0/22'),
            ipaddress.ip_network('2001:db8::/32'),
        ]
        store.replace_trusted_ranges('aws', nets)
        loaded = store.load_trusted_networks()
        self.assertEqual(len(loaded), 2)

    def test_replace_overwrites_source(self):
        import ipaddress
        store = self.make_store()
        store.replace_trusted_ranges('aws', [ipaddress.ip_network('10.0.0.0/8')])
        store.replace_trusted_ranges('aws', [ipaddress.ip_network('192.168.0.0/16')])
        loaded = store.load_trusted_networks()
        self.assertEqual(len(loaded), 1)
        self.assertEqual(str(loaded[0]), '192.168.0.0/16')

    def test_collapse_overlaps(self):
        import ipaddress
        store = self.make_store()
        store.replace_trusted_ranges('a', [
            ipaddress.ip_network('10.0.0.0/8'),
            ipaddress.ip_network('10.0.0.0/16'),
        ])
        loaded = store.load_trusted_networks()
        # 10.0.0.0/16 вложен в 10.0.0.0/8 — collapse даст одну сеть
        self.assertEqual(len(loaded), 1)

    def test_updated_at(self):
        import ipaddress
        store = self.make_store()
        self.assertIsNone(store.get_trusted_updated_at('aws'))
        store.replace_trusted_ranges('aws', [ipaddress.ip_network('10.0.0.0/8')])
        self.assertIsNotNone(store.get_trusted_updated_at('aws'))


class TestLocalStoreSessions(TempStoreCase):
    def test_create_and_get(self):
        store = self.make_store()
        sid = store.create_session(
            log_file='/var/log/app.log',
            filtered={'pending': [], 'skipped': [], 'stats': {}},
            vt_results=[],
            remaining=[{'indicator': '8.8.8.8', 'indicator_type': 'ipv4'}],
        )
        session = store.get_session(sid)
        self.assertIsNotNone(session)
        self.assertEqual(session['log_file'], '/var/log/app.log')
        self.assertEqual(len(session['remaining_indicators']), 1)
        self.assertEqual(session['attempts'], 1)

    def test_find_by_log(self):
        store = self.make_store()
        sid = store.create_session(
            log_file='/a/b.log', filtered={}, vt_results=[], remaining=[],
        )
        found = store.find_session_by_log('/a/b.log')
        self.assertIsNotNone(found)
        self.assertEqual(found[0], sid)

    def test_find_by_log_missing(self):
        self.assertIsNone(self.make_store().find_session_by_log('/nope'))

    def test_delete(self):
        store = self.make_store()
        sid = store.create_session(
            log_file='/x', filtered={}, vt_results=[], remaining=[],
        )
        self.assertTrue(store.delete_session(sid))
        self.assertIsNone(store.get_session(sid))
        self.assertFalse(store.delete_session(sid))

    def test_list(self):
        store = self.make_store()
        store.create_session(
            log_file='/a', filtered={}, vt_results=[],
            remaining=[{'indicator': '1', 'indicator_type': 'ipv4'}],
        )
        store.create_session(
            log_file='/b', filtered={}, vt_results=[], remaining=[],
        )
        items = store.list_sessions()
        self.assertEqual(len(items), 2)
        self.assertEqual({s['log_file'] for s in items}, {'/a', '/b'})

    def test_get_returns_deep_copy(self):
        store = self.make_store()
        sid = store.create_session(
            log_file='/x', filtered={'k': 'v'}, vt_results=[], remaining=[],
        )
        s = store.get_session(sid)
        s['filtered']['k'] = 'tampered'
        self.assertEqual(store.get_session(sid)['filtered']['k'], 'v')


class TestLocalStoreBatch(TempStoreCase):
    def test_batch_single_flush(self):
        store = self.make_store()
        original_flush = store.flush
        calls = {'n': 0}

        def counting_flush():
            calls['n'] += 1
            return original_flush()

        store.flush = counting_flush
        with store.batch():
            for i in range(50):
                store.upsert_checked_ip(f'10.0.0.{i}', 'clean')
        self.assertEqual(calls['n'], 1)
        self.assertEqual(len(store._data['checked_ips']), 50)

    def test_batch_flushes_on_exception(self):
        store = self.make_store()
        original_flush = store.flush
        calls = {'n': 0}

        def counting_flush():
            calls['n'] += 1
            return original_flush()

        store.flush = counting_flush

        with self.assertRaises(RuntimeError):
            with store.batch():
                store.upsert_checked_ip('8.8.8.8', 'clean')
                raise RuntimeError('boom')

        # flush вызван в finally, изменения не потеряны
        self.assertEqual(calls['n'], 1)
        self.assertFalse(store._dirty)

        # данные попали на диск — можно прочитать новым инстансом
        reloaded = LocalStore(self.tmpdir / 'store.json')
        self.assertIsNotNone(reloaded.get_checked_ip('8.8.8.8'))


class TestLocalStoreGc(TempStoreCase):
    def test_removes_old_ips(self):
        store = self.make_store()
        store._data['checked_ips']['1.1.1.1'] = {
            'ip_version': 4,
            'first_seen': _iso_days_ago(100),
            'last_seen': _iso_days_ago(40),   # > 30
            'verdict': 'clean',
            'last_response': None,
            'check_count': 1,
        }
        result = store.gc()
        self.assertEqual(result['removed_ips'], 1)
        self.assertNotIn('1.1.1.1', store._data['checked_ips'])

    def test_keeps_recent_ips(self):
        store = self.make_store()
        store.upsert_checked_ip('8.8.8.8', 'clean')
        result = store.gc()
        self.assertEqual(result['removed_ips'], 0)
        self.assertIn('8.8.8.8', store._data['checked_ips'])

    def test_removes_old_hashes(self):
        store = self.make_store()
        store._data['checked_hashes']['a' * 64] = {
            'first_seen': _iso_days_ago(200),
            'last_seen': _iso_days_ago(200),   # > 180
            'verdict': 'clean',
            'last_response': None,
            'check_count': 1,
        }
        result = store.gc()
        self.assertEqual(result['removed_hashes'], 1)

    def test_keeps_recent_hashes(self):
        store = self.make_store()
        store.upsert_checked_hash('a' * 64, 'clean')
        result = store.gc()
        self.assertEqual(result['removed_hashes'], 0)

    def test_removes_old_sessions(self):
        store = self.make_store()
        sid = store.create_session(
            log_file='/x', filtered={}, vt_results=[], remaining=[],
        )
        store._data['sessions'][sid]['created_at'] = _iso_days_ago(10)  # > 7
        result = store.gc()
        self.assertEqual(result['removed_sessions'], 1)
        self.assertNotIn(sid, store._data['sessions'])

    def test_keeps_recent_sessions(self):
        store = self.make_store()
        store.create_session(
            log_file='/x', filtered={}, vt_results=[], remaining=[],
        )
        result = store.gc()
        self.assertEqual(result['removed_sessions'], 0)

    def test_custom_ttl(self):
        store = self.make_store(ip_ttl_days=1)
        store._data['checked_ips']['1.1.1.1'] = {
            'ip_version': 4,
            'first_seen': _iso_days_ago(5),
            'last_seen': _iso_days_ago(2),   # > 1
            'verdict': 'clean',
            'last_response': None,
            'check_count': 1,
        }
        result = store.gc()
        self.assertEqual(result['removed_ips'], 1)


# --- _build_ranges_index / _in_ranges -----------------------------------

class TestRangesIndex(unittest.TestCase):
    def setUp(self):
        import ipaddress
        self.nets = [
            ipaddress.ip_network('10.0.0.0/8'),
            ipaddress.ip_network('192.168.0.0/16'),
            ipaddress.ip_network('2001:db8::/32'),
        ]
        self.v4, self.v6 = _build_ranges_index(self.nets)

    def test_v4_count(self):
        self.assertEqual(len(self.v4), 2)
        self.assertEqual(len(self.v6), 1)

    def test_hit_v4(self):
        import ipaddress
        self.assertTrue(_in_ranges(int(ipaddress.ip_address('10.1.2.3')), self.v4))
        self.assertTrue(_in_ranges(int(ipaddress.ip_address('192.168.5.5')), self.v4))

    def test_miss_v4(self):
        import ipaddress
        self.assertFalse(_in_ranges(int(ipaddress.ip_address('8.8.8.8')), self.v4))

    def test_hit_v6(self):
        import ipaddress
        self.assertTrue(_in_ranges(int(ipaddress.ip_address('2001:db8::1')), self.v6))

    def test_empty(self):
        self.assertFalse(_in_ranges(12345, []))


# --- TrustedRangesManager -------------------------------------------------

def _mock_loader(nets):
    """Возвращает callable-лоадер без обращения к сети."""
    def loader():
        return nets
    return loader


class TestTrustedRangesManager(TempStoreCase):
    def _make(self, loaders=None, **kwargs):
        import ipaddress
        store = self.make_store()
        default_loaders = [
            ('aws', _mock_loader([ipaddress.ip_network('52.94.0.0/22')])),
            ('google', _mock_loader([ipaddress.ip_network('8.8.8.0/24')])),
            ('cloudflare', _mock_loader([ipaddress.ip_network('1.1.1.0/24')])),
        ]
        mgr = TrustedRangesManager(
            store, refresh_interval=9999,
            loaders=loaders if loaders is not None else default_loaders,
        )
        return store, mgr

    def test_start_loads_and_caches(self):
        store, mgr = self._make()
        mgr.start()
        try:
            self.assertTrue(mgr.is_trusted('52.94.1.1'))
            self.assertTrue(mgr.is_trusted('8.8.8.8'))
            self.assertTrue(mgr.is_trusted('1.1.1.1'))
            self.assertFalse(mgr.is_trusted('2.2.2.2'))
        finally:
            mgr.stop()

    def test_ipv6_trusted(self):
        import ipaddress
        store, mgr = self._make(loaders=[
            ('test', _mock_loader([ipaddress.ip_network('2001:db8::/32')])),
        ])
        mgr.start()
        try:
            self.assertTrue(mgr.is_trusted('2001:db8::1'))
        finally:
            mgr.stop()

    def test_invalid_ip(self):
        _, mgr = self._make()
        mgr.start()
        try:
            self.assertFalse(mgr.is_trusted('not-an-ip'))
            self.assertFalse(mgr.is_trusted(''))
        finally:
            mgr.stop()

    def test_loader_failure_isolated(self):
        import ipaddress

        def bad_loader():
            raise RuntimeError('network down')

        store, mgr = self._make(loaders=[
            ('aws', bad_loader),
            ('google', _mock_loader([ipaddress.ip_network('8.8.8.0/24')])),
        ])
        with self.assertLogs('modules.local_check', level='ERROR'):
            mgr.start()
        try:
            self.assertTrue(mgr.is_trusted('8.8.8.8'))
        finally:
            mgr.stop()

    def test_persists_to_store(self):
        import ipaddress
        store, mgr = self._make()
        mgr.start()
        mgr.stop()
        # После stop дата уже в store — даже в новом инстансе
        store2 = LocalStore(self.tmpdir / 'store.json')
        nets = store2.load_trusted_networks()
        self.assertGreater(len(nets), 0)

    def test_uses_cache_on_restart(self):
        import ipaddress
        store, mgr = self._make()
        mgr.start()
        mgr.stop()

        # Новый инстанс с «падающим» лоадером: должен обойтись кэшем
        def dead_loader():
            raise RuntimeError('should not be called on cached start')

        mgr2 = TrustedRangesManager(
            store, refresh_interval=9999,
            loaders=[('aws', dead_loader), ('google', dead_loader)],
        )
        mgr2.start()
        try:
            self.assertTrue(mgr2.is_trusted('52.94.1.1'))
        finally:
            mgr2.stop()


# --- LocalChecker ---------------------------------------------------------

class TestLocalChecker(TempStoreCase):
    def _mk_finding(self, indicator: str, itype: str = 'ipv4') -> dict:
        return {
            'indicator': indicator,
            'indicator_type': itype,
            'raw_line': 'x',
            'timestamp': None,
            'file_path': '/x',
            'file_inode': 1,
            'file_mtime': None,
        }

    def _setup(self, loaders=None):
        import ipaddress
        store = self.make_store()
        trusted = TrustedRangesManager(
            store, refresh_interval=9999,
            loaders=loaders if loaders is not None else [
                ('aws', _mock_loader([ipaddress.ip_network('52.94.0.0/22')])),
            ],
        )
        trusted.start()
        self.addCleanup(trusted.stop)
        return store, LocalChecker(store, trusted)

    def test_pending(self):
        _, checker = self._setup()
        parsed = {'findings': [self._mk_finding('8.8.8.8')], 'stats': {}}
        result = checker.check(parsed)
        self.assertEqual(len(result['pending']), 1)
        self.assertEqual(result['pending'][0]['status'], 'pending')
        self.assertEqual(result['stats']['pending'], 1)

    def test_trusted(self):
        _, checker = self._setup()
        parsed = {'findings': [self._mk_finding('52.94.1.1')], 'stats': {}}
        result = checker.check(parsed)
        self.assertEqual(len(result['pending']), 0)
        self.assertEqual(result['skipped'][0]['status'], 'trusted')
        self.assertEqual(result['stats']['trusted'], 1)

    def test_already_checked_ip(self):
        store, checker = self._setup()
        store.upsert_checked_ip('8.8.8.8', 'clean')
        parsed = {'findings': [self._mk_finding('8.8.8.8')], 'stats': {}}
        result = checker.check(parsed)
        self.assertEqual(len(result['pending']), 0)
        skipped = result['skipped'][0]
        self.assertEqual(skipped['status'], 'already_checked')
        self.assertEqual(skipped['last_verdict'], 'clean')
        self.assertEqual(result['stats']['already_checked'], 1)

    def test_system_app(self):
        store, checker = self._setup()
        store.add_system_hash('a' * 64, 'ls', 'coreutils')
        parsed = {
            'findings': [self._mk_finding('a' * 64, 'sha256')],
            'stats': {},
        }
        result = checker.check(parsed)
        self.assertEqual(len(result['pending']), 0)
        skipped = result['skipped'][0]
        self.assertEqual(skipped['status'], 'system_app')
        self.assertEqual(skipped['app_name'], 'ls')
        self.assertEqual(skipped['notes'], 'coreutils')
        self.assertEqual(result['stats']['system_app'], 1)

    def test_already_checked_hash(self):
        store, checker = self._setup()
        store.upsert_checked_hash('a' * 64, 'malicious')
        parsed = {
            'findings': [self._mk_finding('a' * 64, 'sha256')],
            'stats': {},
        }
        result = checker.check(parsed)
        skipped = result['skipped'][0]
        self.assertEqual(skipped['status'], 'already_checked')
        self.assertEqual(skipped['last_verdict'], 'malicious')

    def test_unknown_type(self):
        _, checker = self._setup()
        parsed = {'findings': [self._mk_finding('x', 'unknown')], 'stats': {}}
        result = checker.check(parsed)
        self.assertEqual(result['skipped'][0]['status'], 'unknown')

    def test_mixed(self):
        store, checker = self._setup()
        store.upsert_checked_ip('8.8.8.8', 'clean')
        store.add_system_hash('a' * 64, 'ls')
        parsed = {
            'findings': [
                self._mk_finding('52.94.1.1'),          # trusted
                self._mk_finding('8.8.8.8'),            # already_checked
                self._mk_finding('a' * 64, 'sha256'),   # system_app
                self._mk_finding('1.1.1.1'),            # pending
                self._mk_finding('b' * 64, 'sha256'),   # pending
            ],
            'stats': {},
        }
        result = checker.check(parsed)
        self.assertEqual(result['stats'], {
            'trusted': 1, 'already_checked': 1,
            'system_app': 1, 'pending': 2,
        })
        self.assertEqual(len(result['pending']), 2)

    def test_input_not_mutated(self):
        _, checker = self._setup()
        f = self._mk_finding('8.8.8.8')
        parsed = {'findings': [f], 'stats': {}}
        checker.check(parsed)
        self.assertNotIn('status', f)


# --- load_system_hashes_from_file -----------------------------------------

class TestLoadSystemHashesFromFile(TempStoreCase):
    def _write_txt(self, content: str) -> Path:
        p = self.tmpdir / 'sys.txt'
        p.write_text(content, encoding='utf-8')
        return p

    def test_valid_file(self):
        store = self.make_store()
        p = self._write_txt(
            f"{'a' * 64} ls coreutils\n"
            f"{'b' * 64} cat\n"
        )
        n = load_system_hashes_from_file(store, p)
        self.assertEqual(n, 2)
        self.assertEqual(store.get_system_hash('a' * 64)['app_name'], 'ls')
        self.assertEqual(store.get_system_hash('b' * 64)['app_name'], 'cat')

    def test_comments_and_blank_lines_skipped(self):
        store = self.make_store()
        p = self._write_txt(
            '# comment\n'
            '\n'
            f"{'a' * 64} ls\n"
            '   # another comment\n'
        )
        n = load_system_hashes_from_file(store, p)
        self.assertEqual(n, 1)

    def test_missing_file_is_noop(self):
        store = self.make_store()
        store.add_system_hash('a' * 64, 'ls')
        n = load_system_hashes_from_file(store, self.tmpdir / 'nope.txt')
        self.assertEqual(n, 0)
        # не очистил существующие записи
        self.assertTrue(store.is_system_hash('a' * 64))

    def test_empty_file_clears(self):
        store = self.make_store()
        store.add_system_hash('a' * 64, 'ls')
        p = self._write_txt('')
        n = load_system_hashes_from_file(store, p)
        self.assertEqual(n, 0)
        self.assertFalse(store.is_system_hash('a' * 64))

    def test_bad_sha_skipped(self):
        store = self.make_store()
        p = self._write_txt(
            'tooshort ls\n'
            f"{'a' * 64} good\n"
        )
        n = load_system_hashes_from_file(store, p)
        self.assertEqual(n, 1)

    def test_missing_app_name_skipped(self):
        store = self.make_store()
        p = self._write_txt(f"{'a' * 64}\n")
        n = load_system_hashes_from_file(store, p)
        self.assertEqual(n, 0)

    def test_replaces_existing(self):
        store = self.make_store()
        store.add_system_hash('z' * 64, 'old')
        p = self._write_txt(f"{'a' * 64} new\n")
        load_system_hashes_from_file(store, p)
        self.assertFalse(store.is_system_hash('z' * 64))
        self.assertTrue(store.is_system_hash('a' * 64))

    def test_uppercase_sha_normalized(self):
        store = self.make_store()
        p = self._write_txt(f"{'A' * 64} ls\n")
        load_system_hashes_from_file(store, p)
        self.assertTrue(store.is_system_hash('a' * 64))


# --- file_lock ------------------------------------------------------------

class TestFileLock(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp(prefix='lock_test_'))
        self.addCleanup(shutil.rmtree, self.tmpdir, ignore_errors=True)


    def test_serializes_writers(self):
        """Два потока пишут через LocalStore — файл всегда валиден."""
        store_path = self.tmpdir / 's.json'
        # создаём пустой store, чтобы файл и lock существовали
        store = LocalStore(store_path)
        lock_file = self.tmpdir / 's.json.lock'

        def writer(prefix):
            s = LocalStore(store_path)
            for i in range(20):
                s.upsert_checked_ip(f'{prefix}.{i}', 'clean')

        threads = [
            threading.Thread(target=writer, args=(f'10.0.{n}',))
            for n in range(2)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)

        # JSON всё ещё валиден, хоть какая-то из записей дошла
        data = json.loads(store_path.read_text())
        self.assertIn('checked_ips', data)


if __name__ == '__main__':
    unittest.main()