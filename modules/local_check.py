"""Модуль локальной проверки находок (JSON-хранилище).

Фильтрует IP и SHA256 из log_parser.py по локальной базе:
- доверенные IP-диапазоны (AWS / Google / Cloudflare, обновляются фоново);
- уже проверенные ранее IP;
- уже проверенные ранее SHA256;
- SHA256 ключевых системных приложений.

Хранилище — один JSON-файл с атомарной записью и файловым локом.
GC по TTL: IP — 30 дней, SHA256 — 180 дней, сессии — 7 дней (настраивается).
"""

from __future__ import annotations

import bisect
import copy
import ipaddress
import json
import logging
import os
import re
import tempfile
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Iterable, Iterator

import requests

log = logging.getLogger(__name__)

# --- Источники доверенных диапазонов --------------------------------------

AWS_URL = 'https://ip-ranges.amazonaws.com/ip-ranges.json'
GOOG_URL = 'https://www.gstatic.com/ipranges/goog.json'
CF_URL = 'https://api.cloudflare.com/client/v4/ips'

HTTP_TIMEOUT = 30
USER_AGENT = 'logscan/1.0 (+scanner)'
SESSION = requests.Session()
SESSION.headers['User-Agent'] = USER_AGENT


def _fetch_json(url: str) -> dict:
    r = SESSION.get(url, timeout=HTTP_TIMEOUT)
    r.raise_for_status()
    return r.json()


def load_aws() -> list:
    data = _fetch_json(AWS_URL)
    nets: list = []
    for p in data.get('prefixes', []):
        if cidr := p.get('ip_prefix'):
            nets.append(ipaddress.ip_network(cidr, strict=False))
    for p in data.get('ipv6_prefixes', []):
        if cidr := p.get('ipv6_prefix'):
            nets.append(ipaddress.ip_network(cidr, strict=False))
    return nets


def load_google() -> list:
    data = _fetch_json(GOOG_URL)
    nets: list = []
    for p in data.get('prefixes', []):
        if cidr := (p.get('ipv4Prefix') or p.get('ipv6Prefix')):
            nets.append(ipaddress.ip_network(cidr, strict=False))
    return nets


def load_cloudflare() -> list:
    data = _fetch_json(CF_URL)
    result = data.get('result', {}) or {}
    nets: list = []
    for cidr in (result.get('ipv4_cidrs') or []) + (result.get('ipv6_cidrs') or []):
        nets.append(ipaddress.ip_network(cidr, strict=False))
    return nets


Loader = Callable[[], list]
LOADERS: list[tuple[str, Loader]] = [
    ('aws', load_aws),
    ('google', load_google),
    ('cloudflare', load_cloudflare),
]


# --- Утилиты --------------------------------------------------------------

def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def atomic_write_json(path: Path, data: dict) -> None:
    """Пишет JSON атомарно: tmp-файл → fsync → os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(
        dir=path.parent, prefix=path.name + '.', suffix='.tmp'
    )
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except FileNotFoundError:
            pass
        raise


# --- Межпроцессный лок ----------------------------------------------------

try:
    import fcntl

    def _acquire(f) -> None:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)

    def _release(f) -> None:
        fcntl.flock(f.fileno(), fcntl.LOCK_UN)

except ImportError:  # Windows
    import msvcrt

    def _acquire(f) -> None:
        f.seek(0)
        msvcrt.locking(f.fileno(), msvcrt.LK_LOCK, 1)

    def _release(f) -> None:
        f.seek(0)
        msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)


@contextmanager
def file_lock(lock_path: Path) -> Iterator[None]:
    """Межпроцессная эксклюзивная блокировка на файле-маркере."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    f = open(lock_path, 'a+')
    try:
        _acquire(f)
        yield
    finally:
        try:
            _release(f)
        finally:
            f.close()


# --- Быстрый индекс диапазонов (bisect) -----------------------------------

def _build_ranges_index(
    networks: Iterable,
) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """
    Преобразует список сетей в два отсортированных списка (v4, v6)
    пар (start_int, end_int). После collapse_addresses диапазоны
    не пересекаются — этого достаточно для bisect.
    """
    v4: list[tuple[int, int]] = []
    v6: list[tuple[int, int]] = []
    for net in networks:
        start = int(net.network_address)
        end = int(net.broadcast_address)
        (v4 if net.version == 4 else v6).append((start, end))
    v4.sort()
    v6.sort()
    return v4, v6


def _in_ranges(addr_int: int, ranges: list[tuple[int, int]]) -> bool:
    """O(log N) проверка попадания адреса в один из диапазонов."""
    if not ranges:
        return False
    i = bisect.bisect_right(ranges, (addr_int, float('inf'))) - 1
    if i < 0:
        return False
    _, end = ranges[i]
    return addr_int <= end


# --- JSON-хранилище -------------------------------------------------------

class LocalStore:
    """
    JSON-хранилище с in-memory кэшем.

    Файл: один словарь верхнего уровня:
        {
          "version": 1,
          "trusted_ranges": {source: {"updated_at": ..., "networks": [...]}, ...},
          "checked_ips":    {ip: {ip_version, first_seen, last_seen, verdict, last_response, check_count}},
          "checked_hashes": {sha256: {first_seen, last_seen, verdict, last_response, check_count}},
          "system_hashes":  {sha256: {app_name, notes, added_at}},
          "sessions":       {session_id: {created_at, log_file, filtered,
                                          vt_results, remaining_indicators, attempts}}
        }

    Особенности:
    - все чтения — из памяти (O(1));
    - все изменения — помечают _dirty и, если не в batch, сразу пишут;
    - запись атомарная (tmp → fsync → os.replace) под файловым локом;
    - batch() группирует N изменений в одну запись на диск.

    Оговорка: при одновременных записях из разных процессов,
    обновляющих *разные* ключи, второй писатель перезапишет первого
    (lost update). Для trusted_ranges это неважно (идемпотентно).
    Для checked_* при необходимости переходите на SQLite — интерфейс
    LocalStore для этого и выделен.
    """

    SCHEMA_VERSION = 1

    def __init__(
        self,
        path: str | Path,
        ip_ttl_days: int = 30,
        hash_ttl_days: int = 180,
        session_ttl_days: int = 7,
        gc_on_start: bool = True,
    ) -> None:
        self.path = Path(path)
        self._lock_path = self.path.with_name(self.path.name + '.lock')
        self._thread_lock = threading.RLock()
        self._in_batch = False
        self._dirty = False
        self._ip_ttl_days = ip_ttl_days
        self._hash_ttl_days = hash_ttl_days
        self._session_ttl_days = session_ttl_days
        self._data = self._load()
        if gc_on_start:
            self.gc()

    # --- низкоуровневое ---

    def _default_data(self) -> dict:
        return {
            'version': self.SCHEMA_VERSION,
            'trusted_ranges': {},
            'checked_ips': {},
            'checked_hashes': {},
            'system_hashes': {},
            'sessions': {},
        }

    def _load(self) -> dict:
        if not self.path.is_file():
            log.info('LocalStore: создаём новое хранилище %s', self.path)
            return self._default_data()
        try:
            with open(self.path, 'r', encoding='utf-8') as f:
                data = json.load(f)
        except (json.JSONDecodeError, OSError) as exc:
            log.error(
                'LocalStore: не удалось прочитать %s (%s). Старт с пустой базы.',
                self.path, exc,
            )
            return self._default_data()

        for key, default in self._default_data().items():
            if key not in data:
                data[key] = default
        log.info(
            'LocalStore: загружено (ips=%d, hashes=%d, sys_hashes=%d, '
            'sources=%d, sessions=%d)',
            len(data['checked_ips']), len(data['checked_hashes']),
            len(data['system_hashes']), len(data['trusted_ranges']),
            len(data.get('sessions', {})),
        )
        return data

    def _mark_dirty(self) -> None:
        self._dirty = True
        if not self._in_batch:
            self.flush()

    def flush(self) -> None:
        """Сбрасывает кэш на диск, если есть изменения."""
        if not self._dirty:
            return
        with self._thread_lock:
            if not self._dirty:
                return
            with file_lock(self._lock_path):
                atomic_write_json(self.path, self._data)
            self._dirty = False

    @contextmanager
    def batch(self) -> Iterator['LocalStore']:
        """
        Группирует изменения: одна запись на диск в конце блока.

            with store.batch():
                for r in results:
                    store.upsert_checked_ip(...)
        """
        with self._thread_lock:
            self._in_batch = True
        try:
            yield self
        finally:
            with self._thread_lock:
                self._in_batch = False
                self.flush()

    # --- trusted_ranges ---

    def replace_trusted_ranges(self, source: str, networks: Iterable) -> None:
        """Заменяет диапазоны одного источника целиком."""
        with self._thread_lock:
            self._data['trusted_ranges'][source] = {
                'updated_at': _now_iso(),
                'networks': [str(n) for n in networks],
            }
            self._mark_dirty()

    def load_trusted_networks(self) -> list:
        """Все сохранённые сети, схлопнутые и разделённые по версии."""
        v4: list = []
        v6: list = []
        with self._thread_lock:
            sources = list(self._data['trusted_ranges'].values())
        for src in sources:
            for cidr in src.get('networks', []):
                try:
                    net = ipaddress.ip_network(cidr, strict=False)
                except ValueError:
                    continue
                (v4 if net.version == 4 else v6).append(net)
        return (list(ipaddress.collapse_addresses(v4))
                + list(ipaddress.collapse_addresses(v6)))

    def get_trusted_updated_at(self, source: str) -> str | None:
        with self._thread_lock:
            entry = self._data['trusted_ranges'].get(source)
            return entry.get('updated_at') if entry else None

    # --- checked_ips ---

    def get_checked_ip(self, ip: str) -> dict | None:
        with self._thread_lock:
            entry = self._data['checked_ips'].get(ip)
            return dict(entry) if entry else None

    def upsert_checked_ip(
        self, ip: str, verdict: str | None, response=None,
    ) -> None:
        now = _now_iso()
        with self._thread_lock:
            entry = self._data['checked_ips'].get(ip)
            if entry is None:
                self._data['checked_ips'][ip] = {
                    'ip_version': ipaddress.ip_address(ip).version,
                    'first_seen': now,
                    'last_seen': now,
                    'verdict': verdict,
                    'last_response': response,
                    'check_count': 1,
                }
            else:
                entry['last_seen'] = now
                entry['verdict'] = verdict
                entry['last_response'] = response
                entry['check_count'] = int(entry.get('check_count', 0)) + 1
            self._mark_dirty()

    # --- checked_hashes ---

    def get_checked_hash(self, sha256: str) -> dict | None:
        key = sha256.lower()
        with self._thread_lock:
            entry = self._data['checked_hashes'].get(key)
            return dict(entry) if entry else None

    def upsert_checked_hash(
        self, sha256: str, verdict: str | None, response=None,
    ) -> None:
        key = sha256.lower()
        now = _now_iso()
        with self._thread_lock:
            entry = self._data['checked_hashes'].get(key)
            if entry is None:
                self._data['checked_hashes'][key] = {
                    'first_seen': now,
                    'last_seen': now,
                    'verdict': verdict,
                    'last_response': response,
                    'check_count': 1,
                }
            else:
                entry['last_seen'] = now
                entry['verdict'] = verdict
                entry['last_response'] = response
                entry['check_count'] = int(entry.get('check_count', 0)) + 1
            self._mark_dirty()

    # --- system_hashes ---

    def get_system_hash(self, sha256: str) -> dict | None:
        key = sha256.lower()
        with self._thread_lock:
            entry = self._data['system_hashes'].get(key)
            return dict(entry) if entry else None

    def is_system_hash(self, sha256: str) -> bool:
        return self.get_system_hash(sha256) is not None

    def add_system_hash(
        self, sha256: str, app_name: str, notes: str | None = None,
    ) -> None:
        with self._thread_lock:
            self._data['system_hashes'][sha256.lower()] = {
                'app_name': app_name,
                'notes': notes,
                'added_at': _now_iso(),
            }
            self._mark_dirty()

    def clear_system_hashes(self) -> int:
        """Полностью очищает таблицу системных хэшей. Возвращает, сколько удалено."""
        with self._thread_lock:
            n = len(self._data['system_hashes'])
            if n:
                self._data['system_hashes'] = {}
                self._mark_dirty()
        return n

    # --- sessions (отложенное возобновление) ---

    def find_session_by_log(self, log_file: str) -> tuple[str, dict] | None:
        """Возвращает (session_id, session) для незавершённой сессии по log_file."""
        with self._thread_lock:
            for sid, s in self._data.get('sessions', {}).items():
                if s.get('log_file') == log_file:
                    return sid, copy.deepcopy(s)
        return None

    def create_session(
        self,
        *,
        log_file: str,
        filtered: dict,
        vt_results: list[dict],
        remaining: list[dict],
    ) -> str:
        """Сохраняет состояние скана для отложенного возобновления."""
        session_id = uuid.uuid4().hex[:12]
        with self._thread_lock:
            self._data.setdefault('sessions', {})[session_id] = {
                'created_at': _now_iso(),
                'log_file': log_file,
                'filtered': filtered,
                'vt_results': vt_results,
                'remaining_indicators': remaining,
                'attempts': 1,
            }
            self._mark_dirty()
        log.info('LocalStore: сессия %s создана (%d осталось)',
                 session_id, len(remaining))
        return session_id

    def get_session(self, session_id: str) -> dict | None:
        with self._thread_lock:
            s = self._data.get('sessions', {}).get(session_id)
            return copy.deepcopy(s) if s else None

    def delete_session(self, session_id: str) -> bool:
        with self._thread_lock:
            sessions = self._data.get('sessions', {})
            if session_id in sessions:
                del sessions[session_id]
                self._mark_dirty()
                return True
        return False

    def list_sessions(self) -> list[dict]:
        with self._thread_lock:
            return [
                {
                    'id': sid,
                    'created_at': s['created_at'],
                    'log_file': s['log_file'],
                    'remaining': len(s['remaining_indicators']),
                    'attempts': s.get('attempts', 1),
                }
                for sid, s in self._data.get('sessions', {}).items()
            ]

    # --- Garbage Collector ---

    def gc(self) -> dict:
        """
        Удаляет записи старше TTL.

        - checked_ips    — старше self._ip_ttl_days      (по last_seen)
        - checked_hashes — старше self._hash_ttl_days    (по last_seen)
        - sessions       — старше self._session_ttl_days (по created_at)

        Возвращает:
            {'removed_ips': int, 'removed_hashes': int, 'removed_sessions': int}

        Сравнение по ISO-строкам корректно: все timestamps пишутся в UTC
        через datetime.now(timezone.utc).isoformat(), поэтому лексикографический
        порядок совпадает с хронологическим.
        """
        now = datetime.now(timezone.utc)
        ip_cutoff = (now - timedelta(days=self._ip_ttl_days)).isoformat()
        hash_cutoff = (now - timedelta(days=self._hash_ttl_days)).isoformat()
        session_cutoff = (now - timedelta(days=self._session_ttl_days)).isoformat()

        removed_ips = 0
        removed_hashes = 0
        removed_sessions = 0

        with self._thread_lock:
            for ip in list(self._data['checked_ips']):
                last_seen = self._data['checked_ips'][ip].get('last_seen', '')
                if last_seen < ip_cutoff:
                    del self._data['checked_ips'][ip]
                    removed_ips += 1

            for sha in list(self._data['checked_hashes']):
                last_seen = self._data['checked_hashes'][sha].get('last_seen', '')
                if last_seen < hash_cutoff:
                    del self._data['checked_hashes'][sha]
                    removed_hashes += 1

            sessions = self._data.setdefault('sessions', {})
            for sid in list(sessions):
                created_at = sessions[sid].get('created_at', '')
                if created_at < session_cutoff:
                    del sessions[sid]
                    removed_sessions += 1

            if removed_ips or removed_hashes or removed_sessions:
                self._mark_dirty()

        if removed_ips or removed_hashes or removed_sessions:
            log.info(
                'GC: удалено IP=%d (TTL %d дн.), хэшей=%d (TTL %d дн.), '
                'сессий=%d (TTL %d дн.)',
                removed_ips, self._ip_ttl_days,
                removed_hashes, self._hash_ttl_days,
                removed_sessions, self._session_ttl_days,
            )
        else:
            log.debug('GC: удалять нечего')

        return {
            'removed_ips': removed_ips,
            'removed_hashes': removed_hashes,
            'removed_sessions': removed_sessions,
        }


# --- Менеджер доверенных диапазонов ---------------------------------------

class TrustedRangesManager:
    """
    Фоновое обновление доверенных IP-диапазонов.

    - start(): первичная загрузка (из кэша LocalStore, если есть; иначе из сети)
      и запуск фонового потока;
    - stop(): остановка потока;
    - is_trusted(ip): O(log N) проверка по bisect из in-memory кэша.
    """

    def __init__(
        self,
        store: LocalStore,
        refresh_interval: float = 24 * 3600,
        loaders: list[tuple[str, Loader]] | None = None,
    ) -> None:
        self._store = store
        self._refresh_interval = refresh_interval
        self._loaders = loaders if loaders is not None else LOADERS
        self._v4_ranges: list[tuple[int, int]] = []
        self._v6_ranges: list[tuple[int, int]] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _update_cache(self) -> None:
        networks = self._store.load_trusted_networks()
        v4, v6 = _build_ranges_index(networks)
        with self._lock:
            self._v4_ranges = v4
            self._v6_ranges = v6
        if not (v4 or v6):
            log.warning(
                'Доверенных диапазонов нет: все публичные IP пойдут на проверку'
            )
        else:
            log.info('Диапазонов в памяти: v4=%d, v6=%d', len(v4), len(v6))

    def _refresh_once(self) -> None:
        for source_name, loader in self._loaders:
            try:
                nets = list(loader())
                self._store.replace_trusted_ranges(source_name, nets)
                log.info('Загружено %d диапазонов (%s)', len(nets), source_name)
            except Exception:
                log.exception('Не удалось загрузить диапазоны %s', source_name)
        self._update_cache()

    def _run(self) -> None:
        while not self._stop.wait(self._refresh_interval):
            try:
                self._refresh_once()
            except Exception:
                log.exception('Цикл обновления упал')

    def start(self) -> None:
        networks = self._store.load_trusted_networks()
        if not networks:
            log.info('Кэш пуст — первичная загрузка из сети')
            self._refresh_once()
        else:
            self._update_cache()
            log.info('Загружено из кэша')

        self._thread = threading.Thread(
            target=self._run, daemon=True, name='trusted-refresh'
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)

    def is_trusted(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        with self._lock:
            ranges = self._v4_ranges if addr.version == 4 else self._v6_ranges
        return _in_ranges(int(addr), ranges)


# --- Чекер ---------------------------------------------------------------

class LocalChecker:
    """Фильтрует находки для отправки в VirusTotal."""

    def __init__(self, store: LocalStore, trusted: TrustedRangesManager) -> None:
        self._store = store
        self._trusted = trusted

    def check(self, parsed: dict) -> dict:
        """
        parsed: {'findings': [...], ...} от log_parser.py
        Возвращает:
          {'pending': [...], 'skipped': [...], 'stats': {...}}

        Каждая запись в pending/skipped — исходный finding + поле 'status'
        (и для уже проверенных: 'last_verdict', 'last_seen';
        для system_app: 'app_name', 'notes').
        """
        findings = parsed.get('findings', [])
        pending: list[dict] = []
        skipped: list[dict] = []
        stats = {'trusted': 0, 'already_checked': 0, 'system_app': 0, 'pending': 0}

        for src in findings:
            f = dict(src)
            indicator = f['indicator']
            itype = f['indicator_type']

            if itype in ('ipv4', 'ipv6'):
                if self._trusted.is_trusted(indicator):
                    f['status'] = 'trusted'
                    skipped.append(f)
                    stats['trusted'] += 1
                    continue
                entry = self._store.get_checked_ip(indicator)
                if entry is not None:
                    f['status'] = 'already_checked'
                    f['last_verdict'] = entry.get('verdict')
                    f['last_seen'] = entry.get('last_seen')
                    skipped.append(f)
                    stats['already_checked'] += 1
                    continue
                f['status'] = 'pending'
                pending.append(f)
                stats['pending'] += 1

            elif itype == 'sha256':
                sys_entry = self._store.get_system_hash(indicator)
                if sys_entry is not None:
                    f['status'] = 'system_app'
                    f['app_name'] = sys_entry.get('app_name')
                    f['notes'] = sys_entry.get('notes')
                    skipped.append(f)
                    stats['system_app'] += 1
                    continue
                entry = self._store.get_checked_hash(indicator)
                if entry is not None:
                    f['status'] = 'already_checked'
                    f['last_verdict'] = entry.get('verdict')
                    f['last_seen'] = entry.get('last_seen')
                    skipped.append(f)
                    stats['already_checked'] += 1
                    continue
                f['status'] = 'pending'
                pending.append(f)
                stats['pending'] += 1

            else:
                f['status'] = 'unknown'
                skipped.append(f)

        log.info(
            'local_check: pending=%d, trusted=%d, already_checked=%d, system_app=%d',
            stats['pending'], stats['trusted'],
            stats['already_checked'], stats['system_app'],
        )
        return {'pending': pending, 'skipped': skipped, 'stats': stats}


# --- Загрузчик system_hashes из файла -------------------------------------

_SHA256_FULL_RE = re.compile(r'[0-9a-f]{64}')

SYSTEM_HASHES_DEFAULT_PATH = Path('data/system_hashes.txt')


def load_system_hashes_from_file(
    store: LocalStore,
    path: str | Path = SYSTEM_HASHES_DEFAULT_PATH,
) -> int:
    """
    Загружает system_hashes из текстового файла, полностью заменяя
    содержимое таблицы system_hashes в LocalStore.

    Формат строки:  <sha256>  <app_name>  [<notes>...]
    Комментарии — строки, начинающиеся с '#'. Пустые строки игнорируются.

    Если файл отсутствует — ничего не делаем (возвращаем 0).
    Если файл есть, но пустой — таблица system_hashes очищается.
    Возвращает число успешно загруженных записей.
    """
    path = Path(path)
    if not path.is_file():
        log.info('system_hashes: файл %s не найден — пропускаем', path)
        return 0

    parsed: list[tuple[str, str, str | None]] = []
    with path.open('r', encoding='utf-8') as f:
        for lineno, raw in enumerate(f, 1):
            line = raw.strip()
            if not line or line.startswith('#'):
                continue
            parts = line.split(None, 2)
            if len(parts) < 2:
                log.warning(
                    'system_hashes:%d: ожидается "<sha256> <app_name> [notes]"',
                    lineno,
                )
                continue
            sha = parts[0].lower()
            if not _SHA256_FULL_RE.fullmatch(sha):
                log.warning('system_hashes:%d: невалидный sha256: %r', lineno, parts[0])
                continue
            app = parts[1]
            notes = parts[2] if len(parts) > 2 else None
            parsed.append((sha, app, notes))

    cleared = store.clear_system_hashes()
    if parsed:
        with store.batch():
            for sha, app, notes in parsed:
                store.add_system_hash(sha, app, notes)

    log.info(
        'system_hashes: загружено %d из %s (удалено старых: %d)',
        len(parsed), path, cleared,
    )
    return len(parsed)