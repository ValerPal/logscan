"""Модуль взаимодействия с VirusTotal API v3.

Требует API-ключ (public: 4 запроса/мин, 500/день) — либо явную строку
"mock" для offline-режима без сети. Пустой/отсутствующий ключ — ошибка.

Лимиты соблюдаются потокобезопасным RateLimiter и обработкой 429
(Retry-After + экспоненциальный backoff). Запросы к API выполняются
параллельно пулом потоков, но перед каждым вызовом потоки упираются
в общий лимитер.

Дневная квота отслеживается по UTC-дате: при смене дня счётчик
и флаг quota_exceeded сбрасываются, поэтому длинный скан может
«пережить» полночь.

Поддерживается кооперативная отмена (cancel_event) и прогресс-колбэк
(done, total) — используется Telegram-ботом для /cancel и индикатора.
"""

from __future__ import annotations

import logging
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import date, datetime, timezone
from typing import Callable, Iterable

import requests

from .local_check import LocalStore

log = logging.getLogger(__name__)

BASE_URL = 'https://www.virustotal.com/api/v3'
HTTP_TIMEOUT = 30
DEFAULT_PER_MINUTE = 4
DEFAULT_MAX_WORKERS = 4
MAX_RETRIES = 5
DAILY_QUOTA = 500
DAILY_WARN_AT = 480

MALICIOUS_MIN = 3
SUSPICIOUS_MIN = 2


def _today_utc() -> date:
    """Текущая дата по UTC — граница дневной квоты VT."""
    return datetime.now(timezone.utc).date()


# --- Исключения -----------------------------------------------------------

class VTError(Exception):
    """Общая ошибка клиента VT."""


class QuotaExceeded(VTError):
    """Дневная квота исчерпана."""


# --- Rate limiter ---------------------------------------------------------

class RateLimiter:
    """
    Потокобезопасный «скользящий стакан»: не более per_minute вызовов
    за любые 60 секунд. Если слот занят — sleep до его освобождения.
    """

    def __init__(self, per_minute: int) -> None:
        self.per_minute = max(1, per_minute)
        self._calls: deque[float] = deque()
        self._lock = threading.Lock()

    def acquire(self) -> None:
        while True:
            with self._lock:
                now = time.monotonic()
                while self._calls and now - self._calls[0] >= 60.0:
                    self._calls.popleft()
                if len(self._calls) < self.per_minute:
                    self._calls.append(now)
                    return
                wait = 60.0 - (now - self._calls[0]) + 0.1
            log.debug('RateLimiter: ждём %.1f с', wait)
            time.sleep(wait)


# --- Клиент --------------------------------------------------------------

class VirusTotalClient:
    """Клиент VT с rate limiting, ретраями и записью результатов в LocalStore."""

    MOCK_KEY = 'mock'

    def __init__(
        self,
        api_key: str | None,
        store: LocalStore | None = None,
        per_minute: int = DEFAULT_PER_MINUTE,
        max_workers: int = DEFAULT_MAX_WORKERS,
        timeout: int = HTTP_TIMEOUT,
    ) -> None:
        if not api_key:
            raise ValueError(
                'VirusTotal API-ключ обязателен. '
                'Передайте --api-key <ключ> или --api-key mock для mock-режима.'
            )
        self._mock = (api_key == self.MOCK_KEY)
        self._store = store
        self._timeout = timeout
        self._max_workers = max_workers
        self._limiter = RateLimiter(per_minute)
        self._quota_exceeded_date: date | None = None
        self._requests_date: date = _today_utc()
        self._requests_today = 0
        self._counter_lock = threading.Lock()

        self._session = requests.Session()
        if self._mock:
            log.info('VirusTotalClient: mock-режим (сеть не используется)')
        else:
            self._session.headers.update({
                'x-apikey': api_key,
                'accept': 'application/json',
                'user-agent': 'logscan/1.0 (+scanner)',
            })
            log.info('VirusTotalClient: реальный режим (per_minute=%d)', per_minute)

    def _reset_if_new_day(self) -> None:
        """Сбрасывает счётчик и флаг квоты, если UTC-дата сменилась."""
        today = _today_utc()
        if self._requests_date == today:
            return
        with self._counter_lock:
            if self._requests_date == today:
                return
            log.info('VT: новый день UTC (%s), счётчик %d -> 0',
                     today, self._requests_today)
            self._requests_today = 0
            self._requests_date = today
            if self._quota_exceeded_date and self._quota_exceeded_date < today:
                self._quota_exceeded_date = None
                log.info('VT: флаг quota_exceeded сброшен')

    # --- низкий уровень ---

    @staticmethod
    def _error_code(resp: requests.Response) -> str:
        try:
            return resp.json().get('error', {}).get('code', '') or ''
        except ValueError:
            return ''

    @staticmethod
    def _retry_after(resp: requests.Response, attempt: int) -> float:
        header = resp.headers.get('Retry-After', '')
        if header.isdigit():
            return float(header)
        return 60.0 * (attempt + 1)

    def _request(self, path: str) -> dict | None:
        """
        GET с ретраями. Возвращает JSON или None для 404.
        Бросает VTError / QuotaExceeded — вызывающий код решает, что делать.
        """
        self._reset_if_new_day()
        if self._quota_exceeded_date == _today_utc():
            raise QuotaExceeded('дневная квота VT исчерпана')

        url = f'{BASE_URL}{path}'
        for attempt in range(MAX_RETRIES):
            self._limiter.acquire()
            with self._counter_lock:
                self._requests_today += 1
                n = self._requests_today
            if n == DAILY_WARN_AT:
                log.warning('VT: использовано %d/%d дневных запросов', n, DAILY_QUOTA)

            try:
                resp = self._session.get(url, timeout=self._timeout)
            except requests.RequestException as exc:
                if attempt == MAX_RETRIES - 1:
                    raise VTError(f'сетевая ошибка: {exc}') from exc
                delay = 2 ** attempt
                log.warning('VT: сеть упала (%s), повтор через %d с', exc, delay)
                time.sleep(delay)
                continue

            status = resp.status_code
            if status == 200:
                return resp.json()
            if status == 404:
                return None
            if status == 401:
                raise VTError('401: ключ отклонён')
            if status == 403:
                raise VTError(f'403: нет доступа к {path}')

            if status == 429:
                code = self._error_code(resp)
                if code == 'QuotaExceededError':
                    with self._counter_lock:
                        self._quota_exceeded_date = _today_utc()
                    raise QuotaExceeded('дневная квота VT исчерпана')
                delay = self._retry_after(resp, attempt)
                log.warning('VT: 429, ждём %.0f с (попытка %d)', delay, attempt + 1)
                time.sleep(delay)
                continue

            if status >= 500:
                delay = 2 ** attempt
                log.warning('VT: %d, повтор через %d с', status, delay)
                time.sleep(delay)
                continue

            raise VTError(f'{status}: {resp.text[:200]}')

        raise VTError(f'не удалось получить {path} после {MAX_RETRIES} попыток')

    # --- нормализация ---

    @staticmethod
    def _classify(stats: dict | None) -> str:
        if not stats:
            return 'unknown'
        malicious = int(stats.get('malicious', 0))
        suspicious = int(stats.get('suspicious', 0))
        if malicious >= MALICIOUS_MIN:
            return 'malicious'
        if malicious >= 1 or suspicious >= SUSPICIOUS_MIN:
            return 'suspicious'
        if malicious == 0 and suspicious == 0 and (
            stats.get('harmless', 0) or stats.get('undetected', 0)
        ):
            return 'clean'
        return 'unknown'

    @staticmethod
    def _iso_date(epoch: int | None) -> str | None:
        if not epoch:
            return None
        return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()

    def _normalize(
        self, indicator: str, indicator_type: str, payload: dict | None,
    ) -> dict:
        base = {
            'indicator': indicator,
            'indicator_type': indicator_type,
            'verdict': 'unknown',
            'malicious': 0,
            'suspicious': 0,
            'harmless': 0,
            'undetected': 0,
            'last_analysis_date': None,
            'raw_response': None,
            'error': None,
        }
        if payload is None:
            base['verdict'] = 'not_found'
            return base

        attrs = (payload.get('data') or {}).get('attributes') or {}
        stats = attrs.get('last_analysis_stats') or {}
        base.update(
            verdict=self._classify(stats),
            malicious=int(stats.get('malicious', 0)),
            suspicious=int(stats.get('suspicious', 0)),
            harmless=int(stats.get('harmless', 0)),
            undetected=int(stats.get('undetected', 0)),
            last_analysis_date=self._iso_date(attrs.get('last_analysis_date')),
            raw_response=payload,
        )
        return base

    # --- публичные проверки одного индикатора ---

    def get_ip_report(self, ip: str) -> dict:
        if self._mock:
            return self._normalize(ip, 'ipv4' if ':' not in ip else 'ipv6', None)
        try:
            payload = self._request(f'/ip_addresses/{ip}')
        except QuotaExceeded:
            return {**self._normalize(ip, 'ipv4', None),
                    'verdict': 'quota_exceeded',
                    'error': 'quota exceeded'}
        except VTError as exc:
            log.error('VT ip=%s: %s', ip, exc)
            return {**self._normalize(ip, 'ipv4', None),
                    'verdict': 'error', 'error': str(exc)}
        return self._normalize(ip, 'ipv4' if ':' not in ip else 'ipv6', payload)

    def get_file_report(self, sha256: str) -> dict:
        if self._mock:
            return self._normalize(sha256, 'sha256', None)
        try:
            payload = self._request(f'/files/{sha256}')
        except QuotaExceeded:
            return {**self._normalize(sha256, 'sha256', None),
                    'verdict': 'quota_exceeded',
                    'error': 'quota exceeded'}
        except VTError as exc:
            log.error('VT sha256=%s: %s', sha256, exc)
            return {**self._normalize(sha256, 'sha256', None),
                    'verdict': 'error', 'error': str(exc)}
        return self._normalize(sha256, 'sha256', payload)

    # --- пакетная проверка ---

    def check_batch(
        self,
        pending: list[dict],
        limit: int | None = None,
        cancel_event: threading.Event | None = None,
        progress_cb: Callable[[int, int], None] | None = None,
    ) -> list[dict]:
        """
        pending — список findings от LocalChecker (status='pending').
        Возвращает список нормализованных результатов в порядке завершения.

        limit — мягкий лимит на прогон (сверх него — синтетические
        quota_exceeded без сети).

        cancel_event — при установке новые задачи, ещё не дошедшие до
        HTTP-запроса, сразу возвращают verdict='cancelled'. Уже
        запущенные запросы завершаются штатно (≤4 шт. в полёте).

        progress_cb — вызывается после каждого завершённого индикатора
        как (done, total). total — размер to_check.
        """
        if not pending:
            return []

        unique: dict[tuple[str, str], dict] = {}
        for f in pending:
            unique.setdefault((f['indicator_type'], f['indicator']), f)

        items = list(unique.items())
        if limit is not None and limit < len(items):
            to_check, deferred = items[:limit], items[limit:]
            log.info('VT: лимит прогона %d, отложено %d', limit, len(deferred))
        else:
            to_check, deferred = items, []

        total = len(to_check)
        done = 0
        results: list[dict] = []
        with ThreadPoolExecutor(max_workers=self._max_workers,
                                thread_name_prefix='vt') as pool:
            futures = {
                pool.submit(self._dispatch, itype, ind, cancel_event):
                    (itype, ind)
                for (itype, ind), _ in to_check
            }
            for fut in as_completed(futures):
                done += 1
                try:
                    results.append(fut.result())
                except Exception:
                    itype, ind = futures[fut]
                    log.exception('VT: непойманная ошибка для %s', ind)
                    results.append({**self._normalize(ind, itype, None),
                                    'verdict': 'error',
                                    'error': 'unhandled exception'})
                if progress_cb is not None:
                    try:
                        progress_cb(done, total)
                    except Exception:
                        log.exception('progress_cb failed')

        for (itype, ind), _ in deferred:
            results.append({**self._normalize(ind, itype, None),
                            'verdict': 'quota_exceeded',
                            'error': '--vt-limit reached'})

        if self._store is not None:
            self._persist(results)

        return results

    def _dispatch(
        self, itype: str, indicator: str,
        cancel_event: threading.Event | None = None,
    ) -> dict:
        if cancel_event is not None and cancel_event.is_set():
            return {**self._normalize(indicator, itype, None),
                    'verdict': 'cancelled',
                    'error': 'cancelled by user'}
        if itype in ('ipv4', 'ipv6'):
            return self.get_ip_report(indicator)
        if itype == 'sha256':
            return self.get_file_report(indicator)
        raise ValueError(f'unknown indicator_type: {itype}')

    def _persist(self, results: Iterable[dict]) -> None:
        if self._store is None:
            return
        with self._store.batch():
            for r in results:
                if r['verdict'] in ('error', 'quota_exceeded', 'cancelled'):
                    continue
                if r['indicator_type'] in ('ipv4', 'ipv6'):
                    self._store.upsert_checked_ip(
                        r['indicator'], r['verdict'], r['raw_response'],
                    )
                elif r['indicator_type'] == 'sha256':
                    self._store.upsert_checked_hash(
                        r['indicator'], r['verdict'], r['raw_response'],
                    )

    # --- завершение ---

    def close(self) -> None:
        self._session.close()

    def __enter__(self) -> 'VirusTotalClient':
        return self

    def __exit__(self, *exc) -> None:
        self.close()