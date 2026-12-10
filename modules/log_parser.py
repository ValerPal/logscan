"""Модуль парсинга лог-файлов.

Извлекает IPv4, IPv6 и SHA256 из текста/файла логов с помощью
регулярных выражений. Возвращает список «находок» (findings) с
контекстом: исходная строка, нормализованный timestamp (UTC/ISO 8601),
идентификатор файла (path + inode + mtime).

Фильтры, применяемые здесь:
- версии (``v1.2.3.4``, ``version 1.2.3.4``, ``1.2.3.4-rc1`` и т.п.) — отсекаются;
- непубличные IP (RFC1918, loopback, link-local, CGNAT, multicast,
  IPv6 ULA/link-local/loopback и т.п.) — отсекаются, т.к. не имеют
  смысла для VirusTotal.

При дедупликации сохраняется первое вхождение индикатора (его ``raw_line``),
но если в нём нет timestamp, а в последующем вхождении есть — timestamp
подтягивается из последующего.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

logger = logging.getLogger(__name__)

#  IPv4 

_OCTET = r'(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)'
IPV4_RE = re.compile(
    rf'(?<![\d.])({_OCTET}\.{_OCTET}\.{_OCTET}\.{_OCTET})(?![\d.])'
)

#  IPv6 

IPV6_RE = re.compile(
    r'(?<![0-9A-Fa-f:])'
    r'('
    r'(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}'
    r'|(?:[0-9A-Fa-f]{1,4}:){1,7}:'
    r'|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}'
    r'|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}'
    r'|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}'
    r'|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}'
    r'|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}'
    r'|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}'
    r'|:(?:(?::[0-9A-Fa-f]{1,4}){1,7}|:)'
    r')'
    r'(?![0-9A-Fa-f:])'
)

#  SHA256 

SHA256_RE = re.compile(r'(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])')

#  Фильтр ложных срабатываний на версиях 

_VERSION_BEFORE_RE = re.compile(
    r'(?:^|[^A-Za-z0-9_])'
    r'(?:v|ver\.?|version|release|build|rev\.?|revision)\.?[:=\s]*$',
    re.IGNORECASE,
)
_VERSION_AFTER_RE = re.compile(
    r'^[-_](?:alpha|beta|rc|pre|post|dev)\d*\b',
    re.IGNORECASE,
)


def _looks_like_version(line: str, start: int, end: int) -> bool:
    """True, если IP-подобная строка окружена признаками версии."""
    before = line[max(0, start - 30):start]
    after = line[end:end + 20]
    return bool(_VERSION_BEFORE_RE.search(before) or _VERSION_AFTER_RE.search(after))


#  Извлечение timestamp 

_TS_ISO_RE = re.compile(
    r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?'
)
_TS_APACHE_RE = re.compile(
    r'(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2})(?:\s+([+-]\d{4}))?'
)


def _normalize_iso(raw: str) -> str | None:
    raw = raw.replace(' ', 'T')
    if raw.endswith('Z'):
        raw = raw[:-1] + '+00:00'
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def _normalize_apache(dt_str: str, tz_str: str | None) -> str | None:
    try:
        dt = datetime.strptime(dt_str, '%d/%b/%Y:%H:%M:%S')
    except ValueError:
        return None
    if tz_str:
        sign = 1 if tz_str[0] == '+' else -1
        hours, minutes = int(tz_str[1:3]), int(tz_str[3:5])
        dt = dt.replace(tzinfo=timezone(sign * timedelta(hours=hours, minutes=minutes)))
    else:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def _extract_timestamp(line: str) -> str | None:
    m = _TS_ISO_RE.search(line)
    if m:
        ts = _normalize_iso(m.group(0))
        if ts:
            return ts
    m = _TS_APACHE_RE.search(line)
    if m:
        ts = _normalize_apache(m.group(1), m.group(2))
        if ts:
            return ts
    return None


#  Валидация / фильтрация IP 

def _valid_ipv6(candidate: str) -> bool:
    if candidate == '::':
        return False
    try:
        ipaddress.IPv6Address(candidate)
        return True
    except ValueError:
        return False


def _is_public_ip(candidate: str) -> bool:
    """True, если IP глобально маршрутизируемый (имеет смысл слать в VT).

    Отсекает RFC1918, loopback, link-local, CGNAT, multicast, ULA и т.п.
    """
    try:
        return ipaddress.ip_address(candidate).is_global
    except ValueError:
        return False


#  Публичные helper'ы 

def extract_ips(text: str) -> list[str]:
    """Уникальные IPv4-строки (без фильтров; для тестов/утилит)."""
    return sorted(set(IPV4_RE.findall(text)))


def extract_ipv6(text: str) -> list[str]:
    """Уникальные валидные IPv6-строки (без фильтров; для тестов/утилит)."""
    result: set[str] = set()
    for m in IPV6_RE.finditer(text):
        candidate = m.group(1)
        if _valid_ipv6(candidate):
            result.add(candidate.lower())
    return sorted(result)


def extract_sha256(text: str) -> list[str]:
    """Уникальные SHA256-строки в нижнем регистре."""
    return sorted({m.lower() for m in SHA256_RE.findall(text)})


#  Ядро парсинга 

def _make_finding(
    indicator: str,
    indicator_type: str,
    raw_line: str,
    timestamp: str | None,
    file_meta: dict,
) -> dict:
    return {
        'indicator': indicator,
        'indicator_type': indicator_type,
        'raw_line': raw_line,
        'timestamp': timestamp,
        **file_meta,
    }


def _record(
    store: dict[tuple[str, str], dict],
    key: tuple[str, str],
    indicator: str,
    indicator_type: str,
    raw_line: str,
    ts: str | None,
    file_meta: dict,
) -> None:
    """Добавляет находку в ``store`` или подтягивает timestamp к уже известной."""
    existing = store.get(key)
    if existing is not None:
        # «Апгрейд»: если у первого вхождения времени не было, а сейчас есть —
        # заполняем его, не перетирая raw_line.
        if existing['timestamp'] is None and ts is not None:
            existing['timestamp'] = ts
        return
    store[key] = _make_finding(indicator, indicator_type, raw_line, ts, file_meta)


def _collect_findings(lines: Iterable[str], file_meta: dict) -> list[dict]:
    store: dict[tuple[str, str], dict] = {}
    skipped_private = 0

    for line in lines:
        line = line.rstrip('\r\n')
        ts = _extract_timestamp(line)

        for m in IPV4_RE.finditer(line):
            ip = m.group(1)
            if _looks_like_version(line, m.start(1), m.end(1)):
                logger.debug('Пропуск версионного IPv4: %s', ip)
                continue
            if not _is_public_ip(ip):
                skipped_private += 1
                logger.debug('Пропуск непубличного IPv4: %s', ip)
                continue
            _record(store, ('ipv4', ip), ip, 'ipv4', line, ts, file_meta)

        for m in IPV6_RE.finditer(line):
            ip = m.group(1)
            if not _valid_ipv6(ip):
                continue
            if not _is_public_ip(ip):
                skipped_private += 1
                logger.debug('Пропуск непубличного IPv6: %s', ip)
                continue
            _record(store, ('ipv6', ip.lower()), ip, 'ipv6', line, ts, file_meta)

        for m in SHA256_RE.finditer(line):
            h = m.group(0).lower()
            _record(store, ('sha256', h), h, 'sha256', line, ts, file_meta)

    if skipped_private:
        logger.debug('Отфильтровано непубличных IP: %d', skipped_private)

    return list(store.values())


def _summarize(findings: list[dict]) -> dict:
    return {
        'findings': findings,
        'ipv4':   [f['indicator'] for f in findings if f['indicator_type'] == 'ipv4'],
        'ipv6':   [f['indicator'] for f in findings if f['indicator_type'] == 'ipv6'],
        'sha256': [f['indicator'] for f in findings if f['indicator_type'] == 'sha256'],
    }


#  Публичный API 

def parse_log_text(text: str, *, source: str | None = None) -> dict:
    """Парсит текст (может быть многострочным).

    ``source`` — необязательная метка источника; попадёт в ``file_path``.
    ``file_inode`` / ``file_mtime`` останутся ``None``.
    """
    file_meta = {'file_path': source, 'file_inode': None, 'file_mtime': None}
    findings = _collect_findings(text.splitlines(), file_meta)
    logger.debug('parse_log_text: findings=%d', len(findings))
    return _summarize(findings)


def parse_log_file(path: str | Path) -> dict:
    """Построчно парсит лог-файл и возвращает dict-findings."""
    path = Path(path)
    if not path.is_file():
        logger.error('Лог-файл не найден: %s', path)
        raise FileNotFoundError(f'Лог-файл не найден: {path}')

    st = path.stat()
    file_meta = {
        'file_path': str(path.resolve()),
        'file_inode': st.st_ino,
        'file_mtime': datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
    }

    logger.info('Парсинг лог-файла: %s (inode=%s)', file_meta['file_path'], st.st_ino)
    try:
        with path.open('r', encoding='utf-8', errors='replace') as fh:
            findings = _collect_findings(fh, file_meta)
    except OSError as exc:
        logger.error('Ошибка чтения файла %s: %s', path, exc)
        raise

    summary = _summarize(findings)
    logger.info(
        'Готово: findings=%d (ipv4=%d, ipv6=%d, sha256=%d)',
        len(findings), len(summary['ipv4']),
        len(summary['ipv6']), len(summary['sha256']),
    )
    return summary