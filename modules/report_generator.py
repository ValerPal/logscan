"""Модуль генерации отчёта сканера.

Объединяет результаты LocalChecker (skipped + pending) и
VirusTotalClient (vt_results) в единый отчёт формата CSV или JSON.

Вход:
    filtered    = {'pending': [...], 'skipped': [...], 'stats': {...}}
    vt_results  = [{'indicator', 'indicator_type', 'verdict', ...}, ...]

Выход:
    файл по указанному пути (или stdout при output_path == '-').
"""

from __future__ import annotations

import csv
import io
import json
import logging
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger(__name__)

REPORT_VERSION = 1
SCANNER_NAME = 'logscan'

CSV_COLUMNS = [
    'indicator', 'indicator_type', 'status', 'verdict',
    'malicious', 'suspicious', 'harmless', 'undetected',
    'vt_last_analysis_date', 'log_timestamp',
    'file_path', 'file_inode', 'app_name', 'notes', 'error', 'raw_line',
]

# Приоритет для сортировки: чем меньше число, тем выше в отчёте.
STATUS_PRIORITY = {
    'malicious': 0,
    'suspicious': 1,
    'error': 2,
    'quota_exceeded': 3,
    'not_found': 4,
    'clean': 5,
    'unknown': 6,
    'system_app': 7,
    'already_checked': 8,
    'trusted': 9,
}


#  Утилиты 

def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _atomic_write_text(path: Path, content: str, *, encoding: str = 'utf-8') -> None:
    """tmp-файл → fsync → os.replace. Не оставляет частично записанный файл."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(
        dir=path.parent, prefix=path.name + '.', suffix='.tmp'
    )
    try:
        with os.fdopen(fd, 'w', encoding=encoding, newline='') as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise



#  Сведение findings + vt_results 

def _finalize_finding(finding: dict, vt_result: dict | None) -> dict:
    """Приводит один finding к плоской строке отчёта, приклеивая VT-ответ."""
    base_status = finding.get('status')
    row = {
        'indicator':             finding.get('indicator'),
        'indicator_type':        finding.get('indicator_type'),
        'status':                base_status,
        'verdict':               None,
        'malicious':             None,
        'suspicious':            None,
        'harmless':              None,
        'undetected':            None,
        'vt_last_analysis_date': None,
        'log_timestamp':         finding.get('timestamp'),
        'file_path':             finding.get('file_path'),
        'file_inode':            finding.get('file_inode'),
        'app_name':              finding.get('app_name'),
        'notes':                 finding.get('notes'),
        'error':                 None,
        'raw_line':              finding.get('raw_line'),
        'raw_response':          None,  # только для JSON
    }

    if base_status == 'pending':
        if vt_result is None:
            row['status'] = 'error'
            row['error'] = 'no VT result'
        else:
            row['status']                = vt_result.get('verdict', 'unknown')
            row['verdict']               = vt_result.get('verdict')
            row['malicious']             = vt_result.get('malicious')
            row['suspicious']            = vt_result.get('suspicious')
            row['harmless']              = vt_result.get('harmless')
            row['undetected']            = vt_result.get('undetected')
            row['vt_last_analysis_date'] = vt_result.get('last_analysis_date')
            row['error']                 = vt_result.get('error')
            row['raw_response']          = vt_result.get('raw_response')
    elif base_status == 'already_checked':
        # Показываем сохранённый исторический вердикт рядом со статусом.
        row['verdict'] = finding.get('last_verdict')

    return row


def _sort_key(row: dict) -> tuple:
    status = row['status']
    if status == 'already_checked' and row.get('verdict'):
        priority = STATUS_PRIORITY.get(row['verdict'], 99)
    else:
        priority = STATUS_PRIORITY.get(status, 99)
    return (
        priority,
        row.get('indicator_type') or '',
        row.get('indicator') or '',
    )


def _merge(filtered: dict, vt_results: list[dict]) -> list[dict]:
    vt_by_key = {
        (r.get('indicator_type'), r.get('indicator')): r
        for r in (vt_results or [])
    }
    rows: list[dict] = []

    for f in filtered.get('skipped', []) or []:
        rows.append(_finalize_finding(f, None))
    for f in filtered.get('pending', []) or []:
        vt = vt_by_key.get((f['indicator_type'], f['indicator']))
        rows.append(_finalize_finding(f, vt))

    rows.sort(key=_sort_key)
    return rows


def _summary(rows: list[dict], filtered: dict) -> dict:
    by_status: dict[str, int] = {}
    by_type: dict[str, int] = {}
    for r in rows:
        by_status[r['status']] = by_status.get(r['status'], 0) + 1
        by_type[r['indicator_type']] = by_type.get(r['indicator_type'], 0) + 1
    return {
        'total_findings':    len(rows),
        'by_status':         dict(sorted(by_status.items())),
        'by_indicator_type': dict(sorted(by_type.items())),
        'local_check':       filtered.get('stats', {}),
    }


#  Рендеринг 

def _render_csv(rows: list[dict]) -> str:
    buf = io.StringIO(newline='')
    writer = csv.DictWriter(
        buf,
        fieldnames=CSV_COLUMNS,
        delimiter=';',
        extrasaction='ignore',
    )
    writer.writeheader()
    for r in rows:
        writer.writerow({k: r.get(k) for k in CSV_COLUMNS})
    return buf.getvalue()


def _render_json(rows: list[dict], filtered: dict) -> str:
    payload = {
        'version':      REPORT_VERSION,
        'scanner':      SCANNER_NAME,
        'generated_at': _now_iso(),
        'summary':      _summary(rows, filtered),
        'findings':     rows,
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


#  Публичный API 

def generate_report(
    filtered: dict,
    vt_results: list[dict],
    output_path: str | Path,
    fmt: str,
) -> Path | None:
    """
    Собирает и записывает отчёт.

    Параметры:
        filtered    — результат LocalChecker.check()
        vt_results  — результат VirusTotalClient.check_batch()
        output_path — путь или '-' для stdout
        fmt         — 'csv' | 'json'

    Возвращает путь к записанному файлу (или None, если писали в stdout).
    """
    fmt = (fmt or '').lower().strip()
    if fmt not in ('csv', 'json'):
        raise ValueError(
            f"Неподдерживаемый формат отчёта: {fmt!r} "
            f"(ожидается 'csv' или 'json')"
        )

    rows = _merge(filtered, vt_results)
    content = _render_csv(rows) if fmt == 'csv' else _render_json(rows, filtered)

    if str(output_path) == '-':
        sys.stdout.write(content)
        log.info('Отчёт (%s, %d находок) выведен в stdout', fmt, len(rows))
        return None

    output = Path(output_path)
    # CSV — с BOM (utf-8-sig), чтобы Excel на Windows не портил кириллицу.
    # JSON — обычный utf-8.
    encoding = 'utf-8-sig' if fmt == 'csv' else 'utf-8'
    _atomic_write_text(output, content, encoding=encoding)
    log.info('Отчёт записан: %s (%s, %d находок)', output, fmt, len(rows))
    return output