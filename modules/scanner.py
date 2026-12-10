"""Единая логика сканирования (parse → local_check → VT → report).

Используется CLI (main.py) и Telegram-ботом (tgbot.py). При повторном
запуске с тем же log_file незавершённая сессия подхватывается
автоматически — лог повторно не парсится, проверяются только
оставшиеся индикаторы.
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

from .log_parser import parse_log_file
from .local_check import LocalStore, LocalChecker, TrustedRangesManager
from .virustotal import VirusTotalClient
from .report_generator import generate_report

log = logging.getLogger(__name__)


class ScanCancelled(Exception):
    """Сканирование отменено пользователем."""


@dataclass
class ScanResult:
    report_path: Path | None
    filtered: dict
    vt_results: list[dict]
    session_id: str | None = None
    resume_at: datetime | None = None
    pending_count: int = 0
    resumed: bool = False


def next_midnight_utc(buffer_minutes: int = 5) -> datetime:
    """Ближайшая полночь UTC + буфер — когда VT сбрасывает дневную квоту."""
    now = datetime.now(timezone.utc)
    return (now + timedelta(days=1)).replace(
        hour=0, minute=buffer_minutes, second=0, microsecond=0,
    )


def _merge_results(prior: list[dict], new: list[dict]) -> list[dict]:
    """
    Объединяет старые и новые VT-результаты: для каждого индикатора
    новое значение перекрывает старое. Порядок — по первому появлению.
    Защищает от дублей при повторных resume.
    """
    by_key: dict[tuple[str, str], dict] = {}
    order: list[tuple[str, str]] = []
    for r in prior:
        key = (r['indicator_type'], r['indicator'])
        if key not in by_key:
            order.append(key)
        by_key[key] = r
    for r in new:
        key = (r['indicator_type'], r['indicator'])
        if key not in by_key:
            order.append(key)
        by_key[key] = r
    return [by_key[k] for k in order]


def run_scan(
    *,
    log_file: str | Path,
    api_key: str,
    output: str | Path,
    fmt: str,
    store: LocalStore,
    trusted: TrustedRangesManager,
    vt_limit: int | None = 480,
    cancel_event: threading.Event | None = None,
    progress_cb: Callable[[str, int, int, dict | None], None] | None = None,
) -> ScanResult:
    """
    Один прогон: parse → local_check → VT → report.

    Если для log_file есть незавершённая сессия — она подхватывается
    автоматически: лог повторно не читается, проверяются только
    оставшиеся индикаторы. Итоговый отчёт — полный (prior + new).

    cancel_event: кооперативная отмена. При установке:
      - между шагами — поднимаем ScanCancelled;
      - между VT-задачами — оставшиеся получают verdict='cancelled',
        уже запущенные HTTP-запросы (≤4) завершаются штатно.
      Отчёт при отмене не генерируется. Если до отмены остались
      непроверенные индикаторы — создаётся сессия, чтобы /scan
      мог возобновить позже. Auto-resume не планируется.

    progress_cb: вызывается со стадиями:
        ('parsing',      0, 0, None)
        ('local_check',  0, 0, filtered['stats'])
        ('vt',           done, total, None)
        ('report',       0, 0, None)
    """
    def check_cancel() -> None:
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelled('отменено пользователем')

    def report(stage: str, done: int = 0, total: int = 0,
               extra: dict | None = None) -> None:
        if progress_cb is not None:
            try:
                progress_cb(stage, done, total, extra)
            except Exception:
                log.exception('progress_cb failed')

    log_file_str = str(Path(log_file).resolve())
    session_match = store.find_session_by_log(log_file_str)

    check_cancel()

    if session_match is not None:
        old_session_id, session = session_match
        filtered = session['filtered']
        prior_results = session['vt_results']
        remaining_keys = {
            (r['indicator_type'], r['indicator'])
            for r in session['remaining_indicators']
        }
        remaining_findings = [
            f for f in filtered['pending']
            if (f['indicator_type'], f['indicator']) in remaining_keys
        ]
        resumed = True
        log.info(
            'run_scan: подхвачена сессия %s для %s (осталось %d)',
            old_session_id, log_file_str, len(remaining_findings),
        )
        report('local_check', extra=filtered.get('stats', {}))
    else:
        old_session_id = None
        report('parsing')
        parsed = parse_log_file(log_file)
        check_cancel()
        filtered = LocalChecker(store, trusted).check(parsed)
        prior_results = []
        remaining_findings = filtered['pending']
        resumed = False
        log.info(
            'run_scan: новый прогон, pending=%d, skipped=%d',
            len(remaining_findings), len(filtered['skipped']),
        )
        report('local_check', extra=filtered.get('stats', {}))

    check_cancel()

    with VirusTotalClient(api_key, store) as vt:
        new_results = vt.check_batch(
            remaining_findings,
            limit=vt_limit,
            cancel_event=cancel_event,
            progress_cb=lambda d, t: report('vt', done=d, total=t),
        )

    merged_results = _merge_results(prior_results, new_results)
    still_pending = [
        r for r in new_results
        if r['verdict'] in ('quota_exceeded', 'cancelled')
    ]

    # --- отмена: сохраняем остатки, отчёт не генерируем ---
    if cancel_event is not None and cancel_event.is_set():
        new_id = None
        if still_pending:
            # Создаём новую ДО удаления старой — если создание упадёт,
            # старая останется для следующей попытки.
            new_id = store.create_session(
                log_file=log_file_str,
                filtered=filtered,
                vt_results=merged_results,
                remaining=[{'indicator': r['indicator'],
                            'indicator_type': r['indicator_type']}
                           for r in still_pending],
            )
        if old_session_id is not None:
            store.delete_session(old_session_id)
        log.warning(
            'run_scan: отменено (%d не проверено, сессия %s)',
            len(still_pending), new_id,
        )
        raise ScanCancelled('отменено пользователем')

    # --- штатное завершение ---
    new_session_id: str | None = None
    resume_at: datetime | None = None
    if still_pending:
        new_session_id = store.create_session(
            log_file=log_file_str,
            filtered=filtered,
            vt_results=merged_results,
            remaining=[{'indicator': r['indicator'],
                        'indicator_type': r['indicator_type']}
                       for r in still_pending],
        )
        resume_at = next_midnight_utc()
        log.warning(
            'run_scan: %d не проверено, сессия %s, resume после %s',
            len(still_pending), new_session_id, resume_at.isoformat(),
        )

    report('report')
    try:
        report_path = generate_report(filtered, merged_results, output, fmt)
    except Exception:
        if new_session_id is not None:
            store.delete_session(new_session_id)
        raise

    if old_session_id is not None:
        store.delete_session(old_session_id)

    return ScanResult(
        report_path=report_path,
        filtered=filtered,
        vt_results=merged_results,
        session_id=new_session_id,
        resume_at=resume_at,
        pending_count=len(still_pending),
        resumed=resumed,
    )