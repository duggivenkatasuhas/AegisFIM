"""Automated background integrity watcher and scheduler for AegisFIM.

Uses APScheduler's ``BackgroundScheduler`` to periodically sweep monitored
cloud storage objects via ``scan_all_objects``. Automatically stays disabled
during pytest runs or when ``AEGIS_ENV=test`` unless ``force=True``.
"""

from datetime import datetime, timezone
import os
import threading
from typing import Any, Callable, Dict, Optional

from apscheduler.schedulers.background import BackgroundScheduler

from app.config import (
    MAX_SCAN_INTERVAL_SECONDS,
    MIN_SCAN_INTERVAL_SECONDS,
    get_runtime_policy,
    settings,
)
from app.integrity import scan_all_objects
from app.storage import StorageClient

_JOB_ID = "aegisfim_integrity_watcher"
_lock = threading.Lock()
_scheduler: Optional[BackgroundScheduler] = None
_db_path: Optional[str] = None
_storage_getter: Optional[Callable[[], StorageClient]] = None
_state: Dict[str, Any] = {
    "running": False,
    "interval_seconds": settings.SCAN_INTERVAL_SECONDS,
    "last_run_utc": None,
    "last_summary": None,
    "run_count": 0,
    "last_error": None,
}


def _is_test_environment() -> bool:
    """Return True when executing inside pytest or AEGIS_ENV=test."""
    return (
        os.getenv("AEGIS_ENV", settings.AEGIS_ENV).strip().lower() == "test"
        or "PYTEST_CURRENT_TEST" in os.environ
    )


def _run_scheduled_scan() -> None:
    """Execute one scheduled integrity sweep and record telemetry."""
    try:
        storage = _storage_getter() if _storage_getter is not None else None
        summary = scan_all_objects(
            actor="auto-watcher",
            storage=storage,
            db_path=_db_path,
        )
        with _lock:
            _state["last_run_utc"] = datetime.now(timezone.utc).isoformat()
            _state["last_summary"] = {
                "total": summary["total"],
                "verified": summary["verified"],
                "tampered": summary["tampered"],
                "metadata_drift": summary["metadata_drift"],
                "quarantined": summary["quarantined"],
                "missing": summary["missing"],
            }
            _state["run_count"] += 1
            _state["last_error"] = None
    except Exception as exc:  # pragma: no cover - defensive background guard
        with _lock:
            _state["last_run_utc"] = datetime.now(timezone.utc).isoformat()
            _state["last_error"] = str(exc)


def start_scheduler(
    interval_seconds: Optional[int] = None,
    force: bool = False,
    db_path: Optional[str] = None,
    storage_getter: Optional[Callable[[], StorageClient]] = None,
) -> bool:
    """Start the background integrity watcher unless running in test mode."""
    global _scheduler, _db_path, _storage_getter

    if _is_test_environment() and not force:
        return False

    policy_interval = int(get_runtime_policy(db_path=db_path)["scan_interval_seconds"])
    raw_interval = (
        int(interval_seconds) if interval_seconds is not None else policy_interval
    )
    if not (MIN_SCAN_INTERVAL_SECONDS <= raw_interval <= MAX_SCAN_INTERVAL_SECONDS):
        raise ValueError(
            f"scan_interval_seconds must be between {MIN_SCAN_INTERVAL_SECONDS} "
            f"and {MAX_SCAN_INTERVAL_SECONDS}."
        )

    with _lock:
        _db_path = db_path
        _storage_getter = storage_getter
        if _scheduler is not None and _scheduler.running:
            return True

        scheduler = BackgroundScheduler(daemon=True)
        scheduler.add_job(
            _run_scheduled_scan,
            trigger="interval",
            seconds=raw_interval,
            id=_JOB_ID,
            replace_existing=True,
            max_instances=1,
            coalesce=True,
        )
        scheduler.start()
        _scheduler = scheduler
        _state["running"] = True
        _state["interval_seconds"] = raw_interval
        return True


def reschedule_watcher(interval_seconds: int) -> Dict[str, Any]:
    """Update the watcher interval live without restarting the application."""
    interval = int(interval_seconds)
    if not (MIN_SCAN_INTERVAL_SECONDS <= interval <= MAX_SCAN_INTERVAL_SECONDS):
        raise ValueError(
            f"scan_interval_seconds must be between {MIN_SCAN_INTERVAL_SECONDS} "
            f"and {MAX_SCAN_INTERVAL_SECONDS}."
        )

    with _lock:
        if _scheduler is not None and _scheduler.running:
            _scheduler.reschedule_job(
                _JOB_ID,
                trigger="interval",
                seconds=interval,
            )
        _state["interval_seconds"] = interval
    return get_scheduler_status()


def stop_scheduler() -> None:
    """Gracefully shut down the background integrity watcher if running."""
    global _scheduler, _db_path, _storage_getter
    with _lock:
        if _scheduler is not None:
            if _scheduler.running:
                _scheduler.shutdown(wait=True)
            _scheduler = None
        _db_path = None
        _storage_getter = None
        _state["running"] = False


def get_scheduler_status() -> Dict[str, Any]:
    """Return a thread-safe snapshot of the background watcher status."""
    with _lock:
        active_interval = _state["interval_seconds"]
        if _scheduler is not None and _scheduler.running:
            job = _scheduler.get_job(_JOB_ID)
            if job is not None and hasattr(job.trigger, "interval"):
                active_interval = int(job.trigger.interval.total_seconds())
        return {
            "running": bool(_scheduler is not None and _scheduler.running),
            "interval_seconds": active_interval,
            "last_run_utc": _state["last_run_utc"],
            "last_summary": _state["last_summary"],
            "run_count": _state["run_count"],
            "last_error": _state["last_error"],
        }
