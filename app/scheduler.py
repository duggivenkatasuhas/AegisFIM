"""Automated background integrity watcher and scheduler for AegisFIM.

Uses APScheduler's ``BackgroundScheduler`` to periodically sweep monitored
cloud storage objects via ``scan_all_objects``. Automatically stays disabled
during pytest runs or when ``AEGIS_ENV=test``.
"""

from datetime import datetime, timezone
import os
import threading
from typing import Any, Dict, Optional

from apscheduler.schedulers.background import BackgroundScheduler

from app.config import settings
from app.integrity import scan_all_objects

_lock = threading.Lock()
_scheduler: Optional[BackgroundScheduler] = None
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
        summary = scan_all_objects(actor="auto-watcher")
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


def start_scheduler(interval_seconds: Optional[int] = None) -> bool:
    """Start the background integrity watcher unless running in test mode."""
    global _scheduler

    if _is_test_environment():
        return False

    interval = max(5, int(interval_seconds or settings.SCAN_INTERVAL_SECONDS))
    with _lock:
        if _scheduler is not None and _scheduler.running:
            return True

        scheduler = BackgroundScheduler(daemon=True)
        scheduler.add_job(
            _run_scheduled_scan,
            trigger="interval",
            seconds=interval,
            id="aegisfim_integrity_watcher",
            replace_existing=True,
            max_instances=1,
            coalesce=True,
        )
        scheduler.start()
        _scheduler = scheduler
        _state["running"] = True
        _state["interval_seconds"] = interval
        return True


def stop_scheduler() -> None:
    """Gracefully shut down the background integrity watcher if running."""
    global _scheduler
    with _lock:
        if _scheduler is not None:
            if _scheduler.running:
                _scheduler.shutdown(wait=False)
            _scheduler = None
        _state["running"] = False


def get_scheduler_status() -> Dict[str, Any]:
    """Return a thread-safe snapshot of the background watcher status."""
    with _lock:
        return {
            "running": bool(_scheduler is not None and _scheduler.running),
            "interval_seconds": _state["interval_seconds"],
            "last_run_utc": _state["last_run_utc"],
            "last_summary": _state["last_summary"],
            "run_count": _state["run_count"],
            "last_error": _state["last_error"],
        }
