"""Optional real-time local file watcher backed by watchdog."""

import logging
import os
from pathlib import Path
import threading
import time
from typing import Any, Callable, Dict, Optional

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from app.canaries import check_canaries
from app.database import get_canary_by_key, get_monitored_object
from app.integrity import verify_object_integrity
from app.storage import StorageClient

logger = logging.getLogger("aegisfim.watcher")

_watcher_lock = threading.RLock()
_observer: Optional[Observer] = None
_watched_path: str = ""
_watcher_enabled: bool = False


class _AegisWatchHandler(FileSystemEventHandler):
    """Debounced watchdog handler triggering canary checks and integrity verification."""

    def __init__(
        self,
        root_dir: Path,
        *,
        db_path: Optional[str] = None,
        storage_getter: Optional[Callable[[], StorageClient]] = None,
        debounce_seconds: float = 0.35,
    ) -> None:
        super().__init__()
        self._root_dir = root_dir.resolve()
        self._db_path = db_path
        self._storage_getter = storage_getter
        self._debounce_seconds = debounce_seconds
        self._last_seen: Dict[str, float] = {}
        self._event_lock = threading.Lock()

    def on_any_event(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        if event.event_type not in {"modified", "created", "deleted", "moved"}:
            return

        src_path = Path(str(event.src_path)).resolve()
        try:
            rel = src_path.relative_to(self._root_dir).as_posix()
        except ValueError:
            return

        if not rel or rel.endswith(".meta.json") or rel.startswith(".aegis_vault") or rel.startswith(".quarantine"):
            return

        now = time.monotonic()
        with self._event_lock:
            prev = self._last_seen.get(rel, 0.0)
            if (now - prev) < self._debounce_seconds:
                return
            self._last_seen[rel] = now

        try:
            storage = self._storage_getter() if self._storage_getter else None
            if get_canary_by_key(rel, db_path=self._db_path) is not None:
                check_canaries(storage=storage, actor="realtime-watcher", db_path=self._db_path)
            elif get_monitored_object(rel, db_path=self._db_path) is not None:
                verify_object_integrity(
                    rel, actor="realtime-watcher", storage=storage, db_path=self._db_path
                )
        except Exception as exc:
            logger.debug("Realtime watcher skip for %s: %s", rel, type(exc).__name__)


def start_watcher(
    watch_dir: Optional[Path] = None,
    *,
    db_path: Optional[str] = None,
    storage_getter: Optional[Callable[[], StorageClient]] = None,
) -> Dict[str, Any]:
    """Start the watchdog observer if AEGIS_WATCHER_ENABLED=true."""
    global _observer, _watched_path, _watcher_enabled
    flag = os.getenv("AEGIS_WATCHER_ENABLED", "false").strip().lower()
    enabled = flag in {"1", "true", "yes"}
    target_dir = (watch_dir or Path(os.getenv("LOCAL_BUCKET_DIR", "local_cloud_bucket"))).resolve()

    with _watcher_lock:
        _watcher_enabled = enabled
        _watched_path = str(target_dir)
        if not enabled:
            return get_watcher_status()
        if _observer is not None and _observer.is_alive():
            return get_watcher_status()

        target_dir.mkdir(parents=True, exist_ok=True)
        handler = _AegisWatchHandler(
            target_dir, db_path=db_path, storage_getter=storage_getter
        )
        obs = Observer()
        obs.schedule(handler, str(target_dir), recursive=True)
        obs.daemon = True
        obs.start()
        _observer = obs
        return get_watcher_status()


def stop_watcher() -> None:
    """Stop the watchdog observer cleanly if running."""
    global _observer
    with _watcher_lock:
        if _observer is not None:
            try:
                _observer.stop()
                _observer.join(timeout=1.0)
            except Exception:
                pass
            _observer = None


def get_watcher_status() -> Dict[str, Any]:
    """Return live watchdog observer status and watched path."""
    with _watcher_lock:
        running = bool(_observer is not None and _observer.is_alive())
        return {
            "status": "running" if running else "stopped",
            "enabled": _watcher_enabled,
            "watched_path": _watched_path,
        }
