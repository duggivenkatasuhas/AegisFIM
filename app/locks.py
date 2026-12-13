"""Shared per-object re-entrant lock registry for AegisFIM."""

import threading
from typing import Dict

_object_locks_guard = threading.Lock()
_object_locks: Dict[str, threading.RLock] = {}


def get_object_lock(object_key: str) -> threading.RLock:
    """Return a re-entrant lock scoped to canonical ``object_key``."""
    norm_key = object_key.strip().replace("\\", "/").lstrip("/")
    with _object_locks_guard:
        lock = _object_locks.get(norm_key)
        if lock is None:
            lock = threading.RLock()
            _object_locks[norm_key] = lock
        return lock
