"""Centralized Notification Engine, SSE Broker, and SSRF-safe Webhook Dispatcher."""

import asyncio
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import threading
import time
from typing import Any, AsyncIterator, Deque, Dict, Optional, Tuple
from urllib.parse import urlparse
from uuid import uuid4

import httpx

from app.config import validate_webhook_url
from app.database import (
    count_unread_notifications,
    create_notification_atomic,
    get_notification_preferences,
    insert_notification_delivery,
)

SEVERITY_RANK: Dict[str, int] = {
    "INFO": 1,
    "LOW": 2,
    "MEDIUM": 3,
    "HIGH": 4,
    "CRITICAL": 5,
}
MAX_SSE_SUBSCRIBERS = 100
_webhook_executor = ThreadPoolExecutor(
    max_workers=4, thread_name_prefix="aegisfim-webhook"
)


def redact_webhook_url(url: str) -> str:
    """Return a secret-safe redacted representation (scheme + host only)."""
    cleaned = (url or "").strip()
    if not cleaned:
        return ""
    try:
        parsed = urlparse(cleaned)
        if parsed.scheme and parsed.netloc:
            host_part = parsed.hostname or parsed.netloc.split("@")[-1]
            port_part = f":{parsed.port}" if parsed.port else ""
            suffix = "/***" if parsed.path not in {"", "/"} or parsed.query else ""
            return f"{parsed.scheme.lower()}://{host_part}{port_part}{suffix}"
    except ValueError:
        pass
    return "<redacted-url>"


def _enqueue_nonblocking(queue: asyncio.Queue, payload: Dict[str, Any]) -> None:
    """Push an event onto a subscriber queue, evicting lowest-priority/oldest on overflow."""
    if queue.full():
        try:
            queue.get_nowait()
        except asyncio.QueueEmpty:
            pass
    try:
        queue.put_nowait(payload)
    except asyncio.QueueFull:
        pass


class NotificationBroker:
    """In-memory multi-client pub/sub broker backed by per-tab ``asyncio.Queue``s."""

    def __init__(self, max_subscribers: int = MAX_SSE_SUBSCRIBERS) -> None:
        self._subscribers: Dict[asyncio.Queue, asyncio.AbstractEventLoop] = {}
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._lock = threading.Lock()
        self._max_subscribers = max_subscribers

    def set_event_loop(self, loop: Optional[asyncio.AbstractEventLoop]) -> None:
        """Bind the active ASGI event loop for thread-safe sync publishes."""
        with self._lock:
            self._loop = loop

    @property
    def subscriber_count(self) -> int:
        """Return the number of active SSE subscriber queues."""
        with self._lock:
            return len(self._subscribers)

    async def subscribe(self) -> AsyncIterator[Dict[str, Any]]:
        """Yield live notification payloads for one SSE client with guaranteed cleanup."""
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue = asyncio.Queue(maxsize=100)
        with self._lock:
            if len(self._subscribers) >= self._max_subscribers:
                raise RuntimeError("Maximum concurrent SSE subscribers reached.")
            self._subscribers[queue] = loop
            if self._loop is None or self._loop.is_closed():
                self._loop = loop
        try:
            while True:
                item = await queue.get()
                yield item
        finally:
            with self._lock:
                self._subscribers.pop(queue, None)

    def publish(self, payload: Dict[str, Any]) -> None:
        """Fan out a notification payload to all active SSE subscribers."""
        with self._lock:
            targets = list(self._subscribers.items())

        if not targets:
            return

        dead_queues = []
        for queue, loop in targets:
            if loop.is_closed():
                dead_queues.append(queue)
                continue
            try:
                loop.call_soon_threadsafe(_enqueue_nonblocking, queue, payload)
            except RuntimeError:
                dead_queues.append(queue)

        if dead_queues:
            with self._lock:
                for q in dead_queues:
                    self._subscribers.pop(q, None)


notification_broker = NotificationBroker()


def dispatch_webhook_notification(
    notification: Dict[str, Any],
    webhook_url: str,
    *,
    db_path: Optional[str] = None,
    max_attempts: int = 3,
    timeout_seconds: float = 5.0,
) -> Dict[str, Any]:
    """Send a notification payload to an SSRF-validated webhook with transient retries."""
    redacted_target = redact_webhook_url(webhook_url)
    try:
        safe_url = validate_webhook_url(webhook_url)
    except ValueError as exc:
        return insert_notification_delivery(
            {
                "notification_id": notification["id"],
                "channel": "webhook",
                "target": redacted_target,
                "status": "FAILED",
                "attempt_count": 0,
                "http_status": None,
                "error_message": str(exc),
            },
            db_path=db_path,
        )

    payload = {
        "id": notification["id"],
        "event_type": notification["event_type"],
        "severity": notification["severity"],
        "title": notification["title"],
        "message": notification["message"],
        "object_key": notification.get("object_key", ""),
        "created_at_utc": notification["created_at_utc"],
    }

    last_status: Optional[int] = None
    last_error = ""
    attempts = max(1, int(max_attempts))
    attempts_used = 0
    timeout_cfg = httpx.Timeout(
        connect=min(2.0, timeout_seconds),
        read=timeout_seconds,
        write=timeout_seconds,
        pool=min(2.0, timeout_seconds),
    )

    for attempt in range(1, attempts + 1):
        attempts_used = attempt
        retryable = False
        try:
            with httpx.Client(
                timeout=timeout_cfg,
                follow_redirects=False,
                trust_env=False,
            ) as client:
                response = client.post(safe_url, json=payload)
            last_status = int(response.status_code)
            if 200 <= last_status < 300:
                return insert_notification_delivery(
                    {
                        "notification_id": notification["id"],
                        "channel": "webhook",
                        "target": redacted_target,
                        "status": "DELIVERED",
                        "attempt_count": attempt,
                        "http_status": last_status,
                        "error_message": "",
                    },
                    db_path=db_path,
                )
            last_error = f"HTTP {last_status}"
            retryable = last_status == 429 or last_status >= 500
        except httpx.InvalidURL:
            last_error = "invalid_url"
            retryable = False
        except httpx.TimeoutException:
            last_error = "timeout"
            retryable = True
        except httpx.HTTPError:
            last_error = "http_transport_error"
            retryable = True

        if not retryable or attempt >= attempts:
            break
        time.sleep(0.15 * attempt)

    return insert_notification_delivery(
        {
            "notification_id": notification["id"],
            "channel": "webhook",
            "target": redacted_target,
            "status": "FAILED",
            "attempt_count": attempts_used,
            "http_status": last_status,
            "error_message": last_error,
        },
        db_path=db_path,
    )


def create_notification(
    event_type: str,
    title: str,
    message: str,
    *,
    severity: str = "INFO",
    object_key: str = "",
    dedup_key: str = "",
    metadata: Optional[Dict[str, Any]] = None,
    db_path: Optional[str] = None,
    dispatch_webhook: bool = True,
    async_webhook: bool = True,
    bypass_threshold: bool = False,
) -> Dict[str, Any]:
    """Persist, deduplicate atomically, broadcast via SSE, and dispatch webhook."""
    norm_sev = severity.strip().upper()
    if norm_sev not in SEVERITY_RANK:
        raise ValueError(
            f"Invalid severity '{severity}'. Must be one of {tuple(SEVERITY_RANK)}."
        )

    prefs = get_notification_preferences(db_path=db_path)
    dedup_window = max(0, int(prefs.get("dedup_window_seconds", 60)))
    cutoff: Optional[str] = None
    if dedup_key and dedup_window > 0:
        cutoff = (
            datetime.now(timezone.utc) - timedelta(seconds=dedup_window)
        ).isoformat(timespec="microseconds")

    min_sev = str(prefs.get("min_severity", "INFO")).upper()
    meets_threshold = (
        bypass_threshold
        or SEVERITY_RANK[norm_sev] >= SEVERITY_RANK.get(min_sev, 1)
    )
    in_app_active = bool(prefs.get("in_app_enabled", True)) and meets_threshold

    notification_id = f"NTF-{uuid4().hex[:12].upper()}"
    created_at_utc = datetime.now(timezone.utc).isoformat(timespec="microseconds")

    saved = create_notification_atomic(
        {
            "id": notification_id,
            "created_at_utc": created_at_utc,
            "severity": norm_sev,
            "event_type": event_type.strip().upper(),
            "title": title.strip(),
            "message": message.strip(),
            "object_key": object_key,
            "metadata_json": metadata or {},
        },
        dedup_key=dedup_key,
        cutoff_utc=cutoff,
        in_app_status="DELIVERED" if in_app_active else "SKIPPED",
        db_path=db_path,
    )
    if saved["deduplicated"]:
        return saved

    unread_count = saved.pop("unread_count", 0)
    if in_app_active:
        notification_broker.publish({**saved, "unread_count": unread_count})

    webhook_url = str(prefs.get("webhook_url", "")).strip()
    if (
        dispatch_webhook
        and bool(prefs.get("webhook_enabled", False))
        and webhook_url
        and meets_threshold
    ):
        if async_webhook:
            _webhook_executor.submit(
                dispatch_webhook_notification, saved, webhook_url, db_path=db_path
            )
        else:
            dispatch_webhook_notification(saved, webhook_url, db_path=db_path)

    return saved


def emit_notification_best_effort(*args: Any, **kwargs: Any) -> Optional[Dict[str, Any]]:
    """Best-effort wrapper so alert delivery errors never abort core FIM flows."""
    try:
        return create_notification(*args, **kwargs)
    except Exception:
        return None


BURST_WINDOW_SECONDS = 5.0
BURST_THRESHOLD = 5
_burst_lock = threading.Lock()
_burst_buckets: Dict[Tuple[str, str], Deque[Tuple[float, str]]] = {}


def reset_burst_grouper() -> None:
    """Clear in-memory sliding-window burst tracking (primarily for tests)."""
    with _burst_lock:
        _burst_buckets.clear()


def emit_burst_aware_notification(
    event_type: str,
    title: str,
    message: str,
    *,
    severity: str = "INFO",
    object_key: str = "",
    dedup_key: str = "",
    metadata: Optional[Dict[str, Any]] = None,
    db_path: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Emit an alert or bundle 5+ rapid events in the same directory into a single BURST_ALERT."""
    parent_dir = object_key.rsplit("/", 1)[0] if "/" in object_key else "(root)"
    scope = db_path or "default"
    now_mono = time.monotonic()

    with _burst_lock:
        bucket = _burst_buckets.setdefault((scope, parent_dir), deque())
        while bucket and (now_mono - bucket[0][0]) > BURST_WINDOW_SECONDS:
            bucket.popleft()
        bucket.append((now_mono, object_key))
        count = len(bucket)
        elapsed = max(0.1, now_mono - bucket[0][0]) if count > 1 else 0.1
        sample_keys = sorted({k for _, k in bucket if k})[:5]

    if count < BURST_THRESHOLD:
        return emit_notification_best_effort(
            event_type=event_type,
            title=title,
            message=message,
            severity=severity,
            object_key=object_key,
            dedup_key=dedup_key,
            metadata=metadata,
            db_path=db_path,
        )

    if count == BURST_THRESHOLD:
        burst_meta = dict(metadata or {})
        burst_meta.update(
            {
                "is_burst": True,
                "parent_dir": parent_dir,
                "burst_count": count,
                "sample_keys": sample_keys,
            }
        )
        return emit_notification_best_effort(
            event_type="BURST_ALERT",
            title=f"Alert Burst in {parent_dir}",
            message=(
                f"{count}+ files modified in {parent_dir} over {elapsed:.1f}s "
                "— likely bulk deploy or ransomware."
            ),
            severity="INFO" if burst_meta.get("maintenance_tag") else "CRITICAL",
            object_key=f"{parent_dir}/",
            dedup_key=f"burst:{parent_dir}",
            metadata=burst_meta,
            db_path=db_path,
            bypass_threshold=True,
        )

    return None


def trigger_test_notification(db_path: Optional[str] = None) -> Dict[str, Any]:
    """Emit a test notification and exercise webhook delivery if configured."""
    ntf = create_notification(
        event_type="NOTIFICATION_TEST",
        title="AegisFIM Alert Channel Test",
        message="Test notification verifying live SSE drawer and webhook delivery.",
        severity="INFO",
        dedup_key="",
        db_path=db_path,
        dispatch_webhook=False,
        bypass_threshold=True,
    )
    prefs = get_notification_preferences(db_path=db_path)
    webhook_url = str(prefs.get("webhook_url", "")).strip()
    if bool(prefs.get("webhook_enabled", False)) and webhook_url:
        delivery = dispatch_webhook_notification(ntf, webhook_url, db_path=db_path)
    else:
        delivery = insert_notification_delivery(
            {
                "notification_id": ntf["id"],
                "channel": "webhook",
                "target": redact_webhook_url(webhook_url),
                "status": "SKIPPED",
                "attempt_count": 0,
                "error_message": "Webhook disabled or URL unset",
            },
            db_path=db_path,
        )

    return {
        "notification": ntf,
        "webhook_delivery": delivery,
        "unread_count": count_unread_notifications(db_path=db_path),
    }
