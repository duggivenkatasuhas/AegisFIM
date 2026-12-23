"""SQLite schema definition, connection manager, and CRUD helpers for AegisFIM.

Provides WAL-mode, foreign-key-enforced SQLite connections and parameterized
persistence operations for monitored objects, trusted version snapshots,
malware scan results, tamper-evident audit logs, and system settings.
"""

from contextlib import contextmanager
from datetime import datetime, timezone
import json
import sqlite3
from typing import Any, Dict, Iterator, List, Optional

from app.config import settings

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS monitored_objects (
    object_key TEXT PRIMARY KEY,
    bucket_name TEXT NOT NULL,
    current_version INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL CHECK (
        status IN ('VERIFIED', 'TAMPERED', 'METADATA_DRIFT', 'QUARANTINED', 'MISSING')
    ),
    algorithm TEXT NOT NULL,
    baseline_digest TEXT NOT NULL,
    latest_digest TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
    etag TEXT NOT NULL DEFAULT '',
    storage_class TEXT NOT NULL DEFAULT 'STANDARD',
    owner_actor TEXT NOT NULL DEFAULT '',
    acl_summary TEXT NOT NULL DEFAULT 'private',
    last_modified_utc TEXT NOT NULL DEFAULT '',
    last_scanned_utc TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS object_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    object_key TEXT NOT NULL,
    version_number INTEGER NOT NULL,
    vault_path TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    digest TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    approved_by TEXT NOT NULL DEFAULT '',
    created_at_utc TEXT NOT NULL,
    is_trusted INTEGER NOT NULL DEFAULT 1 CHECK (is_trusted IN (0, 1)),
    UNIQUE (object_key, version_number),
    FOREIGN KEY (object_key) REFERENCES monitored_objects(object_key) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS malware_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    object_key TEXT NOT NULL,
    sha256_digest TEXT NOT NULL,
    true_mime_type TEXT NOT NULL,
    declared_mime_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    entropy_score REAL NOT NULL DEFAULT 0.0,
    verdict TEXT NOT NULL CHECK (
        verdict IN ('CLEAN', 'INFECTED', 'SUSPICIOUS_HEURISTIC')
    ),
    threat_name TEXT NOT NULL DEFAULT '',
    engines_used TEXT NOT NULL DEFAULT '',
    quarantined INTEGER NOT NULL DEFAULT 0 CHECK (quarantined IN (0, 1)),
    scanned_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    timestamp_utc TEXT NOT NULL,
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL,
    object_key TEXT NOT NULL DEFAULT '',
    before_digest TEXT NOT NULL DEFAULT '',
    after_digest TEXT NOT NULL DEFAULT '',
    details_json TEXT NOT NULL DEFAULT '{}',
    prev_hash TEXT NOT NULL,
    entry_signature TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notifications (
    id TEXT PRIMARY KEY,
    created_at_utc TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (
        severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')
    ),
    event_type TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    object_key TEXT NOT NULL DEFAULT '',
    dedup_key TEXT NOT NULL DEFAULT '',
    is_read INTEGER NOT NULL DEFAULT 0 CHECK (is_read IN (0, 1)),
    read_at_utc TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS notification_preferences (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    in_app_enabled INTEGER NOT NULL DEFAULT 1 CHECK (in_app_enabled IN (0, 1)),
    webhook_enabled INTEGER NOT NULL DEFAULT 0 CHECK (webhook_enabled IN (0, 1)),
    webhook_url TEXT NOT NULL DEFAULT '',
    min_severity TEXT NOT NULL DEFAULT 'INFO' CHECK (
        min_severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')
    ),
    dedup_window_seconds INTEGER NOT NULL DEFAULT 60 CHECK (
        dedup_window_seconds BETWEEN 0 AND 86400
    ),
    updated_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notification_deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    notification_id TEXT NOT NULL,
    channel TEXT NOT NULL CHECK (channel IN ('in_app', 'sse', 'webhook')),
    target TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK (status IN ('DELIVERED', 'FAILED', 'SKIPPED')),
    attempt_count INTEGER NOT NULL DEFAULT 1,
    http_status INTEGER,
    error_message TEXT NOT NULL DEFAULT '',
    delivered_at_utc TEXT NOT NULL,
    FOREIGN KEY (notification_id) REFERENCES notifications(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (
        role IN ('ADMIN', 'ANALYST', 'AUDITOR', 'READ_ONLY')
    ),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at_utc TEXT NOT NULL,
    last_login_utc TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    csrf_token TEXT NOT NULL,
    expires_at_utc TEXT NOT NULL,
    created_at_utc TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS maintenance_windows (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    ticket_id TEXT NOT NULL DEFAULT '',
    start_at TEXT NOT NULL,
    end_at TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1))
);

CREATE TABLE IF NOT EXISTS canary_files (
    id TEXT PRIMARY KEY,
    object_key TEXT NOT NULL UNIQUE,
    file_path TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'ARMED' CHECK (status IN ('ARMED', 'TRIPPED')),
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    tripped_at TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_object_versions_key
    ON object_versions(object_key, version_number DESC);
CREATE INDEX IF NOT EXISTS idx_malware_scans_key
    ON malware_scans(object_key, scanned_at_utc DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_ts
    ON audit_logs(timestamp_utc DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_object_id
    ON audit_logs(object_key, id DESC);
CREATE INDEX IF NOT EXISTS idx_notifications_created
    ON notifications(created_at_utc DESC);
CREATE INDEX IF NOT EXISTS idx_notifications_unread
    ON notifications(is_read, created_at_utc DESC);
CREATE INDEX IF NOT EXISTS idx_notifications_dedup
    ON notifications(dedup_key, created_at_utc DESC);
CREATE INDEX IF NOT EXISTS idx_notification_deliveries_nid
    ON notification_deliveries(notification_id);
CREATE INDEX IF NOT EXISTS idx_sessions_user_id
    ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires
    ON sessions(expires_at_utc);
CREATE INDEX IF NOT EXISTS idx_maintenance_active
    ON maintenance_windows(active, start_at, end_at);
CREATE INDEX IF NOT EXISTS idx_canary_status
    ON canary_files(status, created_at DESC);

CREATE TRIGGER IF NOT EXISTS prevent_audit_logs_update
BEFORE UPDATE ON audit_logs
BEGIN
    SELECT RAISE(ABORT, 'audit_logs is append-only; updates are forbidden');
END;

CREATE TRIGGER IF NOT EXISTS prevent_audit_logs_delete
BEFORE DELETE ON audit_logs
BEGIN
    SELECT RAISE(ABORT, 'audit_logs is append-only; deletions are forbidden');
END;
"""


def _utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def _serialize_json(value: Any) -> str:
    """Serialize dictionaries or lists into deterministic JSON strings."""
    if isinstance(value, str):
        return value
    if value is None:
        return "{}"
    return json.dumps(value, sort_keys=True)


@contextmanager
def get_db(
    db_path: Optional[str] = None,
    immediate: bool = False,
) -> Iterator[sqlite3.Connection]:
    """Yield a WAL-mode SQLite connection with Row factory and foreign keys enabled."""
    target_path = db_path or settings.DB_PATH
    conn = sqlite3.connect(target_path, timeout=30.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA recursive_triggers = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        if immediate:
            conn.execute("BEGIN IMMEDIATE;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Optional[str] = None) -> None:
    """Idempotently initialize all AegisFIM SQLite tables and indexes."""
    with get_db(db_path) as conn:
        conn.executescript(_SCHEMA_SQL)


def upsert_monitored_object(
    record: Dict[str, Any],
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Insert or update a monitored object record without cascading version deletes."""
    sql = """
    INSERT INTO monitored_objects (
        object_key, bucket_name, current_version, status, algorithm,
        baseline_digest, latest_digest, size_bytes, content_type, etag,
        storage_class, owner_actor, acl_summary, last_modified_utc,
        last_scanned_utc, metadata_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(object_key) DO UPDATE SET
        bucket_name = excluded.bucket_name,
        current_version = excluded.current_version,
        status = excluded.status,
        algorithm = excluded.algorithm,
        baseline_digest = excluded.baseline_digest,
        latest_digest = excluded.latest_digest,
        size_bytes = excluded.size_bytes,
        content_type = excluded.content_type,
        etag = excluded.etag,
        storage_class = excluded.storage_class,
        owner_actor = excluded.owner_actor,
        acl_summary = excluded.acl_summary,
        last_modified_utc = excluded.last_modified_utc,
        last_scanned_utc = excluded.last_scanned_utc,
        metadata_json = excluded.metadata_json
    """
    params = (
        record["object_key"],
        record.get("bucket_name", settings.S3_BUCKET_NAME),
        int(record.get("current_version", 1)),
        record["status"],
        record.get("algorithm", settings.DEFAULT_HASH_ALGORITHM),
        record["baseline_digest"],
        record.get("latest_digest", record["baseline_digest"]),
        int(record.get("size_bytes", 0)),
        record.get("content_type", "application/octet-stream"),
        record.get("etag", ""),
        record.get("storage_class", "STANDARD"),
        record.get("owner_actor", ""),
        record.get("acl_summary", "private"),
        record.get("last_modified_utc", ""),
        record.get("last_scanned_utc", _utc_now_iso()),
        _serialize_json(record.get("metadata_json", {})),
    )
    with get_db(db_path) as conn:
        conn.execute(sql, params)
    result = get_monitored_object(record["object_key"], db_path=db_path)
    assert result is not None
    return result


def get_monitored_object(
    object_key: str,
    db_path: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Fetch a single monitored object row by its primary object key."""
    with get_db(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM monitored_objects WHERE object_key = ?",
            (object_key,),
        ).fetchone()
    return dict(row) if row is not None else None


def list_monitored_objects(
    status: Optional[str] = None,
    bucket_name: Optional[str] = None,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """List monitored objects with optional status and bucket filters."""
    clauses: List[str] = []
    params: List[Any] = []
    if status is not None:
        clauses.append("status = ?")
        params.append(status)
    if bucket_name is not None:
        clauses.append("bucket_name = ?")
        params.append(bucket_name)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    query = f"SELECT * FROM monitored_objects {where_sql} ORDER BY object_key ASC"
    with get_db(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(row) for row in rows]


def delete_monitored_object(
    object_key: str,
    db_path: Optional[str] = None,
) -> bool:
    """Delete a monitored object (and cascade its versions); return True if removed."""
    with get_db(db_path) as conn:
        cursor = conn.execute(
            "DELETE FROM monitored_objects WHERE object_key = ?",
            (object_key,),
        )
    return cursor.rowcount > 0


def insert_object_version(
    record: Dict[str, Any],
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Insert an immutable version snapshot for a monitored object."""
    sql = """
    INSERT INTO object_versions (
        object_key, version_number, vault_path, algorithm, digest,
        size_bytes, content_type, metadata_json, approved_by,
        created_at_utc, is_trusted
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """
    params = (
        record["object_key"],
        int(record["version_number"]),
        record["vault_path"],
        record.get("algorithm", settings.DEFAULT_HASH_ALGORITHM),
        record["digest"],
        int(record.get("size_bytes", 0)),
        record.get("content_type", "application/octet-stream"),
        _serialize_json(record.get("metadata_json", {})),
        record.get("approved_by", "system"),
        record.get("created_at_utc", _utc_now_iso()),
        1 if record.get("is_trusted", True) else 0,
    )
    with get_db(db_path) as conn:
        cursor = conn.execute(sql, params)
        row = conn.execute(
            "SELECT * FROM object_versions WHERE id = ?",
            (cursor.lastrowid,),
        ).fetchone()
    assert row is not None
    return dict(row)


def get_object_versions(
    object_key: str,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Return all recorded version snapshots for an object, newest first."""
    with get_db(db_path) as conn:
        rows = conn.execute(
            """
            SELECT * FROM object_versions
            WHERE object_key = ?
            ORDER BY version_number DESC
            """,
            (object_key,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_object_version(
    object_key: str,
    version_number: int,
    db_path: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Fetch a specific version snapshot for an object."""
    with get_db(db_path) as conn:
        row = conn.execute(
            """
            SELECT * FROM object_versions
            WHERE object_key = ? AND version_number = ?
            """,
            (object_key, version_number),
        ).fetchone()
    return dict(row) if row is not None else None


def insert_malware_scan(
    record: Dict[str, Any],
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Persist a malware and heuristic inspection result."""
    sql = """
    INSERT INTO malware_scans (
        object_key, sha256_digest, true_mime_type, declared_mime_type,
        size_bytes, entropy_score, verdict, threat_name, engines_used,
        quarantined, scanned_at_utc
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """
    params = (
        record["object_key"],
        record["sha256_digest"],
        record["true_mime_type"],
        record["declared_mime_type"],
        int(record.get("size_bytes", 0)),
        float(record.get("entropy_score", 0.0)),
        record["verdict"],
        record.get("threat_name", ""),
        record.get("engines_used", ""),
        1 if record.get("quarantined", False) else 0,
        record.get("scanned_at_utc", _utc_now_iso()),
    )
    with get_db(db_path) as conn:
        cursor = conn.execute(sql, params)
        row = conn.execute(
            "SELECT * FROM malware_scans WHERE id = ?",
            (cursor.lastrowid,),
        ).fetchone()
    assert row is not None
    return dict(row)


def list_malware_scans(
    object_key: Optional[str] = None,
    verdict: Optional[str] = None,
    limit: int = 100,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Query malware scan history ordered from newest to oldest."""
    clauses: List[str] = []
    params: List[Any] = []
    if object_key is not None:
        clauses.append("object_key = ?")
        params.append(object_key)
    if verdict is not None:
        clauses.append("verdict = ?")
        params.append(verdict)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)
    query = (
        f"SELECT * FROM malware_scans {where_sql} "
        "ORDER BY id DESC LIMIT ?"
    )
    with get_db(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(row) for row in rows]


def set_system_setting(
    key: str,
    value: str,
    updated_at_utc: Optional[str] = None,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Create or update a persisted system setting key-value pair."""
    ts = updated_at_utc or _utc_now_iso()
    sql = """
    INSERT INTO system_settings (key, value, updated_at_utc)
    VALUES (?, ?, ?)
    ON CONFLICT(key) DO UPDATE SET
        value = excluded.value,
        updated_at_utc = excluded.updated_at_utc
    """
    with get_db(db_path) as conn:
        conn.execute(sql, (key, str(value), ts))
        row = conn.execute(
            "SELECT * FROM system_settings WHERE key = ?",
            (key,),
        ).fetchone()
    assert row is not None
    return dict(row)


def set_system_settings_batch(
    updates: Dict[str, str],
    updated_at_utc: Optional[str] = None,
    db_path: Optional[str] = None,
) -> None:
    """Persist multiple system settings in a single atomic SQLite transaction."""
    if not updates:
        return
    ts = updated_at_utc or _utc_now_iso()
    sql = """
    INSERT INTO system_settings (key, value, updated_at_utc)
    VALUES (?, ?, ?)
    ON CONFLICT(key) DO UPDATE SET
        value = excluded.value,
        updated_at_utc = excluded.updated_at_utc
    """
    with get_db(db_path) as conn:
        conn.executemany(
            sql,
            [(key, str(value), ts) for key, value in updates.items()],
        )


def get_system_setting(
    key: str,
    default: Optional[str] = None,
    db_path: Optional[str] = None,
) -> Optional[str]:
    """Retrieve a persisted system setting value or return ``default``."""
    with get_db(db_path) as conn:
        row = conn.execute(
            "SELECT value FROM system_settings WHERE key = ?",
            (key,),
        ).fetchone()
    return str(row["value"]) if row is not None else default


def list_system_settings(db_path: Optional[str] = None) -> Dict[str, str]:
    """Return all persisted system settings as a key-value dictionary."""
    with get_db(db_path) as conn:
        rows = conn.execute(
            "SELECT key, value FROM system_settings ORDER BY key ASC"
        ).fetchall()
    return {str(row["key"]): str(row["value"]) for row in rows}


def insert_notification(
    record: Dict[str, Any],
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Insert a notification record and return the stored row."""
    sql = """
    INSERT INTO notifications (
        id, created_at_utc, severity, event_type, title, message,
        object_key, dedup_key, is_read, read_at_utc, metadata_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """
    params = (
        record["id"],
        record.get("created_at_utc", _utc_now_iso()),
        str(record.get("severity", "INFO")).upper(),
        record["event_type"],
        record["title"],
        record["message"],
        record.get("object_key", ""),
        record.get("dedup_key", ""),
        1 if record.get("is_read", False) else 0,
        record.get("read_at_utc", ""),
        _serialize_json(record.get("metadata_json", {})),
    )
    with get_db(db_path) as conn:
        conn.execute(sql, params)
        row = conn.execute(
            "SELECT * FROM notifications WHERE id = ?",
            (record["id"],),
        ).fetchone()
    assert row is not None
    return dict(row)


def find_recent_notification_by_dedup_key(
    dedup_key: str,
    cutoff_utc: str,
    db_path: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Return the newest notification matching ``dedup_key`` at or after ``cutoff_utc``."""
    if not dedup_key:
        return None
    with get_db(db_path) as conn:
        row = conn.execute(
            """
            SELECT * FROM notifications
            WHERE dedup_key = ? AND created_at_utc >= ?
            ORDER BY created_at_utc DESC
            LIMIT 1
            """,
            (dedup_key, cutoff_utc),
        ).fetchone()
    return dict(row) if row is not None else None


def list_notifications(
    unread_only: bool = False,
    severity: Optional[str] = None,
    limit: int = 50,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """List notifications newest-first with optional unread and severity filters."""
    clauses: List[str] = []
    params: List[Any] = []
    if unread_only:
        clauses.append("is_read = 0")
    if severity is not None:
        clauses.append("severity = ?")
        params.append(severity.strip().upper())

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    query = (
        f"SELECT * FROM notifications {where_sql} "
        "ORDER BY created_at_utc DESC, rowid DESC LIMIT ?"
    )
    params.append(max(1, min(int(limit), 500)))
    with get_db(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(row) for row in rows]


def count_unread_notifications(db_path: Optional[str] = None) -> int:
    """Return the total number of unread notifications."""
    with get_db(db_path) as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM notifications WHERE is_read = 0"
        ).fetchone()
    return int(row["cnt"]) if row is not None else 0


def mark_notification_read(
    notification_id: str,
    db_path: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Mark a single notification as read and return the updated row, or None."""
    now_iso = _utc_now_iso()
    with get_db(db_path) as conn:
        conn.execute(
            """
            UPDATE notifications
            SET is_read = 1,
                read_at_utc = CASE WHEN read_at_utc = '' THEN ? ELSE read_at_utc END
            WHERE id = ?
            """,
            (now_iso, notification_id),
        )
        row = conn.execute(
            "SELECT * FROM notifications WHERE id = ?",
            (notification_id,),
        ).fetchone()
    return dict(row) if row is not None else None


def mark_all_notifications_read(db_path: Optional[str] = None) -> int:
    """Mark all unread notifications as read and return the number updated."""
    now_iso = _utc_now_iso()
    with get_db(db_path) as conn:
        cursor = conn.execute(
            """
            UPDATE notifications
            SET is_read = 1, read_at_utc = ?
            WHERE is_read = 0
            """,
            (now_iso,),
        )
    return int(cursor.rowcount)


def get_notification_preferences(db_path: Optional[str] = None) -> Dict[str, Any]:
    """Return singleton notification preferences with safe defaults."""
    with get_db(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM notification_preferences WHERE id = 1"
        ).fetchone()
    if row is None:
        return {
            "id": 1,
            "in_app_enabled": True,
            "webhook_enabled": False,
            "webhook_url": "",
            "min_severity": "INFO",
            "dedup_window_seconds": 60,
            "updated_at_utc": "",
        }
    data = dict(row)
    data["in_app_enabled"] = bool(data["in_app_enabled"])
    data["webhook_enabled"] = bool(data["webhook_enabled"])
    return data


def upsert_notification_preferences(
    prefs: Dict[str, Any],
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Persist singleton notification preferences."""
    now_iso = _utc_now_iso()
    sql = """
    INSERT INTO notification_preferences (
        id, in_app_enabled, webhook_enabled, webhook_url,
        min_severity, dedup_window_seconds, updated_at_utc
    ) VALUES (1, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET
        in_app_enabled = excluded.in_app_enabled,
        webhook_enabled = excluded.webhook_enabled,
        webhook_url = excluded.webhook_url,
        min_severity = excluded.min_severity,
        dedup_window_seconds = excluded.dedup_window_seconds,
        updated_at_utc = excluded.updated_at_utc
    """
    params = (
        1 if prefs.get("in_app_enabled", True) else 0,
        1 if prefs.get("webhook_enabled", False) else 0,
        str(prefs.get("webhook_url", "")),
        str(prefs.get("min_severity", "LOW")).upper(),
        int(prefs.get("dedup_window_seconds", 60)),
        now_iso,
    )
    with get_db(db_path) as conn:
        conn.execute(sql, params)
    return get_notification_preferences(db_path=db_path)


def insert_notification_delivery(
    record: Dict[str, Any],
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Record a notification delivery attempt across in_app, sse, or webhook."""
    sql = """
    INSERT INTO notification_deliveries (
        notification_id, channel, target, status, attempt_count,
        http_status, error_message, delivered_at_utc
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """
    params = (
        record["notification_id"],
        record["channel"],
        record.get("target", ""),
        record["status"],
        int(record.get("attempt_count", 1)),
        record.get("http_status"),
        record.get("error_message", ""),
        record.get("delivered_at_utc", _utc_now_iso()),
    )
    with get_db(db_path) as conn:
        cursor = conn.execute(sql, params)
        row = conn.execute(
            "SELECT * FROM notification_deliveries WHERE id = ?",
            (cursor.lastrowid,),
        ).fetchone()
    assert row is not None
    return dict(row)


def create_notification_atomic(
    record: Dict[str, Any],
    *,
    dedup_key: str,
    cutoff_utc: Optional[str],
    in_app_status: str,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Atomically check dedup_key, insert notification + in_app delivery, and count unread."""
    with get_db(db_path, immediate=True) as conn:
        if dedup_key and cutoff_utc is not None:
            existing = conn.execute(
                """
                SELECT * FROM notifications
                WHERE dedup_key = ? AND created_at_utc >= ?
                ORDER BY created_at_utc DESC
                LIMIT 1
                """,
                (dedup_key, cutoff_utc),
            ).fetchone()
            if existing is not None:
                return {**dict(existing), "deduplicated": True}

        conn.execute(
            """
            INSERT INTO notifications (
                id, created_at_utc, severity, event_type, title, message,
                object_key, dedup_key, is_read, read_at_utc, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record["id"],
                record["created_at_utc"],
                str(record["severity"]).upper(),
                record["event_type"],
                record["title"],
                record["message"],
                record.get("object_key", ""),
                dedup_key,
                0,
                "",
                _serialize_json(record.get("metadata_json", {})),
            ),
        )
        conn.execute(
            """
            INSERT INTO notification_deliveries (
                notification_id, channel, target, status, attempt_count,
                http_status, error_message, delivered_at_utc
            ) VALUES (?, 'in_app', 'drawer', ?, 1, NULL, '', ?)
            """,
            (record["id"], in_app_status, record["created_at_utc"]),
        )
        row = conn.execute(
            "SELECT * FROM notifications WHERE id = ?",
            (record["id"],),
        ).fetchone()
        unread_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM notifications WHERE is_read = 0"
        ).fetchone()
    assert row is not None
    return {
        **dict(row),
        "deduplicated": False,
        "unread_count": int(unread_row["cnt"]) if unread_row is not None else 0,
    }


def list_notification_deliveries(
    notification_id: str,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Return all delivery records for a given notification ID."""
    with get_db(db_path) as conn:
        rows = conn.execute(
            """
            SELECT * FROM notification_deliveries
            WHERE notification_id = ?
            ORDER BY id ASC
            """,
            (notification_id,),
        ).fetchall()
    return [dict(row) for row in rows]


_SAFE_USER_COLS = (
    "id, email, full_name, role, is_active, created_at_utc, last_login_utc"
)


def _normalize_user_row(row: Any) -> Dict[str, Any]:
    """Convert a SQLite user row to a consistent safe dictionary."""
    data = dict(row)
    data["is_active"] = bool(data.get("is_active", 0))
    return data


def insert_user(
    record: Dict[str, Any],
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Create a user account and return its safe public projection."""
    now_iso = record.get("created_at_utc", _utc_now_iso())
    with get_db(db_path) as conn:
        conn.execute(
            """
            INSERT INTO users (
                id, email, full_name, password_hash, role,
                is_active, created_at_utc, last_login_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record["id"],
                record["email"].strip().lower(),
                record.get("full_name", "").strip(),
                record["password_hash"],
                record["role"].strip().upper(),
                1 if record.get("is_active", True) else 0,
                now_iso,
                record.get("last_login_utc", ""),
            ),
        )
        row = conn.execute(
            f"SELECT {_SAFE_USER_COLS} FROM users WHERE id = ?",
            (record["id"],),
        ).fetchone()
    assert row is not None
    return _normalize_user_row(row)


def get_user_by_email(
    email: str,
    db_path: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Retrieve a user record (including password_hash for verification) by email."""
    with get_db(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE email = ?",
            (email.strip().lower(),),
        ).fetchone()
    return dict(row) if row is not None else None


def get_user_by_id(
    user_id: str,
    db_path: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Retrieve a safe public user projection by ID."""
    with get_db(db_path) as conn:
        row = conn.execute(
            f"SELECT {_SAFE_USER_COLS} FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    return _normalize_user_row(row) if row is not None else None


def list_users(db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """List all user accounts without exposing password hashes."""
    with get_db(db_path) as conn:
        rows = conn.execute(
            f"SELECT {_SAFE_USER_COLS} FROM users ORDER BY created_at_utc ASC"
        ).fetchall()
    return [_normalize_user_row(row) for row in rows]


def count_users(db_path: Optional[str] = None) -> int:
    """Return the total number of registered user accounts."""
    with get_db(db_path) as conn:
        row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
    return int(row["cnt"]) if row is not None else 0


def update_user_last_login(
    user_id: str,
    db_path: Optional[str] = None,
) -> None:
    """Record the latest successful login timestamp for a user."""
    with get_db(db_path) as conn:
        conn.execute(
            "UPDATE users SET last_login_utc = ? WHERE id = ?",
            (_utc_now_iso(), user_id),
        )


def update_user_password(
    user_id: str,
    password_hash: str,
    db_path: Optional[str] = None,
) -> None:
    """Update a user's scrypt password hash in SQLite."""
    with get_db(db_path) as conn:
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (password_hash, user_id),
        )


def insert_session(
    record: Dict[str, Any],
    db_path: Optional[str] = None,
) -> None:
    """Store a hashed opaque session token and its bound CSRF token."""
    with get_db(db_path) as conn:
        conn.execute(
            """
            INSERT INTO sessions (
                token_hash, user_id, csrf_token, expires_at_utc, created_at_utc
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (
                record["token_hash"],
                record["user_id"],
                record["csrf_token"],
                record["expires_at_utc"],
                record.get("created_at_utc", _utc_now_iso()),
            ),
        )


def get_session_with_user(
    token_hash: str,
    db_path: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Look up a session and its associated active user (without password_hash)."""
    with get_db(db_path) as conn:
        row = conn.execute(
            """
            SELECT
                s.token_hash,
                s.csrf_token,
                s.expires_at_utc,
                u.id AS user_id,
                u.email,
                u.full_name,
                u.role,
                u.is_active,
                u.created_at_utc,
                u.last_login_utc
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ?
            """,
            (token_hash,),
        ).fetchone()
    return dict(row) if row is not None else None


def delete_session(
    token_hash: str,
    db_path: Optional[str] = None,
) -> None:
    """Invalidate a session by deleting its hashed token."""
    with get_db(db_path) as conn:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))


def delete_expired_sessions(
    now_iso: Optional[str] = None,
    db_path: Optional[str] = None,
) -> None:
    """Purge all sessions whose expiration timestamp has passed."""
    cutoff = now_iso or _utc_now_iso()
    with get_db(db_path) as conn:
        conn.execute("DELETE FROM sessions WHERE expires_at_utc <= ?", (cutoff,))


def insert_maintenance_window(
    record: Dict[str, Any],
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Create a new maintenance window record."""
    created_at = record.get("created_at") or _utc_now_iso()
    with get_db(db_path) as conn:
        conn.execute(
            """
            INSERT INTO maintenance_windows (
                id, label, ticket_id, start_at, end_at, created_by, created_at, active
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record["id"],
                record["label"],
                record.get("ticket_id", ""),
                record["start_at"],
                record["end_at"],
                record["created_by"],
                created_at,
                1 if record.get("active", True) else 0,
            ),
        )
        row = conn.execute(
            "SELECT * FROM maintenance_windows WHERE id = ?",
            (record["id"],),
        ).fetchone()
    return dict(row) if row is not None else {}


def list_maintenance_windows(
    limit: int = 50,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """List recent maintenance windows ordered newest first."""
    with get_db(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM maintenance_windows ORDER BY created_at DESC LIMIT ?",
            (max(1, int(limit)),),
        ).fetchall()
    return [dict(r) for r in rows]


def get_active_maintenance_window(
    now_iso: Optional[str] = None,
    db_path: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Return the currently active maintenance window, if any."""
    now_val = now_iso or _utc_now_iso()
    with get_db(db_path) as conn:
        row = conn.execute(
            """
            SELECT * FROM maintenance_windows
            WHERE active = 1 AND start_at <= ? AND end_at >= ?
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (now_val, now_val),
        ).fetchone()
    return dict(row) if row is not None else None


def close_maintenance_window(
    window_id: str,
    now_iso: Optional[str] = None,
    db_path: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Close an active maintenance window early."""
    closed_at = now_iso or _utc_now_iso()
    with get_db(db_path) as conn:
        conn.execute(
            """
            UPDATE maintenance_windows
            SET active = 0,
                end_at = CASE WHEN end_at > ? THEN ? ELSE end_at END
            WHERE id = ?
            """,
            (closed_at, closed_at, window_id),
        )
        row = conn.execute(
            "SELECT * FROM maintenance_windows WHERE id = ?",
            (window_id,),
        ).fetchone()
    return dict(row) if row is not None else None


def update_user_role_or_active(
    user_id: str,
    *,
    role: Optional[str] = None,
    is_active: Optional[bool] = None,
    db_path: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Update a user's role and/or active flag and return the safe public projection."""
    updates: List[str] = []
    params: List[Any] = []
    if role is not None:
        updates.append("role = ?")
        params.append(role.strip().upper())
    if is_active is not None:
        updates.append("is_active = ?")
        params.append(1 if is_active else 0)
    if not updates:
        return get_user_by_id(user_id, db_path=db_path)

    params.append(user_id)
    with get_db(db_path) as conn:
        conn.execute(
            f"UPDATE users SET {', '.join(updates)} WHERE id = ?",
            tuple(params),
        )
        row = conn.execute(
            f"SELECT {_SAFE_USER_COLS} FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    return _normalize_user_row(row) if row is not None else None


def insert_canary_file(
    record: Dict[str, Any],
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Persist a newly deployed ransomware canary honeypot record."""
    created_at = record.get("created_at") or _utc_now_iso()
    with get_db(db_path) as conn:
        conn.execute(
            """
            INSERT INTO canary_files (
                id, object_key, file_path, sha256_hash, status, created_by, created_at, tripped_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record["id"],
                record["object_key"],
                record["file_path"],
                record["sha256_hash"],
                record.get("status", "ARMED"),
                record["created_by"],
                created_at,
                record.get("tripped_at", ""),
            ),
        )
        row = conn.execute(
            "SELECT * FROM canary_files WHERE id = ?",
            (record["id"],),
        ).fetchone()
    return dict(row) if row is not None else {}


def list_canary_files(db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """List all deployed ransomware canary honeypots."""
    with get_db(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM canary_files ORDER BY created_at DESC"
        ).fetchall()
    return [dict(r) for r in rows]


def get_canary_by_id(
    canary_id: str,
    db_path: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Fetch a canary record by its primary ID."""
    with get_db(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM canary_files WHERE id = ?",
            (canary_id,),
        ).fetchone()
    return dict(row) if row is not None else None


def get_canary_by_key(
    object_key: str,
    db_path: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Fetch a canary record by its object_key."""
    with get_db(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM canary_files WHERE object_key = ?",
            (object_key,),
        ).fetchone()
    return dict(row) if row is not None else None


def mark_canary_tripped(
    canary_id: str,
    tripped_at: Optional[str] = None,
    db_path: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Mark an ARMED canary as TRIPPED and record the timestamp."""
    ts = tripped_at or _utc_now_iso()
    with get_db(db_path) as conn:
        conn.execute(
            "UPDATE canary_files SET status = 'TRIPPED', tripped_at = ? WHERE id = ?",
            (ts, canary_id),
        )
        row = conn.execute(
            "SELECT * FROM canary_files WHERE id = ?",
            (canary_id,),
        ).fetchone()
    return dict(row) if row is not None else None


def delete_canary_file(
    canary_id: str,
    db_path: Optional[str] = None,
) -> bool:
    """Delete a canary record from SQLite."""
    with get_db(db_path) as conn:
        cur = conn.execute("DELETE FROM canary_files WHERE id = ?", (canary_id,))
    return cur.rowcount > 0
