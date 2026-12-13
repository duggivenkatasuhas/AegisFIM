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

CREATE INDEX IF NOT EXISTS idx_object_versions_key
    ON object_versions(object_key, version_number DESC);
CREATE INDEX IF NOT EXISTS idx_malware_scans_key
    ON malware_scans(object_key, scanned_at_utc DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_ts
    ON audit_logs(timestamp_utc DESC);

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
