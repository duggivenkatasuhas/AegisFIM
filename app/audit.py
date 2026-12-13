"""HMAC-SHA256 chained tamper-evident audit trail for AegisFIM.

Appends security events cryptographically chained via ``prev_hash`` and
``entry_signature`` (HMAC-SHA256) so unauthorized modification or deletion
of audit log entries can be detected immediately.
"""

from datetime import datetime, timezone
import hashlib
import hmac
import json
import threading
from typing import Any, Dict, List, Optional
from uuid import uuid4

from app.config import get_active_hmac_key, get_runtime_policy
from app.database import (
    get_db,
    get_monitored_object,
    get_object_versions,
    list_malware_scans,
    list_monitored_objects,
)
from app.hashing import compare_digests

GENESIS_HASH = "0" * 64
_audit_write_lock = threading.Lock()


def _build_canonical_payload(
    event_id: str,
    timestamp_utc: str,
    event_type: str,
    actor: str,
    object_key: str,
    before_digest: str,
    after_digest: str,
    details_json: str,
    prev_hash: str,
) -> str:
    """Construct an unambiguous deterministic JSON payload covered by HMAC-SHA256."""
    return json.dumps(
        [
            str(event_id),
            str(timestamp_utc),
            str(event_type),
            str(actor),
            str(object_key),
            str(before_digest),
            str(after_digest),
            str(details_json),
            str(prev_hash),
        ],
        separators=(",", ":"),
        ensure_ascii=True,
    )


def _compute_signature(canonical_payload: str) -> str:
    """Compute hex-encoded HMAC-SHA256 signature over ``canonical_payload``."""
    key_bytes = get_active_hmac_key().encode("utf-8")
    return hmac.new(
        key_bytes,
        canonical_payload.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def record_audit_event(
    event_type: str,
    actor: str,
    object_key: Optional[str] = None,
    before_digest: Optional[str] = None,
    after_digest: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Append an HMAC-chained security event to ``audit_logs`` and return it."""
    event_id = f"EVT-{uuid4().hex[:12].upper()}"
    norm_key = str(object_key or "")
    norm_before = str(before_digest or "")
    norm_after = str(after_digest or "")
    details_json = json.dumps(details or {}, sort_keys=True)

    with _audit_write_lock:
        timestamp_utc = datetime.now(timezone.utc).isoformat()
        with get_db(db_path, immediate=True) as conn:
            latest = conn.execute(
                "SELECT entry_signature FROM audit_logs ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(latest["entry_signature"]) if latest is not None else GENESIS_HASH

            canonical = _build_canonical_payload(
                event_id=event_id,
                timestamp_utc=timestamp_utc,
                event_type=event_type,
                actor=actor,
                object_key=norm_key,
                before_digest=norm_before,
                after_digest=norm_after,
                details_json=details_json,
                prev_hash=prev_hash,
            )
            entry_signature = _compute_signature(canonical)

            cursor = conn.execute(
                """
                INSERT INTO audit_logs (
                    event_id, timestamp_utc, event_type, actor, object_key,
                    before_digest, after_digest, details_json, prev_hash, entry_signature
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    timestamp_utc,
                    event_type,
                    actor,
                    norm_key,
                    norm_before,
                    norm_after,
                    details_json,
                    prev_hash,
                    entry_signature,
                ),
            )
            row = conn.execute(
                "SELECT * FROM audit_logs WHERE id = ?",
                (cursor.lastrowid,),
            ).fetchone()

    assert row is not None
    return dict(row)


append_audit_event = record_audit_event


def list_audit_events(
    limit: int = 100,
    event_type: Optional[str] = None,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Return persisted audit events ordered newest-first, optionally filtered."""
    clauses: List[str] = []
    params: List[Any] = []
    if event_type is not None:
        clauses.append("event_type = ?")
        params.append(event_type)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)
    query = f"SELECT * FROM audit_logs {where_sql} ORDER BY id DESC LIMIT ?"
    with get_db(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(row) for row in rows]


def verify_audit_chain(db_path: Optional[str] = None) -> Dict[str, Any]:
    """Walk all audit log rows in ascending order and verify HMAC chain integrity."""
    with get_db(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM audit_logs ORDER BY id ASC"
        ).fetchall()

    expected_prev = GENESIS_HASH
    broken_event_ids: List[str] = []

    for row in rows:
        event_id = str(row["event_id"])
        prev_valid = hmac.compare_digest(str(row["prev_hash"]), expected_prev)

        canonical = _build_canonical_payload(
            event_id=event_id,
            timestamp_utc=str(row["timestamp_utc"]),
            event_type=str(row["event_type"]),
            actor=str(row["actor"]),
            object_key=str(row["object_key"]),
            before_digest=str(row["before_digest"]),
            after_digest=str(row["after_digest"]),
            details_json=str(row["details_json"]),
            prev_hash=str(row["prev_hash"]),
        )
        expected_sig = _compute_signature(canonical)
        sig_valid = hmac.compare_digest(str(row["entry_signature"]), expected_sig)

        if not (prev_valid and sig_valid):
            broken_event_ids.append(event_id)

        expected_prev = str(row["entry_signature"])

    is_valid = len(broken_event_ids) == 0
    return {
        "is_valid": is_valid,
        "total_entries": len(rows),
        "broken_event_ids": broken_event_ids,
        "status": "INTACT" if is_valid else "TAMPERED",
    }


_INCIDENT_EVENT_TYPES = {
    "INTEGRITY_TAMPERED",
    "METADATA_DRIFT_DETECTED",
    "OBJECT_MISSING",
    "MALWARE_DETECTED",
    "MALWARE_QUARANTINED",
    "BASELINE_BLOCKED_INFECTED",
    "BASELINE_BLOCKED_SUSPICIOUS",
    "SAFE_ROLLBACK_EXECUTED",
}


def _normalize_report_key(object_key: Optional[str]) -> Optional[str]:
    """Validate and normalize an optional forensic report object_key filter."""
    if object_key is None:
        return None
    cleaned = object_key.strip().replace("\\", "/").lstrip("/")
    if not cleaned or "\x00" in cleaned or ":" in cleaned:
        raise ValueError("object_key filter must be a non-empty valid object key.")
    if any(part in {"", ".", ".."} for part in cleaned.split("/")):
        raise ValueError("object_key filter contains forbidden path traversal segments.")
    return cleaned


def _sanitize_vault_reference(vault_path: Any, object_key: str, version_num: Any) -> str:
    """Redact host OS directory prefixes from exported vault snapshot paths."""
    raw = str(vault_path or "").replace("\\", "/")
    marker = "/.aegis_vault/"
    if marker in raw:
        return ".aegis_vault/" + raw.split(marker, 1)[1]
    return f"vault://{object_key}/v{version_num}"


def _sanitize_incident_details(details_raw: Any) -> Any:
    """Redact local filesystem vault paths from exported incident event details."""
    if not details_raw:
        return details_raw
    try:
        parsed = json.loads(str(details_raw))
    except (json.JSONDecodeError, TypeError, ValueError):
        return details_raw
    if isinstance(parsed, dict) and "vault_path" in parsed:
        sanitized = dict(parsed)
        raw_vp = str(sanitized["vault_path"]).replace("\\", "/")
        marker = "/.aegis_vault/"
        if marker in raw_vp:
            sanitized["vault_path"] = ".aegis_vault/" + raw_vp.split(marker, 1)[1]
        elif ":" in raw_vp or raw_vp.startswith("/"):
            sanitized["vault_path"] = raw_vp.rsplit("/", 1)[-1]
        return json.dumps(sanitized, sort_keys=True)
    return details_raw


def build_forensic_report(
    object_key: Optional[str] = None,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Assemble a self-contained JSON forensic incident report bundle."""
    norm_key = _normalize_report_key(object_key)
    policy = get_runtime_policy(db_path=db_path)
    chain_verification = verify_audit_chain(db_path=db_path)

    with get_db(db_path) as conn:
        if norm_key:
            rows = conn.execute(
                "SELECT * FROM audit_logs WHERE object_key = ? ORDER BY id ASC",
                (norm_key,),
            ).fetchall()
            total_scan_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM malware_scans WHERE object_key = ?",
                (norm_key,),
            ).fetchone()
        else:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY id ASC"
            ).fetchall()
            total_scan_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM malware_scans"
            ).fetchone()

    total_scans = int(total_scan_row["cnt"]) if total_scan_row is not None else 0

    incident_timeline: List[Dict[str, Any]] = []
    for row in rows:
        if str(row["event_type"]).upper() in _INCIDENT_EVENT_TYPES:
            entry = dict(row)
            entry["details_json"] = _sanitize_incident_details(entry.get("details_json"))
            incident_timeline.append(entry)

    if norm_key:
        monitored = get_monitored_object(norm_key, db_path=db_path)
        target_objects = [monitored] if monitored is not None else []
    else:
        target_objects = list_monitored_objects(db_path=db_path)

    object_dossiers: List[Dict[str, Any]] = []
    for obj in target_objects:
        key = str(obj["object_key"])
        digest_cmp = compare_digests(
            str(obj["baseline_digest"]), str(obj["latest_digest"])
        )
        versions = [
            {
                **ver,
                "vault_path": _sanitize_vault_reference(
                    ver.get("vault_path"), key, ver.get("version_number")
                ),
            }
            for ver in get_object_versions(key, db_path=db_path)
        ]
        scans = list_malware_scans(object_key=key, limit=100, db_path=db_path)
        object_dossiers.append(
            {
                "object_key": key,
                "bucket_name": obj["bucket_name"],
                "status": obj["status"],
                "algorithm": obj["algorithm"],
                "current_version": obj["current_version"],
                "baseline_digest": obj["baseline_digest"],
                "latest_digest": obj["latest_digest"],
                "size_bytes": obj["size_bytes"],
                "content_type": obj["content_type"],
                "last_scanned_utc": obj["last_scanned_utc"],
                "digest_comparison": digest_cmp,
                "version_vault_history": versions,
                "malware_scans": scans,
            }
        )

    standalone_scans = (
        list_malware_scans(object_key=norm_key, limit=100, db_path=db_path)
        if norm_key
        else list_malware_scans(limit=100, db_path=db_path)
    )

    return {
        "report_metadata": {
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "scope": norm_key if norm_key else "full_bucket",
            "active_storage_backend": policy["storage_backend"],
            "active_hash_algorithm": policy["default_hash_algorithm"],
            "chunk_size_bytes": policy["chunk_size_bytes"],
            "malware_scans_total": total_scans,
            "malware_scans_truncated": total_scans > len(standalone_scans),
        },
        "chain_verification": chain_verification,
        "incident_timeline": incident_timeline,
        "objects": object_dossiers,
        "malware_scans": standalone_scans,
    }
