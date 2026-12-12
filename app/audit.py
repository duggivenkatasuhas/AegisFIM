"""HMAC-SHA256 chained tamper-evident audit trail for AegisFIM.

Appends security events cryptographically chained via ``prev_hash`` and
``entry_signature`` (HMAC-SHA256) so unauthorized modification or deletion
of audit log entries can be detected immediately.
"""

from datetime import datetime, timezone
import hashlib
import hmac
import json
from typing import Any, Dict, List, Optional
from uuid import uuid4

from app.config import settings
from app.database import get_db

GENESIS_HASH = "0" * 64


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
    """Construct the canonical pipe-delimited payload covered by HMAC-SHA256."""
    return "|".join(
        [
            event_id,
            timestamp_utc,
            event_type,
            actor,
            object_key,
            before_digest,
            after_digest,
            details_json,
            prev_hash,
        ]
    )


def _compute_signature(canonical_payload: str) -> str:
    """Compute hex-encoded HMAC-SHA256 signature over ``canonical_payload``."""
    key_bytes = settings.AUDIT_HMAC_KEY.encode("utf-8")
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
    timestamp_utc = datetime.now(timezone.utc).isoformat()
    norm_key = object_key or ""
    norm_before = before_digest or ""
    norm_after = after_digest or ""
    details_json = json.dumps(details or {}, sort_keys=True)

    with get_db(db_path) as conn:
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
