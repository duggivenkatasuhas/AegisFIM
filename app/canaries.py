"""Ransomware Canary Honeypot deployment and trip detection for AegisFIM."""

from datetime import datetime, timezone
import hashlib
from typing import Any, Dict, List, Optional
from uuid import uuid4

from app.audit import record_audit_event
from app.database import (
    delete_canary_file,
    get_canary_by_id,
    get_canary_by_key,
    insert_canary_file,
    list_canary_files,
    mark_canary_tripped,
)
from app.notifications import emit_notification_best_effort
from app.storage import StorageClient, get_storage_client

_DEFAULT_CANARY_PAYLOAD = (
    b"AEGISFIM_HONEYPOT_DECOY_V1\n"
    b"Account,Routing,Balance\n"
    b"10049281,021000021,4829100.00\n"
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def deploy_canary(
    object_key: str = "_finance_backup.xlsx",
    actor: str = "admin",
    *,
    storage: Optional[StorageClient] = None,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Deploy an armed decoy canary file into storage and record its SHA-256 hash."""
    client = storage or get_storage_client(db_path=db_path)
    safe_key = StorageClient._validate_object_key(object_key)
    if get_canary_by_key(safe_key, db_path=db_path) is not None:
        raise ValueError(f"Canary '{safe_key}' is already deployed.")

    digest = hashlib.sha256(_DEFAULT_CANARY_PAYLOAD).hexdigest()
    client.upload_object(
        safe_key,
        _DEFAULT_CANARY_PAYLOAD,
        content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        metadata={"owner_actor": actor, "acl_summary": "private", "aegis_canary": "true"},
    )
    file_path = str((client.bucket_dir / safe_key)) if client.backend == "local" else safe_key
    canary_id = f"CNY-{uuid4().hex[:10].upper()}"
    saved = insert_canary_file(
        {
            "id": canary_id,
            "object_key": safe_key,
            "file_path": file_path,
            "sha256_hash": digest,
            "status": "ARMED",
            "created_by": actor,
            "created_at": _utc_now_iso(),
        },
        db_path=db_path,
    )
    record_audit_event(
        event_type="CANARY_DEPLOYED",
        actor=actor,
        object_key=safe_key,
        after_digest=digest,
        details={"canary_id": canary_id},
        db_path=db_path,
    )
    return saved


def check_canaries(
    *,
    storage: Optional[StorageClient] = None,
    actor: str = "watcher",
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Inspect all ARMED canaries and trip any modified or deleted decoy file."""
    client = storage or get_storage_client(db_path=db_path)
    canaries = list_canary_files(db_path=db_path)
    newly_tripped: List[Dict[str, Any]] = []

    for canary in canaries:
        if canary["status"] != "ARMED":
            continue
        key = canary["object_key"]
        reason = ""
        actual_hash = ""
        try:
            data = client.download_object(key)
            actual_hash = hashlib.sha256(data).hexdigest()
            if actual_hash != canary["sha256_hash"]:
                reason = "Canary decoy file contents were modified."
        except FileNotFoundError:
            reason = "Canary decoy file was deleted or renamed."

        if not reason:
            continue

        updated = mark_canary_tripped(canary["id"], db_path=db_path) or canary
        updated["risk_score"] = 100
        updated["reason"] = reason
        record_audit_event(
            event_type="CANARY_TRIPPED",
            actor=actor,
            object_key=key,
            before_digest=canary["sha256_hash"],
            after_digest=actual_hash,
            details={
                "canary_id": canary["id"],
                "risk_score": 100,
                "severity": "CRITICAL",
                "reason": reason,
            },
            db_path=db_path,
        )
        emit_notification_best_effort(
            event_type="CANARY_TRIPPED",
            title=f"RANSOMWARE CANARY TRIPPED: {key}",
            message=f"{reason} Immediate isolation recommended (Risk Score: 100).",
            severity="CRITICAL",
            object_key=key,
            dedup_key=f"canary:{canary['id']}",
            metadata={"canary_id": canary["id"], "risk_score": 100},
            db_path=db_path,
            bypass_threshold=True,
        )
        newly_tripped.append(updated)

    return newly_tripped


def remove_canary(
    canary_id: str,
    actor: str = "admin",
    *,
    storage: Optional[StorageClient] = None,
    db_path: Optional[str] = None,
) -> bool:
    """Remove a canary file from storage and SQLite."""
    client = storage or get_storage_client(db_path=db_path)
    existing = get_canary_by_id(canary_id, db_path=db_path)
    if existing is None:
        return False
    try:
        client.delete_object(existing["object_key"])
    except FileNotFoundError:
        pass
    deleted = delete_canary_file(canary_id, db_path=db_path)
    if deleted:
        record_audit_event(
            event_type="CANARY_REMOVED",
            actor=actor,
            object_key=existing["object_key"],
            details={"canary_id": canary_id},
            db_path=db_path,
        )
    return deleted
