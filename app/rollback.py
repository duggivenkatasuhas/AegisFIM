"""Transactional and hash-verified safe rollback engine for AegisFIM.

Restores tampered, drifted, or missing cloud objects from immutable trusted
version snapshots after verifying snapshot integrity pre-restore and live
object parity post-restore.
"""

from datetime import datetime, timezone
import hmac
import io
import json
from typing import Any, Dict, Optional

from app.audit import record_audit_event
from app.config import get_runtime_policy
from app.database import (
    get_monitored_object,
    get_object_version,
    upsert_monitored_object,
)
from app.hashing import compute_stream_hash
from app.locks import get_object_lock
from app.notifications import emit_notification_best_effort
from app.storage import StorageClient, get_storage_client


def rollback_object(
    object_key: str,
    target_version: int = 1,
    actor: str = "admin",
    storage: Optional[StorageClient] = None,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Restore ``object_key`` to ``target_version`` with pre/post hash verification."""
    client = storage or get_storage_client(db_path=db_path)
    chunk_size = int(get_runtime_policy(db_path=db_path)["chunk_size_bytes"])

    with get_object_lock(object_key):
        baseline = get_monitored_object(object_key, db_path=db_path)
        version_row = get_object_version(object_key, target_version, db_path=db_path)

        if version_row is None:
            raise FileNotFoundError(
                f"Version v{target_version} not found for object '{object_key}'."
            )
        if int(version_row["is_trusted"]) != 1:
            raise ValueError(
                f"Version v{target_version} for '{object_key}' is not marked trusted."
            )

        snapshot_bytes = client.load_vault_snapshot(version_row["vault_path"])
        algorithm = str(version_row["algorithm"])
        expected_digest = str(version_row["digest"]).strip().lower()

        # Pre-restore verification of the vault snapshot itself
        pre_hash = compute_stream_hash(
            io.BytesIO(snapshot_bytes),
            algorithm=algorithm,
            chunk_size=chunk_size,
            db_path=db_path,
        )
        if not hmac.compare_digest(pre_hash["digest"].lower(), expected_digest):
            record_audit_event(
                event_type="ROLLBACK_FAILED",
                actor=actor,
                object_key=object_key,
                before_digest=expected_digest,
                after_digest=pre_hash["digest"],
                details={"stage": "pre_restore", "target_version": target_version},
                db_path=db_path,
            )
            emit_notification_best_effort(
                event_type="ROLLBACK_FAILED",
                title=f"Rollback Failed: {object_key}",
                message=f"Pre-restore vault snapshot integrity check failed for v{target_version}.",
                severity="CRITICAL",
                object_key=object_key,
                dedup_key=f"rollback_fail_pre:{object_key}",
                db_path=db_path,
            )
            raise ValueError("Vault snapshot integrity check failed")

        # Reconstruct original metadata safely for upload
        raw_meta: Dict[str, Any] = {}
        if version_row.get("metadata_json"):
            try:
                parsed_meta = json.loads(str(version_row["metadata_json"]))
                if isinstance(parsed_meta, dict):
                    raw_meta = parsed_meta
            except (json.JSONDecodeError, TypeError, ValueError):
                raw_meta = {}
        upload_meta = {
            "owner_actor": raw_meta.get("owner_actor", ""),
            "acl_summary": raw_meta.get("acl_summary", "private"),
            "storage_class": raw_meta.get("storage_class", "STANDARD"),
            "user_metadata": raw_meta.get("user_metadata", {}),
        }

        live_meta = client.upload_object(
            object_key,
            snapshot_bytes,
            content_type=str(version_row["content_type"]),
            metadata=upload_meta,
        )

        # Post-restore verification from live storage
        restored_bytes = client.download_object(object_key)
        post_hash = compute_stream_hash(
            io.BytesIO(restored_bytes),
            algorithm=algorithm,
            chunk_size=chunk_size,
            db_path=db_path,
        )
        if not hmac.compare_digest(post_hash["digest"].lower(), expected_digest):
            record_audit_event(
                event_type="ROLLBACK_FAILED",
                actor=actor,
                object_key=object_key,
                before_digest=expected_digest,
                after_digest=post_hash["digest"],
                details={"stage": "post_restore", "target_version": target_version},
                db_path=db_path,
            )
            emit_notification_best_effort(
                event_type="ROLLBACK_FAILED",
                title=f"Rollback Failed: {object_key}",
                message=f"Post-restore integrity verification failed for '{object_key}'.",
                severity="CRITICAL",
                object_key=object_key,
                dedup_key=f"rollback_fail_post:{object_key}",
                db_path=db_path,
            )
            raise RuntimeError(
                f"Post-restore integrity verification failed for '{object_key}'."
            )

        now_iso = datetime.now(timezone.utc).isoformat()
        before_digest = baseline["latest_digest"] if baseline is not None else ""

        updated_monitored = upsert_monitored_object(
            {
                "object_key": object_key,
                "bucket_name": (
                    baseline["bucket_name"] if baseline is not None else client.bucket_name
                ),
                "current_version": target_version,
                "status": "VERIFIED",
                "algorithm": algorithm,
                "baseline_digest": expected_digest,
                "latest_digest": expected_digest,
                "size_bytes": live_meta["size_bytes"],
                "content_type": live_meta["content_type"],
                "etag": live_meta["etag"],
                "storage_class": live_meta["storage_class"],
                "owner_actor": live_meta["owner_actor"],
                "acl_summary": live_meta["acl_summary"],
                "last_modified_utc": live_meta["last_modified_utc"],
                "last_scanned_utc": now_iso,
                "metadata_json": live_meta,
            },
            db_path=db_path,
        )

        audit_entry = record_audit_event(
            event_type="SAFE_ROLLBACK_EXECUTED",
            actor=actor,
            object_key=object_key,
            before_digest=before_digest,
            after_digest=expected_digest,
            details={
                "target_version": target_version,
                "vault_path": version_row["vault_path"],
                "algorithm": algorithm,
                "pre_restore_verified": True,
                "post_restore_verified": True,
            },
            db_path=db_path,
        )

        emit_notification_best_effort(
            event_type="ROLLBACK_COMPLETED",
            title=f"Safe Rollback Completed: {object_key}",
            message=(
                f"Restored trusted v{target_version} by '{actor}' with pre/post digest parity."
            ),
            severity="INFO",
            object_key=object_key,
            dedup_key=f"rollback_ok:{object_key}:v{target_version}",
            db_path=db_path,
        )

        return {
            "object_key": object_key,
            "target_version": target_version,
            "status": "VERIFIED",
            "restored_digest": expected_digest,
            "size_bytes": live_meta["size_bytes"],
            "pre_restore_verified": True,
            "post_restore_verified": True,
            "audit_event_id": audit_entry["event_id"],
            "monitored_object": updated_monitored,
        }
