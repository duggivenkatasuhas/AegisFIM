"""Four-state file integrity verification engine for AegisFIM.

Evaluates monitored cloud objects against trusted cryptographic baselines
and classifies live state into ``VERIFIED``, ``TAMPERED``, ``METADATA_DRIFT``,
``QUARANTINED``, or ``MISSING``.
"""

from datetime import datetime, timezone
import io
import json
from typing import Any, Dict, List, Optional

from botocore.exceptions import ClientError

from app.audit import record_audit_event
from app.config import settings
from app.database import (
    get_monitored_object,
    get_object_version,
    get_object_versions,
    insert_object_version,
    list_monitored_objects,
    upsert_monitored_object,
)
from app.hashing import compare_digests, compute_stream_hash
from app.metadata import compare_metadata, extract_metadata_snapshot
from app.scanner import scan_and_record
from app.storage import StorageClient, get_storage_client


def _utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def register_baseline(
    object_key: str,
    actor: str = "system",
    algorithm: Optional[str] = None,
    storage: Optional[StorageClient] = None,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Scan an active object, store an immutable vault snapshot, and register baseline.

    Blocks baseline creation and quarantines the object if the malware scanner
    returns an ``INFECTED`` verdict.
    """
    client = storage or get_storage_client()
    alg = (algorithm or settings.DEFAULT_HASH_ALGORITHM).strip().lower()

    meta = client.head_object(object_key)
    data = client.download_object(object_key)

    scan_result = scan_and_record(
        object_key,
        storage=client,
        auto_quarantine=True,
        db_path=db_path,
    )
    if scan_result["verdict"] == "INFECTED":
        record_audit_event(
            event_type="BASELINE_BLOCKED_INFECTED",
            actor=actor,
            object_key=object_key,
            details={
                "threat_name": scan_result["threat_name"],
                "quarantined": scan_result["quarantined"],
            },
            db_path=db_path,
        )
        raise ValueError(
            f"Cannot register baseline for infected object '{object_key}' "
            f"({scan_result['threat_name']})."
        )

    hash_result = compute_stream_hash(
        io.BytesIO(data),
        algorithm=alg,
        chunk_size=settings.CHUNK_SIZE,
    )
    digest = hash_result["digest"]
    now_iso = _utc_now_iso()

    existing_versions = get_object_versions(object_key, db_path=db_path)
    version_number = (
        max(v["version_number"] for v in existing_versions) + 1
        if existing_versions
        else 1
    )

    vault_path = client.save_vault_snapshot(object_key, version_number, data, meta)

    monitored = upsert_monitored_object(
        {
            "object_key": object_key,
            "bucket_name": client.bucket_name,
            "current_version": version_number,
            "status": "VERIFIED",
            "algorithm": alg,
            "baseline_digest": digest,
            "latest_digest": digest,
            "size_bytes": meta["size_bytes"],
            "content_type": meta["content_type"],
            "etag": meta["etag"],
            "storage_class": meta["storage_class"],
            "owner_actor": meta["owner_actor"],
            "acl_summary": meta["acl_summary"],
            "last_modified_utc": meta["last_modified_utc"],
            "last_scanned_utc": now_iso,
            "metadata_json": meta,
        },
        db_path=db_path,
    )

    version_row = insert_object_version(
        {
            "object_key": object_key,
            "version_number": version_number,
            "vault_path": vault_path,
            "algorithm": alg,
            "digest": digest,
            "size_bytes": meta["size_bytes"],
            "content_type": meta["content_type"],
            "metadata_json": meta,
            "approved_by": actor,
            "created_at_utc": now_iso,
            "is_trusted": True,
        },
        db_path=db_path,
    )

    audit_entry = record_audit_event(
        event_type="BASELINE_REGISTERED",
        actor=actor,
        object_key=object_key,
        after_digest=digest,
        details={
            "algorithm": alg,
            "version_number": version_number,
            "vault_path": vault_path,
        },
        db_path=db_path,
    )

    return {
        "object_key": object_key,
        "status": "VERIFIED",
        "version_number": version_number,
        "algorithm": alg,
        "baseline_digest": digest,
        "vault_path": vault_path,
        "monitored_object": monitored,
        "version_record": version_row,
        "audit_event_id": audit_entry["event_id"],
    }


def verify_object_integrity(
    object_key: str,
    actor: str = "watcher",
    storage: Optional[StorageClient] = None,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify a monitored object's cryptographic digest and metadata against baseline."""
    client = storage or get_storage_client()
    baseline = get_monitored_object(object_key, db_path=db_path)
    if baseline is None:
        raise KeyError(f"Object '{object_key}' is not registered in monitored_objects.")

    now_iso = _utc_now_iso()

    try:
        live_meta = client.head_object(object_key)
        live_bytes = client.download_object(object_key)
    except (FileNotFoundError, ClientError):
        if baseline["status"] == "QUARANTINED":
            baseline["last_scanned_utc"] = now_iso
            upsert_monitored_object(baseline, db_path=db_path)
            return {
                "object_key": object_key,
                "status": "QUARANTINED",
                "is_verified": False,
                "digest_comparison": None,
                "metadata_comparison": None,
                "last_scanned_utc": now_iso,
            }

        baseline["status"] = "MISSING"
        baseline["last_scanned_utc"] = now_iso
        upsert_monitored_object(baseline, db_path=db_path)

        record_audit_event(
            event_type="OBJECT_MISSING",
            actor=actor,
            object_key=object_key,
            before_digest=baseline["baseline_digest"],
            details={"bucket_name": baseline["bucket_name"]},
            db_path=db_path,
        )
        return {
            "object_key": object_key,
            "status": "MISSING",
            "is_verified": False,
            "digest_comparison": None,
            "metadata_comparison": None,
            "last_scanned_utc": now_iso,
        }

    live_hash = compute_stream_hash(
        io.BytesIO(live_bytes),
        algorithm=baseline["algorithm"],
        chunk_size=settings.CHUNK_SIZE,
    )
    digest_cmp = compare_digests(baseline["baseline_digest"], live_hash["digest"])

    version_row = get_object_version(
        object_key, int(baseline["current_version"]), db_path=db_path
    )
    if version_row and version_row.get("metadata_json"):
        baseline_meta = extract_metadata_snapshot(
            object_key, json.loads(version_row["metadata_json"])
        )
    elif baseline.get("metadata_json"):
        baseline_meta = extract_metadata_snapshot(
            object_key, json.loads(baseline["metadata_json"])
        )
    else:
        baseline_meta = extract_metadata_snapshot(object_key, baseline)

    meta_cmp = compare_metadata(baseline_meta, live_meta)

    if not digest_cmp["is_match"]:
        new_status = "TAMPERED"
        record_audit_event(
            event_type="INTEGRITY_TAMPERED",
            actor=actor,
            object_key=object_key,
            before_digest=baseline["baseline_digest"],
            after_digest=live_hash["digest"],
            details={
                "algorithm": baseline["algorithm"],
                "char_similarity_pct": digest_cmp["char_similarity_pct"],
                "bit_similarity_pct": digest_cmp["bit_similarity_pct"],
            },
            db_path=db_path,
        )
    elif meta_cmp["drift_severity"] == "SECURITY_DRIFT":
        new_status = "METADATA_DRIFT"
        record_audit_event(
            event_type="METADATA_DRIFT_DETECTED",
            actor=actor,
            object_key=object_key,
            before_digest=baseline["baseline_digest"],
            after_digest=live_hash["digest"],
            details={"changed_fields": meta_cmp["changed_fields"]},
            db_path=db_path,
        )
    else:
        new_status = "VERIFIED"

    upsert_monitored_object(
        {
            **baseline,
            "latest_digest": live_hash["digest"],
            "status": new_status,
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

    return {
        "object_key": object_key,
        "status": new_status,
        "is_verified": new_status == "VERIFIED",
        "digest_comparison": digest_cmp,
        "metadata_comparison": meta_cmp,
        "last_scanned_utc": now_iso,
    }


def scan_all_objects(
    actor: str = "watcher",
    storage: Optional[StorageClient] = None,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify all registered baselines and auto-register newly discovered bucket objects."""
    client = storage or get_storage_client()
    registered = list_monitored_objects(db_path=db_path)
    registered_keys = {item["object_key"] for item in registered}

    results: List[Dict[str, Any]] = []
    for item in registered:
        results.append(
            verify_object_integrity(
                item["object_key"],
                actor=actor,
                storage=client,
                db_path=db_path,
            )
        )

    quarantined_new = 0
    for live_obj in client.list_objects():
        key = live_obj["object_key"]
        if key not in registered_keys:
            try:
                reg = register_baseline(
                    key,
                    actor=actor,
                    storage=client,
                    db_path=db_path,
                )
                results.append(
                    {
                        "object_key": key,
                        "status": reg["status"],
                        "is_verified": True,
                        "newly_discovered": True,
                    }
                )
            except ValueError:
                quarantined_new += 1
                results.append(
                    {
                        "object_key": key,
                        "status": "QUARANTINED",
                        "is_verified": False,
                        "newly_discovered": True,
                    }
                )

    all_objects = list_monitored_objects(db_path=db_path)
    counts = {
        "VERIFIED": 0,
        "TAMPERED": 0,
        "METADATA_DRIFT": 0,
        "QUARANTINED": quarantined_new,
        "MISSING": 0,
    }
    for obj in all_objects:
        st = obj["status"]
        if st in counts:
            counts[st] += 1

    return {
        "total": len(all_objects) + quarantined_new,
        "verified": counts["VERIFIED"],
        "tampered": counts["TAMPERED"],
        "metadata_drift": counts["METADATA_DRIFT"],
        "quarantined": counts["QUARANTINED"],
        "missing": counts["MISSING"],
        "results": results,
    }
