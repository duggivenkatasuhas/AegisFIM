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
from app.canaries import check_canaries
from app.config import get_runtime_policy, settings
from app.database import (
    get_active_maintenance_window,
    get_monitored_object,
    get_object_version,
    get_object_versions,
    insert_object_version,
    list_canary_files,
    list_monitored_objects,
    upsert_monitored_object,
)
from app.hashing import _validate_algorithm, compare_digests, compute_stream_hash
from app.locks import get_object_lock
from app.metadata import compare_metadata, extract_metadata_snapshot
from app.notifications import emit_burst_aware_notification
from app.scanner import scan_and_record
from app.storage import StorageClient, get_storage_client


class MalwareBlockedError(ValueError):
    """Raised when baseline registration is blocked by the malware scanner."""

    def __init__(
        self,
        message: str,
        *,
        verdict: str,
        threat_name: Optional[str],
        quarantined: bool,
        sha256_digest: str,
        true_mime_type: str,
    ) -> None:
        super().__init__(message)
        self.verdict = verdict
        self.threat_name = threat_name
        self.quarantined = quarantined
        self.sha256_digest = sha256_digest
        self.true_mime_type = true_mime_type


def _safe_json_dict(raw_value: Any) -> Optional[Dict[str, Any]]:
    """Decode JSON metadata into a dictionary, returning None if malformed."""
    if not raw_value:
        return None
    if isinstance(raw_value, dict):
        return raw_value
    try:
        parsed = json.loads(str(raw_value))
    except (json.JSONDecodeError, TypeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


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
    returns any non-``CLEAN`` verdict (``INFECTED`` or ``SUSPICIOUS_HEURISTIC``).
    """
    safe_key = StorageClient._validate_object_key(object_key)
    policy = get_runtime_policy(db_path=db_path)
    client = storage or get_storage_client(db_path=db_path)
    alg = _validate_algorithm(
        algorithm if algorithm is not None else str(policy["default_hash_algorithm"])
    )
    chunk_size = int(policy["chunk_size_bytes"])
    auto_quarantine = bool(policy["auto_quarantine"])

    with get_object_lock(safe_key):
        meta = client.head_object(safe_key)
        data = client.download_object(safe_key)

        scan_result = scan_and_record(
            safe_key,
            storage=client,
            auto_quarantine=auto_quarantine,
            db_path=db_path,
            preloaded_data=data,
            preloaded_meta=meta,
        )
        if scan_result["verdict"] != "CLEAN":
            ev_type = (
                "BASELINE_BLOCKED_INFECTED"
                if scan_result["verdict"] == "INFECTED"
                else "BASELINE_BLOCKED_SUSPICIOUS"
            )
            record_audit_event(
                event_type=ev_type,
                actor=actor,
                object_key=safe_key,
                details={
                    "verdict": scan_result["verdict"],
                    "threat_name": scan_result["threat_name"],
                    "quarantined": scan_result["quarantined"],
                },
                db_path=db_path,
            )
            raise MalwareBlockedError(
                f"Cannot register baseline for {scan_result['verdict'].lower()} object "
                f"'{safe_key}' ({scan_result['threat_name'] or 'security gate blocked'}).",
                verdict=str(scan_result["verdict"]),
                threat_name=scan_result["threat_name"],
                quarantined=bool(scan_result["quarantined"]),
                sha256_digest=str(scan_result["sha256_digest"]),
                true_mime_type=str(scan_result["true_mime_type"]),
            )

        hash_result = compute_stream_hash(
            io.BytesIO(data),
            algorithm=alg,
            chunk_size=chunk_size,
            db_path=db_path,
        )
        digest = hash_result["digest"]
        now_iso = _utc_now_iso()

        existing_versions = get_object_versions(safe_key, db_path=db_path)
        version_number = (
            max(v["version_number"] for v in existing_versions) + 1
            if existing_versions
            else 1
        )

        vault_path = client.save_vault_snapshot(safe_key, version_number, data, meta)

        monitored = upsert_monitored_object(
            {
                "object_key": safe_key,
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
                "object_key": safe_key,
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
            object_key=safe_key,
            after_digest=digest,
            details={
                "algorithm": alg,
                "version_number": version_number,
                "vault_path": vault_path,
            },
            db_path=db_path,
        )

        return {
            "object_key": safe_key,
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
    safe_key = StorageClient._validate_object_key(object_key)
    policy = get_runtime_policy(db_path=db_path)
    client = storage or get_storage_client(db_path=db_path)

    with get_object_lock(safe_key):
        baseline = get_monitored_object(safe_key, db_path=db_path)
        if baseline is None:
            raise KeyError(f"Object '{safe_key}' is not registered in monitored_objects.")

        now_iso = _utc_now_iso()
        active_window = get_active_maintenance_window(now_iso, db_path=db_path)
        maint_meta: Dict[str, Any] = (
            {
                "maintenance_tag": "approved_maintenance",
                "maintenance_window_id": active_window["id"],
                "ticket_id": active_window.get("ticket_id", ""),
            }
            if active_window
            else {}
        )

        try:
            live_meta = client.head_object(safe_key)
            live_bytes = client.download_object(safe_key)
        except FileNotFoundError:
            if baseline["status"] == "QUARANTINED":
                baseline["last_scanned_utc"] = now_iso
                upsert_monitored_object(baseline, db_path=db_path)
                return {
                    "object_key": safe_key,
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
                object_key=safe_key,
                before_digest=baseline["baseline_digest"],
                details={"bucket_name": baseline["bucket_name"], **maint_meta},
                db_path=db_path,
            )
            emit_burst_aware_notification(
                event_type="OBJECT_MISSING",
                title=(
                    f"[MAINTENANCE] Monitored Object Missing: {safe_key}"
                    if active_window
                    else f"Monitored Object Missing: {safe_key}"
                ),
                message=f"Object '{safe_key}' is no longer present in bucket '{baseline['bucket_name']}'.",
                severity="INFO" if active_window else "CRITICAL",
                object_key=safe_key,
                dedup_key=f"missing:{safe_key}",
                metadata=maint_meta,
                db_path=db_path,
            )
            return {
                "object_key": safe_key,
                "status": "MISSING",
                "is_verified": False,
                "digest_comparison": None,
                "metadata_comparison": None,
                "last_scanned_utc": now_iso,
                **maint_meta,
            }

        live_hash = compute_stream_hash(
            io.BytesIO(live_bytes),
            algorithm=baseline["algorithm"],
            chunk_size=int(policy["chunk_size_bytes"]),
            db_path=db_path,
        )
        digest_cmp = compare_digests(baseline["baseline_digest"], live_hash["digest"])

        version_row = get_object_version(
            safe_key, int(baseline["current_version"]), db_path=db_path
        )
        version_meta = (
            _safe_json_dict(version_row.get("metadata_json")) if version_row else None
        )
        baseline_stored_meta = _safe_json_dict(baseline.get("metadata_json"))
        if version_meta is not None:
            baseline_meta = extract_metadata_snapshot(safe_key, version_meta)
        elif baseline_stored_meta is not None:
            baseline_meta = extract_metadata_snapshot(safe_key, baseline_stored_meta)
        else:
            baseline_meta = extract_metadata_snapshot(safe_key, baseline)

        meta_cmp = compare_metadata(baseline_meta, live_meta)

        if not digest_cmp["is_match"]:
            new_status = "TAMPERED"
            record_audit_event(
                event_type="INTEGRITY_TAMPERED",
                actor=actor,
                object_key=safe_key,
                before_digest=baseline["baseline_digest"],
                after_digest=live_hash["digest"],
                details={
                    "algorithm": baseline["algorithm"],
                    "char_similarity_pct": digest_cmp["char_similarity_pct"],
                    "bit_similarity_pct": digest_cmp["bit_similarity_pct"],
                    **maint_meta,
                },
                db_path=db_path,
            )
        elif meta_cmp["drift_severity"] == "SECURITY_DRIFT":
            new_status = "METADATA_DRIFT"
            record_audit_event(
                event_type="METADATA_DRIFT_DETECTED",
                actor=actor,
                object_key=safe_key,
                before_digest=baseline["baseline_digest"],
                after_digest=live_hash["digest"],
                details={"changed_fields": meta_cmp["changed_fields"], **maint_meta},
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

        if new_status == "TAMPERED":
            emit_burst_aware_notification(
                event_type="TAMPER_DETECTED",
                title=(
                    f"[MAINTENANCE] Integrity Tamper Detected: {safe_key}"
                    if active_window
                    else f"Integrity Tamper Detected: {safe_key}"
                ),
                message=(
                    f"Cryptographic digest mismatch ({baseline['algorithm'].upper()}); "
                    f"bit similarity {digest_cmp['bit_similarity_pct']}%."
                ),
                severity="INFO" if active_window else "CRITICAL",
                object_key=safe_key,
                dedup_key=f"tamper:{safe_key}",
                metadata=maint_meta,
                db_path=db_path,
            )
        elif new_status == "METADATA_DRIFT":
            changed_names = ", ".join(
                str(c.get("field", "")) for c in meta_cmp["changed_fields"]
            )
            emit_burst_aware_notification(
                event_type="METADATA_DRIFT",
                title=(
                    f"[MAINTENANCE] Security Metadata Drift: {safe_key}"
                    if active_window
                    else f"Security Metadata Drift: {safe_key}"
                ),
                message=f"Security-sensitive metadata changed: {changed_names or 'unknown'}.",
                severity="INFO" if active_window else "HIGH",
                object_key=safe_key,
                dedup_key=f"drift:{safe_key}",
                metadata=maint_meta,
                db_path=db_path,
            )

        return {
            "object_key": safe_key,
            "status": new_status,
            "is_verified": new_status == "VERIFIED",
            **maint_meta,
            "digest_comparison": digest_cmp,
            "metadata_comparison": meta_cmp,
            "last_scanned_utc": now_iso,
        }


def scan_all_objects(
    actor: str = "watcher",
    storage: Optional[StorageClient] = None,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify all registered baselines, check canaries, and auto-register newly discovered bucket objects."""
    client = storage or get_storage_client(db_path=db_path)
    tripped_canaries = check_canaries(storage=client, actor=actor, db_path=db_path)
    canary_keys = {c["object_key"] for c in list_canary_files(db_path=db_path)}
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
        if key not in registered_keys and key not in canary_keys:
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
            except MalwareBlockedError as exc:
                quarantined_flag = bool(exc.quarantined)
                if quarantined_flag:
                    quarantined_new += 1
                results.append(
                    {
                        "object_key": key,
                        "status": "QUARANTINED" if quarantined_flag else exc.verdict,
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
