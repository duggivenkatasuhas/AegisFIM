"""Object metadata snapshot normalization and drift classification for AegisFIM.

Normalizes cloud/local object attributes into deterministic snapshots and
classifies baseline-vs-live differences into ``NONE``, ``BENIGN_DRIFT``, or
``SECURITY_DRIFT``.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List

BENIGN_METADATA_FIELDS = ("last_modified_utc", "storage_class", "etag")
SECURITY_METADATA_FIELDS = (
    "acl_summary",
    "owner_actor",
    "content_type",
    "size_bytes",
    "user_metadata",
)
TRACKED_METADATA_FIELDS = SECURITY_METADATA_FIELDS + BENIGN_METADATA_FIELDS


def _normalize_timestamp(value: Any) -> str:
    """Normalize datetime objects or timestamp strings to UTC ISO-8601 strings."""
    if value is None or value == "":
        return ""
    if isinstance(value, datetime):
        dt = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    return str(value).strip()


def _normalize_user_metadata(raw_tags: Any) -> Dict[str, str]:
    """Normalize and sort custom user metadata tags deterministically."""
    if not isinstance(raw_tags, dict):
        return {}
    normalized = {
        str(k).strip().lower(): str(v).strip()
        for k, v in raw_tags.items()
        if str(k).strip()
    }
    return dict(sorted(normalized.items()))


def extract_metadata_snapshot(object_key: str, raw_meta: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize raw object attributes into a deterministic canonical snapshot.

    Supports both internal snake_case keys and S3-style PascalCase attributes.
    """
    raw_size = raw_meta.get("size_bytes", raw_meta.get("ContentLength", 0))
    raw_content_type = raw_meta.get(
        "content_type", raw_meta.get("ContentType", "application/octet-stream")
    )
    raw_etag = raw_meta.get("etag", raw_meta.get("ETag", ""))
    raw_last_mod = raw_meta.get("last_modified_utc", raw_meta.get("LastModified", ""))
    raw_storage_class = raw_meta.get(
        "storage_class", raw_meta.get("StorageClass", "STANDARD")
    )
    raw_owner = raw_meta.get("owner_actor", raw_meta.get("Owner", ""))
    raw_acl = raw_meta.get("acl_summary", raw_meta.get("ACL", "private"))
    raw_tags = raw_meta.get("user_metadata", raw_meta.get("Metadata", {}))

    return {
        "object_key": str(object_key).strip(),
        "size_bytes": int(raw_size or 0),
        "content_type": str(raw_content_type or "application/octet-stream")
        .strip()
        .lower(),
        "etag": str(raw_etag or "").strip().strip('"'),
        "last_modified_utc": _normalize_timestamp(raw_last_mod),
        "storage_class": str(raw_storage_class or "STANDARD").strip().upper(),
        "owner_actor": str(raw_owner or "").strip(),
        "acl_summary": str(raw_acl or "private").strip().lower(),
        "user_metadata": _normalize_user_metadata(raw_tags),
    }


def compare_metadata(
    baseline_meta: Dict[str, Any],
    current_meta: Dict[str, Any],
) -> Dict[str, Any]:
    """Compare baseline and live metadata snapshots and classify drift severity.

    Returns:
        Dictionary containing:
        - ``has_drift``: True when any tracked metadata field changed.
        - ``drift_severity``: ``"NONE"``, ``"BENIGN_DRIFT"``, or ``"SECURITY_DRIFT"``.
        - ``changed_fields``: List of ``{"field", "baseline_value", "current_value"}``.
    """
    changed_fields: List[Dict[str, Any]] = []
    has_security_drift = False

    for field in TRACKED_METADATA_FIELDS:
        baseline_val = baseline_meta.get(field)
        current_val = current_meta.get(field)

        if field == "user_metadata":
            baseline_val = _normalize_user_metadata(baseline_val)
            current_val = _normalize_user_metadata(current_val)

        if baseline_val != current_val:
            changed_fields.append(
                {
                    "field": field,
                    "baseline_value": baseline_val,
                    "current_value": current_val,
                }
            )
            if field in SECURITY_METADATA_FIELDS:
                has_security_drift = True

    if not changed_fields:
        severity = "NONE"
    elif has_security_drift:
        severity = "SECURITY_DRIFT"
    else:
        severity = "BENIGN_DRIFT"

    return {
        "has_drift": bool(changed_fields),
        "drift_severity": severity,
        "changed_fields": changed_fields,
    }
