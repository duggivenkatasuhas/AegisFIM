"""Deterministic offline Risk Scoring and Rule-Based Incident Explainer."""

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from app.database import get_db
from app.scanner import (
    _BENIGN_DECLARED_MIMES,
    _COMPRESSED_EXT_TO_MIMES,
    _normalize_mime_base,
)
from app.storage import StorageClient

_UNAUTHORIZED_EVENT_TYPES = frozenset(
    {"INTEGRITY_TAMPERED", "METADATA_DRIFT_DETECTED", "OBJECT_MISSING"}
)
_STATUS_WEIGHTS: Dict[str, int] = {
    "INFECTED": 55,
    "QUARANTINED": 55,
    "TAMPERED": 50,
    "MISSING": 45,
    "SUSPICIOUS_HEURISTIC": 35,
    "METADATA_DRIFT": 30,
    "VERIFIED": 0,
    "CLEAN": 0,
}


def _score_to_severity(score: int) -> str:
    """Map a 0-100 risk score to a normalized severity tier."""
    if score >= 80:
        return "CRITICAL"
    if score >= 55:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    if score >= 10:
        return "LOW"
    return "INFO"


def _parse_off_hours_utc(timestamp_str: str) -> Optional[datetime]:
    """Return converted UTC datetime if timestamp falls outside 08:00-20:00 UTC."""
    if not timestamp_str:
        return None
    try:
        dt = datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        utc_dt = dt.astimezone(timezone.utc)
        if utc_dt.hour < 8 or utc_dt.hour >= 20:
            return utc_dt
        return None
    except ValueError:
        return None


def _compute_risk_score(
    norm_key: str,
    monitored: Optional[Dict[str, Any]],
    latest_scan: Optional[Dict[str, Any]],
    audit_rows: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Pure deterministic 0-100 risk scorer and Incident Explainer builder."""
    status = str(monitored["status"]).upper() if monitored else ""
    if not status and latest_scan is not None:
        status = (
            "QUARANTINED"
            if int(latest_scan.get("quarantined", 0)) == 1
            else str(latest_scan.get("verdict", "CLEAN")).upper()
        )

    score = _STATUS_WEIGHTS.get(status, 0)
    why_suspicious: List[str] = []

    if status == "TAMPERED":
        why_suspicious.append(
            "Cryptographic digest mismatch against trusted baseline snapshot."
        )
    elif status == "METADATA_DRIFT":
        why_suspicious.append(
            "Security-sensitive object metadata (ACL, owner, MIME, or size) drifted from baseline."
        )
    elif status == "MISSING":
        why_suspicious.append(
            "Monitored object disappeared from active cloud storage without authorized removal."
        )
    elif status in {"INFECTED", "QUARANTINED"}:
        threat = (latest_scan or {}).get("threat_name") or "Malicious payload"
        why_suspicious.append(f"Threat scanner flagged payload ({threat}).")
    elif status == "SUSPICIOUS_HEURISTIC":
        why_suspicious.append("Heuristic scanner flagged anomalous payload characteristics.")

    # Malware scan signals (consistent with app/scanner.py rules)
    if latest_scan is not None:
        verdict = str(latest_scan.get("verdict", "CLEAN")).upper()
        threat_name = latest_scan.get("threat_name") or verdict
        if verdict == "INFECTED":
            if status in {"VERIFIED", "CLEAN", ""}:
                score += _STATUS_WEIGHTS["INFECTED"]
                why_suspicious.append(
                    f"Latest malware scan returned INFECTED ({threat_name}) without quarantine."
                )
            elif status not in {"INFECTED", "QUARANTINED"}:
                score += 15
                why_suspicious.append(
                    f"Live object also triggered INFECTED malware verdict ({threat_name})."
                )
        elif verdict == "SUSPICIOUS_HEURISTIC":
            if status in {"VERIFIED", "CLEAN", ""}:
                score += _STATUS_WEIGHTS["SUSPICIOUS_HEURISTIC"]
                why_suspicious.append(
                    f"Latest malware scan flagged SUSPICIOUS_HEURISTIC ({threat_name})."
                )
            elif status not in {"INFECTED", "QUARANTINED", "SUSPICIOUS_HEURISTIC"}:
                score += 10
                why_suspicious.append(
                    f"Live object also triggered SUSPICIOUS_HEURISTIC ({threat_name})."
                )

        ext = Path(norm_key).suffix.lower()
        true_mime = _normalize_mime_base(str(latest_scan.get("true_mime_type", "")))
        decl_mime = _normalize_mime_base(str(latest_scan.get("declared_mime_type", "")))
        is_verified_compressed = (
            ext in _COMPRESSED_EXT_TO_MIMES
            and true_mime in _COMPRESSED_EXT_TO_MIMES[ext]
        )

        entropy = float(latest_scan.get("entropy_score", 0.0) or 0.0)
        if entropy > 7.6 and not is_verified_compressed:
            score += 15
            why_suspicious.append(
                f"High Shannon entropy ({entropy:.2f} bits/byte) indicates packed or encrypted content."
            )

        if (
            true_mime
            and decl_mime
            and true_mime not in _BENIGN_DECLARED_MIMES
            and decl_mime != "application/octet-stream"
            and true_mime != decl_mime
        ):
            score += 15
            why_suspicious.append(
                f"MIME spoofing detected (declared '{decl_mime}', true magic '{true_mime}')."
            )

    # Repeated unauthorized modifications in recent audit history
    repeat_events = [
        ev
        for ev in audit_rows
        if str(ev.get("event_type", "")).upper() in _UNAUTHORIZED_EVENT_TYPES
    ]
    if len(repeat_events) > 1:
        repeat_bonus = min(20, (len(repeat_events) - 1) * 10)
        score += repeat_bonus
        why_suspicious.append(
            f"Repeated unauthorized integrity events recorded ({len(repeat_events)} incidents in recent audit history)."
        )

    # Off-hours activity check when an active risk signal exists
    candidate_ts = ""
    if status == "MISSING":
        if monitored and monitored.get("last_scanned_utc"):
            candidate_ts = str(monitored["last_scanned_utc"])
        elif audit_rows:
            candidate_ts = str(audit_rows[0].get("timestamp_utc", ""))
    elif monitored and monitored.get("last_modified_utc"):
        candidate_ts = str(monitored["last_modified_utc"])
    elif latest_scan and latest_scan.get("scanned_at_utc"):
        candidate_ts = str(latest_scan["scanned_at_utc"])
    elif audit_rows:
        candidate_ts = str(audit_rows[0].get("timestamp_utc", ""))

    off_hours_dt = _parse_off_hours_utc(candidate_ts) if score > 0 else None
    if off_hours_dt is not None:
        score += 15
        why_suspicious.append(
            f"Activity occurred during off-hours UTC window ({off_hours_dt.strftime('%Y-%m-%dT%H:%M:%S UTC')})."
        )

    clamped_score = max(0, min(100, int(score)))
    severity = _score_to_severity(clamped_score)

    if clamped_score == 0:
        if monitored is not None:
            summary = f"Object '{norm_key}' matches its trusted baseline with no active anomalies."
        else:
            summary = f"Object '{norm_key}' has clean scan history and no active anomalies."
        investigation_steps = [
            "No immediate investigation required; routine watcher checks active."
        ]
        recommended_action = (
            "No action required. Maintain automated integrity monitoring; any future rollback "
            "requires human operator approval."
        )
    else:
        reason_label = (
            "ancillary risk signals"
            if status in {"VERIFIED", "CLEAN", ""}
            else f"{status.lower().replace('_', ' ')} state"
        )
        summary = f"{severity} risk ({clamped_score}/100) on '{norm_key}' due to {reason_label}."
        investigation_steps = [
            f"Inspect cryptographic digest diff and metadata changes for '{norm_key}' on /hash-compare.",
            "Review recent actor and IAM/storage audit entries on /audit to confirm whether the change was authorized.",
            "Verify the trusted v1/latest vault snapshot hash on /vault before taking remediation steps.",
        ]
        if status in {"INFECTED", "QUARANTINED", "SUSPICIOUS_HEURISTIC"} or (
            latest_scan is not None
            and str(latest_scan.get("verdict", "CLEAN")).upper() != "CLEAN"
        ):
            investigation_steps.append(
                "Inspect quarantine scan findings on /malware and trace the uploading actor/source."
            )
        recommended_action = (
            "Hold automated writes, review forensic evidence with an authorized operator, and "
            "require explicit human approval before executing a verified vault rollback or releasing quarantine."
        )

    return {
        "object_key": norm_key,
        "affected_resource": norm_key,
        "status": status or "VERIFIED",
        "risk_score": clamped_score,
        "severity": severity,
        "summary": summary,
        "why_suspicious": why_suspicious,
        "investigation_steps": investigation_steps,
        "recommended_action": recommended_action,
        "evaluated_at_utc": datetime.now(timezone.utc).isoformat(),
    }


def score_object_risk(
    object_key: str,
    *,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Compute a deterministic 0-100 risk score and Incident Explainer for one object."""
    norm_key = StorageClient._validate_object_key(object_key)
    with get_db(db_path) as conn:
        m_row = conn.execute(
            "SELECT * FROM monitored_objects WHERE object_key = ?", (norm_key,)
        ).fetchone()
        s_row = conn.execute(
            "SELECT * FROM malware_scans WHERE object_key = ? ORDER BY id DESC LIMIT 1",
            (norm_key,),
        ).fetchone()
        a_rows = conn.execute(
            """
            SELECT event_type, timestamp_utc
            FROM audit_logs
            WHERE object_key = ?
            ORDER BY id DESC
            LIMIT 50
            """,
            (norm_key,),
        ).fetchall()

    monitored = dict(m_row) if m_row is not None else None
    latest_scan = dict(s_row) if s_row is not None else None
    audit_rows = [dict(r) for r in a_rows]

    if monitored is None and latest_scan is None and not audit_rows:
        raise KeyError(f"Object '{norm_key}' has no monitored baseline or scan history.")

    return _compute_risk_score(norm_key, monitored, latest_scan, audit_rows)


def batch_score_objects(
    object_keys: Iterable[str],
    *,
    db_path: Optional[str] = None,
) -> Dict[str, Dict[str, Any]]:
    """Score multiple object keys in a single SQLite connection (avoiding N+1 queries)."""
    cleaned_keys: List[str] = []
    for raw in object_keys:
        if not raw:
            continue
        try:
            cleaned_keys.append(StorageClient._validate_object_key(raw))
        except ValueError:
            continue
    unique_keys = list(dict.fromkeys(cleaned_keys))
    if not unique_keys:
        return {}

    placeholders = ",".join("?" for _ in unique_keys)
    with get_db(db_path) as conn:
        monitored_map = {
            str(r["object_key"]): dict(r)
            for r in conn.execute(
                f"SELECT * FROM monitored_objects WHERE object_key IN ({placeholders})",
                unique_keys,
            ).fetchall()
        }
        scan_map = {
            str(r["object_key"]): dict(r)
            for r in conn.execute(
                f"""
                SELECT * FROM malware_scans
                WHERE id IN (
                    SELECT MAX(id) FROM malware_scans
                    WHERE object_key IN ({placeholders})
                    GROUP BY object_key
                )
                """,
                unique_keys,
            ).fetchall()
        }
        audit_map: Dict[str, List[Dict[str, Any]]] = {k: [] for k in unique_keys}
        for r in conn.execute(
            f"""
            SELECT object_key, event_type, timestamp_utc
            FROM audit_logs
            WHERE object_key IN ({placeholders})
            ORDER BY id DESC
            """,
            unique_keys,
        ).fetchall():
            k = str(r["object_key"])
            if len(audit_map[k]) < 50:
                audit_map[k].append(dict(r))

    results: Dict[str, Dict[str, Any]] = {}
    for k in unique_keys:
        monitored = monitored_map.get(k)
        latest_scan = scan_map.get(k)
        audits = audit_map.get(k, [])
        if monitored is None and latest_scan is None and not audits:
            results[k] = {"risk_score": 0, "severity": "INFO"}
        else:
            results[k] = _compute_risk_score(k, monitored, latest_scan, audits)
    return results


def build_incident_explainers(
    *,
    db_path: Optional[str] = None,
    include_verified: bool = False,
) -> Dict[str, Any]:
    """Evaluate all monitored objects and non-clean latest scanned artifacts in one pass."""
    with get_db(db_path) as conn:
        monitored_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM monitored_objects ORDER BY object_key ASC"
            ).fetchall()
        ]
        latest_scan_rows = [
            dict(r)
            for r in conn.execute(
                """
                SELECT * FROM malware_scans
                WHERE id IN (SELECT MAX(id) FROM malware_scans GROUP BY object_key)
                """
            ).fetchall()
        ]
        audit_rows_all = [
            dict(r)
            for r in conn.execute(
                """
                SELECT object_key, event_type, timestamp_utc
                FROM audit_logs
                WHERE object_key != ''
                ORDER BY id DESC
                """
            ).fetchall()
        ]

    monitored_map = {str(r["object_key"]): r for r in monitored_rows}
    scan_map = {str(r["object_key"]): r for r in latest_scan_rows}
    audit_map: Dict[str, List[Dict[str, Any]]] = {}
    for r in audit_rows_all:
        k = str(r["object_key"])
        bucket = audit_map.setdefault(k, [])
        if len(bucket) < 50:
            bucket.append(r)

    candidates: List[str] = list(monitored_map.keys())
    for key, scan in scan_map.items():
        if key not in monitored_map and (
            str(scan.get("verdict", "CLEAN")).upper() != "CLEAN"
            or int(scan.get("quarantined", 0)) == 1
        ):
            candidates.append(key)

    explainers: List[Dict[str, Any]] = []
    for key in candidates:
        item = _compute_risk_score(
            key,
            monitored_map.get(key),
            scan_map.get(key),
            audit_map.get(key, []),
        )
        if include_verified or item["risk_score"] > 0 or item["status"] not in {
            "VERIFIED",
            "CLEAN",
        }:
            explainers.append(item)

    explainers.sort(key=lambda x: (-int(x["risk_score"]), str(x["object_key"])))

    return {
        "incidents": explainers,
        "summary": {
            "total_incidents": len(explainers),
            "critical": sum(1 for i in explainers if i["severity"] == "CRITICAL"),
            "high": sum(1 for i in explainers if i["severity"] == "HIGH"),
            "medium": sum(1 for i in explainers if i["severity"] == "MEDIUM"),
            "low": sum(1 for i in explainers if i["severity"] == "LOW"),
            "info": sum(1 for i in explainers if i["severity"] == "INFO"),
            "max_risk_score": max((int(i["risk_score"]) for i in explainers), default=0),
        },
    }
