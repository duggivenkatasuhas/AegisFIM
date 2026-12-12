"""Unit tests for AegisFIM SQLite persistence and metadata drift classification."""

from datetime import datetime, timezone
from pathlib import Path
import sqlite3

import pytest

from app.database import (
    delete_monitored_object,
    get_db,
    get_monitored_object,
    get_object_version,
    get_object_versions,
    get_system_setting,
    init_db,
    insert_malware_scan,
    insert_object_version,
    list_malware_scans,
    list_monitored_objects,
    list_system_settings,
    set_system_setting,
    upsert_monitored_object,
)
from app.metadata import compare_metadata, extract_metadata_snapshot


def test_init_db_tables_pragmas_and_idempotency(tmp_path: Path) -> None:
    """Verify init_db creates all tables, enables WAL/FKs, and is idempotent."""
    db_file = str(tmp_path / "test_aegis.db")
    init_db(db_file)

    with get_db(db_file) as conn:
        tables = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        fk_status = conn.execute("PRAGMA foreign_keys;").fetchone()[0]
        journal_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]

    assert {
        "monitored_objects",
        "object_versions",
        "malware_scans",
        "audit_logs",
        "system_settings",
    }.issubset(tables)
    assert fk_status == 1
    assert str(journal_mode).lower() == "wal"

    set_system_setting("default_algorithm", "sha512", db_path=db_file)
    init_db(db_file)
    assert get_system_setting("default_algorithm", db_path=db_file) == "sha512"


def test_foreign_key_enforcement_and_cascade(tmp_path: Path) -> None:
    """Verify object_versions enforces foreign keys and cascades on parent delete."""
    db_file = str(tmp_path / "fk_test.db")
    init_db(db_file)

    with pytest.raises(sqlite3.IntegrityError):
        insert_object_version(
            {
                "object_key": "missing/file.pdf",
                "version_number": 1,
                "vault_path": ".aegis_vault/missing_v1",
                "digest": "abc123",
            },
            db_path=db_file,
        )

    upsert_monitored_object(
        {
            "object_key": "finance/ledger.csv",
            "bucket_name": "prod-finance-vault",
            "status": "VERIFIED",
            "algorithm": "sha512",
            "baseline_digest": "deadbeef",
        },
        db_path=db_file,
    )
    insert_object_version(
        {
            "object_key": "finance/ledger.csv",
            "version_number": 1,
            "vault_path": ".aegis_vault/ledger_v1.csv",
            "digest": "deadbeef",
            "size_bytes": 128,
        },
        db_path=db_file,
    )

    assert len(get_object_versions("finance/ledger.csv", db_path=db_file)) == 1
    assert delete_monitored_object("finance/ledger.csv", db_path=db_file) is True
    assert get_object_versions("finance/ledger.csv", db_path=db_file) == []


def test_crud_monitored_objects_versions_scans_and_settings(tmp_path: Path) -> None:
    """Verify full CRUD lifecycles across monitored objects, versions, scans, settings."""
    db_file = str(tmp_path / "crud_test.db")
    init_db(db_file)

    created = upsert_monitored_object(
        {
            "object_key": "configs/policy.json",
            "bucket_name": "prod-finance-vault",
            "current_version": 1,
            "status": "VERIFIED",
            "algorithm": "sha512",
            "baseline_digest": "hash_v1",
            "latest_digest": "hash_v1",
            "size_bytes": 512,
            "content_type": "application/json",
            "etag": "etag1",
            "owner_actor": "secops-bot",
            "acl_summary": "private",
            "metadata_json": {"env": "prod"},
        },
        db_path=db_file,
    )
    assert created["status"] == "VERIFIED"
    assert get_monitored_object("configs/policy.json", db_path=db_file) is not None

    insert_object_version(
        {
            "object_key": "configs/policy.json",
            "version_number": 1,
            "vault_path": ".aegis_vault/policy_v1.json",
            "algorithm": "sha512",
            "digest": "hash_v1",
            "size_bytes": 512,
            "approved_by": "admin",
        },
        db_path=db_file,
    )

    # Upsert status update must preserve existing child version snapshots
    updated = upsert_monitored_object(
        {
            "object_key": "configs/policy.json",
            "bucket_name": "prod-finance-vault",
            "current_version": 1,
            "status": "TAMPERED",
            "algorithm": "sha512",
            "baseline_digest": "hash_v1",
            "latest_digest": "hash_tampered",
            "size_bytes": 600,
        },
        db_path=db_file,
    )
    assert updated["status"] == "TAMPERED"
    assert get_object_version("configs/policy.json", 1, db_path=db_file) is not None
    assert len(list_monitored_objects(status="TAMPERED", db_path=db_file)) == 1
    assert list_monitored_objects(status="VERIFIED", db_path=db_file) == []

    # Malware scans CRUD
    insert_malware_scan(
        {
            "object_key": "configs/policy.json",
            "sha256_digest": "sha256_a",
            "true_mime_type": "application/json",
            "declared_mime_type": "application/json",
            "size_bytes": 512,
            "entropy_score": 4.2,
            "verdict": "CLEAN",
            "engines_used": "magic-byte,entropy",
        },
        db_path=db_file,
    )
    insert_malware_scan(
        {
            "object_key": "uploads/payload.pdf",
            "sha256_digest": "sha256_b",
            "true_mime_type": "application/x-dosexec",
            "declared_mime_type": "application/pdf",
            "size_bytes": 4096,
            "entropy_score": 7.9,
            "verdict": "INFECTED",
            "threat_name": "EICAR-Test-Signature",
            "engines_used": "clamav,magic-byte",
            "quarantined": True,
        },
        db_path=db_file,
    )
    assert len(list_malware_scans(db_path=db_file)) == 2
    infected = list_malware_scans(verdict="INFECTED", db_path=db_file)
    assert len(infected) == 1
    assert infected[0]["quarantined"] == 1

    # System settings CRUD
    set_system_setting("scan_interval_seconds", "30", db_path=db_file)
    set_system_setting("scan_interval_seconds", "60", db_path=db_file)
    set_system_setting("storage_backend", "local", db_path=db_file)
    assert get_system_setting("scan_interval_seconds", db_path=db_file) == "60"
    assert get_system_setting("missing_key", default="fallback", db_path=db_file) == "fallback"
    assert list_system_settings(db_path=db_file) == {
        "scan_interval_seconds": "60",
        "storage_backend": "local",
    }


def test_extract_metadata_snapshot_canonicalization() -> None:
    """Verify S3/local metadata attributes normalize deterministically."""
    dt = datetime(2026, 12, 12, 17, 0, 0, tzinfo=timezone.utc)
    snap_a = extract_metadata_snapshot(
        "finance/q4.csv",
        {
            "ContentLength": 2048,
            "ContentType": " Text/CSV ",
            "ETag": '"9b2cf535f27731c974343645a3985328"',
            "LastModified": dt,
            "StorageClass": "standard",
            "Owner": "svc-billing",
            "ACL": "Private",
            "Metadata": {"Z-Tag": "2", "A-Tag": "1"},
        },
    )
    snap_b = extract_metadata_snapshot(
        "finance/q4.csv",
        {
            "size_bytes": 2048,
            "content_type": "text/csv",
            "etag": "9b2cf535f27731c974343645a3985328",
            "last_modified_utc": "2026-12-12T17:00:00+00:00",
            "storage_class": "STANDARD",
            "owner_actor": "svc-billing",
            "acl_summary": "private",
            "user_metadata": {"a-tag": "1", "z-tag": "2"},
        },
    )
    assert snap_a == snap_b
    assert list(snap_a["user_metadata"].keys()) == ["a-tag", "z-tag"]


def test_compare_metadata_none_benign_and_security_drift() -> None:
    """Verify compare_metadata classifies NONE, BENIGN_DRIFT, and SECURITY_DRIFT."""
    baseline = extract_metadata_snapshot(
        "docs/report.pdf",
        {
            "size_bytes": 4096,
            "content_type": "application/pdf",
            "etag": "etag-1",
            "last_modified_utc": "2026-12-12T10:00:00+00:00",
            "storage_class": "STANDARD",
            "owner_actor": "alice",
            "acl_summary": "private",
            "user_metadata": {"classification": "confidential"},
        },
    )

    # Identical
    none_res = compare_metadata(baseline, dict(baseline))
    assert none_res == {"has_drift": False, "drift_severity": "NONE", "changed_fields": []}

    # Benign drift only (timestamp + storage class)
    benign_live = {
        **baseline,
        "last_modified_utc": "2026-12-12T11:00:00+00:00",
        "storage_class": "STANDARD_IA",
    }
    benign_res = compare_metadata(baseline, benign_live)
    assert benign_res["has_drift"] is True
    assert benign_res["drift_severity"] == "BENIGN_DRIFT"
    assert {item["field"] for item in benign_res["changed_fields"]} == {
        "last_modified_utc",
        "storage_class",
    }

    # Security drift (ACL, owner, MIME, size, tags)
    security_live = {
        **baseline,
        "acl_summary": "public-read",
        "owner_actor": "unknown-actor",
        "content_type": "application/x-msdownload",
        "size_bytes": 8192,
        "user_metadata": {"classification": "public"},
        "last_modified_utc": "2026-12-12T12:00:00+00:00",
    }
    sec_res = compare_metadata(baseline, security_live)
    assert sec_res["has_drift"] is True
    assert sec_res["drift_severity"] == "SECURITY_DRIFT"
    changed_by_field = {item["field"]: item for item in sec_res["changed_fields"]}
    assert changed_by_field["acl_summary"] == {
        "field": "acl_summary",
        "baseline_value": "private",
        "current_value": "public-read",
    }
    assert changed_by_field["content_type"]["current_value"] == "application/x-msdownload"
    assert changed_by_field["size_bytes"]["current_value"] == 8192
