"""Unit tests for AegisFIM audit trail, integrity engine, and safe rollback."""

import json
from pathlib import Path
import sqlite3

import pytest

from app.audit import list_audit_events, record_audit_event, verify_audit_chain
from app.database import get_db, get_monitored_object, init_db
from app.integrity import register_baseline, scan_all_objects, verify_object_integrity
from app.rollback import rollback_object
from app.scanner import EICAR_SIGNATURE
from app.storage import StorageClient


def _make_storage(tmp_path: Path) -> StorageClient:
    """Create an isolated local StorageClient in tmp_path."""
    return StorageClient(
        backend="local",
        bucket_dir=tmp_path / "local_cloud_bucket",
        vault_dir=tmp_path / ".aegis_vault",
    )


def test_audit_chain_verification_and_tamper_detection(tmp_path: Path) -> None:
    """Verify HMAC-chained audit logs validate when intact and detect SQL tampering."""
    db_file = str(tmp_path / "audit_test.db")
    init_db(db_file)

    e1 = record_audit_event(
        "BASELINE_REGISTERED",
        actor="admin",
        object_key="finance/q1.csv",
        after_digest="aaa111",
        details={"version": 1},
        db_path=db_file,
    )
    e2 = record_audit_event(
        "INTEGRITY_TAMPERED",
        actor="watcher",
        object_key="finance/q1.csv",
        before_digest="aaa111",
        after_digest="bbb222",
        db_path=db_file,
    )
    e3 = record_audit_event(
        "SAFE_ROLLBACK_EXECUTED",
        actor="admin",
        object_key="finance/q1.csv",
        before_digest="bbb222",
        after_digest="aaa111",
        db_path=db_file,
    )

    assert e2["prev_hash"] == e1["entry_signature"]
    assert e3["prev_hash"] == e2["entry_signature"]
    assert len(list_audit_events(db_path=db_file)) == 3

    intact = verify_audit_chain(db_path=db_file)
    assert intact == {
        "is_valid": True,
        "total_entries": 3,
        "broken_event_ids": [],
        "status": "INTACT",
    }

    # Direct SQLite UPDATE/DELETE must be blocked by immutability triggers
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        with get_db(db_file) as conn:
            conn.execute("UPDATE audit_logs SET actor = 'hacker' WHERE id = 2")

    # Simulate offline file tampering (bypassing triggers) and confirm chain detects it
    with get_db(db_file) as conn:
        conn.execute("DROP TRIGGER IF EXISTS prevent_audit_logs_update")
        conn.execute("UPDATE audit_logs SET actor = 'hacker' WHERE id = 2")

    tampered = verify_audit_chain(db_path=db_file)
    assert tampered["is_valid"] is False
    assert tampered["status"] == "TAMPERED"
    assert e2["event_id"] in tampered["broken_event_ids"]


def test_integrity_four_state_lifecycle_and_infected_block(tmp_path: Path) -> None:
    """Verify VERIFIED, TAMPERED, METADATA_DRIFT, MISSING, and infected blocking."""
    db_file = str(tmp_path / "integrity_test.db")
    init_db(db_file)
    storage = _make_storage(tmp_path)

    original_bytes = b"id,amount\n101,5000.00\n"
    storage.upload_object(
        "finance/ledger.csv",
        original_bytes,
        content_type="text/csv",
        metadata={"owner_actor": "cfo", "acl_summary": "private"},
    )

    reg = register_baseline(
        "finance/ledger.csv",
        actor="cfo",
        storage=storage,
        db_path=db_file,
    )
    assert reg["status"] == "VERIFIED"
    assert reg["version_number"] == 1

    # 1. Untouched file remains VERIFIED
    v1_res = verify_object_integrity("finance/ledger.csv", storage=storage, db_path=db_file)
    assert v1_res["status"] == "VERIFIED"
    assert v1_res["is_verified"] is True

    # 2. Alter ACL metadata without changing bytes -> METADATA_DRIFT
    meta_sidecar = storage.bucket_dir / "finance/ledger.csv.meta.json"
    sidecar_data = json.loads(meta_sidecar.read_text(encoding="utf-8"))
    sidecar_data["acl_summary"] = "public-read"
    meta_sidecar.write_text(json.dumps(sidecar_data), encoding="utf-8")

    drift_res = verify_object_integrity("finance/ledger.csv", storage=storage, db_path=db_file)
    assert drift_res["status"] == "METADATA_DRIFT"
    assert drift_res["is_verified"] is False
    assert drift_res["metadata_comparison"]["drift_severity"] == "SECURITY_DRIFT"

    # 3. Tamper with file bytes -> TAMPERED
    storage.upload_object(
        "finance/ledger.csv",
        b"id,amount\n101,999999.00\n",
        content_type="text/csv",
        metadata={"owner_actor": "cfo", "acl_summary": "private"},
    )
    tamper_res = verify_object_integrity("finance/ledger.csv", storage=storage, db_path=db_file)
    assert tamper_res["status"] == "TAMPERED"
    assert tamper_res["is_verified"] is False
    assert tamper_res["digest_comparison"]["is_match"] is False

    # 4. Delete file from bucket -> MISSING
    assert storage.delete_object("finance/ledger.csv") is True
    missing_res = verify_object_integrity("finance/ledger.csv", storage=storage, db_path=db_file)
    assert missing_res["status"] == "MISSING"
    assert missing_res["is_verified"] is False

    # 5. Infected object cannot be registered as a baseline
    storage.upload_object("uploads/bad.txt", EICAR_SIGNATURE, content_type="text/plain")
    with pytest.raises(ValueError, match="infected"):
        register_baseline("uploads/bad.txt", actor="attacker", storage=storage, db_path=db_file)


def test_safe_rollback_restores_bytes_digest_and_status(tmp_path: Path) -> None:
    """Verify rollback_object restores v1 bytes, verifies hashes, and logs audit."""
    db_file = str(tmp_path / "rollback_test.db")
    init_db(db_file)
    storage = _make_storage(tmp_path)

    trusted_bytes = b'{"policy": "strict-deny", "version": 1}'
    storage.upload_object(
        "configs/auth.json",
        trusted_bytes,
        content_type="application/json",
        metadata={"owner_actor": "secops", "acl_summary": "private"},
    )
    reg = register_baseline("configs/auth.json", actor="secops", storage=storage, db_path=db_file)
    v1_digest = reg["baseline_digest"]

    # Tamper live object
    storage.upload_object(
        "configs/auth.json",
        b'{"policy": "allow-all", "version": 1}',
        content_type="application/json",
        metadata={"owner_actor": "attacker", "acl_summary": "public-read"},
    )
    tampered = verify_object_integrity("configs/auth.json", storage=storage, db_path=db_file)
    assert tampered["status"] == "TAMPERED"

    # Execute verified rollback to v1
    rb = rollback_object("configs/auth.json", target_version=1, actor="admin", storage=storage, db_path=db_file)
    assert rb["status"] == "VERIFIED"
    assert rb["pre_restore_verified"] is True
    assert rb["post_restore_verified"] is True
    assert rb["restored_digest"] == v1_digest
    assert storage.download_object("configs/auth.json") == trusted_bytes

    reverified = verify_object_integrity("configs/auth.json", storage=storage, db_path=db_file)
    assert reverified["status"] == "VERIFIED"

    monitored = get_monitored_object("configs/auth.json", db_path=db_file)
    assert monitored is not None
    assert monitored["baseline_digest"] == v1_digest
    assert monitored["acl_summary"] == "private"

    rollback_events = list_audit_events(event_type="SAFE_ROLLBACK_EXECUTED", db_path=db_file)
    assert len(rollback_events) == 1
    assert rollback_events[0]["after_digest"] == v1_digest
    assert verify_audit_chain(db_path=db_file)["is_valid"] is True


def test_rollback_rejects_corrupted_vault_snapshot(tmp_path: Path) -> None:
    """Verify pre-restore check aborts rollback if vault snapshot is corrupted."""
    db_file = str(tmp_path / "vault_corrupt.db")
    init_db(db_file)
    storage = _make_storage(tmp_path)

    storage.upload_object("docs/key.txt", b"original-secret", content_type="text/plain")
    reg = register_baseline("docs/key.txt", actor="admin", storage=storage, db_path=db_file)

    # Corrupt the vault snapshot on disk
    Path(reg["vault_path"]).write_bytes(b"corrupted-vault-data")

    with pytest.raises(ValueError, match="Vault snapshot integrity check failed"):
        rollback_object("docs/key.txt", target_version=1, actor="admin", storage=storage, db_path=db_file)


def test_scan_all_objects_aggregates_and_discovers(tmp_path: Path) -> None:
    """Verify scan_all_objects checks existing baselines and auto-registers new ones."""
    db_file = str(tmp_path / "scan_all.db")
    init_db(db_file)
    storage = _make_storage(tmp_path)

    storage.upload_object("a.txt", b"alpha", content_type="text/plain")
    register_baseline("a.txt", actor="admin", storage=storage, db_path=db_file)

    # New clean file discovered during sweep
    storage.upload_object("b.txt", b"bravo", content_type="text/plain")

    summary = scan_all_objects(actor="watcher", storage=storage, db_path=db_file)
    assert summary["total"] == 2
    assert summary["verified"] == 2
    assert summary["tampered"] == 0
