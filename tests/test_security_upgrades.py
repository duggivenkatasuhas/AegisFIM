"""TDD tests for AegisFIM top-3 security and reliability upgrades."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, Dict, List

from botocore.exceptions import ClientError
import pytest

from app.audit import (
    _build_canonical_payload,
    append_audit_event,
    record_audit_event,
    verify_audit_chain,
)
from app.database import get_db, get_monitored_object, get_object_versions, init_db
from app.integrity import (
    get_object_lock,
    register_baseline,
    verify_object_integrity,
)
from app.rollback import rollback_object
from app.scanner import scan_bytes
from app.storage import StorageClient


class _InMemoryBody:
    """Minimal boto3 StreamingBody stub."""

    def __init__(self, data: bytes) -> None:
        self._data = data

    def read(self) -> bytes:
        return self._data


class _FakeS3Client:
    """In-memory S3/MinIO boto3 stub enforcing flat string Metadata and StorageClass."""

    def __init__(self) -> None:
        self.objects: Dict[str, Dict[str, Any]] = {}

    def put_object(self, **kwargs: Any) -> Dict[str, Any]:
        bucket = kwargs["Bucket"]
        key = kwargs["Key"]
        body = kwargs["Body"]
        metadata = kwargs.get("Metadata", {})
        # Real boto3 rejects non-string Metadata values or keeps strict string maps
        for mk, mv in metadata.items():
            assert isinstance(mk, str) and isinstance(mv, str)
        self.objects[f"{bucket}/{key}"] = {
            "Body": body,
            "ContentType": kwargs.get("ContentType", "application/octet-stream"),
            "ContentLength": len(body),
            "ETag": f'"{hashlib.md5(body).hexdigest()}"',
            "LastModified": datetime.now(timezone.utc),
            "StorageClass": kwargs.get("StorageClass", "STANDARD"),
            "Metadata": dict(metadata),
        }
        return {"ETag": self.objects[f"{bucket}/{key}"]["ETag"]}

    def get_object(self, Bucket: str, Key: str) -> Dict[str, Any]:
        full = f"{Bucket}/{Key}"
        if full not in self.objects:
            raise ClientError({"Error": {"Code": "NoSuchKey"}}, "GetObject")
        obj = self.objects[full]
        return {
            "Body": _InMemoryBody(obj["Body"]),
            "ContentType": obj["ContentType"],
            "ContentLength": obj["ContentLength"],
            "ETag": obj["ETag"],
            "LastModified": obj["LastModified"],
            "Metadata": dict(obj["Metadata"]),
        }

    def head_object(self, Bucket: str, Key: str) -> Dict[str, Any]:
        full = f"{Bucket}/{Key}"
        if full not in self.objects:
            raise ClientError({"Error": {"Code": "404"}}, "HeadObject")
        obj = self.objects[full]
        resp: Dict[str, Any] = {
            "ContentType": obj["ContentType"],
            "ContentLength": obj["ContentLength"],
            "ETag": obj["ETag"],
            "LastModified": obj["LastModified"],
            "Metadata": dict(obj["Metadata"]),
        }
        # Real S3 omits StorageClass when it is STANDARD
        if obj["StorageClass"] != "STANDARD":
            resp["StorageClass"] = obj["StorageClass"]
        return resp


def _make_fake_s3_storage() -> StorageClient:
    """Construct an S3-mode StorageClient backed by _FakeS3Client."""
    client = StorageClient.__new__(StorageClient)
    client.backend = "minio"
    client.bucket_name = "prod-finance-vault"
    client.bucket_dir = Path(".")
    client.vault_dir = Path(".")
    client.quarantine_dir = Path(".")
    client._s3 = _FakeS3Client()
    return client


def test_s3_metadata_roundtrip_and_rollback_avoids_false_drift(tmp_path: Path) -> None:
    """S3/MinIO upload and rollback must unpack user_metadata and preserve StorageClass."""
    db_file = str(tmp_path / "s3_roundtrip.db")
    init_db(db_file)
    storage = _make_fake_s3_storage()

    original = b'{"policy": "deny-all"}'
    uploaded_meta = storage.upload_object(
        "config/iam.json",
        original,
        content_type="application/json",
        metadata={"env": "prod", "tier": "restricted", "storage_class": "STANDARD_IA"},
    )
    assert uploaded_meta["user_metadata"] == {"env": "prod", "tier": "restricted"}
    assert uploaded_meta["storage_class"] == "STANDARD_IA"

    reg = register_baseline("config/iam.json", actor="secops", storage=storage, db_path=db_file)
    assert reg["status"] == "VERIFIED"

    # Simulate tampering on S3
    storage.upload_object(
        "config/iam.json",
        b'{"policy": "allow-all"}',
        content_type="application/json",
        metadata={"env": "dev"},
    )
    assert verify_object_integrity("config/iam.json", storage=storage, db_path=db_file)["status"] == "TAMPERED"

    # Rollback to v1 and re-verify: must stay VERIFIED without false METADATA_DRIFT
    rb = rollback_object("config/iam.json", target_version=1, actor="admin", storage=storage, db_path=db_file)
    assert rb["status"] == "VERIFIED"

    post_check = verify_object_integrity("config/iam.json", storage=storage, db_path=db_file)
    assert post_check["status"] == "VERIFIED"
    assert post_check["metadata_comparison"]["drift_severity"] in {"NONE", "BENIGN_DRIFT"}


def test_per_object_rlock_serializes_rollback_and_verify(tmp_path: Path) -> None:
    """Shared per-object_key RLock must prevent verify from clobbering concurrent rollback."""
    db_file = str(tmp_path / "rlock_test.db")
    init_db(db_file)
    storage = StorageClient(
        backend="local",
        bucket_dir=tmp_path / "bucket",
        vault_dir=tmp_path / "vault",
    )

    # Confirm same RLock instance is returned for the same key and is re-entrant
    lock_a = get_object_lock("finance/ledger.csv")
    lock_b = get_object_lock("finance/ledger.csv")
    assert lock_a is lock_b
    assert isinstance(lock_a, type(threading.RLock()))

    storage.upload_object("finance/ledger.csv", b"v1-trusted-data", content_type="text/plain")
    register_baseline("finance/ledger.csv", actor="admin", storage=storage, db_path=db_file)

    # Tamper the object first
    storage.upload_object("finance/ledger.csv", b"v1-tampered-data", content_type="text/plain")

    # Slow down storage.download_object inside rollback/verify to widen concurrency window
    orig_download = storage.download_object

    def slow_download(key: str) -> bytes:
        time.sleep(0.03)
        return orig_download(key)

    storage.download_object = slow_download  # type: ignore[method-assign]

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_rb = pool.submit(
            rollback_object,
            "finance/ledger.csv",
            1,
            "admin",
            storage,
            db_file,
        )
        time.sleep(0.005)
        f_ver = pool.submit(
            verify_object_integrity,
            "finance/ledger.csv",
            "watcher",
            storage,
            db_file,
        )
        rb_res = f_rb.result()
        ver_res = f_ver.result()

    assert rb_res["status"] == "VERIFIED"
    assert ver_res["status"] == "VERIFIED"
    monitored = get_monitored_object("finance/ledger.csv", db_path=db_file)
    assert monitored is not None
    assert monitored["status"] == "VERIFIED"


def test_sqlite_audit_triggers_block_update_and_delete(tmp_path: Path) -> None:
    """SQLite BEFORE UPDATE and BEFORE DELETE triggers must abort audit mutations."""
    db_file = str(tmp_path / "immutable_audit.db")
    init_db(db_file)
    ev = append_audit_event("BASELINE_REGISTERED", actor="admin", object_key="a.txt", db_path=db_file)

    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        with get_db(db_file) as conn:
            conn.execute("UPDATE audit_logs SET actor = 'attacker' WHERE event_id = ?", (ev["event_id"],))

    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        with get_db(db_file) as conn:
            conn.execute("DELETE FROM audit_logs WHERE event_id = ?", (ev["event_id"],))

    assert verify_audit_chain(db_path=db_file)["is_valid"] is True


def test_concurrent_audit_logging_and_canonical_delimiter_safety(tmp_path: Path) -> None:
    """Concurrent audit appends must stay chained cleanly and resist '|' delimiter shifts."""
    db_file = str(tmp_path / "concurrent_audit.db")
    init_db(db_file)

    def worker(idx: int) -> None:
        record_audit_event(
            "INTEGRITY_SCAN",
            actor=f"worker-{idx}|pipe",
            object_key=f"dir/file_{idx}|name.txt",
            after_digest=f"{idx:064x}",
            details={"idx": idx},
            db_path=db_file,
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(worker, i) for i in range(24)]
        for fut in futures:
            fut.result()

    report = verify_audit_chain(db_path=db_file)
    assert report["total_entries"] == 24
    assert report["is_valid"] is True
    assert report["status"] == "INTACT"

    # Pipe-boundary shift cannot collide in canonical payload
    p1 = _build_canonical_payload("E1", "T1", "EV", "a|b", "c", "", "", "{}", "0" * 64)
    p2 = _build_canonical_payload("E1", "T1", "EV", "a", "b|c", "", "", "{}", "0" * 64)
    assert p1 != p2


def test_register_baseline_blocks_suspicious_heuristic(tmp_path: Path) -> None:
    """register_baseline must block SUSPICIOUS_HEURISTIC payloads and never vault them."""
    db_file = str(tmp_path / "strict_gate.db")
    init_db(db_file)
    storage = StorageClient(
        backend="local",
        bucket_dir=tmp_path / "bucket",
        vault_dir=tmp_path / "vault",
    )

    random_payload = os.urandom(4096)
    if random_payload.startswith((b"MZ", b"\x7fELF", b"%PDF-", b"PK\x03\x04", b"\x89PNG", b"\xff\xd8\xff", b"#!/")):
        random_payload = b"ABCD" + random_payload[4:]

    storage.upload_object(
        "uploads/packed_suspicious.bin",
        random_payload,
        content_type="application/octet-stream",
    )

    with pytest.raises(ValueError, match="suspicious|blocked|clean"):
        register_baseline(
            "uploads/packed_suspicious.bin",
            actor="operator",
            storage=storage,
            db_path=db_file,
        )

    # Must NOT exist as VERIFIED in monitored_objects or have any object_versions row
    assert get_monitored_object("uploads/packed_suspicious.bin", db_path=db_file) is None
    assert get_object_versions("uploads/packed_suspicious.bin", db_path=db_file) == []


def test_scanner_requires_verified_magic_bytes_for_compressed_ext_and_checks_ext() -> None:
    """High-entropy data disguised as .png/.zip or PDF disguised as .png must be flagged."""
    high_entropy = os.urandom(4096)
    if high_entropy.startswith((b"MZ", b"\x7fELF", b"%PDF-", b"PK\x03\x04", b"\x89PNG", b"\xff\xd8\xff", b"#!/")):
        high_entropy = b"RAND" + high_entropy[4:]

    fake_png = scan_bytes("images/ransom.png", high_entropy, declared_mime_type="application/octet-stream")
    assert fake_png["verdict"] == "SUSPICIOUS_HEURISTIC"

    fake_zip = scan_bytes("archives/drop.zip", high_entropy, declared_mime_type="application/octet-stream")
    assert fake_zip["verdict"] == "SUSPICIOUS_HEURISTIC"

    # PDF magic bytes disguised with .png extension and generic octet-stream declared MIME
    pdf_as_png = scan_bytes(
        "images/chart.png",
        b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\n%%EOF\n",
        declared_mime_type="application/octet-stream",
    )
    assert pdf_as_png["verdict"] == "SUSPICIOUS_HEURISTIC"
    assert "MIME" in (pdf_as_png["threat_name"] or "")

    # Genuine PNG header with high-entropy image body must pass CLEAN
    real_png = b"\x89PNG\r\n\x1a\n" + os.urandom(2048)
    valid_png = scan_bytes("images/valid.png", real_png, declared_mime_type="image/png")
    assert valid_png["verdict"] == "CLEAN"


def test_scanner_handles_mime_parameters_and_utf8_boundary_cleanly() -> None:
    """MIME charset parameters and multi-byte UTF-8 straddling 8KB must remain CLEAN."""
    csv_res = scan_bytes(
        "finance/report.csv",
        b"col1,col2\n1,200\n",
        declared_mime_type="text/csv; charset=utf-8",
    )
    assert csv_res["verdict"] == "CLEAN"
    assert csv_res["true_mime_type"] == "text/csv"

    # Put a 4-byte UTF-8 emoji straddling byte index 8192 (bytes 8190..8193)
    prefix = b"A" * 8190 + "🔐".encode("utf-8") + b"\nend\n"
    txt_res = scan_bytes("docs/notes.txt", prefix, declared_mime_type="text/plain; charset=utf-8")
    assert txt_res["verdict"] == "CLEAN"
    assert txt_res["true_mime_type"] == "text/plain"


def test_storage_blocks_reserved_sidecar_and_vault_keys_and_lock_normalizes(tmp_path: Path) -> None:
    """Reserved internal prefixes/.meta.json keys must fail, and backslash locks match."""
    storage = StorageClient(
        backend="local",
        bucket_dir=tmp_path / "bucket",
        vault_dir=tmp_path / "vault",
    )
    for reserved in (
        "finance/q4_ledger.csv.meta.json",
        ".aegis_vault/secret/v1",
        ".quarantine/evil.bin",
    ):
        with pytest.raises(ValueError):
            storage.upload_object(reserved, b"payload")

    assert get_object_lock("finance\\ledger.csv") is get_object_lock("/finance/ledger.csv")


def test_sqlite_recursive_triggers_block_replace_into_audit_logs(tmp_path: Path) -> None:
    """INSERT OR REPLACE / REPLACE INTO must also be blocked on audit_logs."""
    db_file = str(tmp_path / "replace_block.db")
    init_db(db_file)
    ev = append_audit_event("BASELINE_REGISTERED", actor="admin", object_key="a.txt", db_path=db_file)

    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        with get_db(db_file) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO audit_logs (
                    id, event_id, timestamp_utc, event_type, actor,
                    object_key, before_digest, after_digest, details_json, prev_hash, entry_signature
                ) VALUES (1, ?, '2026-01-01', 'FORGED', 'hacker', '', '', '', '{}', '0', '0')
                """,
                (ev["event_id"],),
            )
