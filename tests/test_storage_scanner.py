"""Unit tests for AegisFIM unified storage client and multi-layer malware scanner."""

import io
import os
from pathlib import Path

import pytest

from app.database import (
    get_monitored_object,
    init_db,
    list_malware_scans,
    upsert_monitored_object,
)
from app.scanner import EICAR_SIGNATURE, scan_and_record, scan_bytes
from app.storage import StorageClient


def _make_local_storage(tmp_path: Path) -> StorageClient:
    """Create an isolated local-mode StorageClient inside tmp_path."""
    return StorageClient(
        backend="local",
        bucket_dir=tmp_path / "local_cloud_bucket",
        vault_dir=tmp_path / ".aegis_vault",
    )


def test_storage_local_crud_vault_and_quarantine(tmp_path: Path) -> None:
    """Verify upload, head, list, download, vault snapshot, quarantine, and delete."""
    storage = _make_local_storage(tmp_path)

    meta = storage.upload_object(
        "finance/q4_report.json",
        b'{"revenue": 1200000}',
        content_type="application/json",
        metadata={"owner_actor": "cfo-bot", "acl_summary": "private", "env": "prod"},
    )
    assert meta["object_key"] == "finance/q4_report.json"
    assert meta["size_bytes"] == 20
    assert meta["content_type"] == "application/json"
    assert meta["owner_actor"] == "cfo-bot"
    assert meta["user_metadata"] == {"env": "prod"}

    # Stream upload
    storage.upload_object(
        "ops/readme.txt",
        io.BytesIO(b"AegisFIM operational runbook"),
        content_type="text/plain",
    )

    assert storage.download_object("finance/q4_report.json") == b'{"revenue": 1200000}'
    head = storage.head_object("finance/q4_report.json")
    assert head["etag"] == meta["etag"]

    listed_all = storage.list_objects()
    assert [item["object_key"] for item in listed_all] == [
        "finance/q4_report.json",
        "ops/readme.txt",
    ]
    listed_finance = storage.list_objects(prefix="finance/")
    assert [item["object_key"] for item in listed_finance] == ["finance/q4_report.json"]

    # Vault snapshot save & load
    vault_path = storage.save_vault_snapshot(
        "finance/q4_report.json",
        version_number=1,
        data=b'{"revenue": 1200000}',
        meta=meta,
    )
    assert storage.load_vault_snapshot(vault_path) == b'{"revenue": 1200000}'
    # Active bucket list must exclude internal .aegis_vault/
    assert len(storage.list_objects()) == 2

    # Quarantine move
    q_path = storage.quarantine_object("ops/readme.txt")
    assert Path(q_path).is_file()
    with pytest.raises(FileNotFoundError):
        storage.download_object("ops/readme.txt")
    assert [item["object_key"] for item in storage.list_objects()] == [
        "finance/q4_report.json"
    ]

    # Delete
    assert storage.delete_object("finance/q4_report.json") is True
    assert storage.delete_object("finance/q4_report.json") is False


@pytest.mark.parametrize(
    "bad_key",
    [
        "../secret.txt",
        "finance/../../secret.txt",
        "/etc/passwd",
        "\\Windows\\System32\\cmd.exe",
        "C:\\evil.txt",
        "",
        "   ",
    ],
)
def test_storage_rejects_path_traversal(tmp_path: Path, bad_key: str) -> None:
    """Verify path-traversal and absolute object keys raise ValueError."""
    storage = _make_local_storage(tmp_path)
    with pytest.raises(ValueError):
        storage.upload_object(bad_key, b"blocked")
    with pytest.raises(ValueError):
        storage.download_object(bad_key)
    with pytest.raises(ValueError):
        storage.head_object(bad_key)


def test_scanner_clean_json_and_record(tmp_path: Path) -> None:
    """Verify clean JSON files pass all layers without quarantine."""
    db_file = str(tmp_path / "scan_clean.db")
    init_db(db_file)
    storage = _make_local_storage(tmp_path)

    storage.upload_object(
        "configs/app.json",
        b'{"service": "aegisfim", "strict": true}',
        content_type="application/json",
    )
    result = scan_and_record("configs/app.json", storage=storage, db_path=db_file)

    assert result["verdict"] == "CLEAN"
    assert result["threat_name"] is None
    assert result["true_mime_type"] == "application/json"
    assert result["quarantined"] is False
    assert storage.download_object("configs/app.json") == b'{"service": "aegisfim", "strict": true}'

    records = list_malware_scans(object_key="configs/app.json", db_path=db_file)
    assert len(records) == 1
    assert records[0]["verdict"] == "CLEAN"
    assert records[0]["quarantined"] == 0


def test_scanner_eicar_auto_quarantine_and_status_update(tmp_path: Path) -> None:
    """Verify EICAR signature triggers INFECTED, auto-quarantine, and DB update."""
    db_file = str(tmp_path / "scan_eicar.db")
    init_db(db_file)
    storage = _make_local_storage(tmp_path)

    storage.upload_object("uploads/eicar.txt", EICAR_SIGNATURE, content_type="text/plain")
    upsert_monitored_object(
        {
            "object_key": "uploads/eicar.txt",
            "bucket_name": "prod-finance-vault",
            "status": "VERIFIED",
            "algorithm": "sha512",
            "baseline_digest": "baseline-hash",
        },
        db_path=db_file,
    )

    result = scan_and_record("uploads/eicar.txt", storage=storage, auto_quarantine=True, db_path=db_file)
    assert result["verdict"] == "INFECTED"
    assert result["threat_name"] == "EICAR-Test-Signature"
    assert result["quarantined"] is True
    assert result["quarantine_path"] is not None
    assert Path(result["quarantine_path"]).is_file()

    with pytest.raises(FileNotFoundError):
        storage.download_object("uploads/eicar.txt")

    monitored = get_monitored_object("uploads/eicar.txt", db_path=db_file)
    assert monitored is not None
    assert monitored["status"] == "QUARANTINED"


def test_scanner_detects_mz_executable_spoofed_as_pdf() -> None:
    """Verify Windows PE (MZ) executable disguised as .pdf is caught as INFECTED."""
    fake_pdf = b"MZ\x90\x00\x03\x00\x00\x00This program cannot be run in DOS mode."
    result = scan_bytes("invoices/invoice.pdf", fake_pdf, declared_mime_type="application/pdf")

    assert result["verdict"] == "INFECTED"
    assert result["true_mime_type"] == "application/x-dosexec"
    assert result["threat_name"] is not None
    assert "Spoofing" in result["threat_name"]


def test_scanner_detects_high_entropy_packed_payload() -> None:
    """Verify high-entropy random payload on non-compressed extension flags heuristic."""
    random_payload = os.urandom(4096)
    # Ensure it does not accidentally start with a known benign magic header
    if random_payload.startswith((b"MZ", b"\x7fELF", b"%PDF-", b"PK\x03\x04", b"\x89PNG", b"\xff\xd8\xff", b"#!/")):
        random_payload = b"ABCD" + random_payload[4:]

    result = scan_bytes("payloads/packed.bin", random_payload, declared_mime_type="application/octet-stream")
    assert result["verdict"] == "SUSPICIOUS_HEURISTIC"
    assert result["entropy_score"] > 7.6
    assert result["threat_name"] == "Heuristic.HighEntropy.Packed"
