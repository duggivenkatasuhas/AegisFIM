"""End-to-end FastAPI integration tests for AegisFIM routes, seeding, and workflows."""

from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from app.auth import DEV_ADMIN_EMAIL, get_dev_admin_password
from app.main import app
from app.scanner import EICAR_SIGNATURE
from app.scheduler import get_scheduler_status
from app.storage import StorageClient


@pytest.fixture()
def e2e_client(tmp_path: Path):
    """Provide a TestClient backed by isolated tmp_path SQLite and local storage."""
    db_file = str(tmp_path / "e2e_aegisfim.db")
    storage = StorageClient(
        backend="local",
        bucket_dir=tmp_path / "local_cloud_bucket",
        vault_dir=tmp_path / ".aegis_vault",
    )
    app.state.db_path = db_file
    app.state.storage = storage
    try:
        with TestClient(app) as client:
            login_resp = client.post(
                "/api/auth/login",
                json={"email": DEV_ADMIN_EMAIL, "password": get_dev_admin_password()},
            )
            assert login_resp.status_code == 200
            client.headers["X-CSRF-Token"] = login_resp.json()["csrf_token"]
            yield client
    finally:
        app.state.db_path = None
        app.state.storage = None


def test_all_six_ui_pages_render_live_seeded_data(e2e_client: TestClient) -> None:
    """Verify all six UI routes return 200 OK and render seeded live records."""
    assert get_scheduler_status()["running"] is False

    routes_and_markers = [
        ("/", ["finance/q4_ledger.csv", "config/iam_policy.json", "Tampered"]),
        ("/malware", ["staging/invoice_q4.pdf.exe", "EICAR-Test-Signature"]),
        ("/hash-compare", ["config/iam_policy.json", "Multi-Algorithm Performance"]),
        ("/vault", ["Protected Object Vault", "compliance/audit_manifest.pdf"]),
        ("/audit", ["BASELINE_REGISTERED", "INTEGRITY_TAMPERED", "INTACT"]),
        ("/settings", ["prod-finance-vault", "Save Configuration"]),
    ]

    for route, markers in routes_and_markers:
        resp = e2e_client.get(route)
        assert resp.status_code == 200, f"{route} returned {resp.status_code}"
        for marker in markers:
            assert marker in resp.text, f"Expected '{marker}' in {route}"


def test_upload_baseline_and_reject_infected_upload(e2e_client: TestClient) -> None:
    """Verify clean upload registers baseline and infected upload is quarantined."""
    clean_resp = e2e_client.post(
        "/api/objects/upload",
        files={"file": ("quarterly_summary.txt", b"Q4 Revenue: $4.2M", "text/plain")},
        data={"object_key": "finance/quarterly_summary.txt"},
    )
    assert clean_resp.status_code == 200
    clean_data = clean_resp.json()
    assert clean_data["status"] == "VERIFIED"
    assert clean_data["version_number"] == 1

    overview = e2e_client.get("/")
    assert "finance/quarterly_summary.txt" in overview.text

    infected_resp = e2e_client.post(
        "/api/objects/upload",
        files={"file": ("bad_payload.txt", EICAR_SIGNATURE, "text/plain")},
        data={"object_key": "uploads/bad_payload.txt"},
    )
    assert infected_resp.status_code == 400
    assert infected_resp.json()["status"] == "QUARANTINED"

    spoof_resp = e2e_client.post(
        "/api/malware/scan-upload",
        files={
            "file": (
                "fake_statement.pdf",
                b"MZ\x90\x00\x03\x00\x00\x00This program cannot be run in DOS mode.",
                "application/pdf",
            )
        },
    )
    assert spoof_resp.status_code == 200
    spoof_data = spoof_resp.json()
    assert spoof_data["verdict"] == "INFECTED"
    assert spoof_data["quarantined"] is True


def test_tamper_simulation_scan_and_verified_rollback_flow(e2e_client: TestClient) -> None:
    """Verify simulate-tamper triggers TAMPERED and rollback restores VERIFIED."""
    tamper_resp = e2e_client.post("/api/objects/finance/q4_ledger.csv/simulate-tamper")
    assert tamper_resp.status_code == 200
    assert tamper_resp.json()["status"] == "TAMPERED"

    scan_resp = e2e_client.post("/api/scan/all")
    assert scan_resp.status_code == 200
    assert scan_resp.json()["tampered"] >= 2

    rollback_resp = e2e_client.post(
        "/api/objects/finance/q4_ledger.csv/rollback",
        json={"version": 1, "actor": "e2e-tester"},
    )
    assert rollback_resp.status_code == 200
    rb_data = rollback_resp.json()
    assert rb_data["status"] == "VERIFIED"
    assert rb_data["pre_restore_verified"] is True
    assert rb_data["post_restore_verified"] is True

    # Also restore the pre-seeded tampered iam_policy.json
    rb_policy = e2e_client.post(
        "/api/objects/config/iam_policy.json/rollback",
        json={"version": 1, "actor": "e2e-tester"},
    )
    assert rb_policy.status_code == 200
    assert rb_policy.json()["status"] == "VERIFIED"


def test_hash_benchmark_compare_audit_verify_and_settings(e2e_client: TestClient) -> None:
    """Verify hash benchmark/compare, HMAC audit verification, and settings update."""
    bench_resp = e2e_client.post(
        "/api/hash/benchmark",
        files={"file": ("sample.bin", b"AegisFIM-Benchmark-Payload" * 100, "application/octet-stream")},
    )
    assert bench_resp.status_code == 200
    bench_data = bench_resp.json()
    assert len(bench_data["results"]) == 3

    sha512_digest = next(
        r["digest"] for r in bench_data["results"] if r["algorithm"] == "sha512"
    )
    cmp_match = e2e_client.post(
        "/api/hash/compare",
        json={"expected_digest": sha512_digest, "actual_digest": sha512_digest.upper()},
    )
    assert cmp_match.status_code == 200
    assert cmp_match.json()["is_match"] is True
    assert cmp_match.json()["char_similarity_pct"] == 100.0

    cmp_mismatch = e2e_client.post(
        "/api/hash/compare",
        json={"expected_digest": sha512_digest, "actual_digest": "0" * 128},
    )
    assert cmp_mismatch.status_code == 200
    assert cmp_mismatch.json()["is_match"] is False
    assert cmp_mismatch.json()["status"] == "MISMATCH"

    settings_resp = e2e_client.post(
        "/api/settings",
        json={"default_hash_algorithm": "blake2b", "scan_interval_seconds": 60},
    )
    assert settings_resp.status_code == 200
    assert settings_resp.json()["config"]["DEFAULT_HASH_ALGORITHM"] == "blake2b"
    assert settings_resp.json()["config"]["SCAN_INTERVAL_SECONDS"] == 60

    audit_resp = e2e_client.get("/api/audit/verify")
    assert audit_resp.status_code == 200
    audit_data = audit_resp.json()
    assert audit_data["is_valid"] is True
    assert audit_data["status"] == "INTACT"
    assert audit_data["total_entries"] >= 6
