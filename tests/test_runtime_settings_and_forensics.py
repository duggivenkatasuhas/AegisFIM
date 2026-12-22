"""TDD tests for Upgrades 4 & 5: live runtime policy, scheduler, HMAC guard, and forensics."""

import io
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from app.audit import build_forensic_report
from app.auth import DEV_ADMIN_EMAIL, get_dev_admin_password
from app.config import DEFAULT_DEV_HMAC_KEY, get_runtime_policy, validate_security_config
from app.database import get_monitored_object
from app.hashing import compute_multi_algorithm_benchmark
from app.main import app
from app.scheduler import (
    get_scheduler_status,
    reschedule_watcher,
    start_scheduler,
    stop_scheduler,
)
from app.storage import StorageClient


@pytest.fixture()
def isolated_client(tmp_path: Path):
    """Provide a TestClient backed by isolated tmp_path SQLite and local storage."""
    db_file = str(tmp_path / "upgrades_4_5.db")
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
            yield client, db_file, storage
    finally:
        stop_scheduler()
        app.state.db_path = None
        app.state.storage = None


def test_runtime_policy_updates_hashing_and_apscheduler_live(
    isolated_client,
) -> None:
    """Changing default_hash_algorithm and scan_interval_seconds takes effect immediately."""
    client, db_file, _ = isolated_client

    # Start real APScheduler in controlled test mode
    assert start_scheduler(interval_seconds=30, force=True) is True
    try:
        assert get_scheduler_status()["interval_seconds"] == 30

        # Update policy via POST /api/settings (no restart)
        resp = client.post(
            "/api/settings",
            json={
                "default_hash_algorithm": "blake2b",
                "chunk_size": 262144,
                "scan_interval_seconds": 15,
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["config"]["DEFAULT_HASH_ALGORITHM"] == "blake2b"
        assert data["config"]["CHUNK_SIZE"] == 262144
        assert data["config"]["SCAN_INTERVAL_SECONDS"] == 15

        # Verify get_runtime_policy reflects overrides immediately
        policy = get_runtime_policy(db_path=db_file)
        assert policy["default_hash_algorithm"] == "blake2b"
        assert policy["chunk_size_bytes"] == 262144
        assert policy["scan_interval_seconds"] == 15

        # Verify subsequent upload/baseline uses blake2b dynamically
        up_resp = client.post(
            "/api/objects/upload",
            files={"file": ("live_policy_test.txt", b"runtime policy check", "text/plain")},
            data={"object_key": "ops/live_policy_test.txt"},
        )
        assert up_resp.status_code == 200
        assert up_resp.json()["algorithm"] == "blake2b"
        monitored = get_monitored_object("ops/live_policy_test.txt", db_path=db_file)
        assert monitored is not None
        assert monitored["algorithm"] == "blake2b"

        # Verify compute_multi_algorithm_benchmark marks blake2b as active policy
        bench = compute_multi_algorithm_benchmark(
            io.BytesIO(b"benchmark-payload"), db_path=db_file
        )
        by_alg = {row["algorithm"]: row for row in bench}
        assert by_alg["blake2b"]["is_active_policy"] is True
        assert by_alg["sha512"]["is_active_policy"] is False

        # Verify live APScheduler interval was updated without restart
        sched_status = get_scheduler_status()
        assert sched_status["running"] is True
        assert sched_status["interval_seconds"] == 15
    finally:
        stop_scheduler()

    # Direct reschedule_watcher validation
    with pytest.raises(ValueError):
        reschedule_watcher(2)


def test_settings_ssrf_guard_and_storage_reinitialization(isolated_client) -> None:
    """Reject cloud metadata/external HTTP SSRF endpoints while allowing local MinIO & HTTPS."""
    client, db_file, _ = isolated_client

    ssrf_resp = client.post(
        "/api/settings",
        json={"s3_endpoint_url": "http://169.254.169.254/latest/meta-data"},
    )
    assert ssrf_resp.status_code == 400

    ext_http_resp = client.post(
        "/api/settings",
        json={"s3_endpoint_url": "http://evil-remote-collector.example.com:9000"},
    )
    assert ext_http_resp.status_code == 400

    valid_minio = client.post(
        "/api/settings",
        json={
            "storage_backend": "minio",
            "s3_endpoint_url": "http://127.0.0.1:9000",
            "s3_bucket_name": "audit-bucket",
        },
    )
    assert valid_minio.status_code == 200
    assert app.state.storage.backend == "minio"
    assert app.state.storage.bucket_name == "audit-bucket"

    # Switch back to local cleanly
    back_local = client.post(
        "/api/settings",
        json={"storage_backend": "local", "s3_endpoint_url": "https://s3.us-east-1.amazonaws.com"},
    )
    assert back_local.status_code == 200
    assert app.state.storage.backend == "local"
    assert get_runtime_policy(db_path=db_file)["storage_backend"] == "local"


def test_startup_hmac_key_guard_enforced_in_production(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Production startup must fail fast when AUDIT_HMAC_KEY is default or < 32 bytes."""
    # Allowed in development and test
    validate_security_config(env="development", hmac_key=DEFAULT_DEV_HMAC_KEY)
    validate_security_config(env="test", hmac_key="short")

    # Rejected in production
    with pytest.raises(RuntimeError, match="AUDIT_HMAC_KEY"):
        validate_security_config(env="production", hmac_key=DEFAULT_DEV_HMAC_KEY)

    with pytest.raises(RuntimeError, match="AUDIT_HMAC_KEY"):
        validate_security_config(env="production", hmac_key="too-short-secret-key")

    # Strong >= 32-byte high-entropy key succeeds in production
    strong_prod_key = "aegis-prod-hmac-k9v2x7q4m8p1z5w3n6r0t2y8b4c9f1d3"
    validate_security_config(env="production", hmac_key=strong_prod_key)

    # Whitespace-only, padded, placeholder, or low-entropy keys fail in production
    for weak_key in (
        " " * 32,
        "S" * 32,
        "change-me-to-a-secure-random-hex-key",
        f" {strong_prod_key}",
    ):
        with pytest.raises(RuntimeError, match="AUDIT_HMAC_KEY"):
            validate_security_config(env="production", hmac_key=weak_key)

    # Verify FastAPI lifespan invokes guard on startup
    monkeypatch.setenv("AEGIS_ENV", "production")
    monkeypatch.setenv("AUDIT_HMAC_KEY", DEFAULT_DEV_HMAC_KEY)
    app.state.db_path = str(tmp_path / "prod_fail.db")
    app.state.storage = StorageClient(
        backend="local",
        bucket_dir=tmp_path / "b",
        vault_dir=tmp_path / "v",
    )
    try:
        with pytest.raises(RuntimeError, match="AUDIT_HMAC_KEY"):
            with TestClient(app):
                pass
    finally:
        app.state.db_path = None
        app.state.storage = None


def test_forensic_report_endpoint_and_audit_page_button(isolated_client) -> None:
    """GET /api/audit/forensic-report returns full/filtered JSON bundle and /audit links it."""
    client, db_file, _ = isolated_client

    # Audit page renders Export Forensic Report button
    audit_html = client.get("/audit")
    assert audit_html.status_code == 200
    assert "Export Forensic Report" in audit_html.text
    assert "/api/audit/forensic-report" in audit_html.text

    # Full forensic report
    full_resp = client.get("/api/audit/forensic-report")
    assert full_resp.status_code == 200
    assert "attachment;" in full_resp.headers.get("content-disposition", "")
    bundle = full_resp.json()

    assert bundle["report_metadata"]["scope"] == "full_bucket"
    assert bundle["report_metadata"]["active_storage_backend"] == "local"
    assert bundle["report_metadata"]["active_hash_algorithm"] == "sha512"
    assert bundle["chain_verification"]["is_valid"] is True
    assert bundle["chain_verification"]["status"] == "INTACT"
    assert len(bundle["incident_timeline"]) >= 2
    assert len(bundle["objects"]) == 4

    iam_entry = next(
        o for o in bundle["objects"] if o["object_key"] == "config/iam_policy.json"
    )
    assert iam_entry["status"] == "TAMPERED"
    assert iam_entry["digest_comparison"]["is_match"] is False
    assert len(iam_entry["version_vault_history"]) == 1

    # Filtered forensic report for single object
    filtered_resp = client.get(
        "/api/audit/forensic-report",
        params={"object_key": "config/iam_policy.json"},
    )
    assert filtered_resp.status_code == 200
    filtered_bundle = filtered_resp.json()
    assert filtered_bundle["report_metadata"]["scope"] == "config/iam_policy.json"
    assert len(filtered_bundle["objects"]) == 1
    assert filtered_bundle["objects"][0]["object_key"] == "config/iam_policy.json"
    assert all(
        ev["object_key"] == "config/iam_policy.json"
        for ev in filtered_bundle["incident_timeline"]
    )

    # Direct helper call parity
    direct = build_forensic_report(object_key="staging/invoice_q4.pdf.exe", db_path=db_file)
    assert len(direct["incident_timeline"]) >= 1
    assert direct["incident_timeline"][0]["event_type"] == "MALWARE_QUARANTINED"
    assert "no-store" in full_resp.headers.get("cache-control", "")


def test_security_ssrf_vectors_vault_dir_and_forensic_filter_guards(
    isolated_client,
) -> None:
    """Verify hardened SSRF filters, local_vault_dir safety, s3 endpoint reset, and filter validation."""
    client, db_file, _ = isolated_client

    for bad_url in (
        "https://[::ffff:169.254.169.254]/",
        "https://[fe80::1%25eth0]/",
        "https://fd00:ec2::254/latest/meta-data",
        "https://100.100.100.200/latest/meta-data",
        "https://127.0.0.1:9000/",
        "https://2852039166/",
        "https://0xa9fea9fe/",
        "https://user:pass@s3.us-east-1.amazonaws.com/",
        "http://minio:9000",
    ):
        resp = client.post("/api/settings", json={"s3_endpoint_url": bad_url})
        assert resp.status_code == 400, f"Expected 400 for SSRF URL: {bad_url}"

    for bad_vault in ("", "   ", "../outside", "C:\\temp\\vault", "app/vault"):
        resp = client.post("/api/settings", json={"local_vault_dir": bad_vault})
        assert resp.status_code == 400, f"Expected 400 for local_vault_dir: {bad_vault!r}"

    # Switching to AWS s3 must NOT inherit MinIO's http://127.0.0.1:9000 endpoint
    s3_resp = client.post(
        "/api/settings",
        json={"storage_backend": "s3", "s3_bucket_name": "valid-audit-bucket"},
    )
    assert s3_resp.status_code == 200
    assert app.state.storage.backend == "s3"
    assert app.state.storage._s3._endpoint.host != "http://127.0.0.1:9000"

    # Switch back to local cleanly and test empty/traversal forensic filters
    client.post("/api/settings", json={"storage_backend": "local"})
    for bad_filter in ("   ", "/", "../secret.txt"):
        f_resp = client.get("/api/audit/forensic-report", params={"object_key": bad_filter})
        assert f_resp.status_code == 400

    # auto_quarantine=False should block baseline without falsely logging MALWARE_QUARANTINED
    client.post("/api/settings", json={"auto_quarantine": False})
    from app.scanner import EICAR_SIGNATURE

    up_resp = client.post(
        "/api/objects/upload",
        files={"file": ("eicar_noq.txt", EICAR_SIGNATURE, "text/plain")},
        data={"object_key": "uploads/eicar_noq.txt"},
    )
    assert up_resp.status_code == 400
    assert up_resp.json()["quarantined"] is False
    assert up_resp.json()["status"] == "INFECTED"

    # Forensic timeline exposes sanitized vault refs rather than raw host temp dirs
    report = build_forensic_report(object_key="config/iam_policy.json", db_path=db_file)
    vp = report["objects"][0]["version_vault_history"][0]["vault_path"]
    assert not vp.startswith("C:") and not vp.startswith("/tmp")
