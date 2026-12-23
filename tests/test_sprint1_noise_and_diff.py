"""TDD tests for Sprint 1: Maintenance Windows, Alert Burst Grouping, and Semantic Config Diffing."""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.audit import list_audit_events
from app.database import init_db, list_notifications
from app.integrity import register_baseline, verify_object_integrity
from app.main import app
from app.notifications import reset_burst_grouper
from app.storage import StorageClient


@pytest.fixture
def sprint1_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Authenticated ADMIN TestClient backed by isolated temp DB and storage."""
    db_file = tmp_path / "sprint1.db"
    bucket_dir = tmp_path / "bucket"
    vault_dir = tmp_path / "vault"

    monkeypatch.setenv("AEGIS_ENV", "test")
    monkeypatch.setenv("DB_PATH", str(db_file))
    monkeypatch.setenv("AEGIS_DB_PATH", str(db_file))
    monkeypatch.setenv("LOCAL_BUCKET_DIR", str(bucket_dir))
    monkeypatch.setenv("LOCAL_VAULT_DIR", str(vault_dir))

    reset_burst_grouper()
    init_db(str(db_file))
    storage = StorageClient(backend="local", bucket_dir=bucket_dir, vault_dir=vault_dir)
    app.state.db_path = str(db_file)
    app.state.storage = storage

    try:
        with TestClient(app) as client:
            login_resp = client.post(
                "/api/auth/login",
                json={
                    "email": "admin@aegisfim.local",
                    "password": "AegisDevAdmin!2026",
                },
            )
            assert login_resp.status_code == 200
            client.headers["X-CSRF-Token"] = login_resp.json()["csrf_token"]
            yield client, str(db_file), storage
    finally:
        reset_burst_grouper()
        app.state.db_path = None
        app.state.storage = None


def test_maintenance_window_lifecycle_rbac_and_event_tagging(sprint1_client) -> None:
    """Verify ADMIN-only maintenance window create/close, RBAC 403, and approved_maintenance tagging."""
    client, db_file, storage = sprint1_client

    # Create a non-ADMIN ANALYST account to verify RBAC 403 on POST /api/maintenance
    assert (
        client.post(
            "/api/users",
            json={
                "email": "analyst_s1@aegisfim.local",
                "password": "StrongPassword!123",
                "role": "ANALYST",
            },
        ).status_code
        == 201
    )

    # Create maintenance window as ADMIN
    create_resp = client.post(
        "/api/maintenance",
        json={
            "label": "Nightly IAM Rollout",
            "ticket_id": "CHG-4021",
            "duration_minutes": 30,
        },
    )
    assert create_resp.status_code == 201
    win = create_resp.json()["window"]
    assert win["label"] == "Nightly IAM Rollout"
    assert win["ticket_id"] == "CHG-4021"
    assert win["active"] == 1

    # GET /api/maintenance shows active window
    list_resp = client.get("/api/maintenance")
    assert list_resp.status_code == 200
    assert list_resp.json()["active_window"]["id"] == win["id"]

    # Register baseline and tamper inside the active maintenance window
    storage.upload_object(
        "config/app_settings.json",
        b'{"env": "prod", "debug": false}\n',
        content_type="application/json",
    )
    register_baseline("config/app_settings.json", actor="admin", storage=storage, db_path=db_file)

    storage.upload_object(
        "config/app_settings.json",
        b'{"env": "prod", "debug": true}\n',
        content_type="application/json",
    )
    verify_res = verify_object_integrity(
        "config/app_settings.json", actor="watcher", storage=storage, db_path=db_file
    )
    assert verify_res["status"] == "TAMPERED"
    assert verify_res.get("maintenance_tag") == "approved_maintenance"
    assert verify_res.get("ticket_id") == "CHG-4021"

    # Audit log records approved_maintenance + ticket_id
    events = list_audit_events(limit=10, event_type="INTEGRITY_TAMPERED", db_path=db_file)
    assert events
    raw_details = events[0].get("details") or events[0].get("details_json") or {}
    parsed_details = json.loads(raw_details) if isinstance(raw_details, str) else raw_details
    assert parsed_details["maintenance_tag"] == "approved_maintenance"
    assert parsed_details["ticket_id"] == "CHG-4021"

    # Notification severity lowered to INFO during maintenance
    notifs = list_notifications(limit=10, db_path=db_file)
    maint_notifs = [n for n in notifs if n.get("object_key") == "config/app_settings.json"]
    assert maint_notifs
    assert maint_notifs[0]["severity"] == "INFO"

    # Close window as ADMIN
    close_resp = client.post(f"/api/maintenance/{win['id']}/close")
    assert close_resp.status_code == 200
    assert close_resp.json()["window"]["active"] == 0

    # Non-ADMIN (ANALYST) can GET /api/maintenance but gets 403 on POST
    client.post("/api/auth/logout")
    l_analyst = client.post(
        "/api/auth/login",
        json={"email": "analyst_s1@aegisfim.local", "password": "StrongPassword!123"},
    )
    client.headers["X-CSRF-Token"] = l_analyst.json()["csrf_token"]
    assert client.get("/api/maintenance").status_code == 200
    assert (
        client.post(
            "/api/maintenance",
            json={"label": "Unauthorized", "duration_minutes": 10},
        ).status_code
        == 403
    )
    assert client.post(f"/api/maintenance/{win['id']}/close").status_code == 403


def test_alert_burst_grouping_collapses_rapid_directory_events(sprint1_client) -> None:
    """5+ rapid integrity events in the same directory collapse into one BURST_ALERT while keeping audit logs."""
    _, db_file, storage = sprint1_client

    for idx in range(6):
        key = f"deploy/service_{idx}.py"
        storage.upload_object(key, f"print('v1-{idx}')\n".encode(), content_type="text/plain")
        register_baseline(key, actor="admin", storage=storage, db_path=db_file)

    for idx in range(6):
        key = f"deploy/service_{idx}.py"
        storage.upload_object(key, f"print('tamper-{idx}')\n".encode(), content_type="text/plain")
        verify_object_integrity(key, actor="watcher", storage=storage, db_path=db_file)

    # All 6 individual tamper events must still exist in audit_logs for forensics
    tamper_audits = [
        ev
        for ev in list_audit_events(limit=50, event_type="INTEGRITY_TAMPERED", db_path=db_file)
        if str(ev.get("object_key", "")).startswith("deploy/service_")
    ]
    assert len(tamper_audits) == 6

    # Notifications must contain a single BURST_ALERT for deploy/ (and NOT 6 separate alerts)
    notifs = list_notifications(limit=50, db_path=db_file)
    burst_notifs = [n for n in notifs if n.get("event_type") == "BURST_ALERT"]
    deploy_individual = [
        n
        for n in notifs
        if n.get("event_type") == "TAMPER_DETECTED"
        and str(n.get("object_key", "")).startswith("deploy/service_")
    ]
    assert len(burst_notifs) == 1
    assert "deploy" in burst_notifs[0]["message"]
    assert len(deploy_individual) < 6


def test_semantic_config_diff_text_and_binary_rejection(sprint1_client) -> None:
    """GET /api/objects/{id}/diff returns unified diff for text files and rejects binary files cleanly."""
    client, db_file, storage = sprint1_client

    # 1. Text/JSON config file with baseline v1 and live modification
    storage.upload_object(
        "config/policy.json",
        b'{\n  "mfa": true,\n  "timeout": 30\n}\n',
        content_type="application/json",
    )
    register_baseline("config/policy.json", actor="admin", storage=storage, db_path=db_file)

    storage.upload_object(
        "config/policy.json",
        b'{\n  "mfa": false,\n  "timeout": 30,\n  "debug": true\n}\n',
        content_type="application/json",
    )

    diff_resp = client.get("/api/objects/config/policy.json/diff")
    assert diff_resp.status_code == 200
    data = diff_resp.json()
    assert data["object_key"] == "config/policy.json"
    assert any(line["type"] == "removed" and '"mfa": true' in line["text"] for line in data["lines"])
    assert any(line["type"] == "added" and '"mfa": false' in line["text"] for line in data["lines"])
    assert data["summary"]

    # 2. Binary file (e.g., .png or non-text extension) returns graceful 400 rejection
    png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    storage.upload_object("assets/logo.png", png_bytes, content_type="image/png")
    register_baseline("assets/logo.png", actor="admin", storage=storage, db_path=db_file)
    bin_resp = client.get("/api/objects/assets/logo.png/diff")
    assert bin_resp.status_code == 400
    assert "text" in bin_resp.json()["detail"].lower() or "binary" in bin_resp.json()["detail"].lower()

    # 3. Missing object returns 404
    missing_resp = client.get("/api/objects/config/does_not_exist.json/diff")
    assert missing_resp.status_code == 404
