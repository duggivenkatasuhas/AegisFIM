"""TDD tests for Sprint 2: Production Docs Guard, Watchdog Watcher, Canaries, and User Management."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.audit import list_audit_events
from app.canaries import check_canaries
from app.database import init_db, list_notifications
from app.main import app, create_app
from app.storage import StorageClient


@pytest.fixture
def sprint2_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Authenticated ADMIN TestClient backed by isolated temp DB and storage."""
    db_file = tmp_path / "sprint2.db"
    bucket_dir = tmp_path / "bucket"
    vault_dir = tmp_path / "vault"

    monkeypatch.setenv("AEGIS_ENV", "test")
    monkeypatch.setenv("AEGIS_WATCHER_ENABLED", "false")
    monkeypatch.setenv("DB_PATH", str(db_file))
    monkeypatch.setenv("AEGIS_DB_PATH", str(db_file))
    monkeypatch.setenv("LOCAL_BUCKET_DIR", str(bucket_dir))
    monkeypatch.setenv("LOCAL_VAULT_DIR", str(vault_dir))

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
        app.state.db_path = None
        app.state.storage = None


def test_prod_docs_hidden_when_aegis_env_production(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When AEGIS_ENV=production, /docs, /redoc, and /openapi.json must return 404."""
    db_file = tmp_path / "prod_docs.db"
    monkeypatch.setenv("AEGIS_ENV", "production")
    monkeypatch.setenv("AEGIS_HMAC_KEY", "prod-test-secret-key-at-least-32-bytes-0123456789")
    monkeypatch.setenv("DB_PATH", str(db_file))
    monkeypatch.setenv("AEGIS_DB_PATH", str(db_file))
    monkeypatch.setenv("LOCAL_BUCKET_DIR", str(tmp_path / "bucket"))
    monkeypatch.setenv("LOCAL_VAULT_DIR", str(tmp_path / "vault"))

    prod_app = create_app()
    prod_app.state.db_path = str(db_file)
    prod_app.state.storage = StorageClient(
        backend="local",
        bucket_dir=tmp_path / "bucket",
        vault_dir=tmp_path / "vault",
    )
    assert prod_app.docs_url is None
    assert prod_app.redoc_url is None
    assert prod_app.openapi_url is None

    with TestClient(prod_app) as prod_client:
        assert prod_client.get("/docs").status_code == 404
        assert prod_client.get("/redoc").status_code == 404
        assert prod_client.get("/openapi.json").status_code == 404


def test_canary_deploy_list_trip_and_delete(sprint2_client) -> None:
    """Deploying, tripping (Risk 100 + CANARY_TRIPPED audit + alert), and deleting a canary."""
    client, db_file, storage = sprint2_client

    # Deploy canary as ADMIN
    dep = client.post("/api/canaries", json={"object_key": "_finance_backup.xlsx"})
    assert dep.status_code == 201
    canary = dep.json()["canary"]
    assert canary["object_key"] == "_finance_backup.xlsx"
    assert canary["status"] == "ARMED"

    # List canaries
    lst = client.get("/api/canaries")
    assert lst.status_code == 200
    assert lst.json()["armed_count"] == 1
    assert lst.json()["tripped_count"] == 0

    # Simulate ransomware modifying the decoy canary file
    storage.upload_object(
        "_finance_backup.xlsx",
        b"ENCRYPTED_BY_RANSOMWARE",
        content_type="application/octet-stream",
    )
    tripped = check_canaries(storage=storage, actor="watcher", db_path=db_file)
    assert len(tripped) == 1
    assert tripped[0]["status"] == "TRIPPED"
    assert tripped[0]["risk_score"] == 100

    # Verify list reflects tripped_count == 1
    lst2 = client.get("/api/canaries").json()
    assert lst2["armed_count"] == 0
    assert lst2["tripped_count"] == 1

    # Verify CANARY_TRIPPED audit log & CRITICAL notification
    audits = list_audit_events(limit=10, event_type="CANARY_TRIPPED", db_path=db_file)
    assert audits
    notifs = list_notifications(limit=10, db_path=db_file)
    assert any(n["event_type"] == "CANARY_TRIPPED" and n["severity"] == "CRITICAL" for n in notifs)

    # Delete canary as ADMIN
    del_resp = client.delete(f"/api/canaries/{canary['id']}")
    assert del_resp.status_code == 200
    assert client.get("/api/canaries").json()["canaries"] == []


def test_watcher_status_and_user_management_rbac(sprint2_client) -> None:
    """Verify /api/watcher/status and ADMIN user CRUD + PATCH + self-lockout prevention + 403 RBAC."""
    client, _, _ = sprint2_client

    # Watcher status endpoint
    w_resp = client.get("/api/watcher/status")
    assert w_resp.status_code == 200
    assert w_resp.json()["status"] in {"running", "stopped"}
    assert "watched_path" in w_resp.json()

    # Get current ADMIN id
    me_resp = client.get("/api/auth/me").json()
    admin_id = me_resp["user"]["id"]

    # Prevent ADMIN from deactivating or demoting themselves
    self_demote = client.patch(f"/api/users/{admin_id}", json={"role": "READ_ONLY"})
    assert self_demote.status_code == 400
    self_disable = client.patch(f"/api/users/{admin_id}", json={"is_active": False})
    assert self_disable.status_code == 400

    # Create user with display_name
    c_resp = client.post(
        "/api/users",
        json={
            "email": "ops_s2@aegisfim.local",
            "display_name": "Ops Analyst",
            "role": "ANALYST",
            "password": "StrongPassword!123",
        },
    )
    assert c_resp.status_code == 201
    created_user = c_resp.json()["user"]
    assert "password_hash" not in created_user
    assert created_user["full_name"] == "Ops Analyst"

    # Update role and active status via PATCH
    p_resp = client.patch(
        f"/api/users/{created_user['id']}",
        json={"role": "AUDITOR", "is_active": False},
    )
    assert p_resp.status_code == 200
    assert p_resp.json()["user"]["role"] == "AUDITOR"
    assert p_resp.json()["user"]["is_active"] is False

    # Re-enable as ANALYST and verify 403 on ADMIN-only endpoints
    assert (
        client.patch(
            f"/api/users/{created_user['id']}",
            json={"role": "ANALYST", "is_active": True},
        ).status_code
        == 200
    )
    client.post("/api/auth/logout")
    l_analyst = client.post(
        "/api/auth/login",
        json={"email": "ops_s2@aegisfim.local", "password": "StrongPassword!123"},
    )
    client.headers["X-CSRF-Token"] = l_analyst.json()["csrf_token"]
    assert client.get("/api/watcher/status").status_code == 200
    assert client.get("/api/canaries").status_code == 200
    assert client.post("/api/canaries", json={"object_key": "_decoy.txt"}).status_code == 403
    assert client.get("/api/users").status_code == 403
    assert client.patch(f"/api/users/{admin_id}", json={"is_active": False}).status_code == 403
