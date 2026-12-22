"""TDD tests for the AegisFIM Centralized Notification System."""

import asyncio
from pathlib import Path
from unittest.mock import MagicMock

from fastapi.testclient import TestClient
import httpx
import pytest

from app.auth import DEV_ADMIN_EMAIL, get_dev_admin_password
from app.database import (
    init_db,
    list_notification_deliveries,
    list_notifications,
)
from app.integrity import register_baseline, verify_object_integrity
from app.main import app
from app.notifications import (
    NotificationBroker,
    create_notification,
    dispatch_webhook_notification,
)
from app.rollback import rollback_object
from app.scanner import EICAR_SIGNATURE, scan_and_record
from app.scheduler import stop_scheduler
from app.storage import StorageClient


@pytest.fixture()
def isolated_client(tmp_path: Path):
    """Provide an isolated FastAPI TestClient backed by temporary SQLite and storage."""
    db_file = str(tmp_path / "notifications.db")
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


def test_notification_creation_dedup_and_read_apis(isolated_client) -> None:
    """Create notifications, deduplicate within window, filter, and mark read."""
    client, db_file, _ = isolated_client

    first = create_notification(
        event_type="TAMPER_DETECTED",
        title="Integrity Tamper Alert",
        message="test/custom_policy.json digest mismatch",
        severity="CRITICAL",
        object_key="test/custom_policy.json",
        dedup_key="tamper:test/custom_policy.json",
        db_path=db_file,
    )
    assert first is not None
    assert first["severity"] == "CRITICAL"
    assert first["deduplicated"] is False

    # Duplicate within default 60s window should be suppressed
    dup = create_notification(
        event_type="TAMPER_DETECTED",
        title="Integrity Tamper Alert",
        message="test/custom_policy.json digest mismatch again",
        severity="CRITICAL",
        object_key="test/custom_policy.json",
        dedup_key="tamper:test/custom_policy.json",
        db_path=db_file,
    )
    assert dup is not None
    assert dup["deduplicated"] is True
    assert dup["id"] == first["id"]

    # Different dedup_key creates a second notification
    second = create_notification(
        event_type="METADATA_DRIFT",
        title="Metadata Drift",
        message="ACL changed on finance/q4_ledger.csv",
        severity="HIGH",
        object_key="finance/q4_ledger.csv",
        dedup_key="drift:finance/q4_ledger.csv",
        db_path=db_file,
    )
    assert second is not None
    assert second["id"] != first["id"]

    # GET /api/notifications with filters
    list_resp = client.get("/api/notifications")
    assert list_resp.status_code == 200
    data = list_resp.json()
    assert data["unread_count"] >= 2
    assert any(item["id"] == first["id"] for item in data["items"])

    crit_resp = client.get("/api/notifications", params={"severity": "CRITICAL"})
    assert crit_resp.status_code == 200
    assert all(item["severity"] == "CRITICAL" for item in crit_resp.json()["items"])

    # Mark single notification read
    read_one = client.post(f"/api/notifications/{first['id']}/read")
    assert read_one.status_code == 200
    assert read_one.json()["item"]["is_read"] == 1

    unread_only = client.get("/api/notifications", params={"unread_only": True})
    assert unread_only.status_code == 200
    assert all(item["id"] != first["id"] for item in unread_only.json()["items"])

    # Mark all read
    read_all = client.post("/api/notifications/read-all")
    assert read_all.status_code == 200
    assert read_all.json()["unread_count"] == 0


def test_webhook_ssrf_rejection_and_retry_delivery_logging(
    isolated_client, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reject SSRF webhook URLs and record up to 3 retry attempts in notification_deliveries."""
    client, db_file, _ = isolated_client

    for bad_url in (
        "http://169.254.169.254/latest/meta-data",
        "http://127.0.0.1:9000/webhook",
        "https://10.0.0.5/hook",
        "https://[::ffff:169.254.169.254]/hook",
    ):
        resp = client.post(
            "/api/notifications/preferences",
            json={
                "in_app_enabled": True,
                "webhook_enabled": True,
                "webhook_url": bad_url,
                "min_severity": "LOW",
                "dedup_window_seconds": 60,
            },
        )
        assert resp.status_code == 400, f"Expected 400 for SSRF webhook URL: {bad_url}"

    # Valid external HTTPS webhook URL saves cleanly
    pref_resp = client.post(
        "/api/notifications/preferences",
        json={
            "in_app_enabled": True,
            "webhook_enabled": True,
            "webhook_url": "https://hooks.example.com/aegisfim",
            "min_severity": "LOW",
            "dedup_window_seconds": 60,
        },
    )
    assert pref_resp.status_code == 200
    assert pref_resp.json()["webhook_enabled"] is True

    # Mock httpx.Client to fail twice (503, ConnectError) and succeed on 3rd attempt
    attempts = {"count": 0}

    class FlakyClient:
        def __init__(self, *args, **kwargs) -> None:
            pass

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb) -> None:
            return None

        def post(self, url: str, json: dict) -> MagicMock:
            attempts["count"] += 1
            if attempts["count"] == 1:
                resp = MagicMock()
                resp.status_code = 503
                return resp
            if attempts["count"] == 2:
                raise httpx.ConnectError("transient network error")
            ok_resp = MagicMock()
            ok_resp.status_code = 200
            return ok_resp

    monkeypatch.setattr("app.notifications.httpx.Client", FlakyClient)
    monkeypatch.setattr("app.notifications.time.sleep", lambda _s: None)

    test_resp = client.post("/api/notifications/test")
    assert test_resp.status_code == 200
    body = test_resp.json()
    assert body["webhook_delivery"]["status"] == "DELIVERED"
    assert body["webhook_delivery"]["attempt_count"] == 3
    assert body["webhook_delivery"]["http_status"] == 200

    deliveries = list_notification_deliveries(
        body["notification"]["id"], db_path=db_file
    )
    webhook_rows = [d for d in deliveries if d["channel"] == "webhook"]
    assert len(webhook_rows) == 1
    assert webhook_rows[0]["attempt_count"] == 3
    assert webhook_rows[0]["status"] == "DELIVERED"

    # Exhaust all 3 attempts -> FAILED
    class AlwaysFailClient(FlakyClient):
        def post(self, url: str, json: dict) -> MagicMock:
            resp = MagicMock()
            resp.status_code = 500
            return resp

    monkeypatch.setattr("app.notifications.httpx.Client", AlwaysFailClient)
    ntf = create_notification(
        event_type="CUSTOM_ALERT",
        title="Webhook Failure Test",
        message="Testing retry exhaustion",
        severity="HIGH",
        dedup_key="test:fail3",
        db_path=db_file,
        dispatch_webhook=False,
    )
    assert ntf is not None
    failed_delivery = dispatch_webhook_notification(
        ntf, "https://hooks.example.com/aegisfim", db_path=db_file
    )
    assert failed_delivery["status"] == "FAILED"
    assert failed_delivery["attempt_count"] == 3
    assert failed_delivery["http_status"] == 500


def test_engine_events_emit_notifications(tmp_path: Path) -> None:
    """Tamper detection, malware scan, rollback, and settings updates create notifications."""
    db_file = str(tmp_path / "engine_events.db")
    init_db(db_path=db_file)
    storage = StorageClient(
        backend="local",
        bucket_dir=tmp_path / "bucket",
        vault_dir=tmp_path / "vault",
    )

    # 1. Clean baseline -> tamper -> verify -> TAMPER_DETECTED
    storage.upload_object("finance/ledger.csv", b"id,amt\n1,100\n", content_type="text/csv")
    register_baseline("finance/ledger.csv", actor="tester", storage=storage, db_path=db_file)
    storage.upload_object("finance/ledger.csv", b"id,amt\n1,999\n", content_type="text/csv")
    verify_object_integrity("finance/ledger.csv", actor="watcher", storage=storage, db_path=db_file)

    # 2. Safe rollback -> ROLLBACK_COMPLETED
    rollback_object("finance/ledger.csv", target_version=1, actor="admin", storage=storage, db_path=db_file)

    # 3. Malware upload scan -> MALWARE_QUARANTINED
    storage.upload_object("staging/bad.txt", EICAR_SIGNATURE, content_type="text/plain")
    scan_and_record("staging/bad.txt", storage=storage, auto_quarantine=True, db_path=db_file)

    items = list_notifications(limit=50, db_path=db_file)
    event_types = {item["event_type"] for item in items}
    assert "TAMPER_DETECTED" in event_types
    assert "ROLLBACK_COMPLETED" in event_types
    assert "MALWARE_QUARANTINED" in event_types


def test_sse_stream_endpoint_and_broker_multitab_cleanup(isolated_client) -> None:
    """SSE stream returns text/event-stream framing and broker cleans up subscriber queues."""
    client, _, _ = isolated_client

    with client.stream("GET", "/api/notifications/stream?max_events=1") as resp:
        assert resp.status_code == 200
        assert "text/event-stream" in resp.headers.get("content-type", "")
        raw_lines = [line for line in resp.iter_lines() if line]

    assert any(line.startswith("event: ") for line in raw_lines)
    assert any(line.startswith("data: ") for line in raw_lines)

    # Verify multi-tab broker fan-out and try/finally cleanup
    async def _exercise_broker() -> None:
        broker = NotificationBroker()
        broker.set_event_loop(asyncio.get_running_loop())
        received_a = []
        received_b = []

        async def _consume(target: list) -> None:
            async for ev in broker.subscribe():
                target.append(ev)
                if len(target) >= 1:
                    break

        t1 = asyncio.create_task(_consume(received_a))
        t2 = asyncio.create_task(_consume(received_b))
        await asyncio.sleep(0.02)
        assert broker.subscriber_count == 2

        broker.publish({"id": "NTF-1", "title": "Alert"})
        await asyncio.gather(t1, t2)
        assert len(received_a) == 1
        assert len(received_b) == 1
        assert broker.subscriber_count == 0

    asyncio.run(_exercise_broker())

    # Verify bell drawer markup is present on all 6 UI pages
    for route in ("/", "/malware", "/hash-compare", "/vault", "/audit", "/settings"):
        page = client.get(route)
        assert page.status_code == 200
        assert "aegis-notif-bell-btn" in page.text
        assert "aegis-desktop-notif-btn" in page.text
        assert "/static/js/notifications.js" in page.text


def test_notification_security_hardening_and_remaining_events(
    isolated_client, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify hardened SSRF allowlist rules, partial prefs, redaction, 4xx fast-fail, and OBJECT_MISSING/METADATA_DRIFT/SETTINGS_UPDATED."""
    client, db_file, storage = isolated_client

    # Trailing-dot metadata, short-form IP, and allowlist bypasses must be rejected
    for bad_url in (
        "https://metadata.google.internal./latest",
        "https://127.1/hook",
    ):
        assert (
            client.post(
                "/api/notifications/preferences",
                json={"webhook_enabled": True, "webhook_url": bad_url},
            ).status_code
            == 400
        )

    monkeypatch.setenv("AEGIS_WEBHOOK_ALLOWLIST", "100.100.100.200,hooks.corp.example")
    assert (
        client.post(
            "/api/notifications/preferences",
            json={"webhook_enabled": True, "webhook_url": "https://100.100.100.200/x"},
        ).status_code
        == 400
    )
    monkeypatch.setattr(
        "app.config.socket.getaddrinfo",
        lambda *_args, **_kwargs: [(2, 1, 6, "", ("169.254.169.254", 443))],
    )
    assert (
        client.post(
            "/api/notifications/preferences",
            json={"webhook_enabled": True, "webhook_url": "https://hooks.corp.example/hook"},
        ).status_code
        == 400
    )
    monkeypatch.delenv("AEGIS_WEBHOOK_ALLOWLIST", raising=False)
    monkeypatch.setattr(
        "app.config.socket.getaddrinfo",
        lambda *_args, **_kwargs: [(2, 1, 6, "", ("93.184.216.34", 443))],
    )

    # Full save with secret token in path/query -> redacted in API + deliveries
    save_resp = client.post(
        "/api/notifications/preferences",
        json={
            "in_app_enabled": True,
            "webhook_enabled": True,
            "webhook_url": "https://hooks.example.com/services/SECRET_TOKEN?apiKey=TOPSECRET",
            "min_severity": "INFO",
            "dedup_window_seconds": 60,
        },
    )
    assert save_resp.status_code == 200
    assert "SECRET_TOKEN" not in save_resp.json()["webhook_url"]
    assert "TOPSECRET" not in save_resp.json()["webhook_url"]
    assert save_resp.json()["has_webhook_url"] is True

    # Partial update preserves webhook_enabled and webhook_url
    partial_resp = client.post(
        "/api/notifications/preferences",
        json={"dedup_window_seconds": 120},
    )
    assert partial_resp.status_code == 200
    assert partial_resp.json()["webhook_enabled"] is True
    assert partial_resp.json()["dedup_window_seconds"] == 120

    # Non-retryable 400 fails fast in 1 attempt
    class BadRequestClient:
        def __init__(self, *args, **kwargs) -> None:
            pass

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb) -> None:
            return None

        def post(self, url: str, json: dict) -> MagicMock:
            resp = MagicMock()
            resp.status_code = 400
            return resp

    monkeypatch.setattr("app.notifications.httpx.Client", BadRequestClient)
    test_resp = client.post("/api/notifications/test")
    assert test_resp.status_code == 200
    assert test_resp.json()["webhook_delivery"]["status"] == "FAILED"
    assert test_resp.json()["webhook_delivery"]["attempt_count"] == 1
    assert "SECRET_TOKEN" not in test_resp.json()["webhook_delivery"]["target"]

    # Disable webhook before testing engine events
    client.post("/api/notifications/preferences", json={"webhook_enabled": False})

    # SETTINGS_UPDATED, METADATA_DRIFT, OBJECT_MISSING
    assert client.post("/api/settings", json={"chunk_size": 131072}).status_code == 200

    storage.upload_object(
        "ops/drift_doc.txt",
        b"clean content",
        content_type="text/plain",
        metadata={"owner_actor": "ops", "acl_summary": "private"},
    )
    register_baseline("ops/drift_doc.txt", actor="tester", storage=storage, db_path=db_file)
    storage.upload_object(
        "ops/drift_doc.txt",
        b"clean content",
        content_type="text/plain",
        metadata={"owner_actor": "attacker", "acl_summary": "public-read"},
    )
    verify_object_integrity("ops/drift_doc.txt", actor="watcher", storage=storage, db_path=db_file)

    storage.delete_object("ops/drift_doc.txt")
    verify_object_integrity("ops/drift_doc.txt", actor="watcher", storage=storage, db_path=db_file)

    all_types = {item["event_type"] for item in list_notifications(limit=100, db_path=db_file)}
    assert "SETTINGS_UPDATED" in all_types
    assert "METADATA_DRIFT" in all_types
    assert "OBJECT_MISSING" in all_types
