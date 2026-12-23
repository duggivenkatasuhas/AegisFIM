"""TDD tests for Sprint 4: Optional Gemini AI Incident Q&A Bot with secret redaction & offline fallback."""

from pathlib import Path
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from app.ai_assistant import redact_secrets
from app.database import init_db
from app.integrity import register_baseline
from app.main import app
from app.storage import StorageClient


@pytest.fixture
def sprint4_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Authenticated TestClient backed by isolated temp DB and storage."""
    db_file = tmp_path / "sprint4.db"
    bucket_dir = tmp_path / "bucket"
    vault_dir = tmp_path / "vault"

    monkeypatch.setenv("AEGIS_ENV", "test")
    monkeypatch.setenv("AEGIS_WATCHER_ENABLED", "false")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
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


def test_secret_redaction_masks_tokens_passwords_and_aws_keys() -> None:
    """Secret redaction must mask API_KEY, password, and AWS_SECRET_ACCESS_KEY before external calls."""
    raw_snippet = (
        "API_KEY=sk-live-secret123456\n"
        'password = "MySuperSecretPassword!"\n'
        "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
        "DEBUG=false\n"
    )
    redacted, was_redacted = redact_secrets(raw_snippet)
    assert was_redacted is True
    assert "sk-live-secret123456" not in redacted
    assert "MySuperSecretPassword!" not in redacted
    assert "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" not in redacted
    assert "DEBUG=false" in redacted


def test_ai_status_and_offline_fallback_and_csrf(
    sprint4_client, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify /api/ai/status, offline fallback when GEMINI_API_KEY unset, and CSRF protection."""
    client, db_file, storage = sprint4_client

    # 1. Status without GEMINI_API_KEY
    st = client.get("/api/ai/status")
    assert st.status_code == 200
    assert st.json()["enabled"] is False
    assert st.json()["mode"] == "offline_fallback"

    # Status with GEMINI_API_KEY must never leak the key itself
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaSyFakeKeyForTesting1234567890")
    st_live = client.get("/api/ai/status")
    assert st_live.status_code == 200
    assert st_live.json()["enabled"] is True
    assert st_live.json()["mode"] == "gemini"
    assert "AIzaSyFakeKeyForTesting1234567890" not in st_live.text
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    # 2. Register a config file with secret-like content and ask offline assistant
    storage.upload_object(
        "config/.env",
        b"API_KEY=topsecret123\nMODE=prod\n",
        content_type="text/plain",
    )
    register_baseline("config/.env", actor="admin", storage=storage, db_path=db_file)
    storage.upload_object(
        "config/.env",
        b"API_KEY=topsecret123\nMODE=debug\n",
        content_type="text/plain",
    )

    ask_resp = client.post(
        "/api/incidents/ask",
        json={
            "object_key": "config/.env",
            "question": "Why is this diff risky?",
            "event_type": "INTEGRITY_TAMPERED",
            "risk_score": 80,
        },
    )
    assert ask_resp.status_code == 200
    body = ask_resp.json()
    assert body["mode"] == "offline_fallback"
    assert isinstance(body["redacted"], bool)
    assert len(body["answer"]) > 10
    assert "topsecret123" not in body["answer"]

    # 3. CSRF token must be enforced on POST /api/incidents/ask
    saved_csrf = client.headers.pop("X-CSRF-Token")
    no_csrf = client.post(
        "/api/incidents/ask",
        json={"object_key": "config/.env", "question": "Could this be ransomware?"},
    )
    assert no_csrf.status_code == 403
    client.headers["X-CSRF-Token"] = saved_csrf


def test_gemini_live_call_mocked_and_scoped(
    sprint4_client, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When GEMINI_API_KEY is set, Gemini REST API is called with redacted context only."""
    client, _, _ = sprint4_client
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaSyMockedKey12345")

    captured_json = {}

    class _FakeResp:
        status_code = 200

        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict:
            return {
                "candidates": [
                    {"content": {"parts": [{"text": "Advisory: verify change ticket and restore v1 if unauthorized."}]}}
                ]
            }

    class _FakeClient:
        def __init__(self, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def post(self, url: str, headers: dict, json: dict):
            captured_json["url"] = url
            captured_json["headers"] = headers
            captured_json["json"] = json
            return _FakeResp()

    monkeypatch.setattr("app.ai_assistant.httpx.Client", _FakeClient)
    resp = client.post(
        "/api/incidents/ask",
        json={
            "object_key": "config/iam.json",
            "question": "How do I roll this back? Note password=SecretValue99",
            "event_type": "INTEGRITY_TAMPERED",
            "risk_score": 85,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["mode"] == "gemini"
    assert data["redacted"] is True
    assert "SecretValue99" not in str(captured_json["json"])
    assert "Advisory:" in data["answer"]
