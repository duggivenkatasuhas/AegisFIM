"""TDD tests for unauthenticated /healthz (liveness), /readyz (readiness), and config guards."""

import sqlite3
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.config import get_active_hmac_key, validate_local_vault_dir, validate_security_config
from app.main import app
from app.storage import StorageClient


@pytest.fixture
def health_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Provide an unauthenticated TestClient backed by an isolated temporary SQLite database."""
    db_file = tmp_path / "health.db"
    bucket_dir = tmp_path / "bucket"
    vault_dir = tmp_path / "vault"
    monkeypatch.setenv("AEGIS_ENV", "test")
    monkeypatch.setenv("DB_PATH", str(db_file))
    monkeypatch.setenv("AEGIS_DB_PATH", str(db_file))
    monkeypatch.setenv("LOCAL_BUCKET_DIR", str(bucket_dir))
    monkeypatch.setenv("LOCAL_VAULT_DIR", str(vault_dir))

    app.state.db_path = str(db_file)
    app.state.storage = StorageClient(backend="local", bucket_dir=bucket_dir, vault_dir=vault_dir)
    try:
        with TestClient(app) as client:
            yield client, str(db_file)
    finally:
        app.state.db_path = None
        app.state.storage = None


def test_healthz_liveness_returns_200_without_auth_or_db(
    health_client, monkeypatch: pytest.MonkeyPatch
) -> None:
    """GET /healthz must return 200 without authentication and without touching SQLite."""
    client, _ = health_client

    def _fail_if_called(*_args, **_kwargs):
        raise AssertionError("/healthz must not call _check_sqlite_readiness")

    monkeypatch.setattr("app.main._check_sqlite_readiness", _fail_if_called)
    resp = client.get("/healthz", follow_redirects=False)
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok", "service": "aegisfim"}


def test_readyz_readiness_returns_200_healthy_and_503_on_db_failure(
    health_client, tmp_path: Path
) -> None:
    """GET /readyz returns 200 when SQLite is initialized and 503 with zero leaks on failure."""
    client, db_file = health_client

    ok_resp = client.get("/readyz", follow_redirects=False)
    assert ok_resp.status_code == 200
    assert ok_resp.json() == {"status": "ready", "database": "ok"}

    # 1. Missing DB file must return 503 (never silently create an empty DB)
    missing_db = tmp_path / "missing.db"
    app.state.db_path = str(missing_db)
    missing_resp = client.get("/readyz", follow_redirects=False)
    assert missing_resp.status_code == 503
    assert missing_resp.json() == {"status": "not_ready", "database": "error"}
    assert not missing_db.exists()
    assert str(missing_db) not in missing_resp.text

    # 2. Empty 0-table DB must return 503
    empty_db = tmp_path / "empty.db"
    sqlite3.connect(str(empty_db)).close()
    app.state.db_path = str(empty_db)
    empty_resp = client.get("/readyz", follow_redirects=False)
    assert empty_resp.status_code == 503
    assert empty_resp.json() == {"status": "not_ready", "database": "error"}

    # 3. OperationalError must return 503 without leaking paths or tracebacks
    app.state.db_path = db_file
    with patch(
        "app.main._check_sqlite_readiness",
        side_effect=sqlite3.OperationalError(f"unable to open database file: {db_file}"),
    ):
        err_resp = client.get("/readyz", follow_redirects=False)

    assert err_resp.status_code == 503
    assert err_resp.json() == {"status": "not_ready", "database": "error"}
    assert db_file not in err_resp.text
    assert "OperationalError" not in err_resp.text
    assert "Traceback" not in err_resp.text


def test_docker_env_and_hmac_placeholder_guards(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify .env.example placeholder is blocked in production and AEGIS_HMAC_KEY is honored."""
    with pytest.raises(RuntimeError, match="Insecure AUDIT_HMAC_KEY"):
        validate_security_config(
            env="production",
            hmac_key="replace-with-at-least-32-byte-random-hex-secret",
        )

    monkeypatch.delenv("AUDIT_HMAC_KEY", raising=False)
    monkeypatch.delenv("AEGIS_AUDIT_HMAC_KEY", raising=False)
    monkeypatch.setenv("AEGIS_HMAC_KEY", "a-very-strong-dynamic-hmac-key-0123456789abcdef")
    assert get_active_hmac_key() == "a-very-strong-dynamic-hmac-key-0123456789abcdef"

    # Docker persistent /data vault path must validate cleanly when isolated from bucket_dir
    assert (
        validate_local_vault_dir(
            "/data/.aegis_vault", bucket_dir=Path("/data/local_cloud_bucket")
        )
        == "/data/.aegis_vault"
    )
