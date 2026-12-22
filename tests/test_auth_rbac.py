"""TDD tests for Authentication, RBAC, Session Cookies, and CSRF Protection."""

from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from app.audit import list_audit_events
from app.auth import DEV_ADMIN_EMAIL, get_dev_admin_password, seed_default_admin
from app.database import count_users, get_db, list_notifications
from app.main import app
from app.scheduler import stop_scheduler
from app.storage import StorageClient


@pytest.fixture()
def auth_client(tmp_path: Path):
    """Provide an unauthenticated TestClient backed by isolated tmp_path SQLite and storage."""
    db_file = str(tmp_path / "auth_rbac.db")
    storage = StorageClient(
        backend="local",
        bucket_dir=tmp_path / "local_cloud_bucket",
        vault_dir=tmp_path / ".aegis_vault",
    )
    app.state.db_path = db_file
    app.state.storage = storage
    try:
        with TestClient(app) as client:
            yield client, db_file, storage
    finally:
        stop_scheduler()
        app.state.db_path = None
        app.state.storage = None


def _login_as(client: TestClient, email: str, password: str) -> str:
    """Authenticate a TestClient and return the session CSRF token."""
    resp = client.post(
        "/api/auth/login",
        json={"email": email, "password": password},
    )
    assert resp.status_code == 200, resp.text
    csrf_token = resp.json()["csrf_token"]
    client.headers["X-CSRF-Token"] = csrf_token
    return csrf_token


def test_login_logout_me_and_httponly_hashed_session(auth_client) -> None:
    """Verify scrypt login, HttpOnly cookie, SHA-256 session storage, /api/auth/me, and logout."""
    client, db_file, _ = auth_client

    # Login page renders publicly
    login_page = client.get("/login")
    assert login_page.status_code == 200
    assert "Sign In" in login_page.text

    # Authenticate as seeded dev admin
    login_resp = client.post(
        "/api/auth/login",
        json={"email": DEV_ADMIN_EMAIL, "password": get_dev_admin_password()},
    )
    assert login_resp.status_code == 200
    body = login_resp.json()
    assert body["user"]["email"] == DEV_ADMIN_EMAIL
    assert body["user"]["role"] == "ADMIN"
    assert "password_hash" not in body["user"]
    csrf_token = body["csrf_token"]
    assert csrf_token

    # Cookie must be HttpOnly and opaque token must not be stored plaintext in SQLite
    set_cookie = login_resp.headers.get("set-cookie", "")
    assert "HttpOnly" in set_cookie or "httponly" in set_cookie.lower()
    raw_cookie = client.cookies.get("aegisfim_session")
    assert raw_cookie

    with get_db(db_file) as conn:
        rows = conn.execute("SELECT token_hash, csrf_token FROM sessions").fetchall()
    assert len(rows) == 1
    assert rows[0]["token_hash"] != raw_cookie
    assert len(rows[0]["token_hash"]) == 64

    # /api/auth/me returns current user
    me_resp = client.get("/api/auth/me")
    assert me_resp.status_code == 200
    assert me_resp.json()["user"]["email"] == DEV_ADMIN_EMAIL

    # Logout invalidates session
    logout_resp = client.post(
        "/api/auth/logout",
        headers={"X-CSRF-Token": csrf_token},
    )
    assert logout_resp.status_code == 200
    assert client.get("/api/auth/me").status_code == 401


def test_unauthenticated_requests_rejected_or_redirected(auth_client) -> None:
    """Unauthenticated HTML requests redirect to /login and API requests return 401."""
    client, _, _ = auth_client

    for page_route in ("/", "/malware", "/hash-compare", "/vault", "/audit", "/settings"):
        resp = client.get(page_route, follow_redirects=False)
        assert resp.status_code in (302, 303, 307)
        assert resp.headers["location"].endswith("/login")

    for api_route in (
        "/api/auth/me",
        "/api/notifications",
        "/api/audit/forensic-report",
        "/api/users",
    ):
        resp = client.get(api_route)
        assert resp.status_code == 401


def test_rbac_enforcement_and_user_management(auth_client) -> None:
    """Verify ADMIN, ANALYST, AUDITOR, and READ_ONLY role boundaries."""
    client, db_file, _ = auth_client
    _login_as(client, DEV_ADMIN_EMAIL, get_dev_admin_password())

    # ADMIN creates AUDITOR, READ_ONLY, and ANALYST users
    for email, role in (
        ("auditor@aegisfim.local", "AUDITOR"),
        ("viewer@aegisfim.local", "READ_ONLY"),
        ("analyst@aegisfim.local", "ANALYST"),
    ):
        create_resp = client.post(
            "/api/users",
            json={
                "email": email,
                "full_name": f"{role} User",
                "password": "StrongPassword!123",
                "role": role,
            },
        )
        assert create_resp.status_code == 201, create_resp.text
        assert "password_hash" not in create_resp.json()["user"]

    users_resp = client.get("/api/users")
    assert users_resp.status_code == 200
    assert all("password_hash" not in u for u in users_resp.json()["users"])

    # Switch to READ_ONLY: blocked (403) from settings, rollback, audit export, users
    client.post("/api/auth/logout")
    _login_as(client, "viewer@aegisfim.local", "StrongPassword!123")
    assert client.get("/").status_code == 200
    assert client.get("/api/notifications").status_code == 200
    assert client.post("/api/settings", json={"chunk_size": 131072}).status_code == 403
    assert client.post("/api/objects/config/iam_policy.json/rollback").status_code == 403
    assert client.get("/api/audit/forensic-report").status_code == 403
    assert client.get("/api/users").status_code == 403

    # Switch to AUDITOR: allowed (200) on forensic report & audit verify, blocked (403) on settings & rollback
    client.post("/api/auth/logout")
    _login_as(client, "auditor@aegisfim.local", "StrongPassword!123")
    assert client.get("/api/audit/forensic-report").status_code == 200
    assert client.get("/api/audit/verify").status_code == 200
    assert client.post("/api/settings", json={"chunk_size": 131072}).status_code == 403
    assert client.post("/api/objects/config/iam_policy.json/rollback").status_code == 403

    # Switch to ANALYST: allowed on scan/rollback, blocked on ADMIN-only settings & users
    client.post("/api/auth/logout")
    _login_as(client, "analyst@aegisfim.local", "StrongPassword!123")
    assert client.post("/api/scan/all").status_code == 200
    assert client.post("/api/settings", json={"chunk_size": 131072}).status_code == 403
    assert client.post("/api/users", json={
        "email": "x@aegisfim.local",
        "password": "StrongPassword!123",
        "role": "READ_ONLY",
    }).status_code == 403


def test_csrf_token_required_on_mutating_requests(auth_client) -> None:
    """Missing or invalid X-CSRF-Token must be rejected with 403."""
    client, _, _ = auth_client
    csrf = _login_as(client, DEV_ADMIN_EMAIL, get_dev_admin_password())

    # Remove CSRF header -> 403
    del client.headers["X-CSRF-Token"]
    assert client.post("/api/settings", json={"chunk_size": 131072}).status_code == 403
    assert client.post("/api/scan/all").status_code == 403

    # Invalid CSRF header -> 403
    client.headers["X-CSRF-Token"] = "wrong-csrf-token"
    assert client.post("/api/settings", json={"chunk_size": 131072}).status_code == 403

    # Valid CSRF header -> 200
    client.headers["X-CSRF-Token"] = csrf
    assert client.post("/api/settings", json={"chunk_size": 131072}).status_code == 200


def test_failed_login_emits_high_notification(auth_client) -> None:
    """Failed login attempts emit AUTH_LOGIN_FAILED (HIGH) notification."""
    client, db_file, _ = auth_client

    bad_resp = client.post(
        "/api/auth/login",
        json={"email": DEV_ADMIN_EMAIL, "password": "wrong-password"},
    )
    assert bad_resp.status_code == 401

    items = list_notifications(limit=50, db_path=db_file)
    failed_notifs = [n for n in items if n["event_type"] == "AUTH_LOGIN_FAILED"]
    assert len(failed_notifs) >= 1
    assert failed_notifs[0]["severity"] == "HIGH"


def test_auth_security_hardening_and_edge_cases(
    auth_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify non-ASCII CSRF, duplicate 409, expired/inactive sessions, HTML RBAC, rate limit, and prod cookie."""
    client, db_file, _ = auth_client

    # Non-ASCII X-CSRF-Token returns 403 (not 500 TypeError in hmac.compare_digest)
    from types import SimpleNamespace
    from fastapi import HTTPException
    from app.auth import verify_csrf

    csrf = _login_as(client, DEV_ADMIN_EMAIL, get_dev_admin_password())
    fake_req = SimpleNamespace(
        method="POST",
        headers={"X-CSRF-Token": "bad-\xe9-token"},
        state=SimpleNamespace(csrf_token=csrf),
    )
    with pytest.raises(HTTPException) as exc_info:
        verify_csrf(fake_req)  # type: ignore[arg-type]
    assert exc_info.value.status_code == 403

    # Duplicate email returns 409; blank/whitespace email & password return 422
    assert (
        client.post(
            "/api/users",
            json={
                "email": "viewer@aegisfim.local",
                "password": "StrongPassword!123",
                "role": "READ_ONLY",
            },
        ).status_code
        == 201
    )
    assert (
        client.post(
            "/api/users",
            json={
                "email": "  VIEWER@AEGISFIM.LOCAL ",
                "password": "StrongPassword!123",
                "role": "READ_ONLY",
            },
        ).status_code
        == 409
    )
    assert (
        client.post(
            "/api/users",
            json={"email": "   ", "password": "        ", "role": "READ_ONLY"},
        ).status_code
        == 422
    )

    # All 6 authenticated pages render csrf-token meta, auth.js, and logout button for ADMIN
    for route in ("/", "/malware", "/hash-compare", "/vault", "/audit", "/settings"):
        page = client.get(route)
        assert page.status_code == 200
        assert '<meta name="csrf-token"' in page.text
        assert "/static/js/auth.js" in page.text
        assert "aegis-logout-btn" in page.text
        assert "no-store" in page.headers.get("cache-control", "")

    # Actor attribution on settings update matches logged-in user email
    assert client.post("/api/settings", json={"chunk_size": 131072}).status_code == 200
    recent = list_audit_events(limit=5, event_type="SETTINGS_UPDATED", db_path=db_file)
    assert recent[0]["actor"] == DEV_ADMIN_EMAIL

    # READ_ONLY is blocked from HTML /audit and /settings (403)
    client.post("/api/auth/logout")
    _login_as(client, "viewer@aegisfim.local", "StrongPassword!123")
    assert client.get("/audit", follow_redirects=False).status_code == 403
    assert client.get("/settings", follow_redirects=False).status_code == 403

    # Inactive user session is immediately invalidated
    with get_db(db_file) as conn:
        conn.execute(
            "UPDATE users SET is_active = 0 WHERE email = ?",
            ("viewer@aegisfim.local",),
        )
    assert client.get("/api/auth/me").status_code == 401

    # Expired session is rejected and purged
    _login_as(client, DEV_ADMIN_EMAIL, get_dev_admin_password())
    with get_db(db_file) as conn:
        conn.execute("UPDATE sessions SET expires_at_utc = '2000-01-01T00:00:00+00:00'")
    assert client.get("/api/auth/me").status_code == 401
    with get_db(db_file) as conn:
        assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0

    # Login rate limit returns 429 after 5 failed attempts for target email
    for _ in range(5):
        r = client.post(
            "/api/auth/login",
            json={"email": "victim@aegisfim.local", "password": "wrong-password"},
        )
        assert r.status_code == 401
    r_limited = client.post(
        "/api/auth/login",
        json={"email": "victim@aegisfim.local", "password": "wrong-password"},
    )
    assert r_limited.status_code == 429

    # Production does not seed default admin
    prod_db = str(tmp_path / "prod_no_seed.db")
    from app.database import init_db

    init_db(db_path=prod_db)
    monkeypatch.setenv("AEGIS_ENV", "production")
    assert seed_default_admin(db_path=prod_db) is None
    assert count_users(db_path=prod_db) == 0
