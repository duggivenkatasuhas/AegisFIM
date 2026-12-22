"""Authentication, scrypt password hashing, opaque sessions, RBAC, and CSRF guards."""

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import logging
import os
import secrets
from typing import Any, Callable, Dict, Optional, Tuple
from uuid import uuid4

from fastapi import Depends, HTTPException, Request, Response

from app.config import settings
from app.database import (
    count_users,
    delete_expired_sessions,
    delete_session,
    get_session_with_user,
    insert_session,
    insert_user,
)

logger = logging.getLogger("aegisfim.auth")

VALID_ROLES: Tuple[str, ...] = ("ADMIN", "ANALYST", "AUDITOR", "READ_ONLY")
SESSION_COOKIE_NAME = "aegisfim_session"
DEV_ADMIN_EMAIL = "admin@aegisfim.local"
_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_SCRYPT_MAXMEM = 64 * 1024 * 1024


class LoginRedirectException(Exception):
    """Raised when an unauthenticated browser request should redirect to /login."""


def get_dev_admin_password() -> str:
    """Return the development/test admin password from env or safe dev fallback."""
    return os.getenv("AEGIS_DEV_ADMIN_PASSWORD") or "AegisDevAdmin!2026"


def hash_password(password: str) -> str:
    """Hash a password using ``hashlib.scrypt`` with a 16-byte random salt."""
    if not password or len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    salt = os.urandom(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored ``scrypt`` hash in constant time."""
    if not password or not stored_hash:
        return False
    try:
        scheme, n_str, r_str, p_str, salt_hex, dk_hex = stored_hash.split("$")
        if scheme != "scrypt":
            return False
        n_val, r_val, p_val = int(n_str), int(r_str), int(p_str)
        if not (1024 <= n_val <= 65536 and 1 <= r_val <= 16 and 1 <= p_val <= 8):
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(dk_hex)
        if len(salt) < 16 or len(expected) != _SCRYPT_DKLEN:
            return False
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n_val,
            r=r_val,
            p=p_val,
            dklen=len(expected),
            maxmem=_SCRYPT_MAXMEM,
        )
        return hmac.compare_digest(derived, expected)
    except (ValueError, TypeError):
        return False


DUMMY_SCRYPT_HASH = hash_password("dummy-constant-time-pad-secret")


def hash_session_token(raw_token: str) -> str:
    """Return the SHA-256 hex digest of an opaque session token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _db_path_from_request(request: Request) -> Optional[str]:
    """Resolve active SQLite db_path from FastAPI app.state if overridden."""
    override = getattr(request.app.state, "db_path", None)
    return str(override) if override else None


def create_session_for_user(
    user_id: str,
    db_path: Optional[str] = None,
    ttl_hours: int = 12,
) -> Tuple[str, str, str]:
    """Create a hashed opaque session + CSRF token pair for an authenticated user."""
    if ttl_hours <= 0:
        raise ValueError("ttl_hours must be positive.")
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat(timespec="microseconds")
    delete_expired_sessions(now_iso=now_iso, db_path=db_path)

    raw_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    expires_at_utc = (now + timedelta(hours=ttl_hours)).isoformat(timespec="microseconds")

    insert_session(
        {
            "token_hash": hash_session_token(raw_token),
            "user_id": user_id,
            "csrf_token": csrf_token,
            "expires_at_utc": expires_at_utc,
            "created_at_utc": now_iso,
        },
        db_path=db_path,
    )
    return raw_token, csrf_token, expires_at_utc


def set_session_cookie(response: Response, raw_token: str) -> None:
    """Attach an HttpOnly, SameSite=Lax session cookie (Secure in non-dev/test)."""
    active_env = os.getenv("AEGIS_ENV", settings.AEGIS_ENV).strip().lower()
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        httponly=True,
        samesite="lax",
        secure=active_env not in {"development", "test"},
        path="/",
        max_age=12 * 3600,
    )


def clear_session_cookie(response: Response) -> None:
    """Clear the session cookie from the client."""
    active_env = os.getenv("AEGIS_ENV", settings.AEGIS_ENV).strip().lower()
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="lax",
        secure=active_env not in {"development", "test"},
    )


def seed_default_admin(db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Seed a default ADMIN user only in development/test when no users exist."""
    active_env = os.getenv("AEGIS_ENV", settings.AEGIS_ENV).strip().lower()
    if active_env not in {"development", "test"}:
        return None
    if count_users(db_path=db_path) > 0:
        return None

    password = get_dev_admin_password()
    user = insert_user(
        {
            "id": f"USR-{uuid4().hex[:12].upper()}",
            "email": DEV_ADMIN_EMAIL,
            "full_name": "AegisFIM Dev Admin",
            "password_hash": hash_password(password),
            "role": "ADMIN",
            "is_active": True,
        },
        db_path=db_path,
    )
    if active_env == "development":
        logger.warning(
            "Seeded default dev admin '%s' (override with AEGIS_DEV_ADMIN_PASSWORD).",
            DEV_ADMIN_EMAIL,
        )
    return user


def resolve_session_user(request: Request) -> Optional[Dict[str, Any]]:
    """Resolve and validate the current authenticated user from the session cookie."""
    raw_token = request.cookies.get(SESSION_COOKIE_NAME, "").strip()
    if not raw_token:
        return None

    db_path = _db_path_from_request(request)
    token_hash = hash_session_token(raw_token)
    row = get_session_with_user(token_hash, db_path=db_path)
    if row is None:
        return None

    try:
        expires_dt = datetime.fromisoformat(str(row["expires_at_utc"]))
        if expires_dt.tzinfo is None:
            expires_dt = expires_dt.replace(tzinfo=timezone.utc)
    except ValueError:
        delete_session(token_hash, db_path=db_path)
        return None

    if expires_dt <= datetime.now(timezone.utc) or int(row["is_active"]) != 1:
        delete_session(token_hash, db_path=db_path)
        return None

    user = {
        "id": row["user_id"],
        "email": row["email"],
        "full_name": row["full_name"],
        "role": row["role"],
        "is_active": bool(row["is_active"]),
        "created_at_utc": row["created_at_utc"],
        "last_login_utc": row["last_login_utc"],
    }
    request.state.user = user
    request.state.csrf_token = str(row["csrf_token"])
    request.state.session_token_hash = token_hash
    return user


def get_current_user(request: Request) -> Dict[str, Any]:
    """FastAPI dependency requiring a valid authenticated session (401 otherwise)."""
    user = resolve_session_user(request)
    if user is None:
        raise HTTPException(status_code=401, detail="Authentication required.")
    return user


def get_current_user_or_redirect(request: Request) -> Dict[str, Any]:
    """FastAPI dependency for HTML routes redirecting unauthenticated callers to /login."""
    user = resolve_session_user(request)
    if user is None:
        raise LoginRedirectException()
    return user


def require_roles(*allowed_roles: str) -> Callable[..., Dict[str, Any]]:
    """Return a FastAPI dependency enforcing that the authenticated user holds an allowed role."""
    if not allowed_roles:
        raise ValueError("require_roles requires at least one role.")
    allowed = frozenset(role.strip().upper() for role in allowed_roles)
    if not allowed.issubset(VALID_ROLES):
        raise ValueError(f"Invalid roles in require_roles: {allowed - set(VALID_ROLES)}")

    def _checker(user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
        if str(user.get("role", "")).upper() not in allowed:
            raise HTTPException(
                status_code=403,
                detail=f"Role '{user.get('role')}' is not authorized for this operation.",
            )
        return user

    return _checker


def require_page_roles(*allowed_roles: str) -> Callable[..., Dict[str, Any]]:
    """Return an HTML-page dependency redirecting unauthenticated users and 403ing unauthorized roles."""
    if not allowed_roles:
        raise ValueError("require_page_roles requires at least one role.")
    allowed = frozenset(role.strip().upper() for role in allowed_roles)
    if not allowed.issubset(VALID_ROLES):
        raise ValueError(f"Invalid roles in require_page_roles: {allowed - set(VALID_ROLES)}")

    def _checker(
        user: Dict[str, Any] = Depends(get_current_user_or_redirect),
    ) -> Dict[str, Any]:
        if str(user.get("role", "")).upper() not in allowed:
            raise HTTPException(
                status_code=403,
                detail=f"Role '{user.get('role')}' is not authorized to view this page.",
            )
        return user

    return _checker


def verify_csrf(
    request: Request,
    _user: Dict[str, Any] = Depends(get_current_user),
) -> None:
    """Validate ``X-CSRF-Token`` against the session's bound CSRF token on mutating requests."""
    if request.method.upper() in {"GET", "HEAD", "OPTIONS"}:
        return
    expected = getattr(request.state, "csrf_token", "")
    provided = request.headers.get("X-CSRF-Token", "")
    if (
        not expected
        or not provided
        or not hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))
    ):
        raise HTTPException(status_code=403, detail="Invalid or missing CSRF token.")
