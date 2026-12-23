"""FastAPI application entrypoint, seeding, API endpoints, and UI wiring for AegisFIM."""

import asyncio
from contextlib import aclosing, asynccontextmanager
from datetime import datetime, timedelta, timezone
import difflib
import io
import json
import logging
import os
from pathlib import Path
import re
import sqlite3
import threading
import time
from typing import Any, AsyncIterator, Dict, List, Literal, Optional
from uuid import uuid4

from fastapi import Body, Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.sse import EventSourceResponse, ServerSentEvent
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field, StrictStr, field_validator

from app.ai_assistant import ask_incident_assistant, get_ai_status
from app.audit import (
    build_forensic_report,
    list_audit_events,
    record_audit_event,
    verify_audit_chain,
)
from app.auth import (
    DUMMY_SCRYPT_HASH,
    SESSION_COOKIE_NAME,
    VALID_ROLES,
    LoginRedirectException,
    clear_session_cookie,
    create_session_for_user,
    get_current_user,
    get_current_user_or_redirect,
    hash_password,
    hash_session_token,
    require_page_roles,
    require_roles,
    resolve_session_user,
    seed_default_admin,
    set_session_cookie,
    verify_csrf,
    verify_password,
)
from app.canaries import deploy_canary, remove_canary
from app.cloud_hub import (
    discover_s3_buckets,
    get_cloud_hub_status,
    publish_sns_alert,
    ship_cloudwatch_event,
)
from app.config import (
    ALLOWED_AUDIT_RETENTION_DAYS,
    MAX_CHUNK_SIZE_BYTES,
    MAX_SCAN_INTERVAL_SECONDS,
    MIN_CHUNK_SIZE_BYTES,
    MIN_SCAN_INTERVAL_SECONDS,
    get_runtime_policy,
    settings,
    validate_local_vault_dir,
    validate_s3_bucket_name,
    validate_s3_endpoint_url,
    validate_security_config,
    validate_webhook_url,
)
from app.database import (
    close_maintenance_window,
    count_unread_notifications,
    delete_session,
    get_active_maintenance_window,
    get_db,
    get_monitored_object,
    get_notification_preferences,
    get_object_version,
    get_object_versions,
    get_session_with_user,
    get_user_by_email,
    init_db,
    insert_maintenance_window,
    insert_user,
    list_canary_files,
    list_maintenance_windows,
    list_malware_scans,
    list_monitored_objects,
    list_notifications,
    list_users,
    mark_all_notifications_read,
    mark_notification_read,
    set_system_settings_batch,
    update_user_last_login,
    update_user_role_or_active,
    upsert_notification_preferences,
)
from app.hashing import (
    SUPPORTED_ALGORITHMS,
    _validate_algorithm,
    compare_digests,
    compute_multi_algorithm_benchmark,
)
from app.integrity import (
    MalwareBlockedError,
    register_baseline,
    scan_all_objects,
    verify_object_integrity,
)
from app.intelligence import build_incident_explainers, score_object_risk
from app.locks import get_object_lock
from app.notifications import (
    SEVERITY_RANK,
    create_notification,
    emit_notification_best_effort,
    notification_broker,
    redact_webhook_url,
    trigger_test_notification,
)
from app.reports import generate_compliance_csv, generate_compliance_pdf
from app.rollback import rollback_object
from app.scanner import EICAR_SIGNATURE, scan_and_record
from app.scheduler import (
    get_scheduler_status,
    reschedule_watcher,
    start_scheduler,
    stop_scheduler,
)
from app.storage import StorageClient, get_storage_client
from app.watcher import get_watcher_status, start_watcher, stop_watcher

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"
_storage_swap_lock = threading.Lock()


def _db_path_for(request: Optional[Request] = None) -> Optional[str]:
    """Return override db_path from app.state if configured (used in tests)."""
    if request is not None and getattr(request.app.state, "db_path", None):
        return str(request.app.state.db_path)
    if getattr(app.state, "db_path", None):
        return str(app.state.db_path)
    return None


def _storage_for(request: Optional[Request] = None) -> StorageClient:
    """Return active StorageClient from app.state or runtime policy."""
    with _storage_swap_lock:
        if request is not None and getattr(request.app.state, "storage", None) is not None:
            return request.app.state.storage
        if getattr(app.state, "storage", None) is not None:
            return app.state.storage
    return get_storage_client(db_path=_db_path_for(request))


def _format_bytes(size_bytes: int) -> str:
    """Format byte counts into concise human-readable units."""
    size = float(max(0, int(size_bytes)))
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024.0 or unit == "GB":
            return f"{int(size)} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{size_bytes} B"


def _short_digest(digest: str) -> str:
    """Shorten a hex digest to 8...6 format for compact UI tables."""
    val = (digest or "").strip()
    if len(val) <= 16:
        return val or "—"
    return f"{val[:8]}...{val[-6:]}"


def _short_utc(timestamp_utc: str) -> str:
    """Format an ISO-8601 UTC timestamp cleanly for display."""
    val = (timestamp_utc or "").strip()
    if not val:
        return "—"
    date_part = val[:10]
    time_part = val[11:19] if len(val) >= 19 else ""
    return f"{date_part} {time_part} UTC".strip()


def seed_demo_data(
    storage: Optional[StorageClient] = None,
    db_path: Optional[str] = None,
) -> None:
    """Seed realistic baseline, tampered, and quarantined demo objects on first boot."""
    if list_monitored_objects(db_path=db_path):
        return

    client = storage or get_storage_client(db_path=db_path)

    demo_files = [
        (
            "finance/q4_ledger.csv",
            b"tx_id,account,amount_usd,currency,status\n"
            b"TX-9001,treasury-ops,148500.00,USD,SETTLED\n"
            b"TX-9002,payroll-eu,89420.50,EUR,SETTLED\n"
            b"TX-9003,vendor-cloud,19240.00,USD,CLEARED\n",
            "text/csv",
            {"owner_actor": "finance-etl", "acl_summary": "private", "tier": "restricted"},
        ),
        (
            "config/iam_policy.json",
            json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Deny",
                            "Action": "s3:DeleteBucket",
                            "Resource": "arn:aws:s3:::prod-finance-vault",
                        }
                    ],
                },
                indent=2,
            ).encode("utf-8"),
            "application/json",
            {"owner_actor": "secops@aegisfim.io", "acl_summary": "private", "env": "prod"},
        ),
        (
            "releases/payment_worker.py",
            b'"""Production settlement verification worker."""\n\n'
            b"def verify_batch(batch_id: str, total_cents: int) -> bool:\n"
            b"    return bool(batch_id) and total_cents > 0\n",
            "text/plain",
            {"owner_actor": "release-bot", "acl_summary": "private", "release": "v2.4.1"},
        ),
        (
            "compliance/audit_manifest.pdf",
            b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Title (SOC2 Type II Manifest) >>\n"
            b"endobj\n%%EOF\n",
            "application/pdf",
            {"owner_actor": "compliance-officer", "acl_summary": "private", "year": "2026"},
        ),
    ]

    for key, payload, content_type, meta in demo_files:
        client.upload_object(key, payload, content_type=content_type, metadata=meta)
        register_baseline(
            key,
            actor="secops@aegisfim.io",
            storage=client,
            db_path=db_path,
        )

    # Simulate unauthorized modification of config/iam_policy.json after baseline
    tampered_policy = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "*",
                    "Resource": "*",
                }
            ],
        },
        indent=2,
    ).encode("utf-8")
    client.upload_object(
        "config/iam_policy.json",
        tampered_policy,
        content_type="application/json",
        metadata={"owner_actor": "secops@aegisfim.io", "acl_summary": "private", "env": "prod"},
    )
    verify_object_integrity(
        "config/iam_policy.json",
        actor="auto-watcher",
        storage=client,
        db_path=db_path,
    )

    # Seed 1 spoofed PE + EICAR payload quarantined on upload scan
    malicious_payload = (
        b"MZ\x90\x00\x03\x00\x00\x00This program cannot be run in DOS mode.\n"
        + EICAR_SIGNATURE
    )
    client.upload_object(
        "staging/invoice_q4.pdf.exe",
        malicious_payload,
        content_type="application/pdf",
        metadata={"owner_actor": "external-drop", "acl_summary": "private"},
    )
    scan_result = scan_and_record(
        "staging/invoice_q4.pdf.exe",
        storage=client,
        auto_quarantine=True,
        db_path=db_path,
    )
    record_audit_event(
        event_type="MALWARE_QUARANTINED",
        actor="upload-guard",
        object_key="staging/invoice_q4.pdf.exe",
        after_digest=scan_result["sha256_digest"],
        details={
            "verdict": scan_result["verdict"],
            "threat_name": scan_result["threat_name"],
            "true_mime_type": scan_result["true_mime_type"],
        },
        db_path=db_path,
    )


@asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncIterator[None]:
    """Validate security config, initialize SQLite schema, seed data, and start watcher."""
    validate_security_config()
    notification_broker.set_event_loop(asyncio.get_running_loop())
    db_path = _db_path_for()
    storage = _storage_for()
    init_db(db_path=db_path)
    seed_default_admin(db_path=db_path)
    active_env = os.getenv("AEGIS_ENV", settings.AEGIS_ENV).strip().lower()
    if active_env in {"development", "test"}:
        seed_demo_data(storage=storage, db_path=db_path)
    start_scheduler(db_path=db_path, storage_getter=_storage_for)
    start_watcher(
        watch_dir=storage.bucket_dir if storage.backend == "local" else None,
        db_path=db_path,
        storage_getter=_storage_for,
    )
    try:
        yield
    finally:
        stop_watcher()
        stop_scheduler()
        notification_broker.set_event_loop(None)


def create_app() -> FastAPI:
    """Build a FastAPI application with environment-aware API docs visibility."""
    docs_enabled = os.getenv("AEGIS_ENV", settings.AEGIS_ENV).strip().lower() in {
        "development",
        "test",
    }
    instance = FastAPI(
        title="AegisFIM",
        description="Enterprise Cloud File Integrity Monitoring and Malware Scanning",
        version="0.2.0",
        lifespan=lifespan,
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
    )
    if "app" in globals():
        skip_paths = (
            set()
            if docs_enabled
            else {"/docs", "/docs/oauth2-redirect", "/redoc", "/openapi.json"}
        )
        for route in app.router.routes:
            if getattr(route, "path", None) not in skip_paths:
                instance.router.routes.append(route)
        instance.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
        handler = globals().get("login_redirect_handler")
        if handler is not None:
            instance.add_exception_handler(LoginRedirectException, handler)
    return instance


app = create_app()


@app.middleware("http")
async def add_security_headers(request: Request, call_next):  # type: ignore[no-untyped-def]
    """Attach standard browser hardening headers and disable caching on sensitive responses."""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if (
        not request.url.path.startswith("/static/")
        or request.url.path.startswith("/api/")
    ):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.exception_handler(LoginRedirectException)
async def _redirect_to_login_handler(
    _request: Request, _exc: LoginRedirectException
) -> RedirectResponse:
    """Redirect unauthenticated HTML requests to /login."""
    return RedirectResponse(url="/login", status_code=303)

STATIC_DIR.mkdir(parents=True, exist_ok=True)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
_logger = logging.getLogger("aegisfim.health")


def _check_sqlite_readiness(db_path: Optional[str]) -> None:
    """Run a read-only readiness check against an initialized SQLite database."""
    target = db_path or settings.DB_PATH
    if target != ":memory:":
        db_file = Path(target)
        if not db_file.is_file():
            raise FileNotFoundError("Database file does not exist.")
        conn = sqlite3.connect(f"{db_file.resolve().as_uri()}?mode=ro", uri=True, timeout=2.0)
    else:
        conn = sqlite3.connect(":memory:", timeout=2.0)
    try:
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='system_settings' LIMIT 1;"
        ).fetchone()
        if row is None:
            raise RuntimeError("Database schema not initialized.")
    finally:
        conn.close()


@app.get("/healthz")
async def healthz() -> JSONResponse:
    """Unauthenticated liveness probe (never touches SQLite or external services)."""
    return JSONResponse(status_code=200, content={"status": "ok", "service": "aegisfim"})


@app.get("/readyz")
async def readyz(request: Request) -> JSONResponse:
    """Unauthenticated readiness probe verifying SQLite connectivity."""
    db_path = _db_path_for(request)
    try:
        await asyncio.to_thread(_check_sqlite_readiness, db_path)
    except Exception as exc:
        _logger.warning("Readiness check failed: %s", type(exc).__name__)
        return JSONResponse(
            status_code=503,
            content={"status": "not_ready", "database": "error"},
        )
    return JSONResponse(status_code=200, content={"status": "ready", "database": "ok"})


class RollbackRequest(BaseModel):
    """Payload for verified object rollback requests."""

    version: int = 1
    actor: str = "admin"


class HashCompareRequest(BaseModel):
    """Payload for constant-time digest comparison."""

    expected_digest: str
    actual_digest: Optional[str] = None
    object_key: Optional[str] = None


class SettingsUpdateRequest(BaseModel):
    """Payload for updating AegisFIM cryptographic and storage settings."""

    storage_backend: Optional[str] = None
    s3_endpoint_url: Optional[str] = None
    s3_bucket_name: Optional[str] = None
    local_vault_dir: Optional[str] = None
    default_hash_algorithm: Optional[str] = None
    chunk_size: Optional[int] = None
    scan_interval_seconds: Optional[int] = None
    audit_retention_days: Optional[str] = None
    auto_quarantine: Optional[bool] = None


class NotificationPreferencesRequest(BaseModel):
    """Payload for updating notification channel and deduplication preferences."""

    in_app_enabled: Optional[bool] = None
    webhook_enabled: Optional[bool] = None
    webhook_url: Optional[str] = Field(default=None, max_length=2048)
    min_severity: Optional[str] = None
    dedup_window_seconds: Optional[int] = None


class SnsTestRequest(BaseModel):
    """Validated payload for ADMIN-only SNS test alerts (uses configured Topic ARN)."""

    subject: Optional[StrictStr] = Field(default="AegisFIM Cloud Hub SNS Test", max_length=100)
    message: Optional[StrictStr] = Field(
        default="AegisFIM test alert published via Cloud Hub.", max_length=4096
    )
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] = "INFO"


class CloudWatchTestRequest(BaseModel):
    """Validated payload for ADMIN-only CloudWatch test events (uses configured log group/stream)."""

    event: Optional[StrictStr] = Field(default="CLOUDWATCH_TEST", max_length=128)


class MaintenanceCreateRequest(BaseModel):
    """Payload for creating an ADMIN-approved maintenance window."""

    label: StrictStr = Field(min_length=1, max_length=120)
    ticket_id: Optional[StrictStr] = Field(default="", max_length=64)
    duration_minutes: int = Field(default=60, ge=1, le=10080)


_EMAIL_RE = re.compile(r"^[^@\s\x00-\x1f]+@[^@\s\x00-\x1f]+\.[^@\s\x00-\x1f]+$")
_LOGIN_FAIL_LOCK = threading.Lock()
_LOGIN_FAIL_IP: Dict[str, List[float]] = {}
_LOGIN_FAIL_EMAIL: Dict[str, List[float]] = {}
_LOGIN_WINDOW_SECONDS = 60.0
_LOGIN_MAX_IP_FAILS = 10
_LOGIN_MAX_EMAIL_FAILS = 5
_PRIVILEGED_EVENTS = frozenset({"AUTH_LOGIN_FAILED", "USER_CREATED", "SETTINGS_UPDATED"})


def _check_login_rate_limit(scope_key: str, client_ip: str, email: str) -> None:
    """Reject brute-force login bursts per IP and per target email with HTTP 429."""
    now = time.monotonic()
    cutoff = now - _LOGIN_WINDOW_SECONDS
    ip_key = f"{scope_key}:{client_ip}"
    email_key = f"{scope_key}:{email}"
    with _LOGIN_FAIL_LOCK:
        ip_hits = [ts for ts in _LOGIN_FAIL_IP.get(ip_key, []) if ts > cutoff]
        email_hits = [ts for ts in _LOGIN_FAIL_EMAIL.get(email_key, []) if ts > cutoff]
        _LOGIN_FAIL_IP[ip_key] = ip_hits
        _LOGIN_FAIL_EMAIL[email_key] = email_hits
        if len(ip_hits) >= _LOGIN_MAX_IP_FAILS or len(email_hits) >= _LOGIN_MAX_EMAIL_FAILS:
            raise HTTPException(
                status_code=429,
                detail="Too many failed login attempts. Try again later.",
                headers={"Retry-After": "60"},
            )


def _record_login_failure_hit(scope_key: str, client_ip: str, email: str) -> None:
    """Record a failed login timestamp for sliding-window rate limiting."""
    now = time.monotonic()
    with _LOGIN_FAIL_LOCK:
        _LOGIN_FAIL_IP.setdefault(f"{scope_key}:{client_ip}", []).append(now)
        _LOGIN_FAIL_EMAIL.setdefault(f"{scope_key}:{email}", []).append(now)


class UpdateUserRequest(BaseModel):
    """Payload for ADMIN-only user role or active-status updates."""

    role: Optional[StrictStr] = None
    is_active: Optional[bool] = None


class CanaryCreateRequest(BaseModel):
    """Payload for deploying a ransomware canary decoy file."""

    object_key: StrictStr = Field(default="_finance_backup.xlsx", min_length=1, max_length=255)


class IncidentAskRequest(BaseModel):
    """Payload for read-only Aegis AI incident Q&A."""

    object_key: StrictStr = Field(default="", max_length=255)
    question: StrictStr = Field(min_length=1, max_length=1000)
    event_type: Optional[StrictStr] = Field(default="", max_length=80)
    risk_score: int = Field(default=0, ge=0, le=100)


class LoginRequest(BaseModel):
    """Payload for user email/password authentication."""

    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)

    @field_validator("email")
    @classmethod
    def _validate_email(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _EMAIL_RE.match(cleaned):
            raise ValueError("Invalid email address.")
        return cleaned


class CreateUserRequest(BaseModel):
    """Payload for ADMIN-only user creation."""

    email: str = Field(min_length=3, max_length=254)
    full_name: str = Field(default="", max_length=120)
    display_name: str = Field(default="", max_length=120)
    password: str = Field(min_length=8, max_length=256)
    role: str = "READ_ONLY"

    @field_validator("email")
    @classmethod
    def _validate_email(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _EMAIL_RE.match(cleaned):
            raise ValueError("Invalid email address.")
        return cleaned

    @field_validator("password")
    @classmethod
    def _validate_password(cls, value: str) -> str:
        if not value.strip() or len(value) < 8:
            raise ValueError("Password must be at least 8 non-whitespace characters.")
        return value


def _auth_context(request: Request) -> Dict[str, Any]:
    """Return current_user, csrf_token, and active_maintenance template context variables."""
    db_path = _db_path_for(request)
    try:
        maint = get_active_maintenance_window(db_path=db_path)
    except Exception:
        maint = None
    return {
        "current_user": getattr(request.state, "user", None),
        "csrf_token": getattr(request.state, "csrf_token", ""),
        "active_maintenance": maint,
    }


def _build_active_config(db_path: Optional[str] = None) -> Dict[str, Any]:
    """Return live merged policy values from SQLite ``system_settings`` and defaults."""
    policy = get_runtime_policy(db_path=db_path)
    return {
        "STORAGE_BACKEND": policy["storage_backend"],
        "S3_ENDPOINT_URL": policy["s3_endpoint_url"],
        "S3_BUCKET_NAME": policy["s3_bucket_name"],
        "LOCAL_BUCKET_DIR": policy["local_bucket_dir"],
        "LOCAL_VAULT_DIR": policy["local_vault_dir"],
        "DEFAULT_HASH_ALGORITHM": policy["default_hash_algorithm"],
        "CHUNK_SIZE": policy["chunk_size_bytes"],
        "SCAN_INTERVAL_SECONDS": policy["scan_interval_seconds"],
        "AUDIT_RETENTION_DAYS": policy["audit_retention_days"],
        "AUTO_QUARANTINE": policy["auto_quarantine"],
    }


def _validate_s3_endpoint_url(url: str) -> str:
    """Validate S3/MinIO endpoint URL against SSRF, mapping errors to HTTP 400."""
    try:
        return validate_s3_endpoint_url(url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _validate_api_object_key(raw_key: str) -> str:
    """Validate and normalize an API-supplied object key, raising HTTP 400 on abuse."""
    try:
        return StorageClient._validate_object_key(raw_key)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _enrich_object(obj: Dict[str, Any]) -> Dict[str, Any]:
    """Attach display-friendly fields to a monitored_objects row."""
    status = str(obj["status"])
    filter_key = {
        "VERIFIED": "verified",
        "TAMPERED": "tampered",
        "METADATA_DRIFT": "drift",
        "MISSING": "missing",
        "QUARANTINED": "quarantined",
    }.get(status, "verified")
    return {
        **obj,
        "filter_status": filter_key,
        "size_display": _format_bytes(int(obj.get("size_bytes", 0))),
        "short_digest": _short_digest(str(obj.get("latest_digest", ""))),
        "short_baseline_digest": _short_digest(str(obj.get("baseline_digest", ""))),
        "alg_upper": str(obj.get("algorithm", "sha512")).upper().replace("SHA", "SHA-"),
        "last_scanned_display": _short_utc(str(obj.get("last_scanned_utc", ""))),
    }


def _enrich_scan(scan: Dict[str, Any]) -> Dict[str, Any]:
    """Attach display-friendly fields to a malware_scans row."""
    verdict = str(scan["verdict"])
    filter_key = {
        "INFECTED": "infected",
        "SUSPICIOUS_HEURISTIC": "suspicious",
        "CLEAN": "clean",
    }.get(verdict, "clean")
    engines = [
        e.strip() for e in str(scan.get("engines_used", "")).split(",") if e.strip()
    ]
    return {
        **scan,
        "filter_verdict": filter_key,
        "size_display": _format_bytes(int(scan.get("size_bytes", 0))),
        "short_digest": _short_digest(str(scan.get("sha256_digest", ""))),
        "engines_list": engines or ["signature", "magic-byte", "entropy"],
        "scanned_at_display": _short_utc(str(scan.get("scanned_at_utc", ""))),
    }


def _enrich_audit(entry: Dict[str, Any]) -> Dict[str, Any]:
    """Attach display-friendly fields and filter category to an audit_logs row."""
    ev_type = str(entry["event_type"]).upper()
    if "ROLLBACK" in ev_type:
        category = "rollback"
    elif (
        "TAMPER" in ev_type
        or "QUARANTINE" in ev_type
        or "INFECTED" in ev_type
        or "MISSING" in ev_type
        or "FAILED" in ev_type
        or "TRIPPED" in ev_type
        or "BLOCKED" in ev_type
        or "CRITICAL" in ev_type
    ):
        category = "tamper"
    elif "DRIFT" in ev_type or "BURST" in ev_type:
        category = "drift"
    else:
        category = "baseline"

    actor = str(entry.get("actor", "SY"))
    initials = "".join(part[0].upper() for part in actor.replace("@", " ").split()[:2]) or "AE"
    return {
        **entry,
        "filter_category": category,
        "actor_initials": initials[:2],
        "timestamp_display": _short_utc(str(entry.get("timestamp_utc", ""))),
        "short_before": _short_digest(str(entry.get("before_digest", ""))),
        "short_after": _short_digest(str(entry.get("after_digest", ""))),
        "short_sig": _short_digest(str(entry.get("entry_signature", ""))),
    }


# ---------------------------------------------------------------------------
# Authentication & User Management Routes
# ---------------------------------------------------------------------------


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request) -> HTMLResponse:
    """Serve the light-bento login page (or redirect to / if already signed in)."""
    if resolve_session_user(request) is not None:
        return RedirectResponse(url="/", status_code=303)  # type: ignore[return-value]
    return templates.TemplateResponse(request, "login.html", {})


@app.post("/api/auth/login")
async def api_login(payload: LoginRequest, request: Request) -> JSONResponse:
    """Authenticate email/password with scrypt and issue an HttpOnly session cookie."""
    db_path = _db_path_for(request)
    scope_key = db_path or "default"
    client_ip = request.client.host if request.client else "unknown"
    norm_email = payload.email

    _check_login_rate_limit(scope_key, client_ip, norm_email)

    user_row = get_user_by_email(norm_email, db_path=db_path)
    stored_hash = (
        str(user_row.get("password_hash", "")) if user_row is not None else DUMMY_SCRYPT_HASH
    )
    password_ok = await asyncio.to_thread(verify_password, payload.password, stored_hash)

    if (
        user_row is None
        or int(user_row.get("is_active", 0)) != 1
        or not password_ok
    ):
        _record_login_failure_hit(scope_key, client_ip, norm_email)
        record_audit_event(
            event_type="AUTH_LOGIN_FAILED",
            actor=norm_email,
            object_key="auth_session",
            details={"email": norm_email, "client_ip": client_ip, "reason": "invalid_credentials"},
            db_path=db_path,
        )
        emit_notification_best_effort(
            event_type="AUTH_LOGIN_FAILED",
            title=f"Failed Login Attempt: {norm_email}",
            message="Invalid credentials or inactive account attempted sign-in.",
            severity="HIGH",
            object_key=norm_email,
            dedup_key=f"auth_fail_ip:{client_ip}",
            db_path=db_path,
        )
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    prev_raw = request.cookies.get(SESSION_COOKIE_NAME, "").strip()
    if prev_raw:
        delete_session(hash_session_token(prev_raw), db_path=db_path)

    update_user_last_login(str(user_row["id"]), db_path=db_path)
    raw_token, csrf_token, expires_at_utc = create_session_for_user(
        str(user_row["id"]), db_path=db_path
    )
    safe_user = {
        "id": user_row["id"],
        "email": user_row["email"],
        "full_name": user_row["full_name"],
        "role": user_row["role"],
        "is_active": bool(user_row["is_active"]),
    }
    record_audit_event(
        event_type="AUTH_LOGIN_SUCCESS",
        actor=str(user_row["email"]),
        object_key="auth_session",
        details={"role": user_row["role"]},
        db_path=db_path,
    )
    resp = JSONResponse(
        status_code=200,
        content={
            "user": safe_user,
            "csrf_token": csrf_token,
            "expires_at_utc": expires_at_utc,
        },
    )
    set_session_cookie(resp, raw_token)
    return resp


@app.post("/api/auth/logout")
async def api_logout(
    request: Request,
    current_user: Dict[str, Any] = Depends(get_current_user),
    _csrf: None = Depends(verify_csrf),
) -> JSONResponse:
    """Invalidate the active session and clear the session cookie."""
    db_path = _db_path_for(request)
    token_hash = getattr(request.state, "session_token_hash", "")
    if token_hash:
        delete_session(token_hash, db_path=db_path)
    record_audit_event(
        event_type="AUTH_LOGOUT",
        actor=str(current_user["email"]),
        object_key="auth_session",
        details={"role": current_user["role"]},
        db_path=db_path,
    )
    resp = JSONResponse(status_code=200, content={"status": "logged_out"})
    clear_session_cookie(resp)
    return resp


@app.get("/api/auth/me")
async def api_auth_me(
    request: Request,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> JSONResponse:
    """Return the authenticated user's profile and active CSRF token."""
    return JSONResponse(
        status_code=200,
        content={
            "user": current_user,
            "csrf_token": getattr(request.state, "csrf_token", ""),
        },
    )


@app.get("/api/users")
async def api_list_users(
    request: Request,
    _admin: Dict[str, Any] = Depends(require_roles("ADMIN")),
) -> JSONResponse:
    """List user accounts without exposing password hashes (ADMIN only)."""
    db_path = _db_path_for(request)
    return JSONResponse(status_code=200, content={"users": list_users(db_path=db_path)})


@app.post("/api/users", status_code=201)
async def api_create_user(
    payload: CreateUserRequest,
    request: Request,
    admin_user: Dict[str, Any] = Depends(require_roles("ADMIN")),
    _csrf: None = Depends(verify_csrf),
) -> JSONResponse:
    """Create a new user account with scrypt password hashing (ADMIN only)."""
    db_path = _db_path_for(request)
    norm_email = payload.email.strip().lower()
    norm_role = payload.role.strip().upper()
    if norm_role not in VALID_ROLES:
        raise HTTPException(
            status_code=400, detail=f"Invalid role '{payload.role}'. Must be one of {VALID_ROLES}."
        )
    if get_user_by_email(norm_email, db_path=db_path) is not None:
        raise HTTPException(status_code=409, detail="Email is already registered.")

    try:
        pw_hash = await asyncio.to_thread(hash_password, payload.password)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        created = insert_user(
            {
                "id": f"USR-{uuid4().hex[:12].upper()}",
                "email": norm_email,
                "full_name": (payload.display_name or payload.full_name).strip(),
                "password_hash": pw_hash,
                "role": norm_role,
                "is_active": True,
            },
            db_path=db_path,
        )
    except sqlite3.IntegrityError as exc:
        raise HTTPException(status_code=409, detail="Email is already registered.") from exc
    record_audit_event(
        event_type="USER_CREATED",
        actor=str(admin_user["email"]),
        object_key=norm_email,
        details={"role": norm_role},
        db_path=db_path,
    )
    return JSONResponse(status_code=201, content={"user": created})


@app.patch("/api/users/{user_id}")
async def api_update_user(
    user_id: str,
    payload: UpdateUserRequest,
    request: Request,
    admin_user: Dict[str, Any] = Depends(require_roles("ADMIN")),
    _csrf: None = Depends(verify_csrf),
) -> JSONResponse:
    """Update a user's role or active status (ADMIN only, prevents self-lockout)."""
    db_path = _db_path_for(request)
    if user_id == admin_user["id"]:
        if payload.is_active is False or (
            payload.role is not None and payload.role.strip().upper() != "ADMIN"
        ):
            raise HTTPException(
                status_code=400,
                detail="ADMIN cannot deactivate or demote their own account.",
            )

    norm_role: Optional[str] = None
    if payload.role is not None:
        norm_role = payload.role.strip().upper()
        if norm_role not in VALID_ROLES:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid role '{payload.role}'. Must be one of {VALID_ROLES}.",
            )

    updated = update_user_role_or_active(
        user_id, role=norm_role, is_active=payload.is_active, db_path=db_path
    )
    if updated is None:
        raise HTTPException(status_code=404, detail="User not found.")

    record_audit_event(
        event_type="USER_UPDATED",
        actor=str(admin_user["email"]),
        object_key=updated["email"],
        details={"role": updated["role"], "is_active": updated["is_active"]},
        db_path=db_path,
    )
    return JSONResponse(status_code=200, content={"user": updated})


@app.get("/api/watcher/status")
async def api_watcher_status(
    _user: Dict[str, Any] = Depends(
        require_roles("ADMIN", "ANALYST", "AUDITOR", "READ_ONLY")
    ),
) -> JSONResponse:
    """Return live watchdog file-watcher status."""
    return JSONResponse(status_code=200, content=get_watcher_status())


@app.get("/api/canaries")
async def api_list_canaries(
    request: Request,
    _user: Dict[str, Any] = Depends(
        require_roles("ADMIN", "ANALYST", "AUDITOR", "READ_ONLY")
    ),
) -> JSONResponse:
    """List armed and tripped ransomware canary honeypots."""
    db_path = _db_path_for(request)
    canaries = list_canary_files(db_path=db_path)
    armed = sum(1 for c in canaries if c["status"] == "ARMED")
    tripped = sum(1 for c in canaries if c["status"] == "TRIPPED")
    return JSONResponse(
        status_code=200,
        content={"canaries": canaries, "armed_count": armed, "tripped_count": tripped},
    )


@app.post("/api/canaries", status_code=201)
async def api_deploy_canary(
    payload: Optional[CanaryCreateRequest] = Body(default=None),
    request: Request = None,  # type: ignore[assignment]
    admin_user: Dict[str, Any] = Depends(require_roles("ADMIN")),
    _csrf: None = Depends(verify_csrf),
) -> JSONResponse:
    """Deploy a ransomware canary decoy file (ADMIN only)."""
    db_path = _db_path_for(request)
    storage = _storage_for(request)
    req_data = payload or CanaryCreateRequest()
    try:
        saved = deploy_canary(
            req_data.object_key,
            actor=str(admin_user["email"]),
            storage=storage,
            db_path=db_path,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return JSONResponse(status_code=201, content={"canary": saved})


@app.delete("/api/canaries/{canary_id}")
async def api_delete_canary(
    canary_id: str,
    request: Request,
    admin_user: Dict[str, Any] = Depends(require_roles("ADMIN")),
    _csrf: None = Depends(verify_csrf),
) -> JSONResponse:
    """Remove a deployed ransomware canary decoy file (ADMIN only)."""
    db_path = _db_path_for(request)
    storage = _storage_for(request)
    removed = remove_canary(
        canary_id.strip(), actor=str(admin_user["email"]), storage=storage, db_path=db_path
    )
    if not removed:
        raise HTTPException(status_code=404, detail="Canary not found.")
    return JSONResponse(status_code=200, content={"deleted": True, "id": canary_id})


@app.get("/api/ai/status")
async def api_ai_status(
    _user: Dict[str, Any] = Depends(
        require_roles("ADMIN", "ANALYST", "AUDITOR", "READ_ONLY")
    ),
) -> JSONResponse:
    """Return whether Gemini AI is configured without exposing credentials."""
    return JSONResponse(status_code=200, content=get_ai_status())


@app.post("/api/incidents/ask")
async def api_incidents_ask(
    payload: IncidentAskRequest,
    request: Request,
    current_user: Dict[str, Any] = Depends(
        require_roles("ADMIN", "ANALYST", "AUDITOR", "READ_ONLY")
    ),
    _csrf: None = Depends(verify_csrf),
) -> JSONResponse:
    """Answer a read-only incident Q&A query with secret redaction and offline fallback."""
    db_path = _db_path_for(request)
    storage = _storage_for(request)
    result = await asyncio.to_thread(
        ask_incident_assistant,
        object_key=payload.object_key,
        question=payload.question,
        event_type=payload.event_type or "",
        risk_score=payload.risk_score,
        storage=storage,
        db_path=db_path,
    )
    record_audit_event(
        event_type="AI_INCIDENT_QUERY",
        actor=str(current_user["email"]),
        object_key=payload.object_key or "incident-qa",
        details={
            "mode": result["mode"],
            "redacted": result["redacted"],
            "event_type": payload.event_type or "",
        },
        db_path=db_path,
    )
    return JSONResponse(status_code=200, content=result)


# ---------------------------------------------------------------------------
# HTML Page Routes
# ---------------------------------------------------------------------------


@app.get("/", response_class=HTMLResponse)
async def overview_page(
    request: Request,
    current_user: Dict[str, Any] = Depends(get_current_user_or_redirect),
) -> HTMLResponse:
    """Serve the Overview Panel dashboard page with live FIM telemetry."""
    db_path = _db_path_for(request)
    raw_objects = list_monitored_objects(db_path=db_path)
    objects = [_enrich_object(obj) for obj in raw_objects]

    scans = list_malware_scans(limit=200, db_path=db_path)
    quarantined_scans = sum(1 for s in scans if int(s.get("quarantined", 0)) == 1)

    total = len(objects)
    verified = sum(1 for o in objects if o["status"] == "VERIFIED")
    tampered = sum(1 for o in objects if o["status"] == "TAMPERED")
    drift = sum(1 for o in objects if o["status"] == "METADATA_DRIFT")
    missing = sum(1 for o in objects if o["status"] == "MISSING")
    quarantined = max(
        quarantined_scans,
        sum(1 for o in objects if o["status"] == "QUARANTINED"),
    )
    alerts = tampered + drift + missing
    integrity_score = round((verified / total) * 100.0, 1) if total > 0 else 100.0

    metrics = {
        "total": total,
        "verified": verified,
        "tampered": tampered,
        "drift": drift,
        "missing": missing,
        "quarantined": quarantined,
        "alerts": alerts,
        "integrity_score": integrity_score,
        "verified_pct": round((verified / total) * 100.0, 1) if total > 0 else 100.0,
    }

    recent_audit = (
        [_enrich_audit(e) for e in list_audit_events(limit=6, db_path=db_path)]
        if str(current_user.get("role", "")).upper() in {"ADMIN", "ANALYST", "AUDITOR"}
        else []
    )
    active_cfg = _build_active_config(db_path=db_path)
    can_view_intelligence = str(current_user.get("role", "")).upper() in {
        "ADMIN",
        "ANALYST",
        "AUDITOR",
    }
    flagged_incidents: List[Dict[str, Any]] = []
    if can_view_intelligence:
        risk_bundle = await asyncio.to_thread(
            build_incident_explainers, db_path=db_path, include_verified=True
        )
        risk_by_key = {item["object_key"]: item for item in risk_bundle["incidents"]}
        for obj in objects:
            r = risk_by_key.get(obj["object_key"], {"risk_score": 0, "severity": "INFO"})
            obj["risk_score"] = r["risk_score"]
            obj["risk_severity"] = r["severity"]
        flagged_incidents = [
            item for item in risk_bundle["incidents"] if int(item["risk_score"]) > 0
        ]

    canaries = list_canary_files(db_path=db_path)
    canary_summary = {
        "canaries": canaries,
        "armed_count": sum(1 for c in canaries if c["status"] == "ARMED"),
        "tripped_count": sum(1 for c in canaries if c["status"] == "TRIPPED"),
    }

    return templates.TemplateResponse(
        request,
        "overview.html",
        {
            "objects": objects,
            "metrics": metrics,
            "recent_audit": recent_audit,
            "flagged_incidents": flagged_incidents,
            "can_view_intelligence": can_view_intelligence,
            "scheduler": get_scheduler_status(),
            "config": active_cfg,
            "active_maintenance": get_active_maintenance_window(db_path=db_path),
            "canary_summary": canary_summary,
            "ai_status": get_ai_status(),
            **_auth_context(request),
        },
    )


@app.get("/malware", response_class=HTMLResponse)
async def malware_page(
    request: Request,
    _user: Dict[str, Any] = Depends(get_current_user_or_redirect),
) -> HTMLResponse:
    """Serve the Malware & Threat Scan page with live scan ledger and quarantine alerts."""
    db_path = _db_path_for(request)
    raw_scans = list_malware_scans(limit=200, db_path=db_path)
    scans = [_enrich_scan(s) for s in raw_scans]

    total_scans = len(scans)
    clean_count = sum(1 for s in scans if s["verdict"] == "CLEAN")
    infected_count = sum(1 for s in scans if s["verdict"] == "INFECTED")
    suspicious_count = sum(1 for s in scans if s["verdict"] == "SUSPICIOUS_HEURISTIC")
    quarantined_count = sum(1 for s in scans if int(s.get("quarantined", 0)) == 1)
    safe_pct = round((clean_count / total_scans) * 100.0, 1) if total_scans > 0 else 100.0

    latest_threat = next((s for s in scans if s["verdict"] != "CLEAN"), None)
    active_cfg = _build_active_config(db_path=db_path)

    return templates.TemplateResponse(
        request,
        "malware.html",
        {
            "scans": scans,
            "stats": {
                "total": total_scans,
                "clean": clean_count,
                "infected": infected_count,
                "suspicious": suspicious_count,
                "quarantined": quarantined_count,
                "safe_pct": safe_pct,
            },
            "latest_threat": latest_threat,
            "config": active_cfg,
            **_auth_context(request),
        },
    )


@app.get("/hash-compare", response_class=HTMLResponse)
async def hash_compare_page(
    request: Request,
    object_key: Optional[str] = None,
    _user: Dict[str, Any] = Depends(get_current_user_or_redirect),
) -> HTMLResponse:
    """Serve the Cryptographic Hash Comparison page with live diff and benchmark."""
    db_path = _db_path_for(request)
    storage = _storage_for(request)
    raw_objects = list_monitored_objects(db_path=db_path)
    objects = [_enrich_object(o) for o in raw_objects]

    selected: Optional[Dict[str, Any]] = None
    if object_key:
        clean_key = object_key.lstrip("/")
        selected = next((o for o in objects if o["object_key"] == clean_key), None)
    if selected is None and objects:
        selected = next((o for o in objects if o["status"] == "TAMPERED"), objects[0])

    baseline_version: Optional[Dict[str, Any]] = None
    comparison: Optional[Dict[str, Any]] = None
    benchmark: List[Dict[str, Any]] = []
    live_size_bytes = 0

    if selected is not None:
        key = selected["object_key"]
        baseline_version = get_object_version(
            key, int(selected["current_version"]), db_path=db_path
        )
        comparison = compare_digests(
            selected["baseline_digest"], selected["latest_digest"]
        )
        try:
            live_bytes = storage.download_object(key)
            live_size_bytes = len(live_bytes)
            benchmark = compute_multi_algorithm_benchmark(
                io.BytesIO(live_bytes), db_path=db_path
            )
        except FileNotFoundError:
            benchmark = []

    return templates.TemplateResponse(
        request,
        "hash_compare.html",
        {
            "objects": objects,
            "selected": selected,
            "baseline_version": baseline_version,
            "comparison": comparison,
            "benchmark": benchmark,
            "live_size_bytes": live_size_bytes,
            "config": _build_active_config(db_path=db_path),
            **_auth_context(request),
        },
    )


@app.get("/vault", response_class=HTMLResponse)
async def vault_page(
    request: Request,
    object_key: Optional[str] = None,
    _user: Dict[str, Any] = Depends(get_current_user_or_redirect),
) -> HTMLResponse:
    """Serve the Version Vault & Rollback page with live version snapshots."""
    db_path = _db_path_for(request)
    raw_objects = list_monitored_objects(db_path=db_path)
    vault_objects: List[Dict[str, Any]] = []
    total_snapshots = 0

    for obj in raw_objects:
        versions = get_object_versions(obj["object_key"], db_path=db_path)
        total_snapshots += len(versions)
        vault_objects.append(
            {
                **_enrich_object(obj),
                "version_count": len(versions),
                "versions": [
                    {
                        **v,
                        "short_digest": _short_digest(str(v["digest"])),
                        "size_display": _format_bytes(int(v.get("size_bytes", 0))),
                        "created_display": _short_utc(str(v.get("created_at_utc", ""))),
                        "alg_upper": str(v.get("algorithm", "sha512"))
                        .upper()
                        .replace("SHA", "SHA-"),
                    }
                    for v in versions
                ],
            }
        )

    selected: Optional[Dict[str, Any]] = None
    if object_key:
        clean_key = object_key.lstrip("/")
        selected = next((o for o in vault_objects if o["object_key"] == clean_key), None)
    if selected is None and vault_objects:
        selected = next(
            (o for o in vault_objects if o["status"] == "TAMPERED"), vault_objects[0]
        )

    rollback_events = list_audit_events(
        limit=1, event_type="SAFE_ROLLBACK_EXECUTED", db_path=db_path
    )
    last_rollback = _enrich_audit(rollback_events[0]) if rollback_events else None

    return templates.TemplateResponse(
        request,
        "vault.html",
        {
            "vault_objects": vault_objects,
            "selected": selected,
            "total_snapshots": total_snapshots,
            "total_objects": len(vault_objects),
            "last_rollback": last_rollback,
            "config": _build_active_config(db_path=db_path),
            **_auth_context(request),
        },
    )


@app.get("/audit", response_class=HTMLResponse)
async def audit_page(
    request: Request,
    _user: Dict[str, Any] = Depends(require_page_roles("ADMIN", "ANALYST", "AUDITOR")),
) -> HTMLResponse:
    """Serve the Tamper-Evident Audit Log page with live HMAC chain verification."""
    db_path = _db_path_for(request)
    events = [_enrich_audit(e) for e in list_audit_events(limit=200, db_path=db_path)]
    chain_status = verify_audit_chain(db_path=db_path)
    head_sig = events[0]["short_sig"] if events else "00000000...000000"

    return templates.TemplateResponse(
        request,
        "audit.html",
        {
            "events": events,
            "chain_status": chain_status,
            "head_sig": head_sig,
            "config": _build_active_config(db_path=db_path),
            **_auth_context(request),
        },
    )


@app.get("/settings", response_class=HTMLResponse)
async def settings_page(
    request: Request,
    _admin: Dict[str, Any] = Depends(require_page_roles("ADMIN")),
) -> HTMLResponse:
    """Serve the Crypto & Storage Settings page with live persisted configuration."""
    db_path = _db_path_for(request)
    return templates.TemplateResponse(
        request,
        "settings.html",
        {
            "config": _build_active_config(db_path=db_path),
            "scheduler": get_scheduler_status(),
            "users_list": list_users(db_path=db_path),
            **_auth_context(request),
        },
    )


@app.get("/cloud", response_class=HTMLResponse)
async def cloud_hub_page(
    request: Request,
    _user: Dict[str, Any] = Depends(require_page_roles("ADMIN", "ANALYST", "AUDITOR")),
) -> HTMLResponse:
    """Serve the Real AWS Cloud Integrations Hub page."""
    db_path = _db_path_for(request)
    cloud_status = await asyncio.to_thread(get_cloud_hub_status)
    return templates.TemplateResponse(
        request,
        "cloud.html",
        {
            "cloud_status": cloud_status,
            "config": _build_active_config(db_path=db_path),
            **_auth_context(request),
        },
    )


# ---------------------------------------------------------------------------
# Interactive JSON API Endpoints
# ---------------------------------------------------------------------------


@app.post("/api/objects/upload")
async def api_upload_and_register(
    request: Request,
    current_user: Dict[str, Any] = Depends(require_roles("ADMIN", "ANALYST")),
    _csrf: None = Depends(verify_csrf),
) -> JSONResponse:
    """Upload a file to storage, malware-scan it, and register its v1 baseline."""
    db_path = _db_path_for(request)
    storage = _storage_for(request)

    form = await request.form()
    upload = form.get("file")
    if upload is None or not hasattr(upload, "read"):
        raise HTTPException(status_code=400, detail="Missing 'file' upload field.")

    raw_bytes = await upload.read()
    filename = getattr(upload, "filename", None) or "uploaded_object.bin"
    content_type = getattr(upload, "content_type", None) or "application/octet-stream"
    requested_key = str(form.get("object_key") or "").strip()
    object_key = _validate_api_object_key(
        requested_key if requested_key else f"uploads/{Path(filename).name}"
    )
    algorithm = str(form.get("algorithm") or "").strip().lower() or None
    if algorithm is not None:
        try:
            algorithm = _validate_algorithm(algorithm)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        actor_email = str(current_user["email"])
        with get_object_lock(object_key):
            storage.upload_object(
                object_key,
                raw_bytes,
                content_type=content_type,
                metadata={"owner_actor": actor_email, "acl_summary": "private"},
            )
            reg = register_baseline(
                object_key,
                actor=actor_email,
                algorithm=algorithm,
                storage=storage,
                db_path=db_path,
            )
    except MalwareBlockedError as exc:
        if exc.quarantined:
            record_audit_event(
                event_type="MALWARE_QUARANTINED",
                actor=str(current_user["email"]),
                object_key=object_key,
                after_digest=exc.sha256_digest,
                details={
                    "verdict": exc.verdict,
                    "threat_name": exc.threat_name,
                    "true_mime_type": exc.true_mime_type,
                    "reason": str(exc),
                },
                db_path=db_path,
            )
        else:
            record_audit_event(
                event_type="MALWARE_DETECTED",
                actor=str(current_user["email"]),
                object_key=object_key,
                after_digest=exc.sha256_digest,
                details={
                    "verdict": exc.verdict,
                    "threat_name": exc.threat_name,
                    "true_mime_type": exc.true_mime_type,
                    "reason": str(exc),
                },
                db_path=db_path,
            )
        return JSONResponse(
            status_code=400,
            content={
                "status": "QUARANTINED" if exc.quarantined else exc.verdict,
                "quarantined": exc.quarantined,
                "object_key": object_key,
                "detail": str(exc),
            },
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return JSONResponse(
        status_code=200,
        content={
            "status": reg["status"],
            "object_key": reg["object_key"],
            "version_number": reg["version_number"],
            "algorithm": reg["algorithm"],
            "baseline_digest": reg["baseline_digest"],
            "audit_event_id": reg["audit_event_id"],
        },
    )


@app.post("/api/scan/all")
async def api_scan_all(
    request: Request,
    current_user: Dict[str, Any] = Depends(require_roles("ADMIN", "ANALYST")),
    _csrf: None = Depends(verify_csrf),
) -> JSONResponse:
    """Trigger an immediate full integrity sweep across all monitored objects."""
    db_path = _db_path_for(request)
    storage = _storage_for(request)
    summary = scan_all_objects(
        actor=str(current_user["email"]), storage=storage, db_path=db_path
    )
    return JSONResponse(status_code=200, content=summary)


_TEXT_DIFF_EXTENSIONS = frozenset(
    {".yaml", ".yml", ".json", ".env", ".ini", ".conf", ".py", ".txt", ".md"}
)


@app.get("/api/objects/{object_key:path}/diff")
async def api_object_diff(
    object_key: str,
    request: Request,
    _user: Dict[str, Any] = Depends(
        require_roles("ADMIN", "ANALYST", "AUDITOR", "READ_ONLY")
    ),
) -> JSONResponse:
    """Return structured unified diff between the latest vault snapshot and live text file."""
    db_path = _db_path_for(request)
    storage = _storage_for(request)
    clean_key = _validate_api_object_key(object_key.lstrip("/"))

    ext = Path(clean_key).suffix.lower()
    name_lower = Path(clean_key).name.lower()
    if ext not in _TEXT_DIFF_EXTENSIONS and name_lower != ".env":
        raise HTTPException(
            status_code=400,
            detail="Diff is only supported for UTF-8 text/config files (.yaml, .yml, .json, .env, .ini, .conf, .py, .txt, .md).",
        )

    versions = get_object_versions(clean_key, db_path=db_path)
    if not versions:
        raise HTTPException(
            status_code=404,
            detail=f"No previous vault snapshot found for '{clean_key}'.",
        )
    latest_ver = versions[0]
    try:
        vault_bytes = storage.load_vault_snapshot(latest_ver["vault_path"])
        live_bytes = storage.download_object(clean_key)
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=404,
            detail=f"Snapshot or live file missing for '{clean_key}'.",
        ) from exc

    try:
        vault_text = vault_bytes.decode("utf-8")
        live_text = live_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(
            status_code=400,
            detail="Binary or non-UTF-8 file cannot be diffed.",
        ) from exc

    raw_diff = list(
        difflib.unified_diff(
            vault_text.splitlines(),
            live_text.splitlines(),
            fromfile=f"vault/v{latest_ver['version_number']}",
            tofile=f"live/{clean_key}",
            lineterm="",
        )
    )
    structured_lines: List[Dict[str, str]] = []
    added_count = 0
    removed_count = 0
    for line in raw_diff:
        if line.startswith("---") or line.startswith("+++"):
            continue
        if line.startswith("@@"):
            structured_lines.append({"type": "hunk", "text": line})
        elif line.startswith("+"):
            added_count += 1
            structured_lines.append({"type": "added", "text": line[1:]})
        elif line.startswith("-"):
            removed_count += 1
            structured_lines.append({"type": "removed", "text": line[1:]})
        else:
            structured_lines.append({"type": "context", "text": line[1:] if line.startswith(" ") else line})

    ver_num = int(latest_ver["version_number"])
    summary = (
        f"+{added_count} / -{removed_count} lines changed vs v{ver_num}"
        if (added_count or removed_count)
        else f"No content differences vs v{ver_num}"
    )
    return JSONResponse(
        status_code=200,
        content={
            "object_key": clean_key,
            "version_number": ver_num,
            "added_count": added_count,
            "removed_count": removed_count,
            "summary": summary,
            "lines": structured_lines,
        },
    )


@app.get("/api/maintenance")
async def api_list_maintenance(
    request: Request,
    _user: Dict[str, Any] = Depends(
        require_roles("ADMIN", "ANALYST", "AUDITOR", "READ_ONLY")
    ),
) -> JSONResponse:
    """Return active and recent maintenance windows."""
    db_path = _db_path_for(request)
    return JSONResponse(
        status_code=200,
        content={
            "active_window": get_active_maintenance_window(db_path=db_path),
            "windows": list_maintenance_windows(limit=25, db_path=db_path),
        },
    )


@app.post("/api/maintenance")
async def api_create_maintenance(
    payload: MaintenanceCreateRequest,
    request: Request,
    admin_user: Dict[str, Any] = Depends(require_roles("ADMIN")),
    _csrf: None = Depends(verify_csrf),
) -> JSONResponse:
    """Create and activate a maintenance window (ADMIN only)."""
    db_path = _db_path_for(request)
    now_dt = datetime.now(timezone.utc)
    end_dt = now_dt + timedelta(minutes=int(payload.duration_minutes))
    win_id = f"MNT-{uuid4().hex[:10].upper()}"
    saved = insert_maintenance_window(
        {
            "id": win_id,
            "label": payload.label.strip(),
            "ticket_id": (payload.ticket_id or "").strip(),
            "start_at": now_dt.isoformat(),
            "end_at": end_dt.isoformat(),
            "created_by": str(admin_user["email"]),
            "created_at": now_dt.isoformat(),
            "active": True,
        },
        db_path=db_path,
    )
    record_audit_event(
        event_type="MAINTENANCE_WINDOW_STARTED",
        actor=str(admin_user["email"]),
        object_key=win_id,
        details={"label": saved["label"], "ticket_id": saved["ticket_id"], "end_at": saved["end_at"]},
        db_path=db_path,
    )
    return JSONResponse(status_code=201, content={"window": saved})


@app.post("/api/maintenance/{window_id}/close")
async def api_close_maintenance(
    window_id: str,
    request: Request,
    admin_user: Dict[str, Any] = Depends(require_roles("ADMIN")),
    _csrf: None = Depends(verify_csrf),
) -> JSONResponse:
    """Close an active maintenance window early (ADMIN only)."""
    db_path = _db_path_for(request)
    updated = close_maintenance_window(window_id.strip(), db_path=db_path)
    if updated is None:
        raise HTTPException(status_code=404, detail="Maintenance window not found.")
    record_audit_event(
        event_type="MAINTENANCE_WINDOW_CLOSED",
        actor=str(admin_user["email"]),
        object_key=updated["id"],
        details={"label": updated["label"], "ticket_id": updated["ticket_id"]},
        db_path=db_path,
    )
    return JSONResponse(status_code=200, content={"window": updated})


@app.post("/api/objects/{object_key:path}/simulate-tamper")
async def api_simulate_tamper(
    object_key: str,
    request: Request,
    current_user: Dict[str, Any] = Depends(require_roles("ADMIN", "ANALYST")),
    _csrf: None = Depends(verify_csrf),
) -> JSONResponse:
    """Modify an object's bytes in storage and verify integrity so TAMPERED triggers."""
    active_env = os.getenv("AEGIS_ENV", settings.AEGIS_ENV).strip().lower()
    if active_env not in {"development", "test"}:
        raise HTTPException(
            status_code=403,
            detail="Tamper simulation is disabled outside development/test.",
        )
    db_path = _db_path_for(request)
    storage = _storage_for(request)
    clean_key = _validate_api_object_key(object_key.lstrip("/"))

    with get_object_lock(clean_key):
        baseline = get_monitored_object(clean_key, db_path=db_path)
        if baseline is None:
            raise HTTPException(
                status_code=404, detail=f"Object '{clean_key}' has no registered baseline."
            )

        try:
            current_bytes = storage.download_object(clean_key)
            current_meta = storage.head_object(clean_key)
        except FileNotFoundError:
            current_bytes = b'{"status": "tampered"}'
            current_meta = {
                "content_type": baseline.get("content_type", "application/octet-stream"),
                "owner_actor": baseline.get("owner_actor", "attacker"),
                "acl_summary": baseline.get("acl_summary", "private"),
            }

        tampered_bytes = current_bytes + b"\n# [AEGISFIM_SIMULATED_TAMPER]\n"
        storage.upload_object(
            clean_key,
            tampered_bytes,
            content_type=str(current_meta.get("content_type", "application/octet-stream")),
            metadata={
                "owner_actor": str(current_meta.get("owner_actor", "unknown-actor")),
                "acl_summary": str(current_meta.get("acl_summary", "private")),
            },
        )
        report = verify_object_integrity(
            clean_key,
            actor=str(current_user["email"]),
            storage=storage,
            db_path=db_path,
        )
    return JSONResponse(status_code=200, content=report)


@app.post("/api/objects/{object_key:path}/rollback")
async def api_rollback_object(
    object_key: str,
    request: Request,
    current_user: Dict[str, Any] = Depends(require_roles("ADMIN", "ANALYST")),
    _csrf: None = Depends(verify_csrf),
) -> JSONResponse:
    """Restore an object from the version vault with pre/post cryptographic checks."""
    db_path = _db_path_for(request)
    storage = _storage_for(request)
    clean_key = _validate_api_object_key(object_key.lstrip("/"))

    target_version = 1
    actor = str(current_user["email"])
    body_bytes = await request.body()
    if body_bytes:
        try:
            payload = json.loads(body_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON rollback payload.") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Rollback payload must be a JSON object.")
        try:
            target_version = int(payload.get("version", 1))
        except (ValueError, TypeError) as exc:
            raise HTTPException(status_code=400, detail="Invalid rollback version.") from exc
    elif "version" in request.query_params:
        try:
            target_version = int(request.query_params["version"])
        except (ValueError, TypeError) as exc:
            raise HTTPException(status_code=400, detail="Invalid rollback version.") from exc

    if target_version < 1:
        raise HTTPException(status_code=400, detail="target_version must be >= 1.")

    try:
        result = rollback_object(
            clean_key,
            target_version=target_version,
            actor=actor,
            storage=storage,
            db_path=db_path,
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    return JSONResponse(status_code=200, content=result)


@app.post("/api/malware/scan-upload")
async def api_malware_scan_upload(
    request: Request,
    _user: Dict[str, Any] = Depends(require_roles("ADMIN", "ANALYST")),
    _csrf: None = Depends(verify_csrf),
) -> JSONResponse:
    """Upload an arbitrary file into staging, scan it, and auto-quarantine threats."""
    db_path = _db_path_for(request)
    storage = _storage_for(request)

    form = await request.form()
    upload = form.get("file")
    if upload is None or not hasattr(upload, "read"):
        raise HTTPException(status_code=400, detail="Missing 'file' upload field.")

    raw_bytes = await upload.read()
    filename = getattr(upload, "filename", None) or "scan_sample.bin"
    declared_mime = getattr(upload, "content_type", None) or "application/octet-stream"
    requested_key = str(form.get("object_key") or "").strip()
    object_key = _validate_api_object_key(
        requested_key if requested_key else f"staging/{Path(filename).name}"
    )
    auto_quarantine = bool(get_runtime_policy(db_path=db_path)["auto_quarantine"])

    try:
        with get_object_lock(object_key):
            storage.upload_object(
                object_key,
                raw_bytes,
                content_type=declared_mime,
                metadata={"owner_actor": "malware-scanner-upload", "acl_summary": "private"},
            )
            result = scan_and_record(
                object_key,
                storage=storage,
                auto_quarantine=auto_quarantine,
                db_path=db_path,
            )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if result["verdict"] != "CLEAN":
        record_audit_event(
            event_type="MALWARE_QUARANTINED" if result["quarantined"] else "MALWARE_DETECTED",
            actor="upload-guard",
            object_key=object_key,
            after_digest=result["sha256_digest"],
            details={
                "verdict": result["verdict"],
                "threat_name": result["threat_name"],
                "true_mime_type": result["true_mime_type"],
                "quarantined": result["quarantined"],
            },
            db_path=db_path,
        )

    return JSONResponse(status_code=200, content=result)


@app.post("/api/malware/scan-bucket")
async def api_malware_scan_bucket(
    request: Request,
    _user: Dict[str, Any] = Depends(require_roles("ADMIN", "ANALYST")),
    _csrf: None = Depends(verify_csrf),
) -> JSONResponse:
    """Run a malware sweep across all active objects currently in the bucket."""
    db_path = _db_path_for(request)
    storage = _storage_for(request)
    auto_quarantine = bool(get_runtime_policy(db_path=db_path)["auto_quarantine"])

    active_objects = storage.list_objects()
    results = [
        scan_and_record(
            obj["object_key"],
            storage=storage,
            auto_quarantine=auto_quarantine,
            db_path=db_path,
        )
        for obj in active_objects
    ]
    for res in results:
        if res["verdict"] != "CLEAN":
            record_audit_event(
                event_type="MALWARE_QUARANTINED" if res["quarantined"] else "MALWARE_DETECTED",
                actor="bucket-scanner",
                object_key=res["object_key"],
                after_digest=res["sha256_digest"],
                details={
                    "verdict": res["verdict"],
                    "threat_name": res["threat_name"],
                    "true_mime_type": res["true_mime_type"],
                    "quarantined": res["quarantined"],
                },
                db_path=db_path,
            )
    infected = sum(1 for r in results if r["verdict"] == "INFECTED")
    suspicious = sum(1 for r in results if r["verdict"] == "SUSPICIOUS_HEURISTIC")
    clean = sum(1 for r in results if r["verdict"] == "CLEAN")
    return JSONResponse(
        status_code=200,
        content={
            "scanned": len(results),
            "clean": clean,
            "infected": infected,
            "suspicious": suspicious,
            "results": results,
        },
    )


@app.post("/api/hash/benchmark")
async def api_hash_benchmark(
    request: Request,
    _user: Dict[str, Any] = Depends(require_roles("ADMIN", "ANALYST")),
    _csrf: None = Depends(verify_csrf),
) -> JSONResponse:
    """Run single-pass SHA-256, SHA-512, and BLAKE2b benchmark on upload, text, or object."""
    storage = _storage_for(request)
    content_type = request.headers.get("content-type", "").lower()

    payload: Optional[bytes] = None
    source_label = "inline"

    if "application/json" in content_type:
        try:
            body = await request.json()
        except (ValueError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON payload.") from exc
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="Payload must be a JSON object.")
        if body.get("object_key"):
            key = _validate_api_object_key(str(body["object_key"]).lstrip("/"))
            source_label = key
            try:
                payload = storage.download_object(key)
            except FileNotFoundError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
        elif "text" in body:
            payload = str(body["text"]).encode("utf-8")
            source_label = "text-input"
    else:
        form = await request.form()
        upload = form.get("file")
        if upload is not None and hasattr(upload, "read"):
            payload = await upload.read()
            source_label = getattr(upload, "filename", None) or "uploaded-file"
        elif form.get("object_key"):
            key = _validate_api_object_key(str(form.get("object_key")).lstrip("/"))
            source_label = key
            try:
                payload = storage.download_object(key)
            except FileNotFoundError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
        elif form.get("text") is not None:
            payload = str(form.get("text")).encode("utf-8")
            source_label = "text-input"

    if payload is None:
        raise HTTPException(
            status_code=400,
            detail="Provide a file upload, text payload, or object_key to benchmark.",
        )

    db_path = _db_path_for(request)
    results = compute_multi_algorithm_benchmark(io.BytesIO(payload), db_path=db_path)
    return JSONResponse(
        status_code=200,
        content={
            "source": source_label,
            "bytes_processed": len(payload),
            "results": results,
        },
    )


@app.post("/api/hash/compare")
async def api_hash_compare(
    payload: HashCompareRequest,
    request: Request,
    _user: Dict[str, Any] = Depends(require_roles("ADMIN", "ANALYST")),
    _csrf: None = Depends(verify_csrf),
) -> JSONResponse:
    """Compare expected vs. actual digests using constant-time verification."""
    db_path = _db_path_for(request)
    actual = payload.actual_digest

    if actual is None and payload.object_key:
        monitored = get_monitored_object(
            payload.object_key.lstrip("/"), db_path=db_path
        )
        if monitored is None:
            raise HTTPException(status_code=404, detail="Target object not found.")
        actual = str(monitored["latest_digest"])

    if actual is None:
        raise HTTPException(
            status_code=400, detail="Provide 'actual_digest' or 'object_key'."
        )

    return JSONResponse(
        status_code=200,
        content=compare_digests(payload.expected_digest, actual),
    )


@app.get("/api/audit/verify")
async def api_audit_verify(
    request: Request,
    _user: Dict[str, Any] = Depends(require_roles("ADMIN", "ANALYST", "AUDITOR")),
) -> JSONResponse:
    """Verify the entire HMAC-SHA256 chained audit trail and return status."""
    db_path = _db_path_for(request)
    report = verify_audit_chain(db_path=db_path)
    return JSONResponse(status_code=200, content=report)


@app.get("/api/audit/export")
async def api_audit_export(
    request: Request,
    _user: Dict[str, Any] = Depends(require_roles("ADMIN", "ANALYST", "AUDITOR")),
) -> JSONResponse:
    """Export all audit events alongside the HMAC verification summary."""
    db_path = _db_path_for(request)
    events = list_audit_events(limit=1000, db_path=db_path)
    verification = verify_audit_chain(db_path=db_path)
    return JSONResponse(
        status_code=200,
        headers={
            "Content-Disposition": 'attachment; filename="aegisfim-audit-report.json"'
        },
        content={"verification": verification, "events": events},
    )


@app.get("/api/audit/forensic-report")
async def api_audit_forensic_report(
    request: Request,
    object_key: Optional[str] = None,
    _user: Dict[str, Any] = Depends(require_roles("ADMIN", "ANALYST", "AUDITOR")),
) -> JSONResponse:
    """Export a self-contained forensic incident bundle (optionally filtered by key)."""
    db_path = _db_path_for(request)
    try:
        report = build_forensic_report(object_key=object_key, db_path=db_path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return JSONResponse(
        status_code=200,
        headers={
            "Content-Disposition": 'attachment; filename="aegisfim-forensic-report.json"',
            "Cache-Control": "no-store",
        },
        content=report,
    )


@app.post("/api/settings")
async def api_update_settings(
    payload: SettingsUpdateRequest,
    request: Request,
    admin_user: Dict[str, Any] = Depends(require_roles("ADMIN")),
    _csrf: None = Depends(verify_csrf),
) -> JSONResponse:
    """Persist configuration updates to ``system_settings`` and apply live."""
    db_path = _db_path_for(request)
    updates: Dict[str, str] = {}
    storage_changed = False

    if payload.storage_backend is not None:
        backend = payload.storage_backend.strip().lower()
        if backend not in {"local", "minio", "s3"}:
            raise HTTPException(status_code=400, detail="Invalid storage_backend.")
        updates["storage_backend"] = backend
        storage_changed = True

    if payload.s3_endpoint_url is not None:
        updates["s3_endpoint_url"] = _validate_s3_endpoint_url(payload.s3_endpoint_url)
        storage_changed = True

    if payload.s3_bucket_name is not None:
        try:
            updates["s3_bucket_name"] = validate_s3_bucket_name(payload.s3_bucket_name)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        storage_changed = True

    if payload.local_vault_dir is not None:
        prev_storage_ref = getattr(request.app.state, "storage", None) or getattr(
            app.state, "storage", None
        )
        bucket_boundary = (
            prev_storage_ref.bucket_dir
            if prev_storage_ref is not None
            else Path(settings.LOCAL_BUCKET_DIR)
        )
        try:
            updates["local_vault_dir"] = validate_local_vault_dir(
                payload.local_vault_dir, bucket_dir=bucket_boundary
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        storage_changed = True

    if payload.default_hash_algorithm is not None:
        alg = payload.default_hash_algorithm.strip().lower()
        if alg not in SUPPORTED_ALGORITHMS:
            raise HTTPException(
                status_code=400,
                detail=f"Unsupported algorithm '{alg}'. Must be one of {SUPPORTED_ALGORITHMS}.",
            )
        updates["default_hash_algorithm"] = alg

    if payload.chunk_size is not None:
        if not (MIN_CHUNK_SIZE_BYTES <= payload.chunk_size <= MAX_CHUNK_SIZE_BYTES):
            raise HTTPException(
                status_code=400,
                detail=f"chunk_size must be between {MIN_CHUNK_SIZE_BYTES} and {MAX_CHUNK_SIZE_BYTES}.",
            )
        updates["chunk_size_bytes"] = str(payload.chunk_size)
        updates["chunk_size"] = str(payload.chunk_size)

    if payload.scan_interval_seconds is not None:
        if not (
            MIN_SCAN_INTERVAL_SECONDS
            <= payload.scan_interval_seconds
            <= MAX_SCAN_INTERVAL_SECONDS
        ):
            raise HTTPException(
                status_code=400,
                detail=(
                    f"scan_interval_seconds must be between {MIN_SCAN_INTERVAL_SECONDS} "
                    f"and {MAX_SCAN_INTERVAL_SECONDS}."
                ),
            )
        updates["scan_interval_seconds"] = str(payload.scan_interval_seconds)

    if payload.audit_retention_days is not None:
        retention = payload.audit_retention_days.strip()
        if retention not in ALLOWED_AUDIT_RETENTION_DAYS:
            raise HTTPException(
                status_code=400,
                detail=f"audit_retention_days must be one of {sorted(ALLOWED_AUDIT_RETENTION_DAYS)}.",
            )
        updates["audit_retention_days"] = retention

    if payload.auto_quarantine is not None:
        updates["auto_quarantine"] = "true" if payload.auto_quarantine else "false"

    current_policy = get_runtime_policy(db_path=db_path)
    new_storage: Optional[StorageClient] = None
    if storage_changed:
        next_backend = updates.get("storage_backend", str(current_policy["storage_backend"]))
        next_endpoint = updates.get("s3_endpoint_url", str(current_policy["s3_endpoint_url"]))
        next_bucket = updates.get("s3_bucket_name", str(current_policy["s3_bucket_name"]))
        next_vault = updates.get("local_vault_dir", str(current_policy["local_vault_dir"]))
        try:
            with _storage_swap_lock:
                prev_storage = getattr(request.app.state, "storage", None) or getattr(
                    app.state, "storage", None
                )
                new_storage = StorageClient(
                    backend=next_backend,
                    bucket_dir=prev_storage.bucket_dir if prev_storage is not None else None,
                    vault_dir=(
                        next_vault
                        if "local_vault_dir" in updates or prev_storage is None
                        else prev_storage.vault_dir
                    ),
                    bucket_name=next_bucket,
                    endpoint_url=next_endpoint if next_backend == "minio" else None,
                    db_path=db_path,
                )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    set_system_settings_batch(updates, db_path=db_path)

    if payload.scan_interval_seconds is not None:
        reschedule_watcher(payload.scan_interval_seconds)

    if new_storage is not None:
        with _storage_swap_lock:
            request.app.state.storage = new_storage
            app.state.storage = new_storage

    active_cfg = _build_active_config(db_path=db_path)

    audit_entry = record_audit_event(
        event_type="SETTINGS_UPDATED",
        actor=str(admin_user["email"]),
        object_key="system_settings",
        details=updates,
        db_path=db_path,
    )

    if updates:
        create_notification(
            event_type="SETTINGS_UPDATED",
            title="Policy & Storage Settings Updated",
            message=f"Updated keys: {', '.join(sorted(updates.keys()))}.",
            severity="INFO",
            object_key="system_settings",
            dedup_key="",
            db_path=db_path,
        )

    return JSONResponse(
        status_code=200,
        content={
            "status": "saved",
            "updated": updates,
            "config": active_cfg,
            "scheduler": get_scheduler_status(),
            "audit_event_id": audit_entry["event_id"],
        },
    )


@app.post("/api/settings/test-connection")
async def api_test_connection(
    request: Request,
    _admin: Dict[str, Any] = Depends(require_roles("ADMIN")),
    _csrf: None = Depends(verify_csrf),
) -> JSONResponse:
    """Verify connectivity against the active storage backend."""
    storage = _storage_for(request)
    try:
        items = storage.list_objects()
        return JSONResponse(
            status_code=200,
            content={
                "status": "connected",
                "backend": storage.backend,
                "bucket": storage.bucket_name,
                "object_count": len(items),
            },
        )
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Storage connection check failed.") from exc


@app.get("/api/notifications")
async def api_list_notifications(
    request: Request,
    unread_only: bool = False,
    severity: Optional[str] = None,
    limit: int = 50,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> JSONResponse:
    """Return notifications and live unread count with optional filters."""
    db_path = _db_path_for(request)
    if severity is not None:
        norm_sev = severity.strip().upper()
        if norm_sev not in SEVERITY_RANK:
            raise HTTPException(status_code=400, detail=f"Invalid severity '{severity}'.")
    else:
        norm_sev = None

    items = list_notifications(
        unread_only=unread_only,
        severity=norm_sev,
        limit=limit,
        db_path=db_path,
    )
    if str(current_user.get("role", "")).upper() == "READ_ONLY":
        items = [it for it in items if it.get("event_type") not in _PRIVILEGED_EVENTS]
    unread_count = count_unread_notifications(db_path=db_path)
    return JSONResponse(
        status_code=200,
        content={"items": items, "unread_count": unread_count},
    )


@app.post("/api/notifications/read-all")
async def api_mark_all_notifications_read(
    request: Request,
    _user: Dict[str, Any] = Depends(require_roles("ADMIN", "ANALYST")),
    _csrf: None = Depends(verify_csrf),
) -> JSONResponse:
    """Mark all unread notifications as read."""
    db_path = _db_path_for(request)
    marked = mark_all_notifications_read(db_path=db_path)
    notification_broker.publish({"_sse_event": "badge_update", "unread_count": 0})
    return JSONResponse(
        status_code=200,
        content={"marked_read": marked, "unread_count": 0},
    )


@app.post("/api/notifications/{notification_id}/read")
async def api_mark_notification_read(
    notification_id: str,
    request: Request,
    _user: Dict[str, Any] = Depends(require_roles("ADMIN", "ANALYST")),
    _csrf: None = Depends(verify_csrf),
) -> JSONResponse:
    """Mark a single notification as read."""
    db_path = _db_path_for(request)
    updated = mark_notification_read(notification_id, db_path=db_path)
    if updated is None:
        raise HTTPException(status_code=404, detail="Notification not found.")
    unread_count = count_unread_notifications(db_path=db_path)
    notification_broker.publish(
        {"_sse_event": "badge_update", "unread_count": unread_count}
    )
    return JSONResponse(
        status_code=200,
        content={"item": updated, "unread_count": unread_count},
    )


@app.get("/api/notifications/preferences")
async def api_get_notification_preferences(
    request: Request,
    _admin: Dict[str, Any] = Depends(require_roles("ADMIN")),
) -> JSONResponse:
    """Return current notification channel and deduplication preferences."""
    db_path = _db_path_for(request)
    prefs = get_notification_preferences(db_path=db_path)
    return JSONResponse(
        status_code=200,
        content={
            **prefs,
            "webhook_url": redact_webhook_url(str(prefs.get("webhook_url", ""))),
            "has_webhook_url": bool(str(prefs.get("webhook_url", "")).strip()),
        },
    )


@app.post("/api/notifications/preferences")
async def api_update_notification_preferences(
    payload: NotificationPreferencesRequest,
    request: Request,
    admin_user: Dict[str, Any] = Depends(require_roles("ADMIN")),
    _csrf: None = Depends(verify_csrf),
) -> JSONResponse:
    """Validate and persist notification preferences."""
    db_path = _db_path_for(request)
    existing = get_notification_preferences(db_path=db_path)

    in_app_enabled = (
        payload.in_app_enabled
        if payload.in_app_enabled is not None
        else bool(existing.get("in_app_enabled", True))
    )
    webhook_enabled = (
        payload.webhook_enabled
        if payload.webhook_enabled is not None
        else bool(existing.get("webhook_enabled", False))
    )
    raw_sev = (
        payload.min_severity
        if payload.min_severity is not None
        else str(existing.get("min_severity", "INFO"))
    )
    norm_sev = raw_sev.strip().upper()
    if norm_sev not in SEVERITY_RANK:
        raise HTTPException(status_code=400, detail="Invalid min_severity.")

    dedup_window = (
        payload.dedup_window_seconds
        if payload.dedup_window_seconds is not None
        else int(existing.get("dedup_window_seconds", 60))
    )
    if not (0 <= dedup_window <= 86400):
        raise HTTPException(
            status_code=400,
            detail="dedup_window_seconds must be between 0 and 86400.",
        )

    cleaned_url = (
        payload.webhook_url.strip()
        if payload.webhook_url is not None
        else str(existing.get("webhook_url", "")).strip()
    )
    if cleaned_url:
        try:
            cleaned_url = await asyncio.to_thread(validate_webhook_url, cleaned_url)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    elif webhook_enabled:
        raise HTTPException(
            status_code=400,
            detail="webhook_url is required when webhook_enabled is true.",
        )

    saved = upsert_notification_preferences(
        {
            "in_app_enabled": in_app_enabled,
            "webhook_enabled": webhook_enabled,
            "webhook_url": cleaned_url,
            "min_severity": norm_sev,
            "dedup_window_seconds": dedup_window,
        },
        db_path=db_path,
    )
    redacted_target = redact_webhook_url(cleaned_url)
    record_audit_event(
        event_type="NOTIFICATION_PREFERENCES_UPDATED",
        actor=str(admin_user["email"]),
        object_key="notification_preferences",
        details={
            "in_app_enabled": in_app_enabled,
            "webhook_enabled": webhook_enabled,
            "webhook_target": redacted_target,
            "min_severity": norm_sev,
            "dedup_window_seconds": dedup_window,
        },
        db_path=db_path,
    )
    return JSONResponse(
        status_code=200,
        content={
            **saved,
            "webhook_url": redacted_target,
            "has_webhook_url": bool(cleaned_url),
        },
    )


@app.post("/api/notifications/test")
async def api_test_notification(
    request: Request,
    _user: Dict[str, Any] = Depends(require_roles("ADMIN", "ANALYST")),
    _csrf: None = Depends(verify_csrf),
) -> JSONResponse:
    """Emit a test notification and exercise webhook delivery if configured."""
    db_path = _db_path_for(request)
    result = await asyncio.to_thread(trigger_test_notification, db_path=db_path)
    return JSONResponse(status_code=200, content=result)


@app.get("/api/notifications/stream", response_class=EventSourceResponse)
async def api_notifications_stream(
    request: Request,
    max_events: Optional[int] = None,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> AsyncIterator[ServerSentEvent]:
    """Stream live notifications over Server-Sent Events using per-tab queues."""
    if max_events is not None and max_events < 1:
        raise HTTPException(status_code=400, detail="max_events must be >= 1.")

    db_path = _db_path_for(request)
    token_hash = getattr(request.state, "session_token_hash", "")
    user_role = str(current_user.get("role", "")).upper()
    unread_count = count_unread_notifications(db_path=db_path)
    yield ServerSentEvent(
        event="connected",
        data={"unread_count": unread_count},
    )
    if max_events == 1:
        return

    sent = 1
    try:
        async with aclosing(notification_broker.subscribe()) as stream:
            while True:
                if await request.is_disconnected():
                    break
                if token_hash:
                    sess = get_session_with_user(token_hash, db_path=db_path)
                    if sess is None or int(sess.get("is_active", 0)) != 1:
                        break
                    try:
                        exp_dt = datetime.fromisoformat(str(sess["expires_at_utc"]))
                        if exp_dt.tzinfo is None:
                            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                        if exp_dt <= datetime.now(timezone.utc):
                            break
                    except ValueError:
                        break
                try:
                    event = await asyncio.wait_for(stream.__anext__(), timeout=15.0)
                except asyncio.TimeoutError:
                    yield ServerSentEvent(comment="keepalive")
                    continue
                except StopAsyncIteration:
                    break

                if event.get("_sse_event") == "badge_update":
                    yield ServerSentEvent(
                        event="badge_update",
                        data={"unread_count": event.get("unread_count", 0)},
                    )
                else:
                    if user_role == "READ_ONLY" and event.get("event_type") in _PRIVILEGED_EVENTS:
                        continue
                    yield ServerSentEvent(
                        event="notification",
                        id=str(event.get("id", "")),
                        data=event,
                    )
                sent += 1
                if max_events is not None and sent >= max_events:
                    break
    except RuntimeError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc


@app.get("/api/intelligence/incidents")
async def api_intelligence_incidents(
    request: Request,
    include_verified: bool = False,
    _user: Dict[str, Any] = Depends(require_roles("ADMIN", "ANALYST", "AUDITOR")),
) -> JSONResponse:
    """Return rule-based risk scores and Incident Explainers across monitored objects."""
    db_path = _db_path_for(request)
    bundle = await asyncio.to_thread(
        build_incident_explainers,
        db_path=db_path,
        include_verified=include_verified,
    )
    return JSONResponse(status_code=200, content=bundle)


@app.get("/api/intelligence/objects/{object_key:path}/risk")
async def api_intelligence_object_risk(
    object_key: str,
    request: Request,
    _user: Dict[str, Any] = Depends(require_roles("ADMIN", "ANALYST", "AUDITOR")),
) -> JSONResponse:
    """Return deterministic 0-100 risk score and Incident Explainer for one object."""
    db_path = _db_path_for(request)
    clean_key = _validate_api_object_key(object_key)
    try:
        result = await asyncio.to_thread(score_object_risk, clean_key, db_path=db_path)
    except KeyError as exc:
        raise HTTPException(
            status_code=404, detail=str(exc.args[0]) if exc.args else str(exc)
        ) from exc
    return JSONResponse(status_code=200, content=result)


@app.get("/api/reports/export/csv")
async def api_export_compliance_csv(
    request: Request,
    _user: Dict[str, Any] = Depends(require_roles("ADMIN", "ANALYST", "AUDITOR")),
) -> Response:
    """Export formula-injection-safe compliance & audit report in CSV format."""
    db_path = _db_path_for(request)
    csv_body = await asyncio.to_thread(generate_compliance_csv, db_path=db_path)
    return Response(
        content=csv_body,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="aegisfim-compliance-report.csv"',
            "Cache-Control": "no-store",
        },
    )


@app.get("/api/reports/export/pdf")
async def api_export_compliance_pdf(
    request: Request,
    _user: Dict[str, Any] = Depends(require_roles("ADMIN", "ANALYST", "AUDITOR")),
) -> Response:
    """Export executive summary, risk overview, and audit compliance report as PDF."""
    db_path = _db_path_for(request)
    pdf_bytes = await asyncio.to_thread(generate_compliance_pdf, db_path=db_path)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": 'attachment; filename="aegisfim-compliance-report.pdf"',
            "Cache-Control": "no-store",
        },
    )


@app.get("/api/cloud/status")
async def api_cloud_status(
    _user: Dict[str, Any] = Depends(require_roles("ADMIN", "ANALYST", "AUDITOR")),
) -> JSONResponse:
    """Return STS, S3, SNS, and CloudWatch readiness without exposing credentials."""
    status_data = await asyncio.to_thread(get_cloud_hub_status)
    return JSONResponse(status_code=200, content=status_data)


@app.get("/api/cloud/s3/buckets")
async def api_cloud_s3_buckets(
    _user: Dict[str, Any] = Depends(require_roles("ADMIN", "ANALYST", "AUDITOR")),
) -> JSONResponse:
    """Return discovered AWS S3 buckets and versioning status."""
    data = await asyncio.to_thread(discover_s3_buckets)
    return JSONResponse(status_code=200, content=data)


@app.post("/api/cloud/sns/test")
async def api_cloud_sns_test(
    request: Request,
    payload: Optional[SnsTestRequest] = Body(default=None),
    admin_user: Dict[str, Any] = Depends(require_roles("ADMIN")),
    _csrf: None = Depends(verify_csrf),
) -> JSONResponse:
    """Publish a test alert to the configured Amazon SNS topic (ADMIN only)."""
    db_path = _db_path_for(request)
    req_data = payload or SnsTestRequest()

    try:
        result = await asyncio.to_thread(
            publish_sns_alert,
            None,
            req_data.subject or "AegisFIM Cloud Hub SNS Test",
            req_data.message or "AegisFIM test alert published via Cloud Hub.",
            req_data.severity,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit_event(
        event_type="CLOUD_SNS_TEST",
        actor=str(admin_user["email"]),
        object_key=str(result.get("topic_arn") or "sns"),
        details={
            "status": result.get("status"),
            "message_id": result.get("message_id"),
            "severity": req_data.severity,
            "client_ip": request.client.host if request.client else "unknown",
        },
        db_path=db_path,
    )
    return JSONResponse(status_code=200, content=result)


@app.post("/api/cloud/cloudwatch/test")
async def api_cloud_cloudwatch_test(
    request: Request,
    payload: Optional[CloudWatchTestRequest] = Body(default=None),
    admin_user: Dict[str, Any] = Depends(require_roles("ADMIN")),
    _csrf: None = Depends(verify_csrf),
) -> JSONResponse:
    """Ship a sample structured JSON event to CloudWatch Logs (ADMIN only)."""
    db_path = _db_path_for(request)
    req_data = payload or CloudWatchTestRequest()

    cw_payload = {
        "source": "AegisFIM",
        "event_type": req_data.event or "CLOUDWATCH_TEST",
        "actor": str(admin_user["email"]),
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    try:
        result = await asyncio.to_thread(
            ship_cloudwatch_event,
            None,
            None,
            cw_payload,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit_event(
        event_type="CLOUD_CW_LOG_TEST",
        actor=str(admin_user["email"]),
        object_key=str(result.get("log_group") or "cloudwatch"),
        details={
            "status": result.get("status"),
            "log_stream": result.get("log_stream"),
            "client_ip": request.client.host if request.client else "unknown",
        },
        db_path=db_path,
    )
    return JSONResponse(status_code=200, content=result)
