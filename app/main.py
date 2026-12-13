"""FastAPI application entrypoint, seeding, API endpoints, and UI wiring for AegisFIM."""

from contextlib import asynccontextmanager
import io
import json
import os
from pathlib import Path
import threading
from typing import Any, AsyncIterator, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from app.audit import (
    build_forensic_report,
    list_audit_events,
    record_audit_event,
    verify_audit_chain,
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
)
from app.database import (
    get_monitored_object,
    get_object_version,
    get_object_versions,
    init_db,
    list_malware_scans,
    list_monitored_objects,
    set_system_settings_batch,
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
from app.locks import get_object_lock
from app.rollback import rollback_object
from app.scanner import EICAR_SIGNATURE, scan_and_record
from app.scheduler import (
    get_scheduler_status,
    reschedule_watcher,
    start_scheduler,
    stop_scheduler,
)
from app.storage import StorageClient, get_storage_client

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
    db_path = _db_path_for()
    storage = _storage_for()
    init_db(db_path=db_path)
    active_env = os.getenv("AEGIS_ENV", settings.AEGIS_ENV).strip().lower()
    if active_env in {"development", "test"}:
        seed_demo_data(storage=storage, db_path=db_path)
    start_scheduler(db_path=db_path, storage_getter=_storage_for)
    try:
        yield
    finally:
        stop_scheduler()


app = FastAPI(
    title="AegisFIM",
    description="Enterprise Cloud File Integrity Monitoring and Malware Scanning",
    version="0.2.0",
    lifespan=lifespan,
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):  # type: ignore[no-untyped-def]
    """Attach standard browser hardening headers and disable caching on audit exports."""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if request.url.path.startswith("/api/audit/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response

STATIC_DIR.mkdir(parents=True, exist_ok=True)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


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
    elif "TAMPER" in ev_type or "QUARANTINE" in ev_type or "INFECTED" in ev_type or "MISSING" in ev_type:
        category = "tamper"
    elif "DRIFT" in ev_type:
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
# HTML Page Routes
# ---------------------------------------------------------------------------


@app.get("/", response_class=HTMLResponse)
async def overview_page(request: Request) -> HTMLResponse:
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

    recent_audit = [_enrich_audit(e) for e in list_audit_events(limit=6, db_path=db_path)]
    active_cfg = _build_active_config(db_path=db_path)

    return templates.TemplateResponse(
        request,
        "overview.html",
        {
            "objects": objects,
            "metrics": metrics,
            "recent_audit": recent_audit,
            "scheduler": get_scheduler_status(),
            "config": active_cfg,
        },
    )


@app.get("/malware", response_class=HTMLResponse)
async def malware_page(request: Request) -> HTMLResponse:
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
        },
    )


@app.get("/hash-compare", response_class=HTMLResponse)
async def hash_compare_page(
    request: Request, object_key: Optional[str] = None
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
        },
    )


@app.get("/vault", response_class=HTMLResponse)
async def vault_page(
    request: Request, object_key: Optional[str] = None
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
        },
    )


@app.get("/audit", response_class=HTMLResponse)
async def audit_page(request: Request) -> HTMLResponse:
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
        },
    )


@app.get("/settings", response_class=HTMLResponse)
async def settings_page(request: Request) -> HTMLResponse:
    """Serve the Crypto & Storage Settings page with live persisted configuration."""
    db_path = _db_path_for(request)
    return templates.TemplateResponse(
        request,
        "settings.html",
        {
            "config": _build_active_config(db_path=db_path),
            "scheduler": get_scheduler_status(),
        },
    )


# ---------------------------------------------------------------------------
# Interactive JSON API Endpoints
# ---------------------------------------------------------------------------


@app.post("/api/objects/upload")
async def api_upload_and_register(request: Request) -> JSONResponse:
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
        with get_object_lock(object_key):
            storage.upload_object(
                object_key,
                raw_bytes,
                content_type=content_type,
                metadata={"owner_actor": "web-operator", "acl_summary": "private"},
            )
            reg = register_baseline(
                object_key,
                actor="web-operator",
                algorithm=algorithm,
                storage=storage,
                db_path=db_path,
            )
    except MalwareBlockedError as exc:
        if exc.quarantined:
            record_audit_event(
                event_type="MALWARE_QUARANTINED",
                actor="upload-guard",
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
                actor="upload-guard",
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
async def api_scan_all(request: Request) -> JSONResponse:
    """Trigger an immediate full integrity sweep across all monitored objects."""
    db_path = _db_path_for(request)
    storage = _storage_for(request)
    summary = scan_all_objects(actor="manual-scan", storage=storage, db_path=db_path)
    return JSONResponse(status_code=200, content=summary)


@app.post("/api/objects/{object_key:path}/simulate-tamper")
async def api_simulate_tamper(object_key: str, request: Request) -> JSONResponse:
    """Modify an object's bytes in storage and verify integrity so TAMPERED triggers."""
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
            actor="tamper-simulator",
            storage=storage,
            db_path=db_path,
        )
    return JSONResponse(status_code=200, content=report)


@app.post("/api/objects/{object_key:path}/rollback")
async def api_rollback_object(object_key: str, request: Request) -> JSONResponse:
    """Restore an object from the version vault with pre/post cryptographic checks."""
    db_path = _db_path_for(request)
    storage = _storage_for(request)
    clean_key = _validate_api_object_key(object_key.lstrip("/"))

    target_version = 1
    actor = "admin"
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
        actor = str(payload.get("actor", "admin")).strip() or "admin"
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
async def api_malware_scan_upload(request: Request) -> JSONResponse:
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
async def api_malware_scan_bucket(request: Request) -> JSONResponse:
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
async def api_hash_benchmark(request: Request) -> JSONResponse:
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
async def api_hash_compare(payload: HashCompareRequest, request: Request) -> JSONResponse:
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
async def api_audit_verify(request: Request) -> JSONResponse:
    """Verify the entire HMAC-SHA256 chained audit trail and return status."""
    db_path = _db_path_for(request)
    report = verify_audit_chain(db_path=db_path)
    return JSONResponse(status_code=200, content=report)


@app.get("/api/audit/export")
async def api_audit_export(request: Request) -> JSONResponse:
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
    payload: SettingsUpdateRequest, request: Request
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
        actor="admin",
        object_key="system_settings",
        details=updates,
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
async def api_test_connection(request: Request) -> JSONResponse:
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
