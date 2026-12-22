"""Configuration management, runtime policy resolver, and security guards for AegisFIM.

Loads application, database, local/cloud storage, cryptographic policy,
and scheduler settings via ``python-dotenv`` with zero-install local defaults
and dynamic SQLite ``system_settings`` runtime overrides.
"""

from dataclasses import dataclass, field
import ipaddress
import os
from pathlib import Path
import re
import socket
import sqlite3
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

from dotenv import load_dotenv

load_dotenv()

DEFAULT_DEV_HMAC_KEY = "aegisfim-dev-hmac-secret-key-change-in-prod"
KNOWN_PLACEHOLDER_HMAC_KEYS = {
    DEFAULT_DEV_HMAC_KEY,
    "change-me-to-a-secure-random-hex-key",
    "replace-with-at-least-32-byte-random-hex-secret",
    "change-me",
    "secret",
}
MIN_CHUNK_SIZE_BYTES = 4096
MAX_CHUNK_SIZE_BYTES = 16 * 1024 * 1024
MIN_SCAN_INTERVAL_SECONDS = 5
MAX_SCAN_INTERVAL_SECONDS = 86400
ALLOWED_AUDIT_RETENTION_DAYS = frozenset({"365d", "730d", "2555d"})
_S3_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_NAT64_NET = ipaddress.ip_network("64:ff9b::/96")


@dataclass(frozen=True)
class Settings:
    """Immutable startup configuration populated from environment variables."""

    AEGIS_ENV: str = field(
        default_factory=lambda: os.getenv("AEGIS_ENV", "development").strip().lower()
    )
    DB_PATH: str = field(
        default_factory=lambda: (
            os.getenv("DB_PATH") or os.getenv("AEGIS_DB_PATH", "aegisfim.db")
        )
    )
    STORAGE_BACKEND: str = field(
        default_factory=lambda: os.getenv("STORAGE_BACKEND", "local").strip().lower()
    )
    LOCAL_BUCKET_DIR: str = field(
        default_factory=lambda: os.getenv("LOCAL_BUCKET_DIR", "local_cloud_bucket")
    )
    LOCAL_VAULT_DIR: str = field(
        default_factory=lambda: os.getenv("LOCAL_VAULT_DIR", ".aegis_vault")
    )

    S3_ENDPOINT_URL: str = field(
        default_factory=lambda: os.getenv("S3_ENDPOINT_URL", "http://127.0.0.1:9000")
    )
    S3_REGION: str = field(
        default_factory=lambda: os.getenv("S3_REGION", "us-east-1")
    )
    S3_BUCKET_NAME: str = field(
        default_factory=lambda: os.getenv("S3_BUCKET_NAME", "prod-finance-vault")
    )
    AWS_ACCESS_KEY_ID: str = field(
        default_factory=lambda: os.getenv("AWS_ACCESS_KEY_ID", "minioadmin")
    )
    AWS_SECRET_ACCESS_KEY: str = field(
        default_factory=lambda: os.getenv("AWS_SECRET_ACCESS_KEY", "minioadmin")
    )

    DEFAULT_HASH_ALGORITHM: str = field(
        default_factory=lambda: (
            os.getenv("DEFAULT_HASH_ALGORITHM")
            or os.getenv("AEGIS_HASH_ALGORITHM", "sha512")
        )
        .strip()
        .lower()
    )
    SUPPORTED_ALGORITHMS: Tuple[str, ...] = ("sha256", "sha512", "blake2b")
    CHUNK_SIZE: int = field(
        default_factory=lambda: int(os.getenv("CHUNK_SIZE", "65536"))
    )

    AUDIT_HMAC_KEY: str = field(
        default_factory=lambda: (
            os.getenv("AUDIT_HMAC_KEY")
            or os.getenv("AEGIS_AUDIT_HMAC_KEY")
            or os.getenv("AEGIS_HMAC_KEY", DEFAULT_DEV_HMAC_KEY)
        )
    )
    SCAN_INTERVAL_SECONDS: int = field(
        default_factory=lambda: int(os.getenv("SCAN_INTERVAL_SECONDS", "30"))
    )

    AWS_REGION: str = field(
        default_factory=lambda: (
            os.getenv("AWS_REGION")
            or os.getenv("AWS_DEFAULT_REGION")
            or os.getenv("S3_REGION", "us-east-1")
        ).strip()
    )
    AEGIS_SNS_TOPIC_ARN: str = field(
        default_factory=lambda: os.getenv("AEGIS_SNS_TOPIC_ARN", "").strip()
    )
    AEGIS_CW_LOG_GROUP: str = field(
        default_factory=lambda: os.getenv(
            "AEGIS_CW_LOG_GROUP", "/aegisfim/security-events"
        ).strip()
    )
    AEGIS_CW_LOG_STREAM: str = field(
        default_factory=lambda: os.getenv(
            "AEGIS_CW_LOG_STREAM", "aegisfim-audit-stream"
        ).strip()
    )


def get_settings() -> Settings:
    """Return an initialized Settings instance from the active environment."""
    return Settings()


settings = get_settings()


def get_active_hmac_key() -> str:
    """Return the active HMAC key from environment variables or startup settings."""
    return (
        os.getenv("AUDIT_HMAC_KEY")
        or os.getenv("AEGIS_AUDIT_HMAC_KEY")
        or os.getenv("AEGIS_HMAC_KEY")
        or settings.AUDIT_HMAC_KEY
    )


def validate_security_config(
    env: Optional[str] = None,
    hmac_key: Optional[str] = None,
) -> None:
    """Fail fast if non-development environments use weak or default HMAC keys."""
    active_env = (
        env if env is not None else os.getenv("AEGIS_ENV", settings.AEGIS_ENV)
    ).strip().lower()
    raw_key = hmac_key if hmac_key is not None else get_active_hmac_key()
    active_key = raw_key.strip()

    if active_env not in {"development", "test"}:
        if (
            not active_key
            or active_key != raw_key
            or active_key.lower() in KNOWN_PLACEHOLDER_HMAC_KEYS
            or len(active_key.encode("utf-8")) < 32
            or len(set(active_key)) < 12
        ):
            raise RuntimeError(
                "Insecure AUDIT_HMAC_KEY for non-development environment: "
                "must be set to a high-entropy non-default secret of at least 32 bytes."
            )


def _is_always_forbidden_ssrf_ip(ip_str: str) -> bool:
    """Return True if an IP literal is link-local, metadata, reserved, CGNAT, or NAT64."""
    base = ip_str.split("%", 1)[0]
    ip_obj = ipaddress.ip_address(base)
    candidates = [ip_obj]
    for attr in ("ipv4_mapped", "sixtofour"):
        nested = getattr(ip_obj, attr, None)
        if nested is not None:
            candidates.append(nested)
    teredo = getattr(ip_obj, "teredo", None)
    if teredo is not None:
        candidates.extend(teredo)

    for candidate in candidates:
        if (
            candidate.is_link_local
            or candidate.is_unspecified
            or candidate.is_multicast
            or candidate.is_reserved
        ):
            return True
        if isinstance(candidate, ipaddress.IPv4Address) and candidate in _CGNAT_NET:
            return True
        if isinstance(candidate, ipaddress.IPv6Address) and candidate in _NAT64_NET:
            return True
    return False


def _is_forbidden_ssrf_ip(ip_str: str, *, allow_loopback: bool) -> bool:
    """Return True if an IP literal is forbidden for outbound SSRF targets."""
    if _is_always_forbidden_ssrf_ip(ip_str):
        return True
    base = ip_str.split("%", 1)[0]
    ip_obj = ipaddress.ip_address(base)
    candidates = [ip_obj]
    for attr in ("ipv4_mapped", "sixtofour"):
        nested = getattr(ip_obj, attr, None)
        if nested is not None:
            candidates.append(nested)
    teredo = getattr(ip_obj, "teredo", None)
    if teredo is not None:
        candidates.extend(teredo)

    for candidate in candidates:
        if candidate.is_loopback:
            if not allow_loopback:
                return True
        elif candidate.is_private:
            return True
    return False


def _looks_like_noncanonical_ip(host: str) -> bool:
    """Detect integer, hex, octal, or short-form IPv4 forms bypassed by ip_address()."""
    stripped = host.rstrip(".")
    if not stripped:
        return True
    if stripped.isdigit() or stripped.startswith("0x"):
        return True
    parts = stripped.split(".")
    if all(part.isdigit() or part.startswith("0x") for part in parts):
        if len(parts) != 4:
            return True
        if any(
            part.startswith("0x") or (len(part) > 1 and part.startswith("0"))
            for part in parts
        ):
            return True
    return False


def validate_s3_endpoint_url(url: str) -> str:
    """Validate an S3/MinIO endpoint URL against SSRF and insecure remote HTTP."""
    cleaned = url.strip()
    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned) or "\\" in cleaned:
        raise ValueError("Invalid s3_endpoint_url.")
    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip().lower().rstrip(".")

    if (
        scheme not in {"http", "https"}
        or not host
        or parsed.username is not None
        or parsed.password is not None
        or bool(parsed.query)
        or bool(parsed.fragment)
        or parsed.path not in {"", "/"}
    ):
        raise ValueError("Invalid s3_endpoint_url.")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid s3_endpoint_url port.") from exc

    if "%" in host or _looks_like_noncanonical_ip(host):
        raise ValueError("Forbidden s3_endpoint_url host format.")

    if host in {"metadata.google.internal", "metadata", "instance-data"} or host.endswith(
        (".internal", ".local")
    ):
        raise ValueError("Forbidden s3_endpoint_url host.")

    allow_loopback = scheme == "http"
    try:
        if _is_forbidden_ssrf_ip(host, allow_loopback=allow_loopback):
            raise ValueError("Forbidden s3_endpoint_url host.")
    except ValueError as exc:
        if "Forbidden s3_endpoint_url" in str(exc):
            raise

    if scheme == "http":
        active_env = os.getenv("AEGIS_ENV", settings.AEGIS_ENV).strip().lower()
        if host not in {"localhost", "127.0.0.1", "::1"} or active_env not in {
            "development",
            "test",
        }:
            raise ValueError(
                "Plaintext HTTP endpoints are restricted to local loopback MinIO in dev/test."
            )
    else:
        try:
            addr_infos = socket.getaddrinfo(
                host, parsed.port or 443, type=socket.SOCK_STREAM
            )
        except socket.gaierror:
            addr_infos = []
        for info in addr_infos:
            resolved_ip = str(info[4][0])
            if _is_forbidden_ssrf_ip(resolved_ip, allow_loopback=False):
                raise ValueError("Forbidden s3_endpoint_url resolved IP.")

    return cleaned


def validate_webhook_url(url: str) -> str:
    """Validate a notification webhook URL against SSRF and insecure endpoints."""
    cleaned = url.strip()
    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned) or "\\" in cleaned:
        raise ValueError("Invalid webhook_url.")
    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip().lower().rstrip(".")

    if (
        scheme not in {"http", "https"}
        or not host
        or parsed.username is not None
        or parsed.password is not None
        or bool(parsed.fragment)
    ):
        raise ValueError("Invalid webhook_url.")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid webhook_url port.") from exc

    if "%" in host or _looks_like_noncanonical_ip(host):
        raise ValueError("Forbidden webhook_url host format.")

    if host in {"metadata.google.internal", "metadata", "instance-data"} or host.endswith(
        (".internal", ".local")
    ):
        raise ValueError("Forbidden webhook_url host.")

    allowlist_raw = os.getenv("AEGIS_WEBHOOK_ALLOWLIST", "")
    allowlisted_hosts = {
        h.strip().lower().rstrip(".") for h in allowlist_raw.split(",") if h.strip()
    }
    is_allowlisted = host in allowlisted_hosts

    if scheme == "http" and not is_allowlisted:
        raise ValueError(
            "Webhook URLs must use HTTPS unless explicitly allowlisted in AEGIS_WEBHOOK_ALLOWLIST."
        )

    try:
        if _is_always_forbidden_ssrf_ip(host):
            raise ValueError("Forbidden webhook_url link-local or metadata host.")
        if _is_forbidden_ssrf_ip(host, allow_loopback=False) and not is_allowlisted:
            raise ValueError("Forbidden webhook_url private or link-local host.")
    except ValueError as exc:
        if "Forbidden webhook_url" in str(exc):
            raise

    try:
        addr_infos = socket.getaddrinfo(
            host, parsed.port or (443 if scheme == "https" else 80), type=socket.SOCK_STREAM
        )
    except socket.gaierror:
        addr_infos = []

    for info in addr_infos:
        resolved_ip = str(info[4][0])
        if _is_always_forbidden_ssrf_ip(resolved_ip):
            raise ValueError("Forbidden webhook_url resolved metadata/link-local IP.")
        if _is_forbidden_ssrf_ip(resolved_ip, allow_loopback=False) and not is_allowlisted:
            raise ValueError("Forbidden webhook_url resolved IP.")

    return cleaned


def validate_s3_bucket_name(bucket_name: str) -> str:
    """Validate S3/MinIO bucket naming rules and reject blank values."""
    cleaned = bucket_name.strip()
    if not cleaned or ".." in cleaned or not _S3_BUCKET_RE.match(cleaned):
        raise ValueError(
            "Invalid s3_bucket_name: must match S3 naming rules (3-63 lowercase chars, digits, '.', '-')."
        )
    return cleaned


def validate_local_vault_dir(
    vault_dir: str, *, bucket_dir: Optional[Path] = None
) -> str:
    """Validate local vault directory path as a safe workspace-relative or /data subdirectory."""
    cleaned = vault_dir.strip()
    if not cleaned or "\x00" in cleaned:
        raise ValueError("local_vault_dir must not be empty.")
    normalized = cleaned.replace("\\", "/")
    parts = [part for part in normalized.split("/") if part != ""]
    if not parts or any(part in {".", ".."} for part in parts):
        raise ValueError("local_vault_dir contains forbidden path traversal segments.")

    if cleaned.startswith("/data/") and len(parts) >= 2:
        resolved = Path(cleaned).resolve()
        result_path = "/" + "/".join(parts)
    elif cleaned.startswith("/") or cleaned.startswith("\\") or ":" in cleaned:
        raise ValueError("local_vault_dir must be a relative path inside the workspace.")
    else:
        if parts[0].lower() == "app":
            raise ValueError("local_vault_dir must not overlap application source directories.")
        resolved = (Path.cwd() / Path(*parts)).resolve()
        result_path = "/".join(parts)

    if bucket_dir is not None:
        bucket_resolved = bucket_dir.resolve()
        if (
            resolved == bucket_resolved
            or resolved.is_relative_to(bucket_resolved)
            or bucket_resolved.is_relative_to(resolved)
        ):
            raise ValueError("local_vault_dir must be isolated from local_bucket_dir.")
    return result_path


def get_runtime_policy(db_path: Optional[str] = None) -> Dict[str, Any]:
    """Resolve live policy overrides from ``system_settings`` with safe defaults."""
    stored: Dict[str, str] = {}
    target_path = db_path or settings.DB_PATH

    if target_path != ":memory:" and Path(target_path).exists():
        try:
            conn = sqlite3.connect(target_path, timeout=5.0)
            try:
                rows = conn.execute(
                    "SELECT key, value FROM system_settings"
                ).fetchall()
                stored = {str(k): str(v) for k, v in rows}
            finally:
                conn.close()
        except sqlite3.Error:
            stored = {}

    raw_alg = (
        stored.get("default_hash_algorithm", settings.DEFAULT_HASH_ALGORITHM)
        .strip()
        .lower()
    )
    alg = (
        raw_alg
        if raw_alg in settings.SUPPORTED_ALGORITHMS
        else settings.DEFAULT_HASH_ALGORITHM
    )

    raw_chunk = stored.get("chunk_size_bytes") or stored.get("chunk_size")
    try:
        chunk_size_bytes = int(raw_chunk) if raw_chunk is not None else settings.CHUNK_SIZE
        if not (MIN_CHUNK_SIZE_BYTES <= chunk_size_bytes <= MAX_CHUNK_SIZE_BYTES):
            chunk_size_bytes = settings.CHUNK_SIZE
    except (TypeError, ValueError):
        chunk_size_bytes = settings.CHUNK_SIZE

    raw_interval = stored.get("scan_interval_seconds")
    try:
        scan_interval = (
            int(raw_interval)
            if raw_interval is not None
            else settings.SCAN_INTERVAL_SECONDS
        )
        if not (MIN_SCAN_INTERVAL_SECONDS <= scan_interval <= MAX_SCAN_INTERVAL_SECONDS):
            scan_interval = settings.SCAN_INTERVAL_SECONDS
    except (TypeError, ValueError):
        scan_interval = settings.SCAN_INTERVAL_SECONDS

    backend = (
        stored.get("storage_backend", settings.STORAGE_BACKEND).strip().lower()
    )
    if backend not in {"local", "minio", "s3"}:
        backend = settings.STORAGE_BACKEND

    raw_endpoint = stored.get("s3_endpoint_url", settings.S3_ENDPOINT_URL)
    try:
        endpoint_url = validate_s3_endpoint_url(raw_endpoint)
    except ValueError:
        endpoint_url = settings.S3_ENDPOINT_URL

    raw_bucket = stored.get("s3_bucket_name", settings.S3_BUCKET_NAME)
    bucket_name = raw_bucket.strip() or settings.S3_BUCKET_NAME

    raw_vault = stored.get("local_vault_dir", settings.LOCAL_VAULT_DIR)
    try:
        vault_dir = validate_local_vault_dir(
            raw_vault, bucket_dir=Path(settings.LOCAL_BUCKET_DIR)
        )
    except ValueError:
        vault_dir = settings.LOCAL_VAULT_DIR

    retention = stored.get("audit_retention_days", "365d").strip()
    if retention not in ALLOWED_AUDIT_RETENTION_DAYS:
        retention = "365d"

    return {
        "default_hash_algorithm": alg,
        "chunk_size_bytes": chunk_size_bytes,
        "auto_quarantine": stored.get("auto_quarantine", "true").strip().lower() == "true",
        "scan_interval_seconds": scan_interval,
        "storage_backend": backend,
        "s3_endpoint_url": endpoint_url,
        "s3_bucket_name": bucket_name,
        "local_bucket_dir": settings.LOCAL_BUCKET_DIR,
        "local_vault_dir": vault_dir,
        "audit_retention_days": retention,
    }
