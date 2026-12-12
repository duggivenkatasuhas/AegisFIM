"""Configuration management and environment variable loader for AegisFIM.

Loads application, database, local/cloud storage, cryptographic policy,
and scheduler settings via ``python-dotenv`` with zero-install local defaults
so the application runs out-of-the-box without requiring a ``.env`` file.
"""

from dataclasses import dataclass
import os
from typing import Tuple

from dotenv import load_dotenv

load_dotenv()


@dataclass(frozen=True)
class Settings:
    """Immutable application configuration populated from environment variables."""

    AEGIS_ENV: str = os.getenv("AEGIS_ENV", "development")
    DB_PATH: str = os.getenv("DB_PATH") or os.getenv("AEGIS_DB_PATH", "aegisfim.db")
    STORAGE_BACKEND: str = os.getenv("STORAGE_BACKEND", "local")
    LOCAL_BUCKET_DIR: str = os.getenv("LOCAL_BUCKET_DIR", "local_cloud_bucket")
    LOCAL_VAULT_DIR: str = os.getenv("LOCAL_VAULT_DIR", ".aegis_vault")

    S3_ENDPOINT_URL: str = os.getenv("S3_ENDPOINT_URL", "http://127.0.0.1:9000")
    S3_REGION: str = os.getenv("S3_REGION", "us-east-1")
    S3_BUCKET_NAME: str = os.getenv("S3_BUCKET_NAME", "prod-finance-vault")
    AWS_ACCESS_KEY_ID: str = os.getenv("AWS_ACCESS_KEY_ID", "minioadmin")
    AWS_SECRET_ACCESS_KEY: str = os.getenv("AWS_SECRET_ACCESS_KEY", "minioadmin")

    DEFAULT_HASH_ALGORITHM: str = (
        os.getenv("DEFAULT_HASH_ALGORITHM")
        or os.getenv("AEGIS_HASH_ALGORITHM", "sha512")
    ).lower()
    SUPPORTED_ALGORITHMS: Tuple[str, ...] = ("sha256", "sha512", "blake2b")
    CHUNK_SIZE: int = int(os.getenv("CHUNK_SIZE", "65536"))

    AUDIT_HMAC_KEY: str = os.getenv("AUDIT_HMAC_KEY") or os.getenv(
        "AEGIS_AUDIT_HMAC_KEY", "aegisfim-dev-hmac-secret-key-change-in-prod"
    )
    SCAN_INTERVAL_SECONDS: int = int(os.getenv("SCAN_INTERVAL_SECONDS", "30"))


def get_settings() -> Settings:
    """Return an initialized Settings instance from the active environment."""
    return Settings()


settings = get_settings()
