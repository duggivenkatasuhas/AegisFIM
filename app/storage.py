"""Unified cloud object storage connector for AegisFIM.

Supports zero-install local filesystem buckets (with S3-compatible JSON
metadata sidecars, immutable version snapshots, and quarantine isolation)
as well as AWS S3 and MinIO backends via ``boto3``.
"""

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
from typing import Any, BinaryIO, Dict, List, Optional, Union

import boto3
from botocore.exceptions import ClientError

from app.config import get_runtime_policy, settings, validate_s3_endpoint_url
from app.metadata import extract_metadata_snapshot


def _safe_json_dict(raw_text: str) -> Optional[Dict[str, Any]]:
    """Parse JSON text and return it only when it decodes to a dictionary."""
    try:
        parsed = json.loads(raw_text)
    except (json.JSONDecodeError, TypeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


class StorageClient:
    """Unified object storage adapter for local buckets, MinIO, and AWS S3."""

    def __init__(
        self,
        backend: Optional[str] = None,
        bucket_dir: Optional[Union[str, Path]] = None,
        vault_dir: Optional[Union[str, Path]] = None,
        bucket_name: Optional[str] = None,
        endpoint_url: Optional[str] = None,
        region: Optional[str] = None,
        aws_access_key_id: Optional[str] = None,
        aws_secret_access_key: Optional[str] = None,
        db_path: Optional[str] = None,
    ) -> None:
        """Initialize the storage client for ``local``, ``minio``, or ``s3``."""
        policy = get_runtime_policy(db_path=db_path)
        self.backend = (backend or str(policy["storage_backend"])).strip().lower()
        if self.backend not in {"local", "minio", "s3"}:
            raise ValueError(
                f"Unsupported storage backend '{self.backend}'. "
                "Expected 'local', 'minio', or 's3'."
            )

        resolved_bucket = (
            bucket_name.strip() if bucket_name is not None else str(policy["s3_bucket_name"]).strip()
        )
        if not resolved_bucket:
            raise ValueError("bucket_name must not be empty.")
        self.bucket_name = resolved_bucket

        raw_bucket_dir = bucket_dir if bucket_dir is not None else str(policy["local_bucket_dir"])
        if isinstance(raw_bucket_dir, str) and (not raw_bucket_dir.strip() or "\x00" in raw_bucket_dir):
            raise ValueError("bucket_dir must not be empty or contain null bytes.")
        raw_vault_dir = vault_dir if vault_dir is not None else str(policy["local_vault_dir"])
        if isinstance(raw_vault_dir, str) and (not raw_vault_dir.strip() or "\x00" in raw_vault_dir):
            raise ValueError("vault_dir must not be empty or contain null bytes.")

        self.bucket_dir = Path(raw_bucket_dir).resolve()
        self.vault_dir = Path(raw_vault_dir).resolve()
        self.quarantine_dir = (self.bucket_dir / ".quarantine").resolve()

        self._s3 = None
        if self.backend in {"minio", "s3"}:
            client_kwargs: Dict[str, Any] = {
                "region_name": region or settings.S3_REGION,
                "aws_access_key_id": aws_access_key_id or settings.AWS_ACCESS_KEY_ID,
                "aws_secret_access_key": (
                    aws_secret_access_key or settings.AWS_SECRET_ACCESS_KEY
                ),
            }
            resolved_endpoint = endpoint_url or (
                str(policy["s3_endpoint_url"]) if self.backend == "minio" else None
            )
            if resolved_endpoint:
                client_kwargs["endpoint_url"] = validate_s3_endpoint_url(resolved_endpoint)
            self._s3 = boto3.client("s3", **client_kwargs)
        else:
            self.bucket_dir.mkdir(parents=True, exist_ok=True)
            self.vault_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _validate_object_key(object_key: str) -> str:
        """Validate and normalize an object key, rejecting path traversal attempts."""
        if not object_key or not object_key.strip():
            raise ValueError("Object key must not be empty.")
        if len(object_key) > 512:
            raise ValueError("Object key exceeds maximum length of 512 characters.")
        if object_key != object_key.strip():
            raise ValueError("Object key must not have leading or trailing whitespace.")
        if "\x00" in object_key or any(
            ord(ch) < 32 or ord(ch) == 127 for ch in object_key
        ):
            raise ValueError("Object key contains forbidden control characters.")
        if object_key.startswith("/") or object_key.startswith("\\"):
            raise ValueError(
                f"Invalid object key '{object_key}': leading path separators are forbidden."
            )
        if ":" in object_key:
            raise ValueError(
                f"Invalid object key '{object_key}': drive prefixes are forbidden."
            )

        normalized = object_key.replace("\\", "/")
        parts = normalized.split("/")
        if any(part in {"", ".", ".."} for part in parts):
            raise ValueError(
                f"Invalid object key '{object_key}': path traversal segments are forbidden."
            )
        if (
            normalized.endswith(".meta.json")
            or normalized in {".aegis_vault", ".quarantine"}
            or normalized.startswith((".aegis_vault/", ".quarantine/"))
        ):
            raise ValueError(
                f"Invalid object key '{object_key}': reserved internal path or metadata suffix."
            )
        return normalized

    def _resolve_local_path(self, root: Path, object_key: str) -> Path:
        """Resolve an object key inside ``root`` and verify containment."""
        safe_key = self._validate_object_key(object_key)
        resolved_root = root.resolve()
        target = (resolved_root / safe_key).resolve()
        if not target.is_relative_to(resolved_root) or target == resolved_root:
            raise ValueError(
                f"Path traversal detected for object key '{object_key}'."
            )
        return target

    @staticmethod
    def _sidecar_path(target_path: Path) -> Path:
        """Return the JSON metadata sidecar path for a local file."""
        return Path(f"{target_path}.meta.json")

    @staticmethod
    def _read_bytes(data: Union[bytes, BinaryIO]) -> bytes:
        """Read raw bytes from either a bytes object or a binary stream."""
        if isinstance(data, (bytes, bytearray)):
            return bytes(data)
        if hasattr(data, "seekable") and data.seekable():
            data.seek(0)
        return data.read()

    @staticmethod
    def _build_sidecar_metadata(
        object_key: str,
        raw_bytes: bytes,
        content_type: str,
        metadata: Optional[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Build S3-compatible metadata dictionary for local sidecar persistence."""
        meta_in = dict(metadata or {})
        user_meta = dict(meta_in.pop("user_metadata", {}))
        reserved = {
            "owner_actor",
            "acl_summary",
            "storage_class",
            "last_modified_utc",
            "etag",
            "content_type",
            "size_bytes",
        }
        for key, value in list(meta_in.items()):
            if key not in reserved:
                user_meta[key] = value

        raw_meta = {
            "size_bytes": len(raw_bytes),
            "content_type": content_type,
            "etag": hashlib.md5(raw_bytes).hexdigest(),
            "last_modified_utc": meta_in.get(
                "last_modified_utc", datetime.now(timezone.utc).isoformat()
            ),
            "storage_class": meta_in.get("storage_class", "STANDARD"),
            "owner_actor": meta_in.get("owner_actor", "local-operator"),
            "acl_summary": meta_in.get("acl_summary", "private"),
            "user_metadata": user_meta,
        }
        return extract_metadata_snapshot(object_key, raw_meta)

    def upload_object(
        self,
        object_key: str,
        data: Union[bytes, BinaryIO],
        content_type: str = "application/octet-stream",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Upload an object and return its normalized metadata snapshot."""
        safe_key = self._validate_object_key(object_key)
        raw_bytes = self._read_bytes(data)

        if self.backend == "local":
            target_path = self._resolve_local_path(self.bucket_dir, safe_key)
            target_path.parent.mkdir(parents=True, exist_ok=True)
            target_path.write_bytes(raw_bytes)

            snapshot = self._build_sidecar_metadata(
                safe_key, raw_bytes, content_type, metadata
            )
            self._sidecar_path(target_path).write_text(
                json.dumps(snapshot, indent=2, sort_keys=True),
                encoding="utf-8",
            )
            return snapshot

        assert self._s3 is not None
        meta_in = dict(metadata or {})
        raw_user_meta = meta_in.get("user_metadata", {})
        s3_user_meta: Dict[str, str] = {}
        if isinstance(raw_user_meta, dict):
            for k, v in raw_user_meta.items():
                if str(k).strip():
                    s3_user_meta[str(k).strip().lower()] = str(v).strip()

        reserved = {
            "owner_actor",
            "acl_summary",
            "storage_class",
            "last_modified_utc",
            "etag",
            "content_type",
            "size_bytes",
            "user_metadata",
        }
        for k, v in meta_in.items():
            if k not in reserved and str(k).strip():
                s3_user_meta[str(k).strip().lower()] = str(v).strip()

        extra_args: Dict[str, Any] = {
            "Bucket": self.bucket_name,
            "Key": safe_key,
            "Body": raw_bytes,
            "ContentType": content_type,
            "Metadata": s3_user_meta,
        }
        if meta_in.get("storage_class"):
            extra_args["StorageClass"] = str(meta_in["storage_class"]).strip().upper()
        acl_val = str(meta_in.get("acl_summary") or "").strip().lower()
        if acl_val and acl_val != "private":
            extra_args["ACL"] = acl_val
        try:
            self._s3.put_object(**extra_args)
        except ClientError as exc:
            if (
                "ACL" in extra_args
                and exc.response.get("Error", {}).get("Code")
                == "AccessControlListNotSupported"
            ):
                extra_args.pop("ACL", None)
                self._s3.put_object(**extra_args)
            else:
                raise
        return self.head_object(safe_key)

    def download_object(self, object_key: str) -> bytes:
        """Download and return the raw bytes of an active object."""
        safe_key = self._validate_object_key(object_key)
        if self.backend == "local":
            target_path = self._resolve_local_path(self.bucket_dir, safe_key)
            if not target_path.is_file():
                raise FileNotFoundError(f"Object '{safe_key}' not found in local bucket.")
            return target_path.read_bytes()

        assert self._s3 is not None
        try:
            response = self._s3.get_object(Bucket=self.bucket_name, Key=safe_key)
            return response["Body"].read()
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in {"NoSuchKey", "404"}:
                raise FileNotFoundError(f"Object '{safe_key}' not found in bucket.") from exc
            raise

    def head_object(self, object_key: str) -> Dict[str, Any]:
        """Retrieve normalized metadata for an active object."""
        safe_key = self._validate_object_key(object_key)
        if self.backend == "local":
            target_path = self._resolve_local_path(self.bucket_dir, safe_key)
            if not target_path.is_file():
                raise FileNotFoundError(f"Object '{safe_key}' not found in local bucket.")

            sidecar = self._sidecar_path(target_path)
            if sidecar.is_file():
                raw_meta = _safe_json_dict(sidecar.read_text(encoding="utf-8"))
                if raw_meta is not None:
                    return extract_metadata_snapshot(safe_key, raw_meta)

            stat = target_path.stat()
            raw_bytes = target_path.read_bytes()
            return extract_metadata_snapshot(
                safe_key,
                {
                    "size_bytes": stat.st_size,
                    "content_type": "application/octet-stream",
                    "etag": hashlib.md5(raw_bytes).hexdigest(),
                    "last_modified_utc": datetime.fromtimestamp(
                        stat.st_mtime, tz=timezone.utc
                    ).isoformat(),
                    "storage_class": "STANDARD",
                    "owner_actor": "local-operator",
                    "acl_summary": "private",
                },
            )

        assert self._s3 is not None
        try:
            head = self._s3.head_object(Bucket=self.bucket_name, Key=safe_key)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in {"NoSuchKey", "404"}:
                raise FileNotFoundError(f"Object '{safe_key}' not found in bucket.") from exc
            raise
        head_normalized = dict(head)
        head_normalized.setdefault("StorageClass", "STANDARD")
        return extract_metadata_snapshot(safe_key, head_normalized)

    def list_objects(self, prefix: str = "") -> List[Dict[str, Any]]:
        """List active objects with optional prefix filtering.

        Excludes internal ``.aegis_vault/`` and ``.quarantine/`` prefixes
        unless explicitly requested via ``prefix``.
        """
        norm_prefix = prefix.replace("\\", "/").lstrip("/")
        include_vault = norm_prefix.startswith(".aegis_vault")
        include_quarantine = norm_prefix.startswith(".quarantine")

        if self.backend == "local":
            if not self.bucket_dir.exists():
                return []
            items: List[Dict[str, Any]] = []
            for file_path in sorted(self.bucket_dir.rglob("*")):
                if file_path.is_symlink() or not file_path.is_file() or file_path.name.endswith(".meta.json"):
                    continue
                rel_key = file_path.relative_to(self.bucket_dir).as_posix()
                if not include_vault and (
                    rel_key == ".aegis_vault" or rel_key.startswith(".aegis_vault/")
                ):
                    continue
                if not include_quarantine and (
                    rel_key == ".quarantine" or rel_key.startswith(".quarantine/")
                ):
                    continue
                if norm_prefix and not rel_key.startswith(norm_prefix):
                    continue
                items.append(self.head_object(rel_key))
            return items

        assert self._s3 is not None
        paginator = self._s3.get_paginator("list_objects_v2")
        items = []
        for page in paginator.paginate(Bucket=self.bucket_name, Prefix=norm_prefix):
            for obj in page.get("Contents", []):
                key = str(obj["Key"])
                if not include_vault and key.startswith(".aegis_vault/"):
                    continue
                if not include_quarantine and key.startswith(".quarantine/"):
                    continue
                try:
                    items.append(self.head_object(key))
                except FileNotFoundError:
                    continue
        return items

    def delete_object(self, object_key: str) -> bool:
        """Delete an object (and local sidecar metadata); return True if deleted."""
        safe_key = self._validate_object_key(object_key)
        if self.backend == "local":
            target_path = self._resolve_local_path(self.bucket_dir, safe_key)
            if not target_path.is_file():
                return False
            target_path.unlink()
            sidecar = self._sidecar_path(target_path)
            if sidecar.is_file():
                sidecar.unlink()
            return True

        assert self._s3 is not None
        try:
            self._s3.head_object(Bucket=self.bucket_name, Key=safe_key)
        except ClientError:
            return False
        self._s3.delete_object(Bucket=self.bucket_name, Key=safe_key)
        return True

    def save_vault_snapshot(
        self,
        object_key: str,
        version_number: int,
        data: bytes,
        meta: Dict[str, Any],
    ) -> str:
        """Persist an immutable version snapshot into the vault and return its path."""
        safe_key = self._validate_object_key(object_key)
        if version_number < 1:
            raise ValueError("version_number must be >= 1.")

        if self.backend == "local":
            snapshot_rel = f"{safe_key}/v{version_number}"
            snapshot_path = self._resolve_local_path(self.vault_dir, snapshot_rel)
            snapshot_path.parent.mkdir(parents=True, exist_ok=True)
            snapshot_path.write_bytes(data)
            self._sidecar_path(snapshot_path).write_text(
                json.dumps(meta, indent=2, sort_keys=True),
                encoding="utf-8",
            )
            return snapshot_path.as_posix()

        assert self._s3 is not None
        vault_key = f".aegis_vault/{safe_key}/v{version_number}"
        self._s3.put_object(
            Bucket=self.bucket_name,
            Key=vault_key,
            Body=data,
            ContentType=str(meta.get("content_type", "application/octet-stream")),
            Metadata={"vault_object_key": safe_key, "version": str(version_number)},
        )
        return vault_key

    def load_vault_snapshot(self, vault_path: str) -> bytes:
        """Load raw bytes from a previously saved version vault snapshot."""
        if not vault_path or "\x00" in vault_path:
            raise ValueError("Invalid vault_path.")

        if self.backend == "local":
            candidate = Path(vault_path)
            if candidate.is_absolute():
                resolved = candidate.resolve()
            else:
                norm = vault_path.replace("\\", "/")
                if norm.startswith(".aegis_vault/"):
                    norm = norm[len(".aegis_vault/") :]
                resolved = self._resolve_local_path(self.vault_dir, norm)

            if not resolved.is_relative_to(self.vault_dir.resolve()):
                raise ValueError(f"Vault path '{vault_path}' escapes vault root.")
            if not resolved.is_file():
                raise FileNotFoundError(f"Vault snapshot '{vault_path}' not found.")
            return resolved.read_bytes()

        assert self._s3 is not None
        response = self._s3.get_object(Bucket=self.bucket_name, Key=vault_path)
        return response["Body"].read()

    def quarantine_object(self, object_key: str) -> str:
        """Move an infected or suspicious object out of the active bucket."""
        safe_key = self._validate_object_key(object_key)
        if self.backend == "local":
            src_path = self._resolve_local_path(self.bucket_dir, safe_key)
            if not src_path.is_file():
                raise FileNotFoundError(f"Object '{safe_key}' not found for quarantine.")

            dest_path = self._resolve_local_path(self.quarantine_dir, safe_key)
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(src_path), str(dest_path))

            src_sidecar = self._sidecar_path(src_path)
            if src_sidecar.is_file():
                shutil.move(str(src_sidecar), str(self._sidecar_path(dest_path)))
            return dest_path.as_posix()

        assert self._s3 is not None
        quarantine_key = f".quarantine/{safe_key}"
        self._s3.copy_object(
            Bucket=self.bucket_name,
            CopySource={"Bucket": self.bucket_name, "Key": safe_key},
            Key=quarantine_key,
        )
        self._s3.delete_object(Bucket=self.bucket_name, Key=safe_key)
        return quarantine_key


def get_storage_client(db_path: Optional[str] = None) -> StorageClient:
    """Return a configured StorageClient instance using active runtime policy."""
    return StorageClient(db_path=db_path)
