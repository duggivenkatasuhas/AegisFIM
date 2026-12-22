"""Multi-layer malware, magic-byte MIME, and heuristic entropy scanner.

Combines deterministic signature & web-shell pattern matching, magic-byte
true MIME verification for spoofing detection, Shannon entropy analysis, and
optional ClamAV daemon scanning, with automatic quarantine and DB logging.
"""

from collections import Counter
import hashlib
import math
import os
from pathlib import Path
import socket
import struct
from typing import Any, Dict, List, Optional, Tuple

from app.database import (
    get_monitored_object,
    insert_malware_scan,
    upsert_monitored_object,
)
from app.locks import get_object_lock
from app.notifications import emit_notification_best_effort
from app.storage import StorageClient, get_storage_client

EICAR_SIGNATURE = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)

_WEBSHELL_PATTERNS: Tuple[Tuple[bytes, str], ...] = (
    (b"eval(base64_decode(", "WebShell.PHP.EvalBase64"),
    (b"os.system(", "WebShell.Python.OSSystem"),
    (b"<script>document.cookie", "XSS.ScriptCookieExfil"),
)

KNOWN_MALICIOUS_SHA256 = {
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",  # EICAR
}

_MAGIC_SIGNATURES: Tuple[Tuple[bytes, str], ...] = (
    (b"MZ", "application/x-dosexec"),
    (b"\x7fELF", "application/x-elf"),
    (b"%PDF-", "application/pdf"),
    (b"PK\x03\x04", "application/zip"),
    (b"\x1f\x8b", "application/gzip"),
    (b"BZh", "application/x-bzip2"),
    (b"\xfd7zXZ\x00", "application/x-xz"),
    (b"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed"),
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"#!/", "text/x-shellscript"),
)

_EXECUTABLE_MIMES = {
    "application/x-dosexec",
    "application/x-elf",
    "text/x-shellscript",
}

_BENIGN_EXTENSIONS = {".pdf", ".png", ".jpg", ".jpeg", ".webp", ".json", ".csv", ".txt"}
_BENIGN_DECLARED_MIMES = {
    "application/pdf",
    "image/png",
    "image/jpeg",
    "image/webp",
    "application/json",
    "text/csv",
    "text/plain",
}
_COMPRESSED_EXT_TO_MIMES: Dict[str, set[str]] = {
    ".zip": {"application/zip"},
    ".gz": {"application/gzip"},
    ".bz2": {"application/x-bzip2"},
    ".xz": {"application/x-xz"},
    ".7z": {"application/x-7z-compressed"},
    ".png": {"image/png"},
    ".jpg": {"image/jpeg"},
    ".jpeg": {"image/jpeg"},
    ".webp": {"image/webp"},
}
_EXTENSION_EXPECTED_MIMES: Dict[str, set[str]] = {
    **_COMPRESSED_EXT_TO_MIMES,
    ".pdf": {"application/pdf"},
    ".json": {"application/json", "text/plain"},
    ".csv": {"text/csv", "text/plain"},
    ".txt": {"text/plain"},
}


def compute_shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy in bits per byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return round(entropy, 4)


def _normalize_mime_base(mime_type: str) -> str:
    """Extract lowercase media type/subtype without MIME parameters like charset."""
    return (mime_type or "application/octet-stream").split(";", 1)[0].strip().lower()


def _decode_utf8_prefix_safe(data: bytes, limit: int = 8192) -> str:
    """Decode leading bytes as UTF-8 without splitting a multi-byte sequence at ``limit``."""
    prefix = data[:limit]
    if len(data) > limit:
        # Trim trailing UTF-8 continuation bytes and incomplete multi-byte leader
        trim = 0
        while trim < 3 and len(prefix) > trim and (prefix[-1 - trim] & 0xC0) == 0x80:
            trim += 1
        if len(prefix) > trim and (prefix[-1 - trim] & 0x80) != 0:
            # Check if the leader byte starts a sequence longer than remaining bytes
            lead = prefix[-1 - trim]
            expected_len = (
                2 if (lead & 0xE0) == 0xC0 else 3 if (lead & 0xF0) == 0xE0 else 4 if (lead & 0xF8) == 0xF0 else 1
            )
            if trim + 1 < expected_len:
                prefix = prefix[: len(prefix) - trim - 1]
    return prefix.decode("utf-8")


def detect_true_mime(
    data: bytes,
    declared_mime_type: str = "application/octet-stream",
) -> str:
    """Infer true MIME type from leading magic bytes or UTF-8 text structure."""
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"

    for signature, mime in _MAGIC_SIGNATURES:
        if data.startswith(signature):
            return mime

    if b"\x00" not in data[:4096]:
        try:
            _decode_utf8_prefix_safe(data, limit=8192)
            norm_decl = _normalize_mime_base(declared_mime_type)
            if norm_decl in {"application/json", "text/csv", "text/plain"} or norm_decl.startswith("text/"):
                return norm_decl
            return "text/plain"
        except UnicodeDecodeError:
            pass

    return "application/octet-stream"


def _probe_clamav(data: bytes) -> Optional[str]:
    """Optionally stream payload to local ClamAV clamd via INSTREAM protocol."""
    if os.getenv("CLAMAV_ENABLED", "false").strip().lower() != "true":
        return None
    host = os.getenv("CLAMAV_HOST", "127.0.0.1")
    port = int(os.getenv("CLAMAV_PORT", "3310"))
    try:
        with socket.create_connection((host, port), timeout=1.5) as sock:
            sock.sendall(b"zINSTREAM\x00")
            view = memoryview(data)
            for offset in range(0, len(view), 8192):
                chunk = view[offset : offset + 8192]
                sock.sendall(struct.pack("!I", len(chunk)) + chunk.tobytes())
            sock.sendall(struct.pack("!I", 0))
            reply = sock.recv(4096).decode("utf-8", errors="replace").strip("\x00\r\n ")
            if "FOUND" in reply:
                return reply
    except OSError:
        return None
    return None


def scan_bytes(
    object_key: str,
    data: bytes,
    declared_mime_type: str = "application/octet-stream",
) -> Dict[str, Any]:
    """Run multi-layer signature, magic-byte MIME, and entropy inspection on bytes."""
    norm_declared = _normalize_mime_base(declared_mime_type)
    sha256_digest = hashlib.sha256(data).hexdigest()
    size_bytes = len(data)
    ext = Path(object_key).suffix.lower()

    engines_used: List[str] = ["signature", "magic-byte", "entropy"]
    verdict = "CLEAN"
    threat_name: Optional[str] = None
    details = "All signature, magic-byte MIME, and entropy checks passed."

    # Layer 1: Signatures, Web Shells, and SHA-256 Blocklist
    if EICAR_SIGNATURE in data:
        verdict = "INFECTED"
        threat_name = "EICAR-Test-Signature"
        details = "Detected standard EICAR antivirus test signature."
    elif sha256_digest in KNOWN_MALICIOUS_SHA256:
        verdict = "INFECTED"
        threat_name = "ThreatIntel.SHA256.Blocklist"
        details = f"Matched known malicious SHA-256 digest {sha256_digest}."
    else:
        lower_data = data.lower()
        for pattern, sig_name in _WEBSHELL_PATTERNS:
            if pattern in data or pattern in lower_data:
                verdict = "INFECTED"
                threat_name = sig_name
                details = f"Matched embedded malicious payload pattern ({sig_name})."
                break

    # Optional Layer: ClamAV socket probe when explicitly enabled
    clam_match = _probe_clamav(data)
    if clam_match is not None:
        engines_used.append("clamav")
        if verdict == "CLEAN":
            verdict = "INFECTED"
            threat_name = clam_match
            details = f"ClamAV reported threat: {clam_match}."

    # Layer 2: Magic-Byte True MIME Inspection & Spoofing Detection
    true_mime_type = detect_true_mime(data, declared_mime_type=norm_declared)
    is_benign_disguise = ext in _BENIGN_EXTENSIONS or norm_declared in _BENIGN_DECLARED_MIMES
    if verdict == "CLEAN" and true_mime_type in _EXECUTABLE_MIMES and is_benign_disguise:
        verdict = "INFECTED"
        threat_name = f"MIME.Spoofing.{true_mime_type.split('/')[-1]}"
        details = (
            f"Executable payload ({true_mime_type}) disguised as '{object_key}' "
            f"(declared {norm_declared})."
        )
    elif (
        verdict == "CLEAN"
        and ext in _EXTENSION_EXPECTED_MIMES
        and true_mime_type not in _EXTENSION_EXPECTED_MIMES[ext]
    ):
        verdict = "SUSPICIOUS_HEURISTIC"
        threat_name = "Heuristic.MIME.Mismatch"
        details = (
            f"Magic-byte MIME '{true_mime_type}' conflicts with file extension '{ext}' "
            f"for '{object_key}'."
        )
    elif (
        verdict == "CLEAN"
        and true_mime_type not in {"text/plain", "application/octet-stream"}
        and norm_declared in _BENIGN_DECLARED_MIMES
        and true_mime_type != norm_declared
    ):
        verdict = "SUSPICIOUS_HEURISTIC"
        threat_name = "Heuristic.MIME.Mismatch"
        details = (
            f"Magic-byte MIME '{true_mime_type}' conflicts with declared "
            f"MIME '{norm_declared}'."
        )

    # Layer 3: Shannon Entropy Analysis (exempt only when magic bytes confirm format)
    entropy_score = compute_shannon_entropy(data)
    is_verified_compressed = (
        ext in _COMPRESSED_EXT_TO_MIMES
        and true_mime_type in _COMPRESSED_EXT_TO_MIMES[ext]
    )
    if (
        verdict == "CLEAN"
        and not is_verified_compressed
        and size_bytes > 0
        and entropy_score > 7.6
    ):
        verdict = "SUSPICIOUS_HEURISTIC"
        threat_name = "Heuristic.HighEntropy.Packed"
        details = (
            f"Elevated Shannon entropy ({entropy_score:.2f} bits/byte) on "
            f"unverified/non-compressed object '{object_key}'."
        )

    return {
        "object_key": object_key,
        "sha256_digest": sha256_digest,
        "true_mime_type": true_mime_type,
        "declared_mime_type": norm_declared,
        "size_bytes": size_bytes,
        "entropy_score": entropy_score,
        "verdict": verdict,
        "threat_name": threat_name,
        "engines_used": engines_used,
        "details": details,
    }


def scan_and_record(
    object_key: str,
    storage: Optional[StorageClient] = None,
    auto_quarantine: bool = True,
    db_path: Optional[str] = None,
    preloaded_data: Optional[bytes] = None,
    preloaded_meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Download an object (or scan preloaded bytes), quarantine threats, and persist."""
    safe_key = StorageClient._validate_object_key(object_key)
    client = storage or get_storage_client(db_path=db_path)

    with get_object_lock(safe_key):
        meta = preloaded_meta if preloaded_meta is not None else client.head_object(safe_key)
        data = preloaded_data if preloaded_data is not None else client.download_object(safe_key)

        result = scan_bytes(
            safe_key,
            data,
            declared_mime_type=meta.get("content_type", "application/octet-stream"),
        )

        quarantined = False
        quarantine_path: Optional[str] = None
        if result["verdict"] != "CLEAN" and auto_quarantine:
            quarantine_path = client.quarantine_object(safe_key)
            quarantined = True

        saved = insert_malware_scan(
            {
                "object_key": safe_key,
                "sha256_digest": result["sha256_digest"],
                "true_mime_type": result["true_mime_type"],
                "declared_mime_type": result["declared_mime_type"],
                "size_bytes": result["size_bytes"],
                "entropy_score": result["entropy_score"],
                "verdict": result["verdict"],
                "threat_name": result["threat_name"] or "",
                "engines_used": ",".join(result["engines_used"]),
                "quarantined": quarantined,
            },
            db_path=db_path,
        )

        if quarantined:
            existing = get_monitored_object(safe_key, db_path=db_path)
            if existing is not None:
                existing["status"] = "QUARANTINED"
                upsert_monitored_object(existing, db_path=db_path)

        if result["verdict"] != "CLEAN":
            if quarantined:
                notif_event = "MALWARE_QUARANTINED"
                notif_sev = "CRITICAL"
            elif result["verdict"] == "INFECTED":
                notif_event = "MALWARE_DETECTED"
                notif_sev = "CRITICAL"
            else:
                notif_event = "SUSPICIOUS_HEURISTIC"
                notif_sev = "HIGH"

            emit_notification_best_effort(
                event_type=notif_event,
                title=f"Threat Scan Alert ({result['verdict']}): {safe_key}",
                message=(
                    f"{result['threat_name'] or result['verdict']} detected "
                    f"(true MIME {result['true_mime_type']}, entropy {result['entropy_score']})."
                ),
                severity=notif_sev,
                object_key=safe_key,
                dedup_key=f"malware:{safe_key}:{notif_event}",
                db_path=db_path,
            )

        return {
            **result,
            "scan_id": saved["id"],
            "quarantined": quarantined,
            "quarantine_path": quarantine_path,
            "scanned_at_utc": saved["scanned_at_utc"],
        }
