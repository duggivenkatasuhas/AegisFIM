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
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"#!/", "text/x-shellscript"),
)

_EXECUTABLE_MIMES = {
    "application/x-dosexec",
    "application/x-elf",
    "text/x-shellscript",
}

_BENIGN_EXTENSIONS = {".pdf", ".png", ".jpg", ".jpeg", ".json", ".csv", ".txt"}
_BENIGN_DECLARED_MIMES = {
    "application/pdf",
    "image/png",
    "image/jpeg",
    "application/json",
    "text/csv",
    "text/plain",
}
_COMPRESSED_EXTENSIONS = {
    ".zip",
    ".gz",
    ".bz2",
    ".xz",
    ".7z",
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".mp4",
    ".woff2",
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


def detect_true_mime(
    data: bytes,
    declared_mime_type: str = "application/octet-stream",
) -> str:
    """Infer true MIME type from leading magic bytes or UTF-8 text structure."""
    for signature, mime in _MAGIC_SIGNATURES:
        if data.startswith(signature):
            return mime

    if b"\x00" not in data[:4096]:
        try:
            data[:8192].decode("utf-8")
            norm_decl = declared_mime_type.strip().lower()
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
    norm_declared = (declared_mime_type or "application/octet-stream").strip().lower()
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

    # Layer 3: Shannon Entropy Analysis
    entropy_score = compute_shannon_entropy(data)
    if (
        verdict == "CLEAN"
        and ext not in _COMPRESSED_EXTENSIONS
        and size_bytes > 0
        and entropy_score > 7.6
    ):
        verdict = "SUSPICIOUS_HEURISTIC"
        threat_name = "Heuristic.HighEntropy.Packed"
        details = (
            f"Elevated Shannon entropy ({entropy_score:.2f} bits/byte) on "
            f"non-compressed object '{object_key}'."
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
) -> Dict[str, Any]:
    """Download an object, scan it, optionally quarantine threats, and persist results."""
    client = storage or get_storage_client()
    meta = client.head_object(object_key)
    data = client.download_object(object_key)

    result = scan_bytes(
        object_key,
        data,
        declared_mime_type=meta.get("content_type", "application/octet-stream"),
    )

    quarantined = False
    quarantine_path: Optional[str] = None
    if result["verdict"] != "CLEAN" and auto_quarantine:
        quarantine_path = client.quarantine_object(object_key)
        quarantined = True

    saved = insert_malware_scan(
        {
            "object_key": object_key,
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
        existing = get_monitored_object(object_key, db_path=db_path)
        if existing is not None:
            existing["status"] = "QUARANTINED"
            upsert_monitored_object(existing, db_path=db_path)

    return {
        **result,
        "scan_id": saved["id"],
        "quarantined": quarantined,
        "quarantine_path": quarantine_path,
        "scanned_at_utc": saved["scanned_at_utc"],
    }
