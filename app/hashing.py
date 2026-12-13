"""Streaming multi-algorithm cryptographic hashing and constant-time comparison.

Provides memory-bounded streaming digest computation (SHA-256, SHA-512, BLAKE2b),
single-pass multi-algorithm benchmarking, and constant-time digest comparison
with hex-character and bit-level Hamming similarity metrics.
"""

import hashlib
import hmac
from pathlib import Path
import time
from typing import Any, BinaryIO, Dict, List, Optional, Tuple, Union

from app.config import get_runtime_policy, settings

SUPPORTED_ALGORITHMS = settings.SUPPORTED_ALGORITHMS

_ALGORITHM_METADATA: Dict[str, Dict[str, Any]] = {
    "sha256": {
        "factory": hashlib.sha256,
        "security_tier": "NIST FIPS 180-4 Standard",
    },
    "sha512": {
        "factory": hashlib.sha512,
        "security_tier": "NIST FIPS 180-4 High-Security",
    },
    "blake2b": {
        "factory": hashlib.blake2b,
        "security_tier": "RFC 7693 High-Speed",
    },
}


def _validate_algorithm(algorithm: str) -> str:
    """Normalize and validate the requested cryptographic hash algorithm."""
    normalized = algorithm.strip().lower()
    if normalized not in _ALGORITHM_METADATA:
        raise ValueError(
            f"Unsupported or weak hash algorithm '{algorithm}'. "
            f"Supported algorithms: {', '.join(SUPPORTED_ALGORITHMS)}."
        )
    return normalized


def _reset_stream_if_seekable(stream: BinaryIO) -> None:
    """Rewind stream to offset 0 when the underlying stream supports seeking."""
    if hasattr(stream, "seekable") and stream.seekable():
        stream.seek(0)


def _resolve_hashing_policy(
    algorithm: Optional[str],
    chunk_size: Optional[int],
    db_path: Optional[str],
) -> Tuple[str, int]:
    """Resolve and validate hashing algorithm and chunk size with minimal DB I/O."""
    if algorithm is None or chunk_size is None:
        policy = get_runtime_policy(db_path=db_path)
        raw_alg = policy["default_hash_algorithm"] if algorithm is None else algorithm
        resolved_chunk = (
            int(policy["chunk_size_bytes"]) if chunk_size is None else chunk_size
        )
    else:
        raw_alg = algorithm
        resolved_chunk = chunk_size

    if resolved_chunk <= 0:
        raise ValueError("chunk_size must be a positive integer.")
    return _validate_algorithm(raw_alg), resolved_chunk


def compute_stream_hash(
    stream: BinaryIO,
    algorithm: Optional[str] = None,
    chunk_size: Optional[int] = None,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Compute a cryptographic hex digest by streaming chunks from a binary stream.

    Args:
        stream: Readable binary stream to hash.
        algorithm: One of ``"sha256"``, ``"sha512"``, or ``"blake2b"`` (defaults
            to the active runtime policy).
        chunk_size: Read buffer size in bytes (defaults to active runtime policy).
        db_path: Optional SQLite path for resolving runtime policy overrides.

    Returns:
        Dictionary containing ``algorithm``, ``digest``, ``bit_length``,
        ``bytes_processed``, and ``duration_ms``.

    Raises:
        ValueError: If ``algorithm`` is unsupported or ``chunk_size`` <= 0.
    """
    alg, resolved_chunk = _resolve_hashing_policy(algorithm, chunk_size, db_path)
    hasher = _ALGORITHM_METADATA[alg]["factory"]()

    _reset_stream_if_seekable(stream)

    total_bytes = 0
    start = time.perf_counter()
    while True:
        chunk = stream.read(resolved_chunk)
        if not chunk:
            break
        hasher.update(chunk)
        total_bytes += len(chunk)
    digest = hasher.hexdigest()
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    return {
        "algorithm": alg,
        "digest": digest,
        "bit_length": hasher.digest_size * 8,
        "bytes_processed": total_bytes,
        "duration_ms": round(elapsed_ms, 3),
    }


def compute_file_hash(
    file_path: Union[str, Path],
    algorithm: Optional[str] = None,
    chunk_size: Optional[int] = None,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Open a local file in binary mode and compute its streaming hash."""
    path = Path(file_path)
    with path.open("rb") as handle:
        return compute_stream_hash(
            handle, algorithm=algorithm, chunk_size=chunk_size, db_path=db_path
        )


def compute_multi_algorithm_benchmark(
    stream: BinaryIO,
    chunk_size: Optional[int] = None,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Compute SHA-256, SHA-512, and BLAKE2b in a single streaming pass.

    Updates all three hash objects per chunk to avoid reading the stream
    multiple times, and reports per-algorithm timing, throughput (MB/s),
    bit length, security tier, and active runtime policy status.
    """
    policy = get_runtime_policy(db_path=db_path)
    _, resolved_chunk = _resolve_hashing_policy(
        policy["default_hash_algorithm"], chunk_size, db_path
    )

    _reset_stream_if_seekable(stream)

    hashers = {
        alg: meta["factory"]() for alg, meta in _ALGORITHM_METADATA.items()
    }
    elapsed_seconds: Dict[str, float] = {alg: 0.0 for alg in SUPPORTED_ALGORITHMS}
    total_bytes = 0

    while True:
        chunk = stream.read(resolved_chunk)
        if not chunk:
            break
        total_bytes += len(chunk)
        for alg in SUPPORTED_ALGORITHMS:
            t0 = time.perf_counter()
            hashers[alg].update(chunk)
            elapsed_seconds[alg] += time.perf_counter() - t0

    active_policy = str(policy["default_hash_algorithm"]).lower()
    results: List[Dict[str, Any]] = []
    for alg in SUPPORTED_ALGORITHMS:
        t0 = time.perf_counter()
        digest = hashers[alg].hexdigest()
        elapsed_seconds[alg] += time.perf_counter() - t0

        alg_sec = elapsed_seconds[alg]
        duration_ms = round(alg_sec * 1000.0, 3)
        throughput_mbps = (
            round((total_bytes / (1024 * 1024)) / max(alg_sec, 1e-6), 2)
            if total_bytes > 0
            else 0.0
        )

        results.append(
            {
                "algorithm": alg,
                "digest": digest,
                "bit_length": hashers[alg].digest_size * 8,
                "bytes_processed": total_bytes,
                "duration_ms": duration_ms,
                "throughput_mbps": throughput_mbps,
                "security_tier": _ALGORITHM_METADATA[alg]["security_tier"],
                "is_active_policy": alg == active_policy,
            }
        )

    return results


def _compute_bit_similarity_pct(expected: str, actual: str) -> float:
    """Compute bit-level Hamming similarity percentage for equal-length strings."""
    if not expected:
        return 100.0

    try:
        total_bits = len(expected) * 4
        differing_bits = sum(
            (int(c1, 16) ^ int(c2, 16)).bit_count()
            for c1, c2 in zip(expected, actual)
        )
    except ValueError:
        expected_bytes = expected.encode("utf-8")
        actual_bytes = actual.encode("utf-8")
        total_bits = len(expected_bytes) * 8
        differing_bits = sum(
            (b1 ^ b2).bit_count() for b1, b2 in zip(expected_bytes, actual_bytes)
        )

    matching_bits = total_bits - differing_bits
    return round((matching_bits / total_bits) * 100.0, 2)


def compare_digests(expected_digest: str, actual_digest: str) -> Dict[str, Any]:
    """Compare two hexadecimal digests in constant time and quantify differences.

    Normalizes whitespace and casing before executing ``hmac.compare_digest``.
    Computes hex-character similarity, bit-level Hamming similarity, and
    differing character indices for UI highlighting.
    """
    norm_expected = expected_digest.strip().lower()
    norm_actual = actual_digest.strip().lower()

    is_match = hmac.compare_digest(norm_expected, norm_actual)

    if len(norm_expected) != len(norm_actual):
        min_len = min(len(norm_expected), len(norm_actual))
        max_len = max(len(norm_expected), len(norm_actual))
        diff_positions = [
            idx
            for idx in range(max_len)
            if idx >= min_len or norm_expected[idx] != norm_actual[idx]
        ]
        return {
            "is_match": False,
            "status": "LENGTH_MISMATCH",
            "expected": norm_expected,
            "actual": norm_actual,
            "char_similarity_pct": 0.0,
            "bit_similarity_pct": 0.0,
            "diff_positions": diff_positions,
        }

    if is_match:
        return {
            "is_match": True,
            "status": "MATCH",
            "expected": norm_expected,
            "actual": norm_actual,
            "char_similarity_pct": 100.0,
            "bit_similarity_pct": 100.0,
            "diff_positions": [],
        }

    diff_positions = [
        idx
        for idx, (ch_exp, ch_act) in enumerate(zip(norm_expected, norm_actual))
        if ch_exp != ch_act
    ]
    total_chars = len(norm_expected)
    matching_chars = total_chars - len(diff_positions)
    char_similarity_pct = round((matching_chars / total_chars) * 100.0, 2)
    bit_similarity_pct = _compute_bit_similarity_pct(norm_expected, norm_actual)

    return {
        "is_match": False,
        "status": "MISMATCH",
        "expected": norm_expected,
        "actual": norm_actual,
        "char_similarity_pct": char_similarity_pct,
        "bit_similarity_pct": bit_similarity_pct,
        "diff_positions": diff_positions,
    }
