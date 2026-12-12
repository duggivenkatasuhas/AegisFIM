"""Comprehensive unit tests for AegisFIM configuration and cryptographic hashing."""

import hashlib
import io
from pathlib import Path

import pytest

from app.config import Settings, settings
from app.hashing import (
    SUPPORTED_ALGORITHMS,
    compare_digests,
    compute_file_hash,
    compute_multi_algorithm_benchmark,
    compute_stream_hash,
)

# NIST FIPS 180-4 & RFC 7693 test vectors for b"" and b"abc"
EMPTY_VECTORS = {
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "sha512": (
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
        "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
    ),
    "blake2b": (
        "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419"
        "d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
    ),
}

ABC_VECTORS = {
    "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    "sha512": (
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    ),
    "blake2b": (
        "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1"
        "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
    ),
}


def test_config_zero_install_defaults() -> None:
    """Verify default configuration values load cleanly without a .env file."""
    cfg = Settings()
    assert cfg.AEGIS_ENV == "development"
    assert cfg.DB_PATH == "aegisfim.db"
    assert cfg.STORAGE_BACKEND == "local"
    assert cfg.LOCAL_BUCKET_DIR == "local_cloud_bucket"
    assert cfg.LOCAL_VAULT_DIR == ".aegis_vault"
    assert cfg.DEFAULT_HASH_ALGORITHM == "sha512"
    assert cfg.SUPPORTED_ALGORITHMS == ("sha256", "sha512", "blake2b")
    assert cfg.CHUNK_SIZE == 65536
    assert cfg.SCAN_INTERVAL_SECONDS == 30
    assert settings.DEFAULT_HASH_ALGORITHM in SUPPORTED_ALGORITHMS


@pytest.mark.parametrize("algorithm", ["sha256", "sha512", "blake2b"])
def test_reference_vectors_empty_and_abc(algorithm: str) -> None:
    """Verify compute_stream_hash matches NIST/RFC vectors for empty and 'abc'."""
    empty_res = compute_stream_hash(io.BytesIO(b""), algorithm=algorithm)
    assert empty_res["algorithm"] == algorithm
    assert empty_res["digest"] == EMPTY_VECTORS[algorithm]
    assert empty_res["bytes_processed"] == 0
    assert empty_res["bit_length"] == (256 if algorithm == "sha256" else 512)
    assert empty_res["duration_ms"] >= 0.0

    abc_res = compute_stream_hash(io.BytesIO(b"abc"), algorithm=algorithm)
    assert abc_res["digest"] == ABC_VECTORS[algorithm]
    assert abc_res["bytes_processed"] == 3


def test_stream_rewinds_before_hashing() -> None:
    """Verify seekable streams positioned mid-stream are rewound to offset 0."""
    stream = io.BytesIO(b"abc")
    stream.seek(2)
    res = compute_stream_hash(stream, algorithm="sha256")
    assert res["digest"] == ABC_VECTORS["sha256"]
    assert res["bytes_processed"] == 3


def test_compute_file_hash(tmp_path: Path) -> None:
    """Verify compute_file_hash hashes an on-disk file across multiple chunks."""
    payload = b"AegisFIM-Integrity-Block-" * 12000  # ~300 KB (> 4 chunks of 64 KB)
    sample_file = tmp_path / "payload.bin"
    sample_file.write_bytes(payload)

    res = compute_file_hash(sample_file, algorithm="sha512", chunk_size=65536)
    assert res["digest"] == hashlib.sha512(payload).hexdigest()
    assert res["bytes_processed"] == len(payload)
    assert res["bit_length"] == 512


def test_multi_chunk_streaming_and_benchmark() -> None:
    """Verify single-pass benchmark matches individual streaming hashes on >256 KB."""
    payload = bytes((i % 251) for i in range(320 * 1024))  # 320 KB across 5+ chunks
    stream = io.BytesIO(payload)

    benchmark = compute_multi_algorithm_benchmark(stream, chunk_size=65536)
    assert len(benchmark) == 3

    by_alg = {entry["algorithm"]: entry for entry in benchmark}
    assert set(by_alg.keys()) == {"sha256", "sha512", "blake2b"}

    for alg, entry in by_alg.items():
        single = compute_stream_hash(io.BytesIO(payload), algorithm=alg, chunk_size=65536)
        assert entry["digest"] == single["digest"]
        assert entry["bytes_processed"] == len(payload)
        assert entry["bit_length"] == (256 if alg == "sha256" else 512)
        assert entry["duration_ms"] >= 0.0
        assert entry["throughput_mbps"] > 0.0

    assert by_alg["sha256"]["security_tier"] == "NIST FIPS 180-4 Standard"
    assert by_alg["sha512"]["security_tier"] == "NIST FIPS 180-4 High-Security"
    assert by_alg["blake2b"]["security_tier"] == "RFC 7693 High-Speed"
    assert by_alg[settings.DEFAULT_HASH_ALGORITHM]["is_active_policy"] is True
    for alg in SUPPORTED_ALGORITHMS:
        if alg != settings.DEFAULT_HASH_ALGORITHM:
            assert by_alg[alg]["is_active_policy"] is False


def test_compare_digests_exact_match_and_normalization() -> None:
    """Verify exact match returns 100% similarity and normalizes case/whitespace."""
    digest = ABC_VECTORS["sha512"]
    noisy = f"  {digest.upper()}\n"

    result = compare_digests(digest, noisy)
    assert result["is_match"] is True
    assert result["status"] == "MATCH"
    assert result["expected"] == digest
    assert result["actual"] == digest
    assert result["char_similarity_pct"] == 100.0
    assert result["bit_similarity_pct"] == 100.0
    assert result["diff_positions"] == []


def test_compare_digests_avalanche_on_single_byte_tamper() -> None:
    """Verify single-byte tamper produces cryptographic avalanche (~50% bit similarity)."""
    original = bytearray(b"AegisFIM-Financial-Ledger-Record-" * 500)
    tampered = bytearray(original)
    tampered[42] ^= 0x01  # Flip a single bit in one byte

    d1 = compute_stream_hash(io.BytesIO(original), algorithm="sha512")["digest"]
    d2 = compute_stream_hash(io.BytesIO(tampered), algorithm="sha512")["digest"]

    result = compare_digests(d1, d2)
    assert result["is_match"] is False
    assert result["status"] == "MISMATCH"
    assert 35.0 <= result["bit_similarity_pct"] <= 65.0
    assert result["char_similarity_pct"] < 20.0
    assert len(result["diff_positions"]) > 100


def test_compare_digests_length_mismatch() -> None:
    """Verify comparing digests of different lengths returns LENGTH_MISMATCH."""
    result = compare_digests(ABC_VECTORS["sha256"], ABC_VECTORS["sha512"])
    assert result["is_match"] is False
    assert result["status"] == "LENGTH_MISMATCH"
    assert result["char_similarity_pct"] == 0.0
    assert result["bit_similarity_pct"] == 0.0
    assert len(result["diff_positions"]) > 0


@pytest.mark.parametrize("bad_algorithm", ["md5", "sha1", "crc32", "unknown", ""])
def test_invalid_or_weak_algorithms_rejected(bad_algorithm: str) -> None:
    """Verify weak or unknown hash algorithms raise ValueError."""
    with pytest.raises(ValueError):
        compute_stream_hash(io.BytesIO(b"data"), algorithm=bad_algorithm)


def test_invalid_chunk_size_rejected() -> None:
    """Verify non-positive chunk sizes raise ValueError."""
    with pytest.raises(ValueError):
        compute_stream_hash(io.BytesIO(b"data"), algorithm="sha256", chunk_size=0)
    with pytest.raises(ValueError):
        compute_multi_algorithm_benchmark(io.BytesIO(b"data"), chunk_size=-1)
