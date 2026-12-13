# AegisFIM — Cloud File Integrity Monitoring & Malware Scanning

**AegisFIM** is a lightweight, zero-install Cloud File Integrity Monitoring (FIM) and Pre-Baseline Malware Scanning web application built with **Python**, **FastAPI**, **SQLite**, and a modern bento-style dashboard.

## Key Capabilities

* **Multi-Algorithm Streaming Hashing:** SHA-256, SHA-512, and BLAKE2b with throughput benchmarking and constant-time comparison.
* **4-State File Integrity Engine:** Classifies objects into VERIFIED, TAMPERED, METADATA_DRIFT, or MISSING.
* **Pre-Baseline Malware Scanner:** Detects EICAR signatures, magic-byte MIME spoofing, and high-entropy payloads with automatic quarantine.
* **Tamper-Evident Audit Log:** HMAC-SHA256 chained event ledger with built-in chain verification.
* **Version Vault & Rollback:** Hash-verified snapshot restoration.

## Quick Start

1. git clone https://github.com/duggivenkatasuhas/AegisFIM.git && cd AegisFIM
2. py -m venv .venv
3. .\.venv\Scripts\python.exe -m pip install -r requirements.txt
4. .\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
5. Open http://127.0.0.1:8000 in your browser.

## Security Hardening & Forensic Capabilities

- **Atomic Rollbacks & Concurrency Locking (pp/locks.py):** Per-object reentrant locks synchronize integrity scans, baseline registrations, and vault restores, preventing mid-rollback race conditions and S3/MinIO metadata drift loops.
- **Tamper-Evident SQLite Audit Chain (pp/audit.py, pp/database.py):** Serialized BEGIN IMMEDIATE transactions, deterministic JSON HMAC-SHA256 payloads, and SQLite BEFORE UPDATE / BEFORE DELETE triggers protect udit_logs against forks and row tampering.
- **Hardened Pre-Baseline Scanner (pp/scanner.py, pp/integrity.py):** Blocks baseline registration for any non-CLEAN verdict (INFECTED and SUSPICIOUS_HEURISTIC) and verifies magic bytes alongside file extensions before exempting compressed files from Shannon entropy checks.
- **Live Runtime Policy & SSRF Protections (pp/config.py, pp/scheduler.py):** Updates saved via /settings (hash algorithm, auto-quarantine, and APScheduler scan interval) apply immediately without restarting Uvicorn, backed by SSRF and path-traversal validation on storage endpoints.
- **Forensic Incident Report & Startup Key Guard (/api/audit/forensic-report):** Exports a self-contained JSON forensic bundle (HMAC chain status, incident timeline, malware scans, and baseline vs. live digest comparisons) from /audit, and enforces a strong AUDIT_HMAC_KEY outside development/	est environments.
