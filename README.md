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
