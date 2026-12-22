# AegisFIM — Cloud File Integrity Monitoring & Malware Scanning

[![AegisFIM CI](https://github.com/duggivenkatasuhas/AegisFIM/actions/workflows/ci.yml/badge.svg)](https://github.com/duggivenkatasuhas/AegisFIM/actions/workflows/ci.yml)

**AegisFIM** is an enterprise Cloud File Integrity Monitoring (FIM), Pre-Baseline Malware Scanning, and Forensic Auditing platform built with **Python 3.12 · FastAPI · SQLite (WAL) · Tailwind CSS · ReportLab · Boto3 · Docker**.

---

## 8-Screen Architecture Overview

| Route | Screen | Key Capabilities | Allowed Roles |
| --- | --- | --- | --- |
| `/login` | Authentication | `scrypt` password hashing, `HttpOnly` SHA-256 session cookie, `X-CSRF-Token` issuance | Public |
| `/` | Overview Panel | Monitored objects ledger, 4-state integrity engine, 0–100 risk score badges, expandable Incident Explainer cards | `ADMIN`, `ANALYST`, `AUDITOR`, `READ_ONLY` |
| `/malware` | Malware & Threat Scan | Pre-baseline EICAR signature check, magic-byte MIME spoof detection, Shannon entropy analysis, auto-quarantine | `ADMIN`, `ANALYST`, `AUDITOR`, `READ_ONLY` |
| `/hash-compare` | Hash Comparison | Streaming multi-algorithm benchmark (`SHA-256` / `SHA-512` / `BLAKE2b`) & constant-time avalanche comparator | `ADMIN`, `ANALYST`, `AUDITOR`, `READ_ONLY` |
| `/vault` | Version Vault | Immutable snapshot archive (`v1+`) with pre- and post-restore hash verification & atomic rollback | `ADMIN`, `ANALYST`, `AUDITOR`, `READ_ONLY` |
| `/audit` | Tamper-Evident Audit Log | HMAC-SHA256 chained SQLite ledger (`BEFORE UPDATE/DELETE` triggers), chain verification, Forensic JSON, CSV & PDF exports | `ADMIN`, `ANALYST`, `AUDITOR`, `READ_ONLY` |
| `/settings` | Crypto & Storage Settings | Live runtime policy (hash algorithm, chunk size, APScheduler interval, auto-quarantine) & SSRF-hardened webhooks | `ADMIN`, `ANALYST`, `AUDITOR`, `READ_ONLY` |
| `/cloud` | Cloud Integrations Hub | AWS STS identity, read-only S3 bucket discovery, Amazon SNS alerts, CloudWatch Logs with offline fallback | `ADMIN`, `ANALYST`, `AUDITOR` |

**Shared UI Chrome:** Every authenticated screen includes a real-time **SSE Notification Bell Drawer** (`/api/notifications/stream`), an optional **Desktop Alerts** toggle (native Browser Notification API for `CRITICAL`/`HIGH` alerts), and a **User Role Pill & Logout** control.

---

## Security & Compliance Highlights

### Role-Based Access Control (RBAC) Matrix

| Capability | `ADMIN` | `ANALYST` | `AUDITOR` | `READ_ONLY` |
| --- | :---: | :---: | :---: | :---: |
| View Core Dashboards (`/`, `/malware`, `/hash-compare`, `/vault`, `/audit`, `/settings`) | Yes | Yes | Yes | Yes |
| View `/cloud` & `/api/cloud/*` Status/Discovery | Yes | Yes | Yes | 403 |
| Upload Baselines, Simulate Tamper, Trigger Scans, Execute Rollback | Yes | Yes | 403 | 403 |
| Verify Audit Chain & Export Forensic JSON / CSV / PDF Reports | Yes | Yes | Yes | 403 |
| Update `/api/settings`, Manage Users (`/api/users`), Test Cloud SNS/CloudWatch | Yes | 403 | 403 | 403 |

### Key Hardening Controls
- **CSRF & Session Security:** Constant-time `X-CSRF-Token` validation on all mutating API routes, `HttpOnly` / `SameSite=Lax` cookies (`Secure=True` in production), and per-IP/per-email login rate limiting.
- **SSRF & Path-Traversal Guards:** Blocks private/link-local/metadata IPs on webhook and custom S3 endpoint URLs, and rejects path-traversal keys (`..`, absolute paths, reserved sidecars) in local storage.
- **Safe Report Exports:** CSV exports neutralize spreadsheet formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`) and ReportLab PDF exports sanitize XML control characters and truncate oversized fields.
- **Tamper-Evident Audit Attribution:** Every security-sensitive action records the authenticated actor's email inside an HMAC-SHA256 chained SQLite table protected by `BEFORE UPDATE` and `BEFORE DELETE` `ABORT` triggers.

> **Compliance Note:** Framework tags (`ISO 27001`, `SOC 2`, `PCI DSS`, `HIPAA`) in audit and PDF/CSV compliance exports are mapped to support continuous compliance monitoring and evidence collection; they do not constitute formal regulatory certification.

---

## Quickstart

### 1. Local Development (Windows PowerShell)

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Optional — seed the 4 team RBAC accounts using environment variables (or interactive `getpass` prompts):

```powershell
# Supported env vars (no passwords hardcoded in repo):
# AEGIS_PW_SUHAS    -> d.v.suhas@aegisfim.local      (ADMIN)
# AEGIS_PW_JANMANI  -> janmani.bp@aegisfim.local     (ANALYST)
# AEGIS_PW_KUSHAL   -> kushal.shetty@aegisfim.local  (AUDITOR)
# AEGIS_PW_SANAL    -> sanal.sk@aegisfim.local       (READ_ONLY)
.\.venv\Scripts\python.exe scripts/seed_team_users.py
```

Launch the server:

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000` in your browser.

### 2. Production Docker Compose

```powershell
Copy-Item .env.example .env
# Edit .env and set a strong >= 32-byte random secret for AEGIS_HMAC_KEY
docker compose up --build -d
```

- **Liveness Probe:** `GET /healthz` -> `200 {"status": "ok", "service": "aegisfim"}` (unauthenticated, no DB hit)
- **Readiness Probe:** `GET /readyz` -> `200 {"status": "ready", "database": "ok"}` or `503` if SQLite is uninitialized/unavailable

---

## Quick 3-Minute Demo Script

1. **Login as `ADMIN`:** Sign in at `/login` (`d.v.suhas@aegisfim.local` or dev bootstrap admin).
2. **Enable Desktop Alerts:** Open the notification bell drawer in the top bar and click **Enable Desktop Alerts**.
3. **Inspect Risk & Explainer:** On `/`, review the `0–100` risk score badges and expand an **Incident Explainer** card to show why an item is flagged and the human-approved remediation steps.
4. **Simulate Tamper & Restore:** Click **Simulate Tamper** on a verified file, observe the `TAMPERED` status and live notification alert, then restore via **Rollback** from `/vault`.
5. **Audit & Compliance Exports:** Open `/audit`, click **Verify HMAC Chain Integrity** (`INTACT`), and download **Export CSV**, **Export PDF**, or **Export Forensic Report**.
6. **Cloud Hub & RBAC Proof:** Open `/cloud` to inspect AWS STS/S3/SNS/CloudWatch readiness, then log in as the `READ_ONLY` user (`sanal.sk@aegisfim.local`) and confirm `/cloud` and mutating actions return HTTP `403`.

---

## Testing & CI

Run the full test suite locally:

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

- **Local Suite:** **80 passing tests** covering streaming hashing, metadata drift, storage/scanner security, HMAC audit chain immutability, live runtime settings, SSE notifications, RBAC/CSRF, risk scoring & CSV/PDF exports, mocked AWS Cloud Hub, and `/healthz` + `/readyz` probes.
- **GitHub Actions CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)):**
  - `test-and-audit`: Runs `pytest -v` and `pip-audit -r requirements.txt` on Python 3.12 (`ubuntu-latest`).
  - `docker-build`: Builds the production multi-stage `Dockerfile` and verifies `GET /healthz` returns HTTP `200` inside a running container.
