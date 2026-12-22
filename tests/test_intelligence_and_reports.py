"""TDD tests for Batch 2: Risk Scoring, Incident Explainer, and CSV/PDF Reporting."""

import csv
import io
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from app.auth import DEV_ADMIN_EMAIL, get_dev_admin_password
from app.audit import record_audit_event
from app.database import init_db, insert_malware_scan, upsert_monitored_object
from app.intelligence import build_incident_explainers, score_object_risk
from app.main import app
from app.reports import (
    COMPLIANCE_DISCLAIMER,
    generate_compliance_csv,
    generate_compliance_pdf,
)
from app.scheduler import stop_scheduler
from app.storage import StorageClient


@pytest.fixture()
def batch2_client(tmp_path: Path):
    """Provide an authenticated ADMIN TestClient with isolated SQLite and local storage."""
    db_file = str(tmp_path / "batch2.db")
    storage = StorageClient(
        backend="local",
        bucket_dir=tmp_path / "local_cloud_bucket",
        vault_dir=tmp_path / ".aegis_vault",
    )
    app.state.db_path = db_file
    app.state.storage = storage
    try:
        with TestClient(app) as client:
            login_resp = client.post(
                "/api/auth/login",
                json={"email": DEV_ADMIN_EMAIL, "password": get_dev_admin_password()},
            )
            assert login_resp.status_code == 200
            client.headers["X-CSRF-Token"] = login_resp.json()["csrf_token"]
            yield client, db_file, storage
    finally:
        stop_scheduler()
        app.state.db_path = None
        app.state.storage = None


def test_risk_scoring_math_and_incident_explainer_fields(tmp_path: Path) -> None:
    """Verify deterministic 0-100 risk scoring signals and non-destructive explainer structure."""
    db_file = str(tmp_path / "risk_math.db")
    init_db(db_path=db_file)

    # Clean verified object during business hours -> score 0, INFO
    upsert_monitored_object(
        {
            "object_key": "docs/clean.txt",
            "bucket_name": "prod-finance-vault",
            "current_version": 1,
            "status": "VERIFIED",
            "algorithm": "sha512",
            "baseline_digest": "a" * 128,
            "latest_digest": "a" * 128,
            "last_modified_utc": "2026-12-22T14:00:00+00:00",
            "last_scanned_utc": "2026-12-22T14:05:00+00:00",
        },
        db_path=db_file,
    )
    clean_risk = score_object_risk("docs/clean.txt", db_path=db_file)
    assert clean_risk["risk_score"] == 0
    assert clean_risk["severity"] == "INFO"

    # Tampered object modified off-hours (03:15 UTC) with repeat tamper history + MIME spoof + high entropy
    upsert_monitored_object(
        {
            "object_key": "finance/payroll.pdf",
            "bucket_name": "prod-finance-vault",
            "current_version": 1,
            "status": "TAMPERED",
            "algorithm": "sha512",
            "baseline_digest": "b" * 128,
            "latest_digest": "c" * 128,
            "last_modified_utc": "2026-12-22T03:15:00+00:00",
            "last_scanned_utc": "2026-12-22T03:16:00+00:00",
        },
        db_path=db_file,
    )
    for idx in range(3):
        record_audit_event(
            event_type="INTEGRITY_TAMPERED",
            actor="watcher",
            object_key="finance/payroll.pdf",
            details={"attempt": idx + 1},
            db_path=db_file,
        )
    insert_malware_scan(
        {
            "object_key": "finance/payroll.pdf",
            "sha256_digest": "d" * 64,
            "true_mime_type": "application/x-dosexec",
            "declared_mime_type": "application/pdf",
            "size_bytes": 4096,
            "entropy_score": 7.9,
            "verdict": "INFECTED",
            "threat_name": "MIME-Spoof-PE",
            "engines_used": "magic-bytes,entropy",
            "quarantined": False,
        },
        db_path=db_file,
    )

    high_risk = score_object_risk("finance/payroll.pdf", db_path=db_file)
    assert 85 <= high_risk["risk_score"] <= 100
    assert high_risk["severity"] == "CRITICAL"
    assert high_risk["affected_resource"] == "finance/payroll.pdf"
    assert high_risk["summary"]
    assert len(high_risk["why_suspicious"]) >= 3
    assert len(high_risk["investigation_steps"]) >= 2
    assert "approval" in high_risk["recommended_action"].lower()

    bundle = build_incident_explainers(db_path=db_file)
    assert bundle["summary"]["total_incidents"] == 1
    assert bundle["incidents"][0]["affected_resource"] == "finance/payroll.pdf"


def test_csv_formula_injection_neutralization_and_pdf_generation(tmp_path: Path) -> None:
    """Verify CSV neutralizes =,+,-,@ prefixes and PDF generates valid %PDF- bytes."""
    db_file = str(tmp_path / "reports.db")
    init_db(db_path=db_file)

    record_audit_event(
        event_type="INTEGRITY_TAMPERED",
        actor="=cmd|' /C calc'!A0",
        object_key="+malicious/file.csv",
        details={"note": "@SUM(1+1)"},
        db_path=db_file,
    )
    record_audit_event(
        event_type="SAFE_ROLLBACK_EXECUTED",
        actor="-admin",
        object_key="@vault/test.txt",
        db_path=db_file,
    )

    csv_text = generate_compliance_csv(db_path=db_file)
    assert COMPLIANCE_DISCLAIMER in csv_text
    rows = list(csv.reader(io.StringIO(csv_text)))
    assert len(rows) >= 3
    flattened = [cell for row in rows for cell in row]
    assert "'=cmd|' /C calc'!A0" in flattened
    assert "'+malicious/file.csv" in flattened
    assert "'-admin" in flattened
    assert "'@vault/test.txt" in flattened
    assert any("ISO 27001" in cell for cell in flattened)

    pdf_bytes = generate_compliance_pdf(db_path=db_file)
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 500


def test_intelligence_and_reports_api_rbac_and_ui(batch2_client) -> None:
    """Verify API endpoints, RBAC (403 for READ_ONLY), and Overview/Audit UI markers."""
    client, _, _ = batch2_client

    # ADMIN accesses intelligence & report exports
    inc_resp = client.get("/api/intelligence/incidents")
    assert inc_resp.status_code == 200
    assert inc_resp.json()["summary"]["total_incidents"] >= 2

    risk_resp = client.get("/api/intelligence/objects/config/iam_policy.json/risk")
    assert risk_resp.status_code == 200
    assert risk_resp.json()["risk_score"] >= 50

    csv_resp = client.get("/api/reports/export/csv")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers.get("content-type", "")
    assert "ISO 27001" in csv_resp.text

    pdf_resp = client.get("/api/reports/export/pdf")
    assert pdf_resp.status_code == 200
    assert "application/pdf" in pdf_resp.headers.get("content-type", "")
    assert pdf_resp.content.startswith(b"%PDF-")

    # Overview & Audit UI include risk badges, explainer cards, and CSV/PDF export links
    overview_html = client.get("/")
    assert overview_html.status_code == 200
    assert "Incident Explainer" in overview_html.text

    audit_html = client.get("/audit")
    assert audit_html.status_code == 200
    assert "/api/reports/export/csv" in audit_html.text
    assert "/api/reports/export/pdf" in audit_html.text

    # Create READ_ONLY user and verify 403 on intelligence & compliance reports
    assert (
        client.post(
            "/api/users",
            json={
                "email": "ro_batch2@aegisfim.local",
                "password": "StrongPassword!123",
                "role": "READ_ONLY",
            },
        ).status_code
        == 201
    )
    client.post("/api/auth/logout")
    login_ro = client.post(
        "/api/auth/login",
        json={"email": "ro_batch2@aegisfim.local", "password": "StrongPassword!123"},
    )
    assert login_ro.status_code == 200
    client.headers["X-CSRF-Token"] = login_ro.json()["csrf_token"]

    assert client.get("/api/intelligence/incidents").status_code == 403
    assert client.get("/api/intelligence/objects/config/iam_policy.json/risk").status_code == 403
    assert client.get("/api/reports/export/csv").status_code == 403
    assert client.get("/api/reports/export/pdf").status_code == 403

    # READ_ONLY on GET / must NOT receive Incident Explainer or risk badges
    ro_overview = client.get("/")
    assert ro_overview.status_code == 200
    assert "Incident Explainer" not in ro_overview.text


def test_batch2_edge_cases_and_csv_pdf_hardening(tmp_path: Path) -> None:
    """Verify false-positive prevention, unquarantined INFECTED scoring, stale scan fix, and CSV/PDF edge cases."""
    from app.reports import neutralize_csv_cell

    db_file = str(tmp_path / "batch2_edge.db")
    init_db(db_path=db_file)

    # 1. Clean VERIFIED PDF with application/octet-stream & clean PNG with entropy 7.55 -> 0/100
    upsert_monitored_object(
        {
            "object_key": "docs/clean.pdf",
            "bucket_name": "prod",
            "current_version": 1,
            "status": "VERIFIED",
            "algorithm": "sha512",
            "baseline_digest": "a" * 128,
            "latest_digest": "a" * 128,
            "last_modified_utc": "2026-12-22T12:00:00+00:00",
        },
        db_path=db_file,
    )
    insert_malware_scan(
        {
            "object_key": "docs/clean.pdf",
            "sha256_digest": "a" * 64,
            "true_mime_type": "application/pdf",
            "declared_mime_type": "application/octet-stream",
            "size_bytes": 100,
            "entropy_score": 7.55,
            "verdict": "CLEAN",
            "threat_name": "",
            "engines_used": "magic-bytes",
            "quarantined": False,
        },
        db_path=db_file,
    )
    assert score_object_risk("docs/clean.pdf", db_path=db_file)["risk_score"] == 0

    # 2. Unquarantined INFECTED monitored object -> >= 55 (HIGH)
    upsert_monitored_object(
        {
            "object_key": "docs/infected_unq.txt",
            "bucket_name": "prod",
            "current_version": 1,
            "status": "VERIFIED",
            "algorithm": "sha512",
            "baseline_digest": "b" * 128,
            "latest_digest": "b" * 128,
            "last_modified_utc": "2026-12-22T12:00:00+00:00",
        },
        db_path=db_file,
    )
    insert_malware_scan(
        {
            "object_key": "docs/infected_unq.txt",
            "sha256_digest": "b" * 64,
            "true_mime_type": "text/plain",
            "declared_mime_type": "text/plain",
            "size_bytes": 68,
            "entropy_score": 4.2,
            "verdict": "INFECTED",
            "threat_name": "EICAR",
            "engines_used": "signature",
            "quarantined": False,
        },
        db_path=db_file,
    )
    inf_risk = score_object_risk("docs/infected_unq.txt", db_path=db_file)
    assert inf_risk["risk_score"] >= 55
    assert inf_risk["severity"] in {"HIGH", "CRITICAL"}

    # 3. Stale INFECTED followed by newer CLEAN on unmonitored key is not resurrected
    insert_malware_scan(
        {
            "object_key": "staging/remediated.txt",
            "sha256_digest": "c" * 64,
            "true_mime_type": "text/plain",
            "declared_mime_type": "text/plain",
            "size_bytes": 10,
            "entropy_score": 3.0,
            "verdict": "INFECTED",
            "threat_name": "OldAlert",
            "engines_used": "signature",
            "quarantined": False,
        },
        db_path=db_file,
    )
    insert_malware_scan(
        {
            "object_key": "staging/remediated.txt",
            "sha256_digest": "d" * 64,
            "true_mime_type": "text/plain",
            "declared_mime_type": "text/plain",
            "size_bytes": 10,
            "entropy_score": 3.0,
            "verdict": "CLEAN",
            "threat_name": "",
            "engines_used": "signature",
            "quarantined": False,
        },
        db_path=db_file,
    )
    bundle = build_incident_explainers(db_path=db_file)
    keys = {i["object_key"] for i in bundle["incidents"]}
    assert "docs/infected_unq.txt" in keys
    assert "staging/remediated.txt" not in keys

    # 4. CSV formula-injection edge cases
    for payload in ("\n=1+1", " \t=cmd", "\ufeff=SUM(1,2)", ";cmd", "|calc"):
        assert neutralize_csv_cell(payload).startswith("'")

    # 5. PDF handles XML control chars and oversized keys cleanly
    record_audit_event(
        event_type="INTEGRITY_TAMPERED",
        actor="ctrl\x0bactor<script>",
        object_key="long/" + ("a" * 350) + ".txt",
        db_path=db_file,
    )
    pdf_bytes = generate_compliance_pdf(db_path=db_file)
    assert pdf_bytes.startswith(b"%PDF-")
