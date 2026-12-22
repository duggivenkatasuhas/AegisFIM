"""TDD tests for Batch 3: Real AWS Cloud Integrations Hub (/cloud)."""

from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

from botocore.exceptions import ClientError, NoCredentialsError
from fastapi.testclient import TestClient
import pytest

from app.auth import DEV_ADMIN_EMAIL, get_dev_admin_password
from app.cloud_hub import (
    check_sts_identity,
    discover_s3_buckets,
    publish_sns_alert,
    ship_cloudwatch_event,
)
from app.main import app
from app.scheduler import stop_scheduler
from app.storage import StorageClient


@pytest.fixture()
def cloud_client(tmp_path: Path):
    """Provide an authenticated ADMIN TestClient with isolated SQLite and local storage."""
    db_file = str(tmp_path / "cloud_hub.db")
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
            yield client, db_file
    finally:
        stop_scheduler()
        app.state.db_path = None
        app.state.storage = None


def test_sts_identity_connected_and_unconfigured_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify STS returns account details when live and local_unconfigured on NoCredentialsError."""
    sts_mock = MagicMock()
    sts_mock.get_caller_identity.return_value = {
        "Account": "123456789012",
        "Arn": "arn:aws:iam::123456789012:user/aegisfim-svc",
        "UserId": "AIDAEXAMPLE123",
    }
    monkeypatch.setattr("app.cloud_hub.boto3.client", lambda *a, **kw: sts_mock)

    live = check_sts_identity(region="us-east-1")
    assert live["status"] == "connected"
    assert live["mode"] == "aws_live"
    assert live["account_id"] == "123456789012"
    assert live["arn"] == "arn:aws:iam::123456789012:user/aegisfim-svc"

    sts_nocred = MagicMock()
    sts_nocred.get_caller_identity.side_effect = NoCredentialsError()
    monkeypatch.setattr("app.cloud_hub.boto3.client", lambda *a, **kw: sts_nocred)

    unconf = check_sts_identity(region="us-east-1")
    assert unconf["status"] == "unconfigured"
    assert unconf["mode"] == "local_unconfigured"
    assert unconf["account_id"] is None


def test_s3_bucket_discovery_and_client_error_handling(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify read-only S3 bucket discovery + versioning and graceful ClientError handling."""
    s3_mock = MagicMock()
    s3_mock.list_buckets.return_value = {
        "Buckets": [
            {"Name": "prod-finance-vault", "CreationDate": datetime(2026, 1, 1, tzinfo=timezone.utc)},
            {"Name": "restricted-logs", "CreationDate": datetime(2026, 2, 1, tzinfo=timezone.utc)},
        ]
    }

    def _versioning(Bucket: str):
        if Bucket == "restricted-logs":
            raise ClientError(
                {"Error": {"Code": "AccessDenied", "Message": "Access Denied"}},
                "GetBucketVersioning",
            )
        return {"Status": "Enabled"}

    s3_mock.get_bucket_versioning.side_effect = _versioning
    monkeypatch.setattr("app.cloud_hub.boto3.client", lambda *a, **kw: s3_mock)

    res = discover_s3_buckets(region="us-east-1")
    assert res["status"] == "connected"
    assert res["total"] == 2
    assert res["buckets"][0]["name"] == "prod-finance-vault"
    assert res["buckets"][0]["versioning"] == "Enabled"
    assert res["buckets"][1]["name"] == "restricted-logs"
    assert res["buckets"][1]["versioning"] == "unknown"

    # Top-level ClientError on list_buckets -> graceful status="error"
    s3_err = MagicMock()
    s3_err.list_buckets.side_effect = ClientError(
        {"Error": {"Code": "InvalidAccessKeyId", "Message": "Bad key"}},
        "ListBuckets",
    )
    monkeypatch.setattr("app.cloud_hub.boto3.client", lambda *a, **kw: s3_err)

    err_res = discover_s3_buckets(region="us-east-1")
    assert err_res["status"] == "error"
    assert err_res["buckets"] == []


def test_sns_publish_and_cloudwatch_ship_and_api_endpoints(
    cloud_client, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify SNS publish, CloudWatch put_log_events, and /api/cloud/* endpoints."""
    client, _ = cloud_client
    monkeypatch.setenv("AEGIS_SNS_TOPIC_ARN", "arn:aws:sns:us-east-1:123456789012:aegisfim-alerts")
    monkeypatch.setenv("AEGIS_CW_LOG_GROUP", "/aegisfim/security-events")
    monkeypatch.setenv("AEGIS_CW_LOG_STREAM", "aegisfim-audit-stream")

    sts_mock = MagicMock()
    sts_mock.get_caller_identity.return_value = {
        "Account": "123456789012",
        "Arn": "arn:aws:iam::123456789012:role/AegisRole",
        "UserId": "AROAXAMPLE",
    }
    s3_mock = MagicMock()
    s3_mock.list_buckets.return_value = {"Buckets": []}
    sns_mock = MagicMock()
    sns_mock.publish.return_value = {"MessageId": "sns-msg-001"}
    logs_mock = MagicMock()
    logs_mock.create_log_stream.return_value = {}
    logs_mock.describe_log_streams.return_value = {
        "logStreams": [{"logStreamName": "aegisfim-audit-stream", "uploadSequenceToken": "seq-1"}]
    }
    logs_mock.put_log_events.return_value = {"nextSequenceToken": "seq-2"}

    def _client_factory(service_name: str, **_kwargs):
        return {
            "sts": sts_mock,
            "s3": s3_mock,
            "sns": sns_mock,
            "logs": logs_mock,
        }[service_name]

    monkeypatch.setattr("app.cloud_hub.boto3.client", _client_factory)

    status_resp = client.get("/api/cloud/status")
    assert status_resp.status_code == 200
    assert status_resp.json()["mode"] == "aws_live"
    assert status_resp.json()["sts"]["account_id"] == "123456789012"

    buckets_resp = client.get("/api/cloud/s3/buckets")
    assert buckets_resp.status_code == 200
    assert buckets_resp.json()["status"] == "connected"

    sns_resp = client.post("/api/cloud/sns/test", json={"severity": "HIGH"})
    assert sns_resp.status_code == 200
    assert sns_resp.json()["status"] == "published"
    assert sns_resp.json()["message_id"] == "sns-msg-001"
    sns_mock.publish.assert_called_once()
    call_kw = sns_mock.publish.call_args.kwargs
    assert call_kw["MessageAttributes"]["severity"]["StringValue"] == "HIGH"

    cw_resp = client.post("/api/cloud/cloudwatch/test", json={"event": "test"})
    assert cw_resp.status_code == 200
    assert cw_resp.json()["status"] == "shipped"
    logs_mock.put_log_events.assert_called_once()

    # Direct helper checks
    direct_sns = publish_sns_alert("", "Subj", "Msg")
    assert direct_sns["status"] == "unconfigured"
    direct_cw = ship_cloudwatch_event("", "", {"ok": True})
    assert direct_cw["status"] == "unconfigured"


def test_cloud_hub_rbac_and_csrf(cloud_client, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify RBAC: READ_ONLY blocked (403) everywhere; ANALYST/AUDITOR blocked from POST test."""
    client, _ = cloud_client
    sts_nocred = MagicMock()
    sts_nocred.get_caller_identity.side_effect = NoCredentialsError()
    monkeypatch.setattr("app.cloud_hub.boto3.client", lambda *a, **kw: sts_nocred)

    # Create READ_ONLY and ANALYST accounts
    for email, role in (
        ("ro_cloud@aegisfim.local", "READ_ONLY"),
        ("analyst_cloud@aegisfim.local", "ANALYST"),
    ):
        assert (
            client.post(
                "/api/users",
                json={
                    "email": email,
                    "password": "StrongPassword!123",
                    "role": role,
                },
            ).status_code
            == 201
        )

    # ADMIN sees /cloud
    cloud_html = client.get("/cloud")
    assert cloud_html.status_code == 200
    assert "Cloud Integrations Hub" in cloud_html.text

    # ANALYST allowed on GET /cloud and GET /api/cloud/*, blocked (403) on ADMIN-only POST tests
    client.post("/api/auth/logout")
    l_analyst = client.post(
        "/api/auth/login",
        json={"email": "analyst_cloud@aegisfim.local", "password": "StrongPassword!123"},
    )
    client.headers["X-CSRF-Token"] = l_analyst.json()["csrf_token"]
    assert client.get("/cloud").status_code == 200
    assert client.get("/api/cloud/status").status_code == 200
    assert client.get("/api/cloud/s3/buckets").status_code == 200
    assert client.post("/api/cloud/sns/test").status_code == 403
    assert client.post("/api/cloud/cloudwatch/test").status_code == 403

    # READ_ONLY blocked (403) on /cloud and all /api/cloud/*
    client.post("/api/auth/logout")
    l_ro = client.post(
        "/api/auth/login",
        json={"email": "ro_cloud@aegisfim.local", "password": "StrongPassword!123"},
    )
    client.headers["X-CSRF-Token"] = l_ro.json()["csrf_token"]
    assert client.get("/cloud", follow_redirects=False).status_code == 403
    assert client.get("/api/cloud/status").status_code == 403
    assert client.get("/api/cloud/s3/buckets").status_code == 403
    assert client.post("/api/cloud/sns/test").status_code == 403
    assert client.post("/api/cloud/cloudwatch/test").status_code == 403


def test_cloud_hub_security_hardening_and_validation(
    cloud_client, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify CSRF rejection, unauthenticated gating, AUDITOR RBAC, Pydantic validation, and error redaction."""
    client, db_file = cloud_client

    # 1. Pydantic validation & CSRF rejection as ADMIN
    assert client.post("/api/cloud/sns/test", json={"severity": "BOGUS"}).status_code == 422
    assert client.post("/api/cloud/sns/test", json={"subject": 123}).status_code == 422
    assert client.post("/api/cloud/cloudwatch/test", json={"event": 999}).status_code == 422

    saved_csrf = client.headers.pop("X-CSRF-Token")
    assert client.post("/api/cloud/sns/test", json={"severity": "INFO"}).status_code == 403
    assert client.post("/api/cloud/cloudwatch/test", json={"event": "test"}).status_code == 403
    client.headers["X-CSRF-Token"] = saved_csrf

    # 2. Error redaction: raw AWS AccessKey / signature fragments must never leak
    sts_err = MagicMock()
    sts_err.get_caller_identity.side_effect = ClientError(
        {
            "Error": {
                "Code": "SignatureDoesNotMatch",
                "Message": "The request signature we calculated does not match. Credential=AKIAIOSFODNN7EXAMPLE/20261222/us-east-1/sts/aws4_request",
            }
        },
        "GetCallerIdentity",
    )
    monkeypatch.setattr("app.cloud_hub.boto3.client", lambda *a, **kw: sts_err)
    monkeypatch.setenv("AEGIS_SNS_TOPIC_ARN", "not-a-valid-arn")
    err_status = client.get("/api/cloud/status").json()
    assert err_status["sts"]["status"] == "error"
    assert "AKIAIOSFODNN7EXAMPLE" not in err_status["sts"]["detail"]
    assert err_status["sns"]["status"] == "invalid_config"

    err_html = client.get("/cloud")
    assert err_html.status_code == 200
    assert "AKIAIOSFODNN7EXAMPLE" not in err_html.text

    # 3. CloudWatch concurrent ResourceNotFoundException -> ResourceAlreadyExistsException race
    logs_race = MagicMock()
    logs_race.create_log_stream.side_effect = [
        ClientError({"Error": {"Code": "ResourceNotFoundException", "Message": "missing"}}, "CreateLogStream"),
        ClientError({"Error": {"Code": "ResourceAlreadyExistsException", "Message": "race"}}, "CreateLogStream"),
    ]
    logs_race.create_log_group.side_effect = ClientError(
        {"Error": {"Code": "ResourceAlreadyExistsException", "Message": "race"}}, "CreateLogGroup"
    )
    logs_race.describe_log_streams.return_value = {"logStreams": []}
    logs_race.put_log_events.return_value = {}
    monkeypatch.setattr("app.cloud_hub.boto3.client", lambda *a, **kw: logs_race)
    cw_race = ship_cloudwatch_event("/aegisfim/race", "stream-1", {"ok": True})
    assert cw_race["status"] == "shipped"

    # 4. AUDITOR role: GET allowed, POST forbidden
    assert (
        client.post(
            "/api/users",
            json={"email": "auditor_cloud@aegisfim.local", "password": "StrongPassword!123", "role": "AUDITOR"},
        ).status_code
        == 201
    )
    client.post("/api/auth/logout")
    l_aud = client.post(
        "/api/auth/login",
        json={"email": "auditor_cloud@aegisfim.local", "password": "StrongPassword!123"},
    )
    client.headers["X-CSRF-Token"] = l_aud.json()["csrf_token"]
    assert client.get("/cloud").status_code == 200
    assert client.get("/api/cloud/status").status_code == 200
    assert client.post("/api/cloud/sns/test").status_code == 403
    assert client.post("/api/cloud/cloudwatch/test").status_code == 403

    # 5. Unauthenticated gating
    client.post("/api/auth/logout")
    assert client.get("/cloud", follow_redirects=False).status_code == 303
    assert client.get("/api/cloud/status").status_code == 401
