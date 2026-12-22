"""Real AWS Cloud Integrations Hub adapter (STS, S3, SNS, CloudWatch Logs).

Uses ``boto3`` with the standard AWS credential chain (environment variables,
IAM instance/task roles, or local AWS profile) and never stores or exposes raw
AWS credentials in SQLite or API responses.
"""

import json
import logging
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError, PartialCredentialsError

from app.config import settings

logger = logging.getLogger("aegisfim.cloud_hub")

_BOTO_CFG = Config(
    connect_timeout=3,
    read_timeout=5,
    retries={"max_attempts": 2, "mode": "standard"},
)
_AWS_REGION_RE = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d+$")
_SNS_ARN_RE = re.compile(
    r"^arn:aws(?:-cn|-us-gov|-iso(?:-b|-e|-f)?|-eusc)?:sns:[a-z]{2}(?:-[a-z]+)+-\d+:\d{12}:[A-Za-z0-9_-]{1,256}$"
)
_CW_NAME_RE = re.compile(r"^[.\-_/#A-Za-z0-9]{1,512}$")

_SAFE_ERROR_MESSAGES: Dict[str, str] = {
    "AccessDenied": "AWS access denied by IAM policy.",
    "AccessDeniedException": "AWS access denied by IAM policy.",
    "AuthorizationError": "AWS authorization failed for this resource.",
    "ExpiredToken": "AWS security token has expired.",
    "ExpiredTokenException": "AWS security token has expired.",
    "InvalidClientTokenId": "AWS client token ID is invalid.",
    "SignatureDoesNotMatch": "AWS request signature verification failed.",
    "UnrecognizedClientException": "AWS security token could not be recognized.",
    "ResourceNotFoundException": "Requested AWS resource was not found.",
    "Throttling": "AWS API rate limit exceeded; retry shortly.",
    "ThrottlingException": "AWS API rate limit exceeded; retry shortly.",
    "InvalidParameter": "AWS rejected an invalid request parameter.",
    "InvalidParameterValue": "AWS rejected an invalid parameter value.",
}


def _env_or_setting(env_name: str, default_val: str) -> str:
    """Read an environment variable even if explicitly set to empty string."""
    if env_name in os.environ:
        return os.environ[env_name].strip()
    return (default_val or "").strip()


def _active_region(region: Optional[str] = None) -> str:
    """Resolve and validate the active AWS region from argument or environment."""
    candidates = [
        region,
        os.environ.get("AWS_REGION"),
        os.environ.get("AWS_DEFAULT_REGION"),
        settings.AWS_REGION,
        "us-east-1",
    ]
    chosen = next((c.strip() for c in candidates if isinstance(c, str) and c.strip()), "us-east-1")
    if not _AWS_REGION_RE.fullmatch(chosen):
        raise ValueError("Invalid AWS region format.")
    return chosen


def _error_code(exc: ClientError) -> str:
    """Extract AWS error code cleanly from a ClientError."""
    return str(exc.response.get("Error", {}).get("Code", "ClientError"))


def _error_message(exc: Exception) -> str:
    """Return a static sanitized error string without credential or policy leaks."""
    if isinstance(exc, ClientError):
        code = _error_code(exc)
        logger.warning("AWS ClientError code=%s", code)
        return _SAFE_ERROR_MESSAGES.get(code, f"AWS request failed ({code}).")
    logger.warning("AWS BotoCoreError type=%s", type(exc).__name__)
    return f"AWS client error ({type(exc).__name__})."


def check_sts_identity(region: Optional[str] = None) -> Dict[str, Any]:
    """Verify AWS caller identity via ``sts.get_caller_identity()``."""
    active_region = _active_region(region)
    try:
        sts = boto3.client("sts", region_name=active_region, config=_BOTO_CFG)
        ident = sts.get_caller_identity()
        return {
            "status": "connected",
            "mode": "aws_live",
            "account_id": str(ident.get("Account", "")),
            "arn": str(ident.get("Arn", "")),
            "user_id": str(ident.get("UserId", "")),
            "region": active_region,
            "detail": "Authenticated via standard AWS credential chain.",
        }
    except (NoCredentialsError, PartialCredentialsError):
        return {
            "status": "unconfigured",
            "mode": "local_unconfigured",
            "account_id": None,
            "arn": None,
            "user_id": None,
            "region": active_region,
            "detail": "No AWS credentials detected in standard credential chain; local fallback active.",
        }
    except (ClientError, BotoCoreError) as exc:
        return {
            "status": "error",
            "mode": "aws_error",
            "account_id": None,
            "arn": None,
            "user_id": None,
            "region": active_region,
            "detail": _error_message(exc),
        }


def discover_s3_buckets(
    region: Optional[str] = None,
    max_buckets: int = 50,
) -> Dict[str, Any]:
    """List S3 buckets and check versioning status read-only (best effort)."""
    active_region = _active_region(region)
    try:
        s3 = boto3.client("s3", region_name=active_region, config=_BOTO_CFG)
        resp = s3.list_buckets()
    except (NoCredentialsError, PartialCredentialsError):
        return {
            "status": "unconfigured",
            "mode": "local_unconfigured",
            "region": active_region,
            "buckets": [],
            "total": 0,
            "detail": "No AWS credentials detected for S3 discovery.",
        }
    except (ClientError, BotoCoreError) as exc:
        return {
            "status": "error",
            "mode": "aws_error",
            "region": active_region,
            "buckets": [],
            "total": 0,
            "detail": _error_message(exc),
        }

    limit = min(max(1, int(max_buckets)), 100)
    all_buckets = list(resp.get("Buckets", []))
    raw_buckets = all_buckets[:limit]

    def _inspect_bucket(bucket: Dict[str, Any]) -> Dict[str, Any]:
        name = str(bucket.get("Name", ""))
        created = bucket.get("CreationDate")
        created_iso = created.isoformat() if hasattr(created, "isoformat") else str(created or "")
        versioning = "unknown"
        if name:
            try:
                ver_resp = s3.get_bucket_versioning(Bucket=name)
                versioning = str(ver_resp.get("Status") or "Disabled")
            except (NoCredentialsError, PartialCredentialsError):
                versioning = "unconfigured"
            except (ClientError, BotoCoreError) as exc:
                logger.debug("Bucket versioning check failed for %s: %s", name, type(exc).__name__)
                versioning = "unknown"
        return {
            "name": name,
            "creation_date_utc": created_iso,
            "versioning": versioning,
        }

    with ThreadPoolExecutor(max_workers=6) as pool:
        discovered = list(pool.map(_inspect_bucket, raw_buckets))

    return {
        "status": "connected",
        "mode": "aws_live",
        "region": active_region,
        "buckets": discovered,
        "total": len(discovered),
        "truncated": len(all_buckets) > limit,
        "detail": f"Discovered {len(discovered)} S3 bucket(s) read-only.",
    }


def publish_sns_alert(
    topic_arn: Optional[str],
    subject: str,
    message: str,
    severity: str = "INFO",
    region: Optional[str] = None,
) -> Dict[str, Any]:
    """Publish a structured alert to an Amazon SNS topic with severity attributes."""
    if topic_arn is not None and not isinstance(topic_arn, str):
        raise ValueError("SNS topic ARN must be a string.")
    arn = (
        topic_arn.strip()
        if topic_arn is not None
        else _env_or_setting("AEGIS_SNS_TOPIC_ARN", settings.AEGIS_SNS_TOPIC_ARN)
    )
    if not arn:
        return {
            "status": "unconfigured",
            "topic_arn": "",
            "message_id": None,
            "detail": "AEGIS_SNS_TOPIC_ARN is not configured.",
        }
    if not _SNS_ARN_RE.fullmatch(arn):
        raise ValueError("Invalid SNS Topic ARN format.")

    arn_region = arn.split(":")[3]
    active_region = _active_region(region) if region is not None else arn_region
    if region is not None and active_region != arn_region:
        raise ValueError("SNS Topic ARN region does not match requested region.")

    clean_subject = re.sub(r"[\x00-\x1f\x7f]+", " ", str(subject or "AegisFIM Alert")).strip()[:100]
    clean_message = str(message or "")[:8192]

    norm_sev = (severity or "INFO").strip().upper()
    if norm_sev not in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}:
        norm_sev = "INFO"

    try:
        sns = boto3.client("sns", region_name=active_region, config=_BOTO_CFG)
        resp = sns.publish(
            TopicArn=arn,
            Subject=clean_subject or "AegisFIM Alert",
            Message=clean_message,
            MessageAttributes={
                "severity": {"DataType": "String", "StringValue": norm_sev},
                "source": {"DataType": "String", "StringValue": "AegisFIM"},
            },
        )
        return {
            "status": "published",
            "topic_arn": arn,
            "message_id": str(resp.get("MessageId", "")),
            "severity": norm_sev,
            "detail": "SNS alert published.",
        }
    except (NoCredentialsError, PartialCredentialsError):
        return {
            "status": "unconfigured",
            "topic_arn": arn,
            "message_id": None,
            "detail": "No AWS credentials detected for SNS publish.",
        }
    except (ClientError, BotoCoreError) as exc:
        return {
            "status": "error",
            "topic_arn": arn,
            "message_id": None,
            "detail": _error_message(exc),
        }


def ship_cloudwatch_event(
    log_group: Optional[str],
    log_stream: Optional[str],
    payload: Dict[str, Any],
    region: Optional[str] = None,
) -> Dict[str, Any]:
    """Idempotently ensure log stream exists and ship structured JSON to CloudWatch Logs."""
    if log_group is not None and not isinstance(log_group, str):
        raise ValueError("CloudWatch log group must be a string.")
    if log_stream is not None and not isinstance(log_stream, str):
        raise ValueError("CloudWatch log stream must be a string.")
    active_region = _active_region(region)
    group = (
        log_group.strip()
        if log_group is not None
        else _env_or_setting("AEGIS_CW_LOG_GROUP", settings.AEGIS_CW_LOG_GROUP)
    )
    stream = (
        log_stream.strip()
        if log_stream is not None
        else _env_or_setting("AEGIS_CW_LOG_STREAM", settings.AEGIS_CW_LOG_STREAM)
    )
    if not group or not stream:
        return {
            "status": "unconfigured",
            "log_group": group,
            "log_stream": stream,
            "detail": "CloudWatch log group or log stream is not configured.",
        }
    if not _CW_NAME_RE.fullmatch(group) or not _CW_NAME_RE.fullmatch(stream):
        raise ValueError("Invalid CloudWatch log group or stream name.")

    try:
        logs = boto3.client("logs", region_name=active_region, config=_BOTO_CFG)
        try:
            logs.create_log_stream(logGroupName=group, logStreamName=stream)
        except ClientError as exc:
            code = _error_code(exc)
            if code == "ResourceNotFoundException":
                try:
                    logs.create_log_group(logGroupName=group)
                except ClientError as grp_exc:
                    if _error_code(grp_exc) != "ResourceAlreadyExistsException":
                        raise
                try:
                    logs.create_log_stream(logGroupName=group, logStreamName=stream)
                except ClientError as str_exc:
                    if _error_code(str_exc) != "ResourceAlreadyExistsException":
                        raise
            elif code != "ResourceAlreadyExistsException":
                raise

        describe = logs.describe_log_streams(
            logGroupName=group, logStreamNamePrefix=stream
        )
        seq_token: Optional[str] = None
        for item in describe.get("logStreams", []):
            if item.get("logStreamName") == stream and item.get("uploadSequenceToken"):
                seq_token = str(item["uploadSequenceToken"])
                break

        put_kwargs: Dict[str, Any] = {
            "logGroupName": group,
            "logStreamName": stream,
            "logEvents": [
                {
                    "timestamp": int(time.time() * 1000),
                    "message": json.dumps(payload, sort_keys=True),
                }
            ],
        }
        if seq_token:
            put_kwargs["sequenceToken"] = seq_token

        logs.put_log_events(**put_kwargs)
        return {
            "status": "shipped",
            "log_group": group,
            "log_stream": stream,
            "detail": "Structured event shipped to CloudWatch Logs.",
        }
    except (NoCredentialsError, PartialCredentialsError):
        return {
            "status": "unconfigured",
            "log_group": group,
            "log_stream": stream,
            "detail": "No AWS credentials detected for CloudWatch Logs.",
        }
    except (ClientError, BotoCoreError) as exc:
        return {
            "status": "error",
            "log_group": group,
            "log_stream": stream,
            "detail": _error_message(exc),
        }


def get_cloud_hub_status(region: Optional[str] = None) -> Dict[str, Any]:
    """Return aggregated STS, S3, SNS, and CloudWatch readiness for /cloud."""
    active_region = _active_region(region)
    sts_status = check_sts_identity(region=active_region)
    if sts_status["status"] == "connected":
        s3_status = discover_s3_buckets(region=active_region)
    else:
        s3_status = {
            "status": sts_status["status"],
            "mode": sts_status["mode"],
            "region": active_region,
            "buckets": [],
            "total": 0,
            "detail": sts_status["detail"],
        }

    sns_arn = _env_or_setting("AEGIS_SNS_TOPIC_ARN", settings.AEGIS_SNS_TOPIC_ARN)
    cw_group = _env_or_setting("AEGIS_CW_LOG_GROUP", settings.AEGIS_CW_LOG_GROUP)
    cw_stream = _env_or_setting("AEGIS_CW_LOG_STREAM", settings.AEGIS_CW_LOG_STREAM)

    sns_valid = bool(sns_arn) and bool(_SNS_ARN_RE.fullmatch(sns_arn))
    cw_valid = bool(cw_group and cw_stream) and bool(_CW_NAME_RE.fullmatch(cw_group)) and bool(_CW_NAME_RE.fullmatch(cw_stream))

    if sns_arn and not sns_valid:
        sns_state, sns_detail = "invalid_config", "AEGIS_SNS_TOPIC_ARN format is invalid."
    elif not sns_arn:
        sns_state, sns_detail = "unconfigured", "Configure AEGIS_SNS_TOPIC_ARN and AWS credentials."
    elif sts_status["status"] == "connected":
        sns_state, sns_detail = "configured", "Ready for alert publishing."
    elif sts_status["status"] == "error":
        sns_state, sns_detail = "error", sts_status["detail"]
    else:
        sns_state, sns_detail = "unconfigured", "Configure AWS credentials to publish SNS alerts."

    if (cw_group or cw_stream) and not cw_valid:
        cw_state, cw_detail = "invalid_config", "CloudWatch log group or stream name is invalid."
    elif not (cw_group and cw_stream):
        cw_state, cw_detail = "unconfigured", "Configure AEGIS_CW_LOG_GROUP and AEGIS_CW_LOG_STREAM."
    elif sts_status["status"] == "connected":
        cw_state, cw_detail = "configured", "Ready for log shipping."
    elif sts_status["status"] == "error":
        cw_state, cw_detail = "error", sts_status["detail"]
    else:
        cw_state, cw_detail = "unconfigured", "Configure AWS credentials for CloudWatch Logs."

    return {
        "mode": sts_status["mode"],
        "region": active_region,
        "sts": sts_status,
        "s3": s3_status,
        "sns": {
            "status": sns_state,
            "topic_arn": sns_arn,
            "detail": sns_detail,
        },
        "cloudwatch": {
            "status": cw_state,
            "log_group": cw_group,
            "log_stream": cw_stream,
            "detail": cw_detail,
        },
    }
