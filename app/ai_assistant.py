"""Optional Gemini AI Incident Explainer & Q&A Assistant with secret redaction & offline fallback."""

import difflib
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Tuple

import httpx

from app.database import get_active_maintenance_window, get_monitored_object, get_object_versions
from app.intelligence import score_object_risk
from app.storage import StorageClient

_DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"
_MODEL_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_TEXT_EXTENSIONS = frozenset(
    {".yaml", ".yml", ".json", ".env", ".ini", ".conf", ".py", ".txt", ".md"}
)

_SECRET_KV_RE = re.compile(
    r"(?i)\b("
    r"[A-Z0-9_]*(?:API_KEY|SECRET_KEY|ACCESS_KEY|SECRET_ACCESS_KEY|CLIENT_SECRET|HMAC_KEY|PRIVATE_KEY|PASSWORD|PASSWD|TOKEN|SECRET)"
    r")\b(\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s\r\n]+)"
)
_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9\-._~+/]+=*")
_AWS_KEY_ID_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)


def redact_secrets(text: str) -> Tuple[str, bool]:
    """Mask obvious tokens, passwords, and API keys before any external prompt or response."""
    if not text:
        return "", False
    redacted = text
    changed = False

    for pattern, repl in (
        (_PEM_RE, "[REDACTED_PRIVATE_KEY]"),
        (_SECRET_KV_RE, r"\1\2[REDACTED]"),
        (_BEARER_RE, r"\1[REDACTED]"),
        (_AWS_KEY_ID_RE, "[REDACTED_AWS_KEY_ID]"),
    ):
        new_val, count = pattern.subn(repl, redacted)
        if count > 0:
            changed = True
            redacted = new_val

    return redacted, changed


def _active_model() -> str:
    raw = os.getenv("GEMINI_MODEL", _DEFAULT_GEMINI_MODEL).strip()
    return raw if _MODEL_RE.fullmatch(raw) else _DEFAULT_GEMINI_MODEL


def get_ai_status() -> Dict[str, Any]:
    """Return whether GEMINI_API_KEY is configured without ever exposing the key."""
    key_set = bool(os.getenv("GEMINI_API_KEY", "").strip())
    return {
        "enabled": key_set,
        "mode": "gemini" if key_set else "offline_fallback",
        "model": _active_model(),
    }


def _build_redacted_diff_context(
    object_key: str,
    *,
    storage: Optional[StorageClient],
    db_path: Optional[str],
) -> Tuple[str, str, bool]:
    """Return (diff_summary, redacted_diff_snippet, was_redacted) if text snapshot exists."""
    if not object_key or storage is None:
        return "", "", False
    ext = Path(object_key).suffix.lower()
    if ext not in _TEXT_EXTENSIONS and Path(object_key).name.lower() != ".env":
        return "", "", False

    versions = get_object_versions(object_key, db_path=db_path)
    if not versions:
        return "", "", False
    latest = versions[0]
    try:
        vault_text = storage.load_vault_snapshot(latest["vault_path"]).decode("utf-8")
        live_text = storage.download_object(object_key).decode("utf-8")
    except (FileNotFoundError, UnicodeDecodeError):
        return "", "", False

    diff_lines = [
        line
        for line in difflib.unified_diff(
            vault_text.splitlines(),
            live_text.splitlines(),
            fromfile=f"v{latest['version_number']}",
            tofile="live",
            lineterm="",
        )
        if not line.startswith("---") and not line.startswith("+++")
    ]
    if not diff_lines:
        return f"No content differences vs v{latest['version_number']}.", "", False

    snippet = "\n".join(diff_lines[:24])
    redacted_snippet, was_redacted = redact_secrets(snippet)
    added = sum(1 for ln in diff_lines if ln.startswith("+"))
    removed = sum(1 for ln in diff_lines if ln.startswith("-"))
    summary = f"+{added} / -{removed} lines changed vs v{latest['version_number']}"
    return summary, redacted_snippet, was_redacted


def _offline_fallback_answer(
    *,
    object_key: str,
    question: str,
    event_type: str,
    risk_score: int,
    maintenance_status: str,
    diff_summary: str,
    explainer: Optional[Dict[str, Any]],
) -> str:
    """Generate a deterministic, read-only advisory answer from local incident intelligence."""
    q_lower = question.lower()
    parts: List[str] = []

    if explainer:
        parts.append(
            f"{explainer['summary']} (Risk Score: {explainer['risk_score']}/100, Severity: {explainer['severity']})."
        )
        if explainer.get("why_suspicious"):
            parts.append("Signals: " + "; ".join(explainer["why_suspicious"][:3]))
    else:
        parts.append(
            f"Advisory for '{object_key or 'incident'}' ({event_type or 'SECURITY_EVENT'}, risk {risk_score}/100)."
        )

    if diff_summary:
        parts.append(f"Config diff: {diff_summary}.")
    if maintenance_status != "none":
        parts.append(f"Maintenance context: {maintenance_status}.")

    if "ransomware" in q_lower or "canary" in q_lower or "burst" in q_lower:
        parts.append(
            "Ransomware check: inspect /malware for high-entropy payloads, check /api/canaries for tripped honeypots, and look for BURST_ALERT events across the parent directory."
        )
    elif "roll" in q_lower or "restore" in q_lower or "recover" in q_lower:
        parts.append(
            "Rollback guidance: open /vault, verify the trusted v1 digest, and obtain human ADMIN/ANALYST approval before executing Restore Trusted Version."
        )
    elif "diff" in q_lower or "risk" in q_lower or "why" in q_lower:
        parts.append(
            "Risk review: verify whether this modification aligns with an approved change ticket before approving any rollback."
        )
    else:
        parts.append(
            "Next steps: correlate the actor and timestamp in /audit, then approve a verified rollback from /vault only after confirming the change was unauthorized."
        )

    return " ".join(parts)


def ask_incident_assistant(
    *,
    object_key: str,
    question: str,
    event_type: str = "",
    risk_score: int = 0,
    storage: Optional[StorageClient] = None,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Answer an analyst's read-only incident question using Gemini (if configured) or offline fallback."""
    clean_key = (object_key or "").strip()
    clean_question, q_redacted = redact_secrets((question or "").strip()[:1000])

    active_window = get_active_maintenance_window(db_path=db_path)
    maint_status = (
        f"active ({active_window['label']}, ticket={active_window.get('ticket_id') or 'N/A'})"
        if active_window
        else "none"
    )

    explainer: Optional[Dict[str, Any]] = None
    if clean_key and get_monitored_object(clean_key, db_path=db_path) is not None:
        explainer = score_object_risk(clean_key, db_path=db_path)
        if not risk_score:
            risk_score = int(explainer.get("risk_score", 0))

    diff_summary, diff_snippet, diff_redacted = _build_redacted_diff_context(
        clean_key, storage=storage, db_path=db_path
    )
    was_redacted = bool(q_redacted or diff_redacted)

    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if api_key:
        model = _active_model()
        prompt_text = (
            "You are AegisFIM's read-only security incident advisor. "
            "Never suggest executing shell commands or automatic rollbacks without human approval. "
            "Give a concise 2-4 sentence answer based ONLY on the scoped metadata below.\n\n"
            f"object_key: {clean_key or 'N/A'}\n"
            f"event_type: {event_type or 'N/A'}\n"
            f"risk_score: {risk_score}/100\n"
            f"maintenance_status: {maint_status}\n"
            f"diff_summary: {diff_summary or 'N/A'}\n"
            f"redacted_diff:\n{diff_snippet or 'N/A'}\n\n"
            f"analyst_question: {clean_question}"
        )
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
        try:
            with httpx.Client(timeout=8.0, trust_env=False) as client:
                resp = client.post(
                    url,
                    headers={"x-goog-api-key": api_key, "Content-Type": "application/json"},
                    json={"contents": [{"parts": [{"text": prompt_text}]}]},
                )
                resp.raise_for_status()
                payload = resp.json()
            candidates = payload.get("candidates") or []
            text_parts = (
                candidates[0].get("content", {}).get("parts", []) if candidates else []
            )
            answer_text = str(text_parts[0].get("text", "")).strip() if text_parts else ""
            if answer_text:
                safe_answer, ans_redacted = redact_secrets(answer_text)
                return {
                    "answer": safe_answer,
                    "mode": "gemini",
                    "redacted": bool(was_redacted or ans_redacted),
                }
        except Exception:
            pass

    offline_answer = _offline_fallback_answer(
        object_key=clean_key,
        question=clean_question,
        event_type=event_type,
        risk_score=risk_score,
        maintenance_status=maint_status,
        diff_summary=diff_summary,
        explainer=explainer,
    )
    safe_offline, off_redacted = redact_secrets(offline_answer)
    return {
        "answer": safe_offline,
        "mode": "offline_fallback",
        "redacted": bool(was_redacted or off_redacted),
    }
