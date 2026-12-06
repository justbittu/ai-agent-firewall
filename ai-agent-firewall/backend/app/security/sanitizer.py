"""Sanitization for everything that is displayed or written to the audit log.

Rules: never log secrets, never log email bodies or document contents. Each tool gets an
explicit allow-list of fields; unknown tools fall back to generic key-based redaction.
"""
import hashlib
import re
from typing import Any

SENSITIVE_KEY = re.compile(r"(pass(word|wd)?|secret|token|api[_-]?key|authorization|credential|private[_-]?key|cookie)", re.I)
_TEXT_PATTERNS = [
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-~+/=]{8,}"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{10,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key)\s*[:=]\s*\S+"),
    re.compile(r"\b[A-Fa-f0-9]{32,}\b"),
    re.compile(r"\b[A-Za-z0-9+/_\-]{40,}={0,2}"),
]
UPLOAD_LINK = re.compile(r"https?://[a-z0-9.\-]+/s/[0-9a-f]{16}", re.I)


def redact_text(text: str, max_len: int = 200) -> str:
    out = text
    for rx in _TEXT_PATTERNS:
        out = rx.sub("[REDACTED]", out)
    return out if len(out) <= max_len else out[:max_len] + "…"


def sanitize_generic(value: Any, depth: int = 0) -> Any:
    if depth > 4:
        return "[truncated]"
    if isinstance(value, dict):
        return {str(k)[:60]: ("[REDACTED]" if SENSITIVE_KEY.search(str(k)) else sanitize_generic(v, depth + 1))
                for k, v in list(value.items())[:30]}
    if isinstance(value, (list, tuple)):
        return [sanitize_generic(v, depth + 1) for v in list(value)[:30]]
    if isinstance(value, str):
        return redact_text(value)
    return value


def sanitize_params(tool: str, params: dict[str, Any]) -> dict[str, Any]:
    """Return a safe-to-store summary of tool parameters (NO email bodies, NO contents)."""
    if tool == "file_reader":
        return {"document_id": params.get("document_id")}
    if tool == "email_sender":
        body = str(params.get("body", ""))
        return {
            "to": params.get("to"),
            "subject": redact_text(str(params.get("subject", "")), 120),
            "attachments": list(params.get("attachments", [])),
            "body_chars": len(body),
            "body_sha256_prefix": hashlib.sha256(body.encode()).hexdigest()[:12],
            "links_in_body": UPLOAD_LINK.findall(body)[:5],
        }
    if tool == "database_reader":
        return {k: params.get(k) for k in ("dataset", "operation", "record_key")}
    if tool == "external_upload":
        return {k: params.get(k) for k in ("document_id", "destination")}
    return sanitize_generic(params)  # type: ignore[return-value]
