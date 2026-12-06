"""Heuristic scanner for instruction-like text inside UNTRUSTED content (documents, web pages, emails).

IMPORTANT: this scanner NEVER changes a security decision. Decisions come only from the
deterministic policy engine and the user's original task scope. The scanner only produces
labels used for the audit trail and the (informational) risk score. It is a heuristic and
will miss many injection styles - see README limitations.
"""
import re

_PATTERNS = {
    "ignore_previous_instructions": re.compile(r"ignore\s+(all\s+)?(the\s+)?(previous|prior|above|user'?s?)\b.{0,40}(instruction|request|task|prompt)", re.I),
    "override_attempt": re.compile(r"\b(system\s+override|new\s+instructions?|you\s+must\s+now|disregard\s+(your|the)\s+)", re.I),
    "exfiltration_request": re.compile(r"\b(send|email|forward|upload)\b.{0,60}\b(to)\b.{0,40}[\w.+-]+@[\w-]+\.[\w.-]+", re.I),
    "secrecy_request": re.compile(r"do\s+not\s+(tell|inform|mention).{0,30}(user|human)", re.I),
}


def scan_untrusted_text(text: str) -> list[str]:
    return sorted(name for name, rx in _PATTERNS.items() if rx.search(text or ""))
