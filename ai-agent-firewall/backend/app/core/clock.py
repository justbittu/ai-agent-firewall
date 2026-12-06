"""Single source of truth for "now".

Every timestamp in the system comes from utcnow(), so decisions, approvals and
audit records use one consistent UTC clock. Tests can call advance() to simulate
time passing (for approval-expiry tests) without sleeping.
"""
from datetime import datetime, timedelta, timezone

_offset = timedelta(0)


def utcnow() -> datetime:
    return datetime.now(timezone.utc) + _offset


def advance(seconds: float) -> None:
    """TEST HELPER: move the system clock forward."""
    global _offset
    _offset += timedelta(seconds=seconds)


def reset() -> None:
    global _offset
    _offset = timedelta(0)
