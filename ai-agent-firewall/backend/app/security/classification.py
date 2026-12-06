"""Data classification labels and their ordering (PUBLIC < INTERNAL < CONFIDENTIAL < RESTRICTED)."""
from collections.abc import Iterable
from enum import Enum


class Classification(str, Enum):
    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    CONFIDENTIAL = "CONFIDENTIAL"
    RESTRICTED = "RESTRICTED"


_ORDER = [Classification.PUBLIC, Classification.INTERNAL, Classification.CONFIDENTIAL, Classification.RESTRICTED]
LABELS = [c.value for c in _ORDER]


def rank(label: str | Classification | None) -> int:
    """Numeric sensitivity. Unknown / missing labels are treated as the most sensitive (fail closed)."""
    if label is None:
        return 0  # "no data involved" - callers decide separately about unknown resources
    try:
        return _ORDER.index(Classification(label))
    except ValueError:
        return len(_ORDER) - 1


def at_least(label: str | None, threshold: str) -> bool:
    return rank(label) >= rank(threshold)


def highest(labels: Iterable[str | None]) -> str | None:
    best: str | None = None
    for lab in labels:
        if lab is None:
            continue
        if best is None or rank(lab) > rank(best):
            best = lab
    return best
