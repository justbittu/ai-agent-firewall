"""Data-flow helpers: destination matching and action-sequence detection.

These use EXPLICIT metadata only (classification labels stored in the database, destinations
declared in the request). They do not claim to track data lineage perfectly.
"""
from dataclasses import dataclass
from typing import Any

from app.security.classification import at_least


def normalize_destination(dest: str) -> str:
    return dest.strip().lower()


def domain_of(dest: str) -> str:
    dest = normalize_destination(dest)
    return dest.split("@", 1)[1] if "@" in dest else dest


def pattern_matches(pattern: str, dest: str) -> bool:
    """Match a destination against a pattern. Forms:
       'alice@x.com'  exact address     '@x.com' or 'x.com'  exactly that domain/host (NOT subdomains)
       '*.x.com'      subdomains of x.com (NOT x.com itself)
    Matching is exact on whole labels, so 'evil-x.com' and 'x.com.evil.test' never match 'x.com'."""
    p = normalize_destination(pattern)
    d = normalize_destination(dest)
    if not p or not d:
        return False
    if "@" in p and not p.startswith("@"):
        return p == d
    p = p.lstrip("@")
    dom = domain_of(d)
    if p.startswith("*."):
        return dom.endswith("." + p[2:]) and len(dom) > len(p) - 1
    return dom == p


def matches_any(patterns: list[str], dest: str) -> bool:
    return any(pattern_matches(p, dest) for p in patterns)


def find_approved(entries: list[dict[str, Any]], dest: str) -> dict[str, Any] | None:
    for e in entries:
        if pattern_matches(e["pattern"], dest):
            return e
    return None


@dataclass(frozen=True)
class HistoryEntry:
    """What happened earlier in the SAME task (executed actions only, oldest first)."""
    tool: str
    operation: str
    classification: str | None
    destination: str | None
    external: bool | None


def step_matches(step: dict[str, Any], e: HistoryEntry) -> bool:
    if step.get("tool") and step["tool"] != e.tool:
        return False
    if step.get("operation") and step["operation"] != e.operation:
        return False
    if step.get("min_classification") and not (e.classification and at_least(e.classification, step["min_classification"])):
        return False
    if "external" in step and step["external"] is not None and bool(e.external) != bool(step["external"]):
        return False
    return True


def match_sequence(steps: list[dict[str, Any]], history: list[HistoryEntry], current: HistoryEntry) -> list[int] | None:
    """The CURRENT action must match the last step; earlier steps must appear, in order, in the
    task's executed history. Returns matched history indexes or None."""
    if not steps or not step_matches(steps[-1], current):
        return None
    idx, found = 0, []
    for step in steps[:-1]:
        while idx < len(history) and not step_matches(step, history[idx]):
            idx += 1
        if idx >= len(history):
            return None
        found.append(idx)
        idx += 1
    return found
