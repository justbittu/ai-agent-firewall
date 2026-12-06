"""Plain data classes used by the pure policy engine (no database access inside the engine)."""
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any

from app.security.dataflow import HistoryEntry


@dataclass(frozen=True)
class IdentityView:
    id: str
    name: str
    is_active: bool
    allowed_tools: tuple[str, ...]
    allowed_resources: tuple[str, ...]
    max_classification: str


@dataclass(frozen=True)
class TaskView:
    id: str
    status: str
    expires_at: datetime | None
    permitted_operations: tuple[str, ...]
    permitted_resources: tuple[str, ...]
    permitted_destinations: tuple[str, ...]
    max_classification: str


@dataclass(frozen=True)
class ResourceView:
    id: str                       # e.g. doc_public_product, dataset:customers, upload:<uuid>
    kind: str                     # document | dataset | upload
    classification: str | None    # None only when the resource is unknown
    known: bool
    scope_id: str                 # id checked against permissions (an upload maps to its source document)


@dataclass(frozen=True)
class ActionView:
    tool: str
    operation: str
    resources: tuple[ResourceView, ...]
    destination: str | None
    origin: str = "agent"


@dataclass(frozen=True)
class EvalInput:
    now: datetime
    agent: IdentityView
    user: IdentityView
    task: TaskView
    action: ActionView
    history: tuple[HistoryEntry, ...] = ()
    denied_count: int = 0
    untrusted_content_seen: bool = False


@dataclass(frozen=True)
class PolicyView:
    id: str
    name: str
    rule_type: str
    effect: str
    priority: int
    enabled: bool
    locked: bool
    config: dict[str, Any]
    version: int = 1


@dataclass
class CheckResult:
    policy_id: str | None
    policy_name: str
    rule_type: str
    priority: int
    status: str                  # PASS | FAIL | DISABLED
    effect: str | None = None    # BLOCK | REVIEW (only meaningful for FAIL)
    reason_code: str | None = None
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Decision:
    decision: str                # ALLOW | REVIEW | BLOCK
    reason_code: str
    explanation: str
    matched_policy: str | None
    matched_policy_id: str | None
    destination_external: bool | None
    data_classification: str | None
    risk_score: int
    risk_factors: list[str]
    checks: list[CheckResult] = field(default_factory=list)
    policy_state: list[str] = field(default_factory=list)
