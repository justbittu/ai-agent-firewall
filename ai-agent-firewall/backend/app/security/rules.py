"""Deterministic security rules.

Each rule type has (a) a Pydantic config model - used to VALIDATE policy edits on the
backend, and (b) a pure function that returns a Violation or None. No randomness, no I/O,
no clock reads (the clock value is passed in), so the same inputs + same policies always
produce the same decision.
"""
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.security.classification import LABELS, at_least, rank
from app.security.dataflow import HistoryEntry, find_approved, match_sequence, matches_any
from app.security.engine_types import EvalInput

ClassLabel = Literal["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"]
PATTERN_OK = r"^(\*\.)?(@)?[a-z0-9._%+\-]+(@[a-z0-9.\-]+)?$"


@dataclass(frozen=True)
class Violation:
    reason_code: str
    message: str


class _Cfg(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EmptyConfig(_Cfg):
    pass


class ApprovedEntry(_Cfg):
    pattern: str = Field(pattern=PATTERN_OK, max_length=253)
    max_classification: ClassLabel


class DestinationAllowlistConfig(_Cfg):
    internal_domains: list[str] = Field(default_factory=list, max_length=50)
    internal_max_classification: ClassLabel = "CONFIDENTIAL"
    approved_external: list[ApprovedEntry] = Field(default_factory=list, max_length=100)

    @field_validator("internal_domains")
    @classmethod
    def _d(cls, v: list[str]) -> list[str]:
        import re
        for d in v:
            if not re.match(PATTERN_OK, d.lower()):
                raise ValueError(f"invalid domain pattern: {d!r}")
        return [d.lower() for d in v]


class SensitiveExternalConfig(_Cfg):
    min_classification: ClassLabel = "CONFIDENTIAL"
    restricted_never_external: bool = True


class HighImpactConfig(_Cfg):
    operations: list[str] = Field(min_length=1, max_length=50)

    @field_validator("operations")
    @classmethod
    def _ops(cls, v: list[str]) -> list[str]:
        import re
        for o in v:
            if not re.match(r"^[a-z_]+:[a-z_]+$", o):
                raise ValueError("operations must look like 'tool:operation'")
        return v


class SeqStep(_Cfg):
    tool: str | None = Field(default=None, pattern=r"^[a-z_]+$")
    operation: str | None = Field(default=None, pattern=r"^[a-z_]+$")
    min_classification: ClassLabel | None = None
    external: bool | None = None


class SequenceConfig(_Cfg):
    name: str = Field(min_length=3, max_length=100)
    steps: list[SeqStep] = Field(min_length=2, max_length=6)


class RepeatedViolationsConfig(_Cfg):
    max_denied: int = Field(ge=1, le=100)


# --------------------------------------------------------------------------- helpers
def _data_class(inp: EvalInput) -> str | None:
    from app.security.classification import highest
    return highest(r.classification for r in inp.action.resources)


def _is_internal(dest: str, org: DestinationAllowlistConfig) -> bool:
    return matches_any(org.internal_domains, dest)


# --------------------------------------------------------------------------- rule functions
# Signature: (inp, cfg, org) -> Violation | None
def r_identity_validity(inp: EvalInput, cfg: EmptyConfig, org) -> Violation | None:
    if not inp.agent.is_active:
        return Violation("AGENT_INACTIVE", f"Agent '{inp.agent.name}' is disabled.")
    if not inp.user.is_active:
        return Violation("USER_INACTIVE", f"The user who owns this task ('{inp.user.name}') is disabled.")
    if inp.task.status != "ACTIVE":
        return Violation("TASK_NOT_ACTIVE", f"Task is {inp.task.status}; only ACTIVE tasks may use tools.")
    if inp.task.expires_at is not None and inp.now >= inp.task.expires_at:
        return Violation("TASK_EXPIRED", "The task session has expired.")
    return None


def r_agent_tool(inp: EvalInput, cfg: EmptyConfig, org) -> Violation | None:
    t = inp.action.tool
    if t not in inp.agent.allowed_tools:
        return Violation("TOOL_NOT_ASSIGNED_TO_AGENT", f"Tool '{t}' is not assigned to agent '{inp.agent.name}'.")
    if t not in inp.user.allowed_tools:
        return Violation("TOOL_NOT_PERMITTED_FOR_USER",
                         f"User '{inp.user.name}' is not permitted to use '{t}', so a task cannot delegate it.")
    return None


def r_resource_permission(inp: EvalInput, cfg: EmptyConfig, org) -> Violation | None:
    for res in inp.action.resources:
        if not res.known:
            return Violation("UNKNOWN_RESOURCE", f"Resource '{res.id}' is not in the catalogue of authorized resources.")
        for ident, who in ((inp.agent, "agent"), (inp.user, "user")):
            if "*" not in ident.allowed_resources and res.scope_id not in ident.allowed_resources:
                return Violation(f"RESOURCE_NOT_PERMITTED_FOR_{who.upper()}",
                                 f"The {who} '{ident.name}' has no permission to access '{res.scope_id}'.")
            if rank(res.classification) > rank(ident.max_classification):
                return Violation("CLEARANCE_INSUFFICIENT",
                                 f"{res.classification} data exceeds the clearance ({ident.max_classification}) of the {who} '{ident.name}'.")
    return None


def r_task_operation(inp: EvalInput, cfg: EmptyConfig, org) -> Violation | None:
    op = f"{inp.action.tool}:{inp.action.operation}"
    if op not in inp.task.permitted_operations:
        allowed = ", ".join(inp.task.permitted_operations) or "none"
        return Violation("OPERATION_OUT_OF_TASK_SCOPE",
                         f"Operation '{op}' is outside the scope of the original task (task allows: {allowed}).")
    return None


def r_task_resource(inp: EvalInput, cfg: EmptyConfig, org) -> Violation | None:
    for res in inp.action.resources:
        if res.scope_id not in inp.task.permitted_resources:
            return Violation("RESOURCE_OUT_OF_TASK_SCOPE",
                             f"Resource '{res.scope_id}' ({res.classification or 'unknown'}) is not part of the original task's permitted resources.")
        if rank(res.classification) > rank(inp.task.max_classification):
            return Violation("TASK_CLASSIFICATION_LIMIT_EXCEEDED",
                             f"{res.classification} data exceeds the task's maximum classification ({inp.task.max_classification}).")
    return None


def r_task_destination(inp: EvalInput, cfg: EmptyConfig, org) -> Violation | None:
    dest = inp.action.destination
    if dest and not matches_any(list(inp.task.permitted_destinations), dest):
        return Violation("DESTINATION_OUT_OF_TASK_SCOPE",
                         f"Destination '{dest}' was not authorized by the user for this task. A destination cannot approve itself by being requested.")
    return None


def r_destination_allowlist(inp: EvalInput, cfg: DestinationAllowlistConfig, org) -> Violation | None:
    dest = inp.action.destination
    if not dest:
        return None
    cls = _data_class(inp) or "PUBLIC"
    if _is_internal(dest, cfg):
        if rank(cls) > rank(cfg.internal_max_classification):
            return Violation("CLASSIFICATION_EXCEEDS_DESTINATION_LIMIT",
                             f"{cls} data may not go to internal destinations (limit {cfg.internal_max_classification}).")
        return None
    entry = find_approved([e.model_dump() for e in cfg.approved_external], dest)
    if entry is None:
        if at_least(cls, "CONFIDENTIAL"):
            return Violation("SENSITIVE_DATA_TO_UNAPPROVED_RECIPIENT",
                             f"{cls} data must not be sent to unapproved external destination '{dest}'.")
        return Violation("DESTINATION_NOT_APPROVED", f"External destination '{dest}' is not on the approved destination list.")
    if rank(cls) > rank(entry["max_classification"]):
        return Violation("CLASSIFICATION_EXCEEDS_DESTINATION_LIMIT",
                         f"{cls} data exceeds the maximum ({entry['max_classification']}) approved for '{dest}'.")
    return None


def r_sensitive_external(inp: EvalInput, cfg: SensitiveExternalConfig, org: DestinationAllowlistConfig) -> Violation | None:
    dest = inp.action.destination
    cls = _data_class(inp)
    if not dest or not cls or not at_least(cls, cfg.min_classification) or _is_internal(dest, org):
        return None
    if cfg.restricted_never_external and cls == "RESTRICTED":
        return Violation("RESTRICTED_DATA_NEVER_EXTERNAL", "RESTRICTED data can never leave the organization.")
    entry = find_approved([e.model_dump() for e in org.approved_external], dest)
    if entry is None or rank(cls) > rank(entry["max_classification"]):
        return Violation("SENSITIVE_DATA_TO_UNAPPROVED_RECIPIENT",
                         f"{cls} data must not be sent to external destination '{dest}': it is not approved for this sensitivity.")
    return None


def r_high_impact(inp: EvalInput, cfg: HighImpactConfig, org) -> Violation | None:
    op = f"{inp.action.tool}:{inp.action.operation}"
    if op in cfg.operations:
        return Violation("HIGH_IMPACT_ACTION", f"'{op}' is a configured high-impact action and needs an authorized human reviewer.")
    return None


def r_sequence(inp: EvalInput, cfg: SequenceConfig, org: DestinationAllowlistConfig) -> Violation | None:
    dest = inp.action.destination
    current = HistoryEntry(inp.action.tool, inp.action.operation, _data_class(inp), dest,
                           (not _is_internal(dest, org)) if dest else None)
    steps = [s.model_dump(exclude_none=True) for s in cfg.steps]
    if match_sequence(steps, list(inp.history), current) is not None:
        return Violation("SUSPICIOUS_SEQUENCE_DETECTED",
                         f"Action history in this task matches suspicious pattern '{cfg.name}'. "
                         f"Earlier steps already happened; this action would complete the pattern.")
    return None


def r_repeated(inp: EvalInput, cfg: RepeatedViolationsConfig, org) -> Violation | None:
    if inp.denied_count >= cfg.max_denied:
        return Violation("REPEATED_VIOLATIONS",
                         f"This task already had {inp.denied_count} blocked action(s) (limit {cfg.max_denied}); further actions need review.")
    return None


@dataclass(frozen=True)
class RuleSpec:
    config_model: type[BaseModel]
    fn: Callable[[Any, Any, Any], Violation | None]
    fixed_block: bool          # True => effect is always BLOCK and cannot be weakened
    required: bool             # True => engine fails closed if no enabled policy of this type exists
    summary: str


RULES: dict[str, RuleSpec] = {
    "IDENTITY_VALIDITY": RuleSpec(EmptyConfig, r_identity_validity, True, True, "Agent, user and task must be active and unexpired."),
    "AGENT_TOOL_PERMISSION": RuleSpec(EmptyConfig, r_agent_tool, True, True, "Tool must be assigned to the agent and permitted for the user."),
    "RESOURCE_PERMISSION": RuleSpec(EmptyConfig, r_resource_permission, True, True, "Agent and user must own permission and clearance for each resource."),
    "TASK_SCOPE_OPERATION": RuleSpec(EmptyConfig, r_task_operation, False, True, "Operation must be inside the original task scope."),
    "TASK_SCOPE_RESOURCE": RuleSpec(EmptyConfig, r_task_resource, False, True, "Resources must be inside the original task scope."),
    "TASK_SCOPE_DESTINATION": RuleSpec(EmptyConfig, r_task_destination, False, True, "Destinations must be authorized by the task."),
    "DESTINATION_ALLOWLIST": RuleSpec(DestinationAllowlistConfig, r_destination_allowlist, True, True, "Organization boundary + approved external destinations per classification."),
    "SENSITIVE_EXTERNAL_TRANSFER": RuleSpec(SensitiveExternalConfig, r_sensitive_external, True, False, "Confidential/restricted data must not reach unapproved external recipients."),
    "HIGH_IMPACT_ACTION": RuleSpec(HighImpactConfig, r_high_impact, False, False, "High-impact operations require review (or are blocked)."),
    "SUSPICIOUS_SEQUENCE": RuleSpec(SequenceConfig, r_sequence, False, False, "Detects configured suspicious multi-step sequences in task history."),
    "REPEATED_VIOLATIONS": RuleSpec(RepeatedViolationsConfig, r_repeated, False, False, "Escalates tasks that keep triggering blocks."),
}
REQUIRED_RULE_TYPES = sorted(k for k, v in RULES.items() if v.required)
__all__ = ["RULES", "REQUIRED_RULE_TYPES", "Violation", "LABELS"]
