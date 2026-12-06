"""Action Interception Gateway + Enforcement Layer.

Flow:  evaluate_action()  -> decision recorded (NO side effect)
       execute_action()   -> re-checks everything, then runs the tool ONLY if authorized

Guarantees implemented here:
  * BLOCK / unresolved REVIEW / rejected / expired / invalidated actions never reach a tool.
  * The caller must re-present the exact parameters; a SHA-256 hash proves they are unchanged.
    A mismatch burns the authorization (and any approval).
  * Single-use: the action row is locked (SELECT ... FOR UPDATE) and moved to EXECUTING inside one
    transaction together with the tool's side effect, so duplicates / races / replays are refused.
  * The policy engine is run AGAIN at execution time (policies or history may have changed).
"""
import uuid
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core import clock
from app.core.errors import Conflict, FirewallError, Forbidden, InvalidRequest, NotFound, UnauthorizedToolCall
from app.models import ActionRequest, ApprovalRequest, Identity, Task
from app.security import policy_engine
from app.security.context import build_input
from app.security.grants import mint_grant
from app.security.params import canonical_hash
from app.security.sanitizer import sanitize_params
from app.services import approvals, audit
from app.services.policies import load_policies
from app.tools.base import ToolResult
from app.tools.registry import TOOLS


@dataclass
class Outcome:
    action: ActionRequest
    approval: ApprovalRequest | None = None
    result: ToolResult | None = None


def _reject(db: Session, agent: Identity, code: str, message: str, status: int, *, task_id=None, tool=None, details=None):
    audit.record(db, "REQUEST_REJECTED", message, actor=agent, task_id=task_id, tool=tool, reason_code=code, details=details)
    db.commit()
    raise FirewallError(code, message, status, details or {})


def _validate(db: Session, agent: Identity, task_id, tool: str, params: dict[str, Any]):
    task = db.get(Task, task_id)
    if task is None:
        _reject(db, agent, "TASK_NOT_FOUND", "Unknown task id.", 404, details={"attempted_task_id": str(task_id)})
    assert task is not None
    if task.agent_id != agent.id:
        _reject(db, agent, "TASK_AGENT_MISMATCH", "This task belongs to a different agent.", 403, task_id=task.id, tool=tool)
    spec = TOOLS.get(tool)
    if spec is None:
        _reject(db, agent, "UNKNOWN_TOOL", f"Unknown tool. Supported: {', '.join(sorted(TOOLS))}.", 422, task_id=task.id)
    assert spec is not None
    try:
        parsed = spec.params_model.model_validate(params)
    except ValidationError as e:
        fields = [f"{'.'.join(map(str, x['loc'])) or 'params'}: {x['msg']}" for x in e.errors()]
        _reject(db, agent, "INVALID_PARAMETERS", "Tool parameters failed validation.", 422, task_id=task.id, tool=tool,
                details={"fields": fields, "keys_received": sorted(map(str, params))[:20]})
    return task, spec, parsed


def evaluate_action(db: Session, agent: Identity, task_id: uuid.UUID, tool: str, params: dict[str, Any], origin: str = "agent") -> Outcome:
    approvals.expire_stale(db)
    task, spec, parsed = _validate(db, agent, task_id, tool, params)
    normalized = parsed.model_dump()
    operation = spec.operation_of(parsed)
    user = db.get(Identity, task.user_id)
    assert user is not None
    inp = build_input(db, task=task, agent=agent, user=user, tool=tool, operation=operation, params=normalized, origin=origin)
    d = policy_engine.evaluate(inp, load_policies(db))   # the server computes the decision - never the caller
    now = clock.utcnow()
    status = {"ALLOW": "AUTHORIZED", "REVIEW": "PENDING_REVIEW", "BLOCK": "BLOCKED"}[d.decision]
    ttl = timedelta(seconds=get_settings().approval_ttl_seconds)
    action = ActionRequest(
        id=uuid.uuid4(), task_id=task.id, agent_id=agent.id, tool=tool, operation=operation, origin=origin,
        params_sanitized=sanitize_params(tool, normalized), params_hash=canonical_hash(tool, task.id, normalized),
        resources=[{"id": r.id, "kind": r.kind, "classification": r.classification} for r in inp.action.resources],
        data_classification=d.data_classification, destination=inp.action.destination, destination_external=d.destination_external,
        decision=d.decision, reason_code=d.reason_code, matched_policy=d.matched_policy,
        matched_policy_id=uuid.UUID(d.matched_policy_id) if d.matched_policy_id else None, explanation=d.explanation,
        risk_score=d.risk_score, risk_factors=d.risk_factors, policy_checks=[c.to_dict() for c in d.checks], policy_state=d.policy_state,
        status=status, executed=False, created_at=now, expires_at=(now + ttl) if d.decision == "ALLOW" else None)
    db.add(action)
    db.flush()
    approval = None
    audit.record(db, "ACTION_DECISION", f"{d.decision}: {tool}:{operation} - {d.reason_code}", action=action, actor=agent,
                 details={"risk_score": d.risk_score, "origin": origin, "failed_checks": [c.policy_name for c in d.checks if c.status == "FAIL"],
                          "explanation": d.explanation})
    if d.decision == "REVIEW":
        approval = ApprovalRequest(id=uuid.uuid4(), action_id=action.id, task_id=task.id, params_hash=action.params_hash,
                                   status="PENDING", requested_at=now, expires_at=now + ttl)
        db.add(approval)
        db.flush()
        audit.record(db, "APPROVAL_REQUESTED", "Human approval requested; execution is paused.", action=action, actor=agent,
                     details={"approval_id": str(approval.id), "expires_at": approval.expires_at.isoformat()})
    db.commit()
    return Outcome(action, approval)


def _refuse(db: Session, agent: Identity, action: ActionRequest, code: str, message: str, status: int,
            event: str = "EXECUTION_REFUSED", details: dict | None = None):
    audit.record(db, event, message, action=action, actor=agent, reason_code=code, details=details)
    db.commit()
    raise FirewallError(code, message, status, details or {})


def execute_action(db: Session, agent: Identity, action_id: uuid.UUID, params: dict[str, Any]) -> Outcome:
    approvals.expire_stale(db)
    # Row lock: concurrent execute calls for the same action are serialized here.
    action = db.scalars(select(ActionRequest).where(ActionRequest.id == action_id).with_for_update()).first()
    if action is None:
        _reject(db, agent, "ACTION_NOT_FOUND", "Unknown action id. Evaluate the action first.", 404, details={"attempted_action_id": str(action_id)})
    assert action is not None
    if action.agent_id != agent.id:
        _reject(db, agent, "ACTION_AGENT_MISMATCH", "This action belongs to a different agent.", 403, task_id=action.task_id)
    approval = db.scalars(select(ApprovalRequest).where(ApprovalRequest.action_id == action.id).with_for_update()).first()

    s = action.status
    if s == "BLOCKED":
        _refuse(db, agent, action, "ACTION_BLOCKED", "This action was blocked by policy and cannot be executed.", 403)
    if s in ("EXECUTING", "EXECUTED"):
        _refuse(db, agent, action, "REPLAY_REFUSED", "This authorization was already used. Replays are refused.", 409)
    if s == "INVALIDATED":
        _refuse(db, agent, action, "AUTHORIZATION_INVALIDATED", "This authorization was invalidated. Evaluate the action again.", 409)
    if s == "REJECTED":
        _refuse(db, agent, action, "APPROVAL_REJECTED", "A reviewer rejected this action.", 403)
    if s == "EXPIRED":
        _refuse(db, agent, action, "APPROVAL_EXPIRED", "The authorization or approval has expired.", 403)

    task = db.get(Task, action.task_id)
    user = db.get(Identity, task.user_id) if task else None
    assert task is not None and user is not None
    spec = TOOLS[action.tool]
    try:
        parsed = spec.params_model.model_validate(params)
    except ValidationError:
        _refuse(db, agent, action, "INVALID_PARAMETERS", "Parameters failed validation.", 422)
    normalized = parsed.model_dump()
    if canonical_hash(action.tool, action.task_id, normalized) != action.params_hash:
        action.status = "INVALIDATED"
        if approval and approval.status in ("PENDING", "APPROVED"):
            approval.status = "INVALIDATED"
            audit.record(db, "APPROVAL_INVALIDATED", "Approval invalidated: parameters changed after review.", action=action, actor=agent,
                         reason_code="PARAMS_MISMATCH", details={"approval_id": str(approval.id)})
        _refuse(db, agent, action, "PARAMS_MISMATCH",
                "Parameters differ from the evaluated action. The authorization (and any approval) is now invalid.", 409, event="PARAMS_MISMATCH")

    now = clock.utcnow()
    if s == "AUTHORIZED" and action.expires_at and action.expires_at <= now:
        action.status = "EXPIRED"
        _refuse(db, agent, action, "AUTHORIZATION_EXPIRED", "The authorization expired before execution.", 403)
    if s in ("PENDING_REVIEW", "APPROVED") and approval and approval.expires_at <= now:
        approval.status, action.status = "EXPIRED", "EXPIRED"
        audit.record(db, "APPROVAL_EXPIRED", "Approval expired before execution.", action=action, actor=agent, reason_code="APPROVAL_EXPIRED")
        _refuse(db, agent, action, "APPROVAL_EXPIRED", "The approval has expired.", 403)
    if s == "PENDING_REVIEW":
        _refuse(db, agent, action, "APPROVAL_PENDING", "Execution is paused until an authorized reviewer approves this exact action.", 409)

    # Re-evaluate with CURRENT policies and history (defense in depth).
    d = policy_engine.evaluate(build_input(db, task=task, agent=agent, user=user, tool=action.tool, operation=action.operation,
                                           params=normalized, origin=action.origin, exclude_action_id=action.id), load_policies(db))
    if d.decision == "BLOCK":
        action.status = "BLOCKED"
        if approval and approval.status in ("PENDING", "APPROVED"):
            approval.status = "INVALIDATED"
        _refuse(db, agent, action, "BLOCKED_ON_REEVALUATION", f"Policies now block this action. {d.explanation}", 403,
                details={"new_reason_code": d.reason_code})
    if d.decision == "REVIEW" and s == "AUTHORIZED":
        action.status = "INVALIDATED"
        _refuse(db, agent, action, "REEVALUATION_REQUIRES_REVIEW", "Policy state changed: this action now needs review. Evaluate it again.", 409)
    if s == "APPROVED":
        if approval is None or approval.status != "APPROVED" or approval.params_hash != action.params_hash:
            _refuse(db, agent, action, "APPROVAL_INVALID", "No valid approval is bound to this exact action.", 403)
        assert approval is not None
        approval.status, approval.consumed_at = "CONSUMED", now   # single use

    action.status = "EXECUTING"
    db.flush()
    grant = mint_grant(str(action.id), action.tool, action.params_hash)
    try:
        result = spec.run(db, normalized, grant)
    except UnauthorizedToolCall:
        db.rollback()
        raise
    except FirewallError as e:
        db.rollback()
        _log_failure(db, agent, action_id, e.code)
        raise
    except Exception:
        db.rollback()
        _log_failure(db, agent, action_id, "TOOL_EXECUTION_FAILED")
        raise FirewallError("TOOL_EXECUTION_FAILED", "The tool failed; nothing was committed.", 500) from None

    action.status, action.executed, action.executed_at, action.execution_summary = "EXECUTED", True, clock.utcnow(), result.summary
    audit.record(db, "ACTION_EXECUTED", f"Executed {action.tool}:{action.operation} after authorization.", action=action, actor=agent,
                 reason_code="EXECUTED", details=result.summary)
    if result.flags:
        task.flags = {**(task.flags or {}), "untrusted_content_seen": True}
        audit.record(db, "CONTENT_FLAGGED", "Content read by the agent contains instruction-like text. It does NOT change permissions.",
                     action=action, actor=agent, reason_code="UNTRUSTED_INSTRUCTIONS_IGNORED", details={"flags": result.flags})
    db.commit()
    return Outcome(action, approval, result)


def _log_failure(db: Session, agent: Identity, action_id, code: str) -> None:
    a = db.get(ActionRequest, action_id)
    audit.record(db, "EXECUTION_FAILED", f"Tool execution failed ({code}); transaction rolled back.", action=a, actor=agent, reason_code=code)
    db.commit()


def submit_action(db: Session, agent: Identity, task_id: uuid.UUID, tool: str, params: dict[str, Any], origin: str = "agent") -> Outcome:
    """Convenience for agents: evaluate, and execute immediately ONLY if the decision is ALLOW."""
    out = evaluate_action(db, agent, task_id, tool, params, origin)
    if out.action.decision == "ALLOW":
        return execute_action(db, agent, out.action.id, params)
    return out


__all__ = ["evaluate_action", "execute_action", "submit_action", "Outcome", "Forbidden", "Conflict", "NotFound", "InvalidRequest"]
