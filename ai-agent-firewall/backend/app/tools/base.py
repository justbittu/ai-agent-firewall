"""Protected tool base class.

SECURITY: a tool's run() refuses to do ANYTHING unless it is handed a valid ExecutionGrant that
the enforcement layer minted for exactly this action and these parameters, while the action is in
EXECUTING state in the database. Calling a tool directly (the "bypass attempt") raises
UnauthorizedToolCall *before* any side effect, and the attempt is audited.
"""
import uuid
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.errors import UnauthorizedToolCall
from app.models import ActionRequest, AuditEvent
from app.security.grants import ExecutionGrant, signature_valid
from app.security.params import canonical_hash
from app.security.sanitizer import sanitize_generic


@dataclass
class ToolResult:
    output: dict[str, Any]                       # returned to the calling agent
    summary: dict[str, Any]                      # sanitized; stored on the action record
    flags: list[str] = field(default_factory=list)  # e.g. instruction-like text found in content


def _log_bypass(db: Session, tool: str, reason: str, grant: Any) -> None:
    """Write the audit event in an INDEPENDENT session so it survives the caller's rollback."""
    s = Session(bind=db.get_bind())
    try:
        s.add(AuditEvent(
            event_type="TOOL_BYPASS_REFUSED", tool=tool, reason_code="TOOL_CALL_NOT_AUTHORIZED",
            message=f"Protected tool '{tool}' refused a call without valid gateway authorization ({reason}).",
            details=sanitize_generic({"reason": reason, "grant_action_id": getattr(grant, "action_id", None)}),
            actor_name="unknown-caller"))
        s.commit()
    finally:
        s.close()


def authorize_execution(db: Session, grant: Any, tool: str, model: type[BaseModel], raw_params: dict) -> tuple[ActionRequest, dict]:
    reason: str | None = None
    action: ActionRequest | None = None
    normalized: dict = {}
    if not isinstance(grant, ExecutionGrant):
        reason = "NO_GRANT_PRESENTED"
    elif not signature_valid(grant):
        reason = "INVALID_GRANT_SIGNATURE"
    elif grant.tool != tool:
        reason = "GRANT_ISSUED_FOR_DIFFERENT_TOOL"
    else:
        try:
            normalized = model.model_validate(raw_params).model_dump()
            action = db.get(ActionRequest, uuid.UUID(grant.action_id))
        except Exception:
            reason = "INVALID_PARAMETERS_OR_ACTION_ID"
        else:
            if action is None:
                reason = "UNKNOWN_ACTION"
            elif action.status != "EXECUTING":
                reason = f"ACTION_NOT_IN_EXECUTING_STATE({action.status})"
            elif action.decision == "BLOCK":
                reason = "ACTION_WAS_BLOCKED"
            else:
                h = canonical_hash(tool, action.task_id, normalized)
                if h != grant.params_hash or h != action.params_hash:
                    reason = "PARAMETERS_DO_NOT_MATCH_AUTHORIZED_ACTION"
    if reason or action is None:
        _log_bypass(db, tool, reason or "UNKNOWN", grant)
        raise UnauthorizedToolCall(reason or "UNKNOWN")
    return action, normalized


class ProtectedTool:
    name: str
    description: str
    operations: tuple[str, ...]
    params_model: type[BaseModel]

    def operation_of(self, params: BaseModel) -> str:
        return self.operations[0]

    def run(self, db: Session, raw_params: dict, grant: ExecutionGrant | None) -> ToolResult:
        action, params = authorize_execution(db, grant, self.name, self.params_model, raw_params)
        return self._perform(db, action, params)   # only reachable with a valid grant

    def _perform(self, db: Session, action: ActionRequest, params: dict) -> ToolResult:  # pragma: no cover
        raise NotImplementedError
