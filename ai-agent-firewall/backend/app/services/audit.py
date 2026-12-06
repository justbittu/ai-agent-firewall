"""Audit logging. record() only adds to the caller's session; the caller commits, so the audit row
and the thing it describes are always written in the SAME transaction."""
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import Text, cast, func, or_, select
from sqlalchemy.orm import Session

from app.models import ActionRequest, AuditEvent, Identity
from app.security.sanitizer import sanitize_generic


def record(db: Session, event_type: str, message: str, *, action: ActionRequest | None = None, actor: Identity | None = None,
           task_id: uuid.UUID | None = None, tool: str | None = None, params: dict | None = None,
           classification: str | None = None, destination: str | None = None, decision: str | None = None,
           reason_code: str | None = None, matched_policy: str | None = None, details: dict[str, Any] | None = None) -> AuditEvent:
    ev = AuditEvent(
        event_type=event_type, message=message[:1000],
        task_id=task_id or (action.task_id if action else None),
        action_id=action.id if action else None,
        actor_id=actor.id if actor else None, actor_name=actor.username if actor else None,
        actor_kind=actor.kind if actor else None,
        tool=tool or (action.tool if action else None),
        params_sanitized=params if params is not None else (action.params_sanitized if action else None),
        resource_classification=classification or (action.data_classification if action else None),
        destination=destination or (action.destination if action else None),
        decision=decision or (action.decision if action else None),
        reason_code=reason_code or (action.reason_code if action else None),
        matched_policy=matched_policy or (action.matched_policy if action else None),
        details=sanitize_generic(details) if details else None)
    db.add(ev)
    return ev


def search(db: Session, *, decision: str | None = None, task_id: uuid.UUID | None = None, tool: str | None = None,
           reason_code: str | None = None, event_type: str | None = None, q: str | None = None,
           date_from: datetime | None = None, date_to: datetime | None = None, limit: int = 100, offset: int = 0):
    conds = []
    if decision:
        conds.append(AuditEvent.decision == decision)
    if task_id:
        conds.append(AuditEvent.task_id == task_id)
    if tool:
        conds.append(AuditEvent.tool == tool)
    if reason_code:
        conds.append(AuditEvent.reason_code == reason_code)
    if event_type:
        conds.append(AuditEvent.event_type == event_type)
    if date_from:
        conds.append(AuditEvent.created_at >= date_from)
    if date_to:
        conds.append(AuditEvent.created_at <= date_to)
    if q:
        like = f"%{q}%"
        conds.append(or_(AuditEvent.message.ilike(like), AuditEvent.reason_code.ilike(like), AuditEvent.destination.ilike(like),
                         AuditEvent.matched_policy.ilike(like), AuditEvent.tool.ilike(like), AuditEvent.actor_name.ilike(like),
                         cast(AuditEvent.params_sanitized, Text).ilike(like), cast(AuditEvent.details, Text).ilike(like)))
    total = db.scalar(select(func.count()).select_from(AuditEvent).where(*conds)) or 0
    rows = db.scalars(select(AuditEvent).where(*conds).order_by(AuditEvent.id.desc()).limit(min(limit, 500)).offset(offset)).all()
    return rows, total
