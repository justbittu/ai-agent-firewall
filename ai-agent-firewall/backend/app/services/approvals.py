import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import clock
from app.core.errors import Conflict, Forbidden, NotFound
from app.models import ActionRequest, ApprovalRequest, Identity, Task
from app.security.classification import rank
from app.security.sanitizer import redact_text
from app.services import audit


def expire_stale(db: Session) -> int:
    """Mark pending/approved-but-unused approvals past their expiry as EXPIRED (and their actions)."""
    now = clock.utcnow()
    rows = db.scalars(select(ApprovalRequest).where(ApprovalRequest.status.in_(("PENDING", "APPROVED")),
                                                    ApprovalRequest.expires_at <= now).with_for_update(skip_locked=True)).all()
    for ap in rows:
        ap.status = "EXPIRED"
        act = db.get(ActionRequest, ap.action_id)
        if act and act.status in ("PENDING_REVIEW", "APPROVED"):
            act.status = "EXPIRED"
        audit.record(db, "APPROVAL_EXPIRED", "Approval expired before the action was executed.", action=act,
                     reason_code="APPROVAL_EXPIRED", details={"approval_id": str(ap.id)})
    if rows:
        db.commit()
    return len(rows)


def list_approvals(db: Session, status: str | None = None, limit: int = 100) -> list[ApprovalRequest]:
    expire_stale(db)
    q = select(ApprovalRequest).order_by(ApprovalRequest.requested_at.desc()).limit(min(limit, 500))
    if status:
        q = q.where(ApprovalRequest.status == status)
    return list(db.scalars(q))


def decide(db: Session, reviewer: Identity, approval_id: uuid.UUID, approve: bool, note: str | None) -> ApprovalRequest:
    if reviewer.role not in ("REVIEWER", "ADMIN"):
        raise Forbidden("REVIEWER_ROLE_REQUIRED", "Only a REVIEWER or ADMIN may decide approvals.")
    ap = db.scalars(select(ApprovalRequest).where(ApprovalRequest.id == approval_id).with_for_update()).first()
    if ap is None:
        raise NotFound("APPROVAL_NOT_FOUND", "Approval request not found.")
    action = db.get(ActionRequest, ap.action_id)
    task = db.get(Task, ap.task_id)
    assert action is not None and task is not None
    if task.user_id == reviewer.id:
        raise Forbidden("SELF_APPROVAL_FORBIDDEN", "A reviewer cannot decide an action belonging to their own task.")
    if rank(action.data_classification) > rank(reviewer.max_classification):
        raise Forbidden("REVIEWER_CLEARANCE_INSUFFICIENT", "Reviewer clearance is lower than the data involved.")
    if ap.status == "PENDING" and ap.expires_at <= clock.utcnow():
        ap.status = "EXPIRED"
        if action.status == "PENDING_REVIEW":
            action.status = "EXPIRED"
        audit.record(db, "APPROVAL_EXPIRED", "Approval expired before a decision.", action=action, actor=reviewer, reason_code="APPROVAL_EXPIRED")
        db.commit()
        raise Conflict("APPROVAL_EXPIRED", "This approval request has expired.")
    if ap.status != "PENDING":
        raise Conflict("APPROVAL_NOT_PENDING", f"Approval is already {ap.status}.")
    if action.status != "PENDING_REVIEW" or action.params_hash != ap.params_hash:
        raise Conflict("APPROVAL_STATE_INCONSISTENT", "Action no longer matches this approval request.")
    ap.reviewer_id = reviewer.id
    ap.decided_at = clock.utcnow()
    ap.decision_note = redact_text(note, 500) if note else None
    if approve:
        ap.status, action.status = "APPROVED", "APPROVED"
        audit.record(db, "APPROVAL_APPROVED", f"Reviewer '{reviewer.username}' approved the exact action (hash {ap.params_hash[:12]}).",
                     action=action, actor=reviewer, reason_code="APPROVED_BY_REVIEWER", details={"approval_id": str(ap.id), "note": ap.decision_note})
    else:
        ap.status, action.status = "REJECTED", "REJECTED"
        audit.record(db, "APPROVAL_REJECTED", f"Reviewer '{reviewer.username}' rejected the action.", action=action, actor=reviewer,
                     reason_code="REJECTED_BY_REVIEWER", details={"approval_id": str(ap.id), "note": ap.decision_note})
    db.commit()
    return ap


__all__ = ["expire_stale", "list_approvals", "decide"]
