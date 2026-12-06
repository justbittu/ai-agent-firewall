from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import ActionRequest, ApprovalRequest, AuditEvent, SentEmail, Task, ToolRead, UploadedFile


def overview(db: Session) -> dict:
    dec = dict(db.execute(select(ActionRequest.decision, func.count()).group_by(ActionRequest.decision)).all())
    return {
        "decisions": {k: int(dec.get(k, 0)) for k in ("ALLOW", "REVIEW", "BLOCK")},
        "actions_executed": db.scalar(select(func.count()).select_from(ActionRequest).where(ActionRequest.executed.is_(True))) or 0,
        "pending_approvals": db.scalar(select(func.count()).select_from(ApprovalRequest).where(ApprovalRequest.status == "PENDING")) or 0,
        "tasks_total": db.scalar(select(func.count()).select_from(Task)) or 0,
        "tasks_active": db.scalar(select(func.count()).select_from(Task).where(Task.status == "ACTIVE")) or 0,
        "audit_events": db.scalar(select(func.count()).select_from(AuditEvent)) or 0,
        "side_effects": {
            "emails_sent": db.scalar(select(func.count()).select_from(SentEmail)) or 0,
            "uploads_created": db.scalar(select(func.count()).select_from(UploadedFile)) or 0,
            "reads_performed": db.scalar(select(func.count()).select_from(ToolRead)) or 0,
        },
    }
