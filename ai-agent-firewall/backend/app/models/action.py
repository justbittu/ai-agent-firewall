import uuid
from datetime import datetime

from sqlalchemy import Boolean, CheckConstraint, DateTime, ForeignKey, Index, Integer, String, Text, Uuid
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core import clock
from app.db.base import Base


class ActionRequest(Base):
    """One intercepted tool call and the decision the gateway made about it.

    NOTE: raw parameters are NOT stored. Only a sanitized copy and a SHA-256 hash of the
    exact (normalized) parameters are kept. Execution requires the caller to present the
    same parameters again; the hash proves they were not changed after evaluation.
    """
    __tablename__ = "action_requests"
    __table_args__ = (
        CheckConstraint("decision IN ('ALLOW','REVIEW','BLOCK')", name="ck_action_decision"),
        CheckConstraint("status IN ('AUTHORIZED','PENDING_REVIEW','APPROVED','BLOCKED','EXECUTING',"
                        "'EXECUTED','REJECTED','EXPIRED','INVALIDATED')", name="ck_action_status"),
        Index("ix_action_task_created", "task_id", "created_at"),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    task_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tasks.id"), index=True)
    agent_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("identities.id"), index=True)
    tool: Mapped[str] = mapped_column(String(40), index=True)
    operation: Mapped[str] = mapped_column(String(40))
    origin: Mapped[str] = mapped_column(String(30), default="agent")
    params_sanitized: Mapped[dict] = mapped_column(JSONB, default=dict)
    params_hash: Mapped[str] = mapped_column(String(64))
    resources: Mapped[list] = mapped_column(JSONB, default=list)
    data_classification: Mapped[str | None] = mapped_column(String(16), nullable=True)
    destination: Mapped[str | None] = mapped_column(String(255), nullable=True)
    destination_external: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    decision: Mapped[str] = mapped_column(String(8), index=True)
    reason_code: Mapped[str] = mapped_column(String(64), index=True)
    matched_policy: Mapped[str | None] = mapped_column(String(120), nullable=True)
    matched_policy_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    explanation: Mapped[str] = mapped_column(Text)
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    risk_factors: Mapped[list] = mapped_column(JSONB, default=list)
    policy_checks: Mapped[list] = mapped_column(JSONB, default=list)
    policy_state: Mapped[list] = mapped_column(JSONB, default=list)   # ["policy name@version", ...]
    status: Mapped[str] = mapped_column(String(16), index=True)
    executed: Mapped[bool] = mapped_column(Boolean, default=False)
    execution_summary: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=clock.utcnow, index=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
