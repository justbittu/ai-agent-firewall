import uuid
from datetime import datetime

from sqlalchemy import BigInteger, DateTime, Index, String, Text, Uuid
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core import clock
from app.db.base import Base


class AuditEvent(Base):
    """Append-only security history. A PostgreSQL trigger (see the Alembic migration)
    rejects UPDATE and DELETE on this table. Only sanitized data is stored here."""
    __tablename__ = "audit_events"
    __table_args__ = (Index("ix_audit_type_created", "event_type", "created_at"),)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=clock.utcnow, index=True)
    event_type: Mapped[str] = mapped_column(String(40), index=True)
    task_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True, index=True)
    action_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True, index=True)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    actor_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    actor_kind: Mapped[str | None] = mapped_column(String(10), nullable=True)
    tool: Mapped[str | None] = mapped_column(String(40), nullable=True, index=True)
    params_sanitized: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    resource_classification: Mapped[str | None] = mapped_column(String(16), nullable=True)
    destination: Mapped[str | None] = mapped_column(String(255), nullable=True)
    decision: Mapped[str | None] = mapped_column(String(8), nullable=True, index=True)
    reason_code: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    matched_policy: Mapped[str | None] = mapped_column(String(120), nullable=True)
    message: Mapped[str] = mapped_column(Text)
    details: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
