import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, String, Text, Uuid
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core import clock
from app.db.base import Base


class Task(Base):
    """The user's original request plus the scope that user authorized for it."""
    __tablename__ = "tasks"
    __table_args__ = (
        CheckConstraint("status IN ('ACTIVE','COMPLETED','CANCELLED')", name="ck_task_status"),
        CheckConstraint("max_classification IN ('PUBLIC','INTERNAL','CONFIDENTIAL','RESTRICTED')",
                        name="ck_task_class"),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("identities.id"), index=True)
    agent_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("identities.id"), index=True)
    description: Mapped[str] = mapped_column(Text)
    permitted_operations: Mapped[list] = mapped_column(JSONB, default=list)   # ["file_reader:read", ...]
    permitted_resources: Mapped[list] = mapped_column(JSONB, default=list)    # ["doc_public_product", ...]
    permitted_destinations: Mapped[list] = mapped_column(JSONB, default=list)  # ["@partner.example", ...]
    max_classification: Mapped[str] = mapped_column(String(16), default="PUBLIC")
    status: Mapped[str] = mapped_column(String(12), default="ACTIVE", index=True)
    flags: Mapped[dict] = mapped_column(JSONB, default=dict)  # e.g. {"untrusted_content_seen": true}
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=clock.utcnow, index=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
