import uuid
from datetime import datetime

from sqlalchemy import Boolean, CheckConstraint, DateTime, String, Uuid
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core import clock
from app.db.base import Base


class Identity(Base):
    """A human user OR an AI agent identity, with its permission envelope."""
    __tablename__ = "identities"
    __table_args__ = (
        CheckConstraint("kind IN ('USER','AGENT')", name="ck_identity_kind"),
        CheckConstraint("role IN ('ANALYST','REVIEWER','ADMIN','AGENT')", name="ck_identity_role"),
        CheckConstraint("max_classification IN ('PUBLIC','INTERNAL','CONFIDENTIAL','RESTRICTED')",
                        name="ck_identity_clearance"),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    kind: Mapped[str] = mapped_column(String(10))
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(120))
    role: Mapped[str] = mapped_column(String(20))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    api_key_hash: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    allowed_tools: Mapped[list] = mapped_column(JSONB, default=list)
    allowed_resources: Mapped[list] = mapped_column(JSONB, default=list)  # ["*"] = every catalogued resource
    max_classification: Mapped[str] = mapped_column(String(16), default="PUBLIC")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=clock.utcnow)
