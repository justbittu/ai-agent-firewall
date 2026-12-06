import uuid
from datetime import datetime

from sqlalchemy import Boolean, CheckConstraint, DateTime, Integer, String, Text, Uuid
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core import clock
from app.db.base import Base


class SecurityPolicy(Base):
    __tablename__ = "security_policies"
    __table_args__ = (CheckConstraint("effect IN ('BLOCK','REVIEW')", name="ck_policy_effect"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")
    rule_type: Mapped[str] = mapped_column(String(50), index=True)
    effect: Mapped[str] = mapped_column(String(10))
    priority: Mapped[int] = mapped_column(Integer, default=100)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    locked: Mapped[bool] = mapped_column(Boolean, default=False)  # locked = cannot be disabled/deleted
    config: Mapped[dict] = mapped_column(JSONB, default=dict)
    version: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=clock.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=clock.utcnow)
    updated_by: Mapped[str] = mapped_column(String(64), default="seed")
