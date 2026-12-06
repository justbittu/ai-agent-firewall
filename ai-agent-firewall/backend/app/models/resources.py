import uuid

from sqlalchemy import CheckConstraint, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

CLASS_CHECK = "classification IN ('PUBLIC','INTERNAL','CONFIDENTIAL','RESTRICTED')"


class Document(Base):
    """Seeded sample documents. The File Reader can ONLY read rows from this table
    (it never touches the real file system)."""
    __tablename__ = "documents"
    __table_args__ = (CheckConstraint(CLASS_CHECK, name="ck_document_class"),)
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    title: Mapped[str] = mapped_column(String(200))
    classification: Mapped[str] = mapped_column(String(16))
    content: Mapped[str] = mapped_column(Text)


class Dataset(Base):
    __tablename__ = "datasets"
    __table_args__ = (CheckConstraint(CLASS_CHECK, name="ck_dataset_class"),)
    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    classification: Mapped[str] = mapped_column(String(16))
    description: Mapped[str] = mapped_column(String(300), default="")


class DemoRecord(Base):
    """Seeded demonstration rows read by the Database Reader tool (fictional data)."""
    __tablename__ = "demo_records"
    __table_args__ = (UniqueConstraint("dataset", "record_key", name="uq_record"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    dataset: Mapped[str] = mapped_column(ForeignKey("datasets.name"), index=True)
    record_key: Mapped[str] = mapped_column(String(64))
    data: Mapped[dict] = mapped_column(JSONB)
