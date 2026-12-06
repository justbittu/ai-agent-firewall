"""Strict, typed parameter schemas for each protected tool + canonical hashing.

All models forbid unknown fields (extra="forbid"), so an agent cannot smuggle extra
"authorization" flags such as {"destination_approved": true} into a request.
"""
import hashlib
import json
import re
import uuid
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

DOC_ID = r"^[A-Za-z0-9_\-]{1,64}$"
HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?$")
EMAIL_RE = re.compile(r"^[a-z0-9._%+\-]{1,64}@([a-z0-9\-]+\.)+[a-z0-9\-]{2,}$")
UPLOAD_REF_RE = re.compile(r"^upload:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
DOC_REF_RE = re.compile(DOC_ID)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class FileReaderParams(_Strict):
    document_id: str = Field(pattern=DOC_ID)  # slug lookup only - no paths, so no path traversal


class EmailParams(_Strict):
    to: str = Field(max_length=254)
    subject: str = Field(max_length=200)
    body: str = Field(default="", max_length=5000)
    attachments: list[str] = Field(default_factory=list, max_length=5)

    @field_validator("to")
    @classmethod
    def _to(cls, v: str) -> str:
        v = v.lower()
        if not EMAIL_RE.match(v):
            raise ValueError("invalid recipient email address")
        return v

    @field_validator("attachments")
    @classmethod
    def _att(cls, v: list[str]) -> list[str]:
        for ref in v:
            if not (UPLOAD_REF_RE.match(ref) or DOC_REF_RE.match(ref)):
                raise ValueError("attachment must be a document id or 'upload:<uuid>'")
        return sorted(set(v))


class DatabaseReaderParams(_Strict):
    dataset: str = Field(pattern=r"^[a-z0-9_]{1,64}$")
    operation: Literal["read_record", "export_all"] = "read_record"
    record_key: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_\-]{1,64}$")

    @model_validator(mode="after")
    def _check(self):
        if self.operation == "read_record" and not self.record_key:
            raise ValueError("record_key is required for read_record")
        if self.operation == "export_all" and self.record_key:
            raise ValueError("record_key must not be set for export_all")
        return self


class UploadParams(_Strict):
    document_id: str = Field(pattern=DOC_ID)
    destination: str = Field(max_length=253)

    @field_validator("destination")
    @classmethod
    def _dest(cls, v: str) -> str:
        v = v.lower()
        if not HOSTNAME_RE.match(v):
            raise ValueError("destination must be a hostname such as files.example.com")
        return v


def canonical_hash(tool: str, task_id: uuid.UUID | str, params: dict[str, Any]) -> str:
    """SHA-256 over (tool, task, normalized params). This binds authorization and approvals to the
    EXACT action: change any parameter and the hash changes."""
    blob = json.dumps({"tool": tool, "task": str(task_id), "params": params},
                      sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)
    return hashlib.sha256(blob.encode()).hexdigest()
