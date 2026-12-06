"""Pydantic request/response models. Request models forbid unknown fields, so a caller can never
send a field like "decision": "ALLOW" - the backend alone calculates decisions."""
import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

ClassLabel = Literal["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"]


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class LoginIn(_In):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=200)


class IdentityOut(_Out):
    id: uuid.UUID
    username: str
    display_name: str
    kind: str
    role: str
    max_classification: str
    allowed_tools: list[str]


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: IdentityOut


class TaskCreate(_In):
    description: str = Field(min_length=5, max_length=2000)
    agent_username: str = "agent-assistant"
    permitted_operations: list[str] = Field(min_length=1, max_length=20)
    permitted_resources: list[str] = Field(default_factory=list, max_length=50)
    permitted_destinations: list[str] = Field(default_factory=list, max_length=50)
    max_classification: ClassLabel = "PUBLIC"


class TaskOut(_Out):
    id: uuid.UUID
    user_id: uuid.UUID
    agent_id: uuid.UUID
    description: str
    permitted_operations: list[str]
    permitted_resources: list[str]
    permitted_destinations: list[str]
    max_classification: str
    status: str
    flags: dict[str, Any]
    created_at: datetime
    expires_at: datetime | None
    user_name: str | None = None
    agent_name: str | None = None
    action_counts: dict[str, int] = {}


class ActionOut(_Out):
    id: uuid.UUID
    task_id: uuid.UUID
    tool: str
    operation: str
    origin: str
    params_sanitized: dict[str, Any]
    resources: list[dict[str, Any]]
    data_classification: str | None
    destination: str | None
    destination_external: bool | None
    decision: str
    reason_code: str
    matched_policy: str | None
    explanation: str
    risk_score: int
    risk_factors: list[str]
    policy_checks: list[dict[str, Any]]
    status: str
    executed: bool
    execution_summary: dict[str, Any] | None
    created_at: datetime
    executed_at: datetime | None
    approval_id: uuid.UUID | None = None


class ActionIn(_In):
    task_id: uuid.UUID
    tool: str = Field(min_length=1, max_length=40)
    params: dict[str, Any]
    origin: Literal["agent", "untrusted_content"] = "agent"


class ExecuteIn(_In):
    action_id: uuid.UUID
    params: dict[str, Any]


class ActionResponse(BaseModel):
    action: ActionOut
    executed: bool
    result: dict[str, Any] | None = None


class PolicyOut(_Out):
    id: uuid.UUID
    name: str
    description: str
    rule_type: str
    effect: str
    priority: int
    enabled: bool
    locked: bool
    config: dict[str, Any]
    version: int
    updated_at: datetime
    updated_by: str


class PolicyCreate(_In):
    name: str = Field(min_length=3, max_length=120)
    description: str = Field(default="", max_length=500)
    rule_type: str
    effect: str
    priority: int = Field(default=100, ge=1, le=1000)
    enabled: bool = True
    config: dict[str, Any] = Field(default_factory=dict)


class PolicyUpdate(_In):
    description: str | None = Field(default=None, max_length=500)
    effect: str | None = None
    priority: int | None = Field(default=None, ge=1, le=1000)
    enabled: bool | None = None
    config: dict[str, Any] | None = None


class ApprovalOut(_Out):
    id: uuid.UUID
    action_id: uuid.UUID
    task_id: uuid.UUID
    status: str
    params_hash: str
    requested_at: datetime
    expires_at: datetime
    reviewer_id: uuid.UUID | None
    decided_at: datetime | None
    decision_note: str | None
    consumed_at: datetime | None
    action: ActionOut | None = None


class DecisionNote(_In):
    note: str | None = Field(default=None, max_length=500)


class AuditOut(_Out):
    id: int
    created_at: datetime
    event_type: str
    task_id: uuid.UUID | None
    action_id: uuid.UUID | None
    actor_name: str | None
    actor_kind: str | None
    tool: str | None
    params_sanitized: dict[str, Any] | None
    resource_classification: str | None
    destination: str | None
    decision: str | None
    reason_code: str | None
    matched_policy: str | None
    message: str
    details: dict[str, Any] | None


class AuditPage(BaseModel):
    items: list[AuditOut]
    total: int
