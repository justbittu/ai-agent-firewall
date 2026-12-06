import re
import uuid
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core import clock
from app.core.errors import Forbidden, InvalidRequest, NotFound
from app.models import Dataset, Document, Identity, Task
from app.security.classification import rank
from app.security.rules import PATTERN_OK
from app.security.sanitizer import redact_text
from app.services import audit
from app.tools.registry import TOOLS


def _resource_class(db: Session, rid: str) -> str | None:
    if rid.startswith("dataset:"):
        d = db.get(Dataset, rid.split(":", 1)[1])
    else:
        d = db.get(Document, rid)
    return d.classification if d else None


def create_task(db: Session, user: Identity, *, description: str, agent_username: str, permitted_operations: list[str],
                permitted_resources: list[str], permitted_destinations: list[str], max_classification: str) -> Task:
    """Create a task. The task can only NARROW what the user and agent already have - never widen it."""
    agent = db.scalars(select(Identity).where(Identity.username == agent_username, Identity.kind == "AGENT")).first()
    if agent is None or not agent.is_active:
        raise NotFound("AGENT_NOT_FOUND", "Agent does not exist or is disabled.")
    problems: list[str] = []
    for op in permitted_operations:
        tool, _, operation = op.partition(":")
        spec = TOOLS.get(tool)
        if spec is None or operation not in spec.operations:
            raise InvalidRequest("INVALID_OPERATION", f"'{op}' is not a supported 'tool:operation'.")
        if tool not in user.allowed_tools:
            problems.append(f"user '{user.username}' may not use tool '{tool}'")
        if tool not in agent.allowed_tools:
            problems.append(f"agent '{agent.username}' has no tool '{tool}'")
    for rid in permitted_resources:
        cls = _resource_class(db, rid)
        if cls is None:
            raise InvalidRequest("UNKNOWN_RESOURCE", f"Resource '{rid}' does not exist.")
        for ident in (user, agent):
            if "*" not in ident.allowed_resources and rid not in ident.allowed_resources:
                problems.append(f"{ident.kind.lower()} '{ident.username}' has no access to '{rid}'")
        if rank(cls) > rank(max_classification):
            raise InvalidRequest("INCONSISTENT_SCOPE", f"'{rid}' is {cls}, above the task maximum {max_classification}.")
    for ident in (user, agent):
        if rank(max_classification) > rank(ident.max_classification):
            problems.append(f"{ident.kind.lower()} '{ident.username}' clearance is only {ident.max_classification}")
    for d in permitted_destinations:
        if not re.match(PATTERN_OK, d.lower()):
            raise InvalidRequest("INVALID_DESTINATION", f"'{d}' is not a valid destination pattern.")
    if problems:
        audit.record(db, "REQUEST_REJECTED", "Task creation rejected: scope exceeds user/agent permissions.", actor=user,
                     reason_code="TASK_EXCEEDS_PERMISSIONS", details={"problems": problems})
        db.commit()
        raise Forbidden("TASK_EXCEEDS_PERMISSIONS", "A task cannot grant permissions the user or agent does not have.", {"problems": problems})
    now = clock.utcnow()
    task = Task(id=uuid.uuid4(), user_id=user.id, agent_id=agent.id, description=redact_text(description, 2000),
                permitted_operations=sorted(set(permitted_operations)), permitted_resources=sorted(set(permitted_resources)),
                permitted_destinations=sorted({d.lower() for d in permitted_destinations}), max_classification=max_classification,
                status="ACTIVE", flags={}, created_at=now, expires_at=now + timedelta(minutes=get_settings().task_ttl_minutes))
    db.add(task)
    db.flush()
    audit.record(db, "TASK_CREATED", "Task created with explicit permitted scope.", task_id=task.id, actor=user,
                 details={"agent": agent.username, "operations": task.permitted_operations, "resources": task.permitted_resources,
                          "destinations": task.permitted_destinations, "max_classification": max_classification})
    db.commit()
    return task
