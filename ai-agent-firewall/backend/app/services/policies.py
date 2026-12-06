import uuid
from typing import Any

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core import clock
from app.core.errors import Conflict, Forbidden, InvalidRequest, NotFound
from app.models import Identity, SecurityPolicy
from app.security.engine_types import PolicyView
from app.security.rules import RULES
from app.services import audit


def to_view(p: SecurityPolicy) -> PolicyView:
    return PolicyView(str(p.id), p.name, p.rule_type, p.effect, p.priority, p.enabled, p.locked, dict(p.config or {}), p.version)


def load_policies(db: Session) -> list[PolicyView]:
    return [to_view(p) for p in db.scalars(select(SecurityPolicy))]


def validate(rule_type: str, effect: str, config: dict[str, Any]) -> dict[str, Any]:
    """Backend validation of every policy write. The browser is never trusted."""
    spec = RULES.get(rule_type)
    if spec is None:
        raise InvalidRequest("UNKNOWN_RULE_TYPE", f"Unknown rule type. Supported: {', '.join(sorted(RULES))}")
    if effect not in ("BLOCK", "REVIEW"):
        raise InvalidRequest("INVALID_EFFECT", "effect must be BLOCK or REVIEW (a policy can never grant ALLOW).")
    if spec.fixed_block and effect != "BLOCK":
        raise InvalidRequest("EFFECT_NOT_ALLOWED", f"{rule_type} is a hard-deny rule; its effect must stay BLOCK.")
    try:
        return spec.config_model.model_validate(config).model_dump(mode="json", exclude_none=True)
    except ValidationError as e:
        fields = [f"{'.'.join(map(str, x['loc'])) or 'config'}: {x['msg']}" for x in e.errors()]
        raise InvalidRequest("INVALID_POLICY_CONFIG", "Policy config failed validation.", {"fields": fields}) from None


def create(db: Session, admin: Identity, *, name: str, description: str, rule_type: str, effect: str,
           priority: int, enabled: bool, config: dict[str, Any]) -> SecurityPolicy:
    cfg = validate(rule_type, effect, config)
    p = SecurityPolicy(id=uuid.uuid4(), name=name, description=description, rule_type=rule_type, effect=effect,
                       priority=priority, enabled=enabled, locked=False, config=cfg, updated_by=admin.username)
    db.add(p)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise Conflict("POLICY_NAME_EXISTS", "A policy with this name already exists.") from None
    audit.record(db, "POLICY_CREATED", f"Policy '{name}' created ({rule_type}, {effect}).", actor=admin,
                 details={"policy_id": str(p.id), "rule_type": rule_type, "effect": effect, "enabled": enabled, "config": cfg})
    db.commit()
    return p


def update(db: Session, admin: Identity, policy_id: uuid.UUID, changes: dict[str, Any]) -> SecurityPolicy:
    p = db.scalars(select(SecurityPolicy).where(SecurityPolicy.id == policy_id).with_for_update()).first()
    if p is None:
        raise NotFound("POLICY_NOT_FOUND", "Policy not found.")
    if p.locked and changes.get("enabled") is False:
        raise Forbidden("POLICY_LOCKED", f"'{p.name}' is a core security policy and cannot be disabled.")
    effect = changes.get("effect", p.effect)
    config = changes.get("config", p.config)
    cfg = validate(p.rule_type, effect, config)
    diff: dict[str, Any] = {}
    for field, new in (("description", changes.get("description")), ("effect", effect), ("priority", changes.get("priority")),
                       ("enabled", changes.get("enabled")), ("config", cfg)):
        if new is not None and getattr(p, field) != new:
            diff[field] = {"from": getattr(p, field), "to": new}
            setattr(p, field, new)
    if diff:
        p.version += 1
        p.updated_at = clock.utcnow()
        p.updated_by = admin.username
    audit.record(db, "POLICY_UPDATED", f"Policy '{p.name}' updated: {', '.join(diff) or 'no changes'}.", actor=admin,
                 details={"policy_id": str(p.id), "changes": diff, "new_version": p.version})
    db.commit()
    return p
