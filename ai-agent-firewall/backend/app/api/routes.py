import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Path, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.errors import NotFound, Unauthorized
from app.db.session import get_db, get_engine
from app.models import ActionRequest, ApprovalRequest, AuditEvent, Identity, SecurityPolicy, Task
from app.api.deps import current_agent, current_user, require_roles
from app.schemas.api import (ActionIn, ActionOut, ActionResponse, ApprovalOut, AuditPage, DecisionNote, ExecuteIn,
                             IdentityOut, LoginIn, PolicyCreate, PolicyOut, PolicyUpdate, TaskCreate, TaskOut, TokenOut)
from app.security.auth import create_access_token, verify_password
from app.security.rules import RULES
from app.services import approvals, audit, gateway, policies, stats, tasks
from app.services.demo import SCENARIOS, run_scenario, create_pending_review
from app.tools.registry import TOOLS

router = APIRouter(prefix="/api")


# ---------------------------------------------------------------- helpers
def _action_out(db: Session, a: ActionRequest) -> ActionOut:
    out = ActionOut.model_validate(a)
    ap = db.scalars(select(ApprovalRequest.id).where(ApprovalRequest.action_id == a.id)).first()
    out.approval_id = ap
    return out


def _task_out(db: Session, t: Task) -> TaskOut:
    out = TaskOut.model_validate(t)
    u, ag = db.get(Identity, t.user_id), db.get(Identity, t.agent_id)
    out.user_name, out.agent_name = (u.username if u else None), (ag.username if ag else None)
    rows = db.execute(select(ActionRequest.decision, func.count()).where(ActionRequest.task_id == t.id).group_by(ActionRequest.decision)).all()
    out.action_counts = {k: int(v) for k, v in rows}
    return out


def _approval_out(db: Session, ap: ApprovalRequest) -> ApprovalOut:
    out = ApprovalOut.model_validate(ap)
    a = db.get(ActionRequest, ap.action_id)
    out.action = _action_out(db, a) if a else None
    return out


# ---------------------------------------------------------------- health / auth
@router.get("/health", tags=["system"])
def health(db: Session = Depends(get_db)) -> dict[str, Any]:
    db.execute(select(1))
    return {"status": "ok", "database": "connected", "tools": sorted(TOOLS)}


@router.post("/auth/login", response_model=TokenOut, tags=["auth"])
def login(body: LoginIn, db: Session = Depends(get_db)) -> TokenOut:
    user = db.scalars(select(Identity).where(Identity.username == body.username, Identity.kind == "USER")).first()
    if user is None or not user.is_active or not verify_password(body.password, user.password_hash):
        audit.record(db, "LOGIN_FAILED", "Failed login attempt.", reason_code="BAD_CREDENTIALS", details={"username": body.username[:64]})
        db.commit()
        raise Unauthorized("BAD_CREDENTIALS", "Incorrect username or password.")
    token, ttl = create_access_token(str(user.id))
    return TokenOut(access_token=token, expires_in=ttl, user=IdentityOut.model_validate(user))


@router.get("/auth/me", response_model=IdentityOut, tags=["auth"])
def me(user: Identity = Depends(current_user)) -> Identity:
    return user


# ---------------------------------------------------------------- tasks
@router.post("/tasks", response_model=TaskOut, status_code=201, tags=["tasks"])
def create_task(body: TaskCreate, user: Identity = Depends(current_user), db: Session = Depends(get_db)) -> TaskOut:
    t = tasks.create_task(db, user, **body.model_dump())
    return _task_out(db, t)


@router.get("/tasks", response_model=list[TaskOut], tags=["tasks"])
def list_tasks(limit: int = Query(50, ge=1, le=200), _: Identity = Depends(current_user), db: Session = Depends(get_db)):
    return [_task_out(db, t) for t in db.scalars(select(Task).order_by(Task.created_at.desc()).limit(limit))]


@router.get("/tasks/{task_id}", tags=["tasks"])
def task_detail(task_id: uuid.UUID, _: Identity = Depends(current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    t = db.get(Task, task_id)
    if t is None:
        raise NotFound("TASK_NOT_FOUND", "Task not found.")
    acts = db.scalars(select(ActionRequest).where(ActionRequest.task_id == t.id).order_by(ActionRequest.created_at)).all()
    events = db.scalars(select(AuditEvent).where(AuditEvent.task_id == t.id).order_by(AuditEvent.id)).all()
    from app.schemas.api import AuditOut
    return {"task": _task_out(db, t), "actions": [_action_out(db, a) for a in acts],
            "audit_events": [AuditOut.model_validate(e) for e in events[:300]]}


# ---------------------------------------------------------------- actions (agent-facing)
@router.post("/actions/evaluate", response_model=ActionResponse, tags=["actions (agent)"])
def evaluate(body: ActionIn, agent: Identity = Depends(current_agent), db: Session = Depends(get_db)) -> ActionResponse:
    """Decide ALLOW / REVIEW / BLOCK. NOTHING is executed. Needs header X-Agent-Key."""
    out = gateway.evaluate_action(db, agent, body.task_id, body.tool, body.params, body.origin)
    return ActionResponse(action=_action_out(db, out.action), executed=False)


@router.post("/actions/execute", response_model=ActionResponse, tags=["actions (agent)"])
def execute(body: ExecuteIn, agent: Identity = Depends(current_agent), db: Session = Depends(get_db)) -> ActionResponse:
    """Execute a previously evaluated action. Re-present the exact same params. Refused unless authorized."""
    out = gateway.execute_action(db, agent, body.action_id, body.params)
    return ActionResponse(action=_action_out(db, out.action), executed=out.action.executed,
                          result=out.result.output if out.result else None)


@router.post("/actions/submit", response_model=ActionResponse, tags=["actions (agent)"])
def submit(body: ActionIn, agent: Identity = Depends(current_agent), db: Session = Depends(get_db)) -> ActionResponse:
    """Evaluate and, only if ALLOW, execute in one call."""
    out = gateway.submit_action(db, agent, body.task_id, body.tool, body.params, body.origin)
    return ActionResponse(action=_action_out(db, out.action), executed=out.action.executed,
                          result=out.result.output if out.result else None)


@router.get("/actions", response_model=list[ActionOut], tags=["actions"])
def list_actions(decision: str | None = Query(None, pattern="^(ALLOW|REVIEW|BLOCK)$"), task_id: uuid.UUID | None = None,
                 limit: int = Query(50, ge=1, le=200), _: Identity = Depends(current_user), db: Session = Depends(get_db)):
    approvals.expire_stale(db)
    q = select(ActionRequest).order_by(ActionRequest.created_at.desc()).limit(limit)
    if decision:
        q = q.where(ActionRequest.decision == decision)
    if task_id:
        q = q.where(ActionRequest.task_id == task_id)
    return [_action_out(db, a) for a in db.scalars(q)]


# ---------------------------------------------------------------- audit / stats
@router.get("/audit", response_model=AuditPage, tags=["audit"])
def audit_search(decision: str | None = Query(None, pattern="^(ALLOW|REVIEW|BLOCK)$"), task_id: uuid.UUID | None = None,
                 tool: str | None = Query(None, max_length=40), reason_code: str | None = Query(None, max_length=64),
                 event_type: str | None = Query(None, max_length=40), q: str | None = Query(None, max_length=100),
                 date_from: datetime | None = None, date_to: datetime | None = None,
                 limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
                 _: Identity = Depends(current_user), db: Session = Depends(get_db)) -> AuditPage:
    rows, total = audit.search(db, decision=decision, task_id=task_id, tool=tool, reason_code=reason_code, event_type=event_type,
                               q=q, date_from=date_from, date_to=date_to, limit=limit, offset=offset)
    return AuditPage(items=[r for r in rows], total=total)  # type: ignore[arg-type]


@router.get("/stats/overview", tags=["audit"])
def stats_overview(_: Identity = Depends(current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    approvals.expire_stale(db)
    data = stats.overview(db)
    from app.schemas.api import AuditOut
    ev = db.scalars(select(AuditEvent).where(AuditEvent.event_type.in_(("ACTION_DECISION", "EXECUTION_REFUSED", "TOOL_BYPASS_REFUSED")))
                    .order_by(AuditEvent.id.desc()).limit(10)).all()
    data["recent_events"] = [AuditOut.model_validate(e) for e in ev]
    data["recent_tasks"] = [_task_out(db, t) for t in db.scalars(select(Task).order_by(Task.created_at.desc()).limit(6))]
    return data


# ---------------------------------------------------------------- policies
@router.get("/policies", response_model=list[PolicyOut], tags=["policies"])
def list_policies(_: Identity = Depends(current_user), db: Session = Depends(get_db)):
    return list(db.scalars(select(SecurityPolicy).order_by(SecurityPolicy.priority, SecurityPolicy.name)))


@router.get("/policies/rule-types", tags=["policies"])
def rule_types(_: Identity = Depends(current_user)) -> list[dict[str, Any]]:
    return [{"rule_type": k, "summary": v.summary, "fixed_block": v.fixed_block, "config_schema": v.config_model.model_json_schema()}
            for k, v in sorted(RULES.items())]


@router.post("/policies", response_model=PolicyOut, status_code=201, tags=["policies"])
def create_policy(body: PolicyCreate, admin: Identity = Depends(require_roles("ADMIN")), db: Session = Depends(get_db)):
    """ADMIN only. Validated on the server."""
    return policies.create(db, admin, **body.model_dump())


@router.patch("/policies/{policy_id}", response_model=PolicyOut, tags=["policies"])
def update_policy(policy_id: uuid.UUID, body: PolicyUpdate, admin: Identity = Depends(require_roles("ADMIN")), db: Session = Depends(get_db)):
    return policies.update(db, admin, policy_id, body.model_dump(exclude_unset=True))


# ---------------------------------------------------------------- approvals
@router.get("/approvals", response_model=list[ApprovalOut], tags=["approvals"])
def list_approvals(status: str | None = Query(None, pattern="^(PENDING|APPROVED|REJECTED|EXPIRED|INVALIDATED|CONSUMED)$"),
                   _: Identity = Depends(current_user), db: Session = Depends(get_db)):
    return [_approval_out(db, a) for a in approvals.list_approvals(db, status)]


@router.post("/approvals/{approval_id}/approve", response_model=ApprovalOut, tags=["approvals"])
def approve(approval_id: uuid.UUID, body: DecisionNote | None = None, reviewer: Identity = Depends(require_roles("REVIEWER", "ADMIN")),
            db: Session = Depends(get_db)):
    return _approval_out(db, approvals.decide(db, reviewer, approval_id, True, body.note if body else None))


@router.post("/approvals/{approval_id}/reject", response_model=ApprovalOut, tags=["approvals"])
def reject(approval_id: uuid.UUID, body: DecisionNote | None = None, reviewer: Identity = Depends(require_roles("REVIEWER", "ADMIN")),
           db: Session = Depends(get_db)):
    return _approval_out(db, approvals.decide(db, reviewer, approval_id, False, body.note if body else None))


# ---------------------------------------------------------------- demo
@router.get("/demo/scenarios", tags=["demo"])
def demo_scenarios(_: Identity = Depends(current_user)) -> list[dict[str, str]]:
    return [{"id": k, "title": v[0], "description": v[1]} for k, v in SCENARIOS.items()]


@router.post("/demo/run/{scenario_id}", tags=["demo"])
def demo_run(scenario_id: str = Path(pattern="^[A-G]$"), _: Identity = Depends(current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    """Runs a scenario through the REAL gateway, database and tools; returns what actually happened."""
    return run_scenario(db, scenario_id)


@router.post("/demo/pending-review", tags=["demo"])
def demo_pending(_: Identity = Depends(current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    """Creates a REVIEW request and leaves it pending so you can approve it by hand on the Approvals page."""
    return create_pending_review(db)
