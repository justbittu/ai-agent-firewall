import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import func, select

from app.core import clock
from app.core.errors import FirewallError
from app.db.session import new_session
from app.models import ActionRequest, ApprovalRequest, AuditEvent, Identity, ToolRead
from app.services import approvals, gateway

EXPORT = {"dataset": "customers", "operation": "export_all"}


@pytest.fixture
def review(db, agent, make_task):
    t = make_task(["database_reader:export_all"], ["dataset:customers"], cls="CONFIDENTIAL")
    out = gateway.evaluate_action(db, agent, t.id, "database_reader", EXPORT)
    return t, out.action, out.approval


def reads(db):
    return db.scalar(select(func.count()).select_from(ToolRead))


def code_of(fn):
    with pytest.raises(FirewallError) as e:
        fn()
    return e.value.code


def test_review_pending_no_execution(db, agent, review):
    t, a, ap = review
    assert a.decision == "REVIEW" and a.status == "PENDING_REVIEW" and ap.status == "PENDING"
    assert code_of(lambda: gateway.execute_action(db, agent, a.id, EXPORT)) == "APPROVAL_PENDING"
    assert reads(db) == 0


def test_approved_exact_action_executes_once(db, agent, rita, review):
    t, a, ap = review
    approvals.decide(db, rita, ap.id, True, "ok")
    out = gateway.execute_action(db, agent, a.id, EXPORT)
    assert out.action.executed and reads(db) == 1 and out.result.summary["records_returned"] == 5
    db.refresh(ap)
    assert ap.status == "CONSUMED"
    assert code_of(lambda: gateway.execute_action(db, agent, a.id, EXPORT)) == "REPLAY_REFUSED"   # replay
    assert reads(db) == 1


def test_rejected_never_executes(db, agent, rita, review):
    t, a, ap = review
    approvals.decide(db, rita, ap.id, False, "no")
    assert code_of(lambda: gateway.execute_action(db, agent, a.id, EXPORT)) == "APPROVAL_REJECTED"
    assert reads(db) == 0


def test_changed_parameters_invalidate_approval(db, agent, rita, review):
    t, a, ap = review
    approvals.decide(db, rita, ap.id, True, None)
    other = {"dataset": "customers", "operation": "read_record", "record_key": "CUST-001"}
    assert code_of(lambda: gateway.execute_action(db, agent, a.id, other)) == "PARAMS_MISMATCH"
    db.refresh(ap)
    assert ap.status == "INVALIDATED"
    assert code_of(lambda: gateway.execute_action(db, agent, a.id, EXPORT)) == "AUTHORIZATION_INVALIDATED"  # original params no longer work
    assert reads(db) == 0
    assert db.scalar(select(func.count()).select_from(AuditEvent).where(AuditEvent.event_type == "APPROVAL_INVALIDATED")) == 1


def test_approval_is_bound_to_action_not_reusable_for_new_request(db, agent, rita, review):
    t, a, ap = review
    approvals.decide(db, rita, ap.id, True, None)
    again = gateway.evaluate_action(db, agent, t.id, "database_reader", EXPORT)   # same params, NEW action
    assert again.action.status == "PENDING_REVIEW" and again.action.id != a.id
    assert code_of(lambda: gateway.execute_action(db, agent, again.action.id, EXPORT)) == "APPROVAL_PENDING"


def test_expired_approval_refused(db, agent, rita, review):
    t, a, ap = review
    approvals.decide(db, rita, ap.id, True, None)
    clock.advance(10_000)
    assert code_of(lambda: gateway.execute_action(db, agent, a.id, EXPORT)) == "APPROVAL_EXPIRED"
    assert reads(db) == 0


def test_cannot_approve_expired_pending(db, rita, review):
    t, a, ap = review
    clock.advance(10_000)
    assert code_of(lambda: approvals.decide(db, rita, ap.id, True, None)) == "APPROVAL_EXPIRED"


def test_allow_authorization_expires_too(db, agent, make_task):
    t = make_task(["file_reader:read"], ["doc_public_product"])
    a = gateway.evaluate_action(db, agent, t.id, "file_reader", {"document_id": "doc_public_product"}).action
    clock.advance(10_000)
    assert code_of(lambda: gateway.execute_action(db, agent, a.id, {"document_id": "doc_public_product"})) == "AUTHORIZATION_EXPIRED"


def test_only_reviewer_or_admin_and_no_self_approval(db, alice, bob, review, adam):
    t, a, ap = review
    assert code_of(lambda: approvals.decide(db, bob, ap.id, True, None)) == "REVIEWER_ROLE_REQUIRED"
    alice.role = "REVIEWER"       # even a reviewer cannot approve their own task
    assert code_of(lambda: approvals.decide(db, alice, ap.id, True, None)) == "SELF_APPROVAL_FORBIDDEN"
    approvals.decide(db, adam, ap.id, True, None)   # admin who does not own the task may approve


def test_approval_cannot_be_decided_twice(db, rita, review):
    t, a, ap = review
    approvals.decide(db, rita, ap.id, True, None)
    assert code_of(lambda: approvals.decide(db, rita, ap.id, False, None)) == "APPROVAL_NOT_PENDING"


def test_policy_change_after_approval_still_blocks(db, agent, rita, review, adam):
    from app.services import policies
    t, a, ap = review
    approvals.decide(db, rita, ap.id, True, None)
    from app.models import SecurityPolicy
    p = db.scalars(select(SecurityPolicy).where(SecurityPolicy.rule_type == "TASK_SCOPE_RESOURCE")).one()
    t.permitted_resources = []        # scope shrinks after approval (e.g. user edits task)
    db.commit()
    assert code_of(lambda: gateway.execute_action(db, agent, a.id, EXPORT)) == "BLOCKED_ON_REEVALUATION"
    assert reads(db) == 0


def test_concurrent_duplicate_execution_executes_exactly_once(db, agent, make_task):
    t = make_task(["file_reader:read"], ["doc_public_product"])
    P = {"document_id": "doc_public_product"}
    aid = gateway.evaluate_action(db, agent, t.id, "file_reader", P).action.id
    barrier = threading.Barrier(6)

    def attempt(_):
        with new_session() as s:
            ag = s.query(Identity).filter(Identity.username == "agent-assistant").one()
            barrier.wait()
            try:
                gateway.execute_action(s, ag, aid, P)
                return "ok"
            except FirewallError as e:
                return e.code

    with ThreadPoolExecutor(6) as ex:
        results = list(ex.map(attempt, range(6)))
    assert results.count("ok") == 1 and results.count("REPLAY_REFUSED") == 5
    assert reads(db) == 1
