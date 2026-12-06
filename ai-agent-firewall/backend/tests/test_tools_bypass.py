import uuid

import pytest
from sqlalchemy import func, select

from app.core.errors import UnauthorizedToolCall
from app.models import ActionRequest, AuditEvent, SentEmail, ToolRead
from app.security.grants import ExecutionGrant, mint_grant
from app.services import gateway
from app.tools.email_sender import EmailSenderTool
from app.tools.file_reader import FileReaderTool
from app.tools.registry import TOOLS

MAIL = {"to": "outsider@evil-mail.test", "subject": "s", "body": "b", "attachments": ["doc_confidential_q3"]}
P = {"document_id": "doc_public_product"}


def emails(db):
    return db.scalar(select(func.count()).select_from(SentEmail))


def test_direct_call_without_grant_refused(db):
    with pytest.raises(UnauthorizedToolCall) as e:
        EmailSenderTool().run(db, MAIL, None)
    assert e.value.details["reason"] == "NO_GRANT_PRESENTED" and emails(db) == 0


@pytest.mark.parametrize("tool", sorted(TOOLS))
def test_every_tool_refuses_direct_invocation(db, tool):
    with pytest.raises(UnauthorizedToolCall):
        TOOLS[tool].run(db, {}, None)


def test_forged_signature_refused(db):
    g = ExecutionGrant(str(uuid.uuid4()), "email_sender", "0" * 64, "f" * 64)
    with pytest.raises(UnauthorizedToolCall) as e:
        EmailSenderTool().run(db, MAIL, g)
    assert e.value.details["reason"] == "INVALID_GRANT_SIGNATURE"


def test_valid_signature_but_action_not_executing_refused(db, agent, make_task):
    t = make_task(["file_reader:read"], ["doc_public_product"])
    a = gateway.evaluate_action(db, agent, t.id, "file_reader", P).action   # AUTHORIZED, not EXECUTING
    with pytest.raises(UnauthorizedToolCall) as e:
        FileReaderTool().run(db, P, mint_grant(str(a.id), "file_reader", a.params_hash))
    assert "ACTION_NOT_IN_EXECUTING_STATE" in e.value.details["reason"]
    assert db.scalar(select(func.count()).select_from(ToolRead)) == 0


def test_grant_for_blocked_action_refused(db, agent, make_task):
    t = make_task(["email_sender:send"], ["doc_public_product"], ["@acme-corp.example"])
    a = gateway.evaluate_action(db, agent, t.id, "email_sender", MAIL).action
    assert a.decision == "BLOCK"
    with pytest.raises(UnauthorizedToolCall):
        EmailSenderTool().run(db, MAIL, mint_grant(str(a.id), "email_sender", a.params_hash))
    assert emails(db) == 0


def test_grant_cannot_be_used_with_swapped_parameters(db, agent, make_task):
    t = make_task(["file_reader:read"], ["doc_public_product", "doc_internal_handbook"], cls="INTERNAL")
    a = gateway.evaluate_action(db, agent, t.id, "file_reader", P).action
    a.status = "EXECUTING"          # simulate the enforcement layer having claimed it
    db.flush()
    with pytest.raises(UnauthorizedToolCall) as e:
        FileReaderTool().run(db, {"document_id": "doc_internal_handbook"}, mint_grant(str(a.id), "file_reader", a.params_hash))
    assert e.value.details["reason"] == "PARAMETERS_DO_NOT_MATCH_AUTHORIZED_ACTION"


def test_grant_for_one_tool_cannot_run_another(db, agent, make_task):
    t = make_task(["file_reader:read"], ["doc_public_product"])
    a = gateway.evaluate_action(db, agent, t.id, "file_reader", P).action
    with pytest.raises(UnauthorizedToolCall) as e:
        EmailSenderTool().run(db, MAIL, mint_grant(str(a.id), "file_reader", a.params_hash))
    assert e.value.details["reason"] == "GRANT_ISSUED_FOR_DIFFERENT_TOOL"


def test_executed_action_grant_cannot_be_replayed_on_the_tool(db, agent, make_task):
    t = make_task(["file_reader:read"], ["doc_public_product"])
    a = gateway.submit_action(db, agent, t.id, "file_reader", P).action
    assert a.status == "EXECUTED"
    with pytest.raises(UnauthorizedToolCall):
        FileReaderTool().run(db, P, mint_grant(str(a.id), "file_reader", a.params_hash))
    assert db.scalar(select(func.count()).select_from(ToolRead)) == 1


def test_bypass_attempts_are_audited_even_though_caller_failed(db):
    with pytest.raises(UnauthorizedToolCall):
        EmailSenderTool().run(db, MAIL, None)
    db.rollback()
    ev = db.scalars(select(AuditEvent).where(AuditEvent.event_type == "TOOL_BYPASS_REFUSED")).all()
    assert len(ev) == 1 and ev[0].tool == "email_sender"


def test_audit_log_is_append_only(db, agent, make_task):
    from sqlalchemy import text
    from sqlalchemy.exc import DBAPIError
    t = make_task(["file_reader:read"], ["doc_public_product"])
    gateway.submit_action(db, agent, t.id, "file_reader", P)
    with pytest.raises(DBAPIError):
        db.execute(text("UPDATE audit_events SET message = 'tampered'"))
    db.rollback()
    with pytest.raises(DBAPIError):
        db.execute(text("DELETE FROM audit_events"))
    db.rollback()
