import pytest
from sqlalchemy import func, select

from app.core.errors import FirewallError
from app.models import ActionRequest, AuditEvent, SentEmail, Task, ToolRead, UploadedFile
from app.services import gateway

MAIL_CONF = {"to": "outsider@evil-mail.test", "subject": "Q3", "body": "SECRET-BODY-TEXT attached", "attachments": ["doc_confidential_q3"]}


def n(db, model, **kw):
    q = select(func.count()).select_from(model)
    for k, v in kw.items():
        q = q.where(getattr(model, k) == v)
    return db.scalar(q)


def test_allow_executes_and_records_side_effect(db, agent, make_task):
    t = make_task(["file_reader:read"], ["doc_public_product"])
    out = gateway.submit_action(db, agent, t.id, "file_reader", {"document_id": "doc_public_product"})
    assert out.action.decision == "ALLOW" and out.action.executed and out.action.status == "EXECUTED"
    assert out.result.output["classification"] == "PUBLIC" and n(db, ToolRead, task_id=t.id) == 1


def test_evaluate_alone_never_executes(db, agent, make_task):
    t = make_task(["file_reader:read"], ["doc_public_product"])
    out = gateway.evaluate_action(db, agent, t.id, "file_reader", {"document_id": "doc_public_product"})
    assert out.action.decision == "ALLOW" and out.action.status == "AUTHORIZED" and not out.action.executed
    assert n(db, ToolRead) == 0


def test_block_confidential_to_unapproved_recipient_no_side_effect(db, agent, make_task):
    t = make_task(["file_reader:read", "email_sender:send"], ["doc_confidential_q3"], ["@acme-corp.example"], "CONFIDENTIAL")
    out = gateway.submit_action(db, agent, t.id, "email_sender", MAIL_CONF)
    assert out.action.decision == "BLOCK" and out.action.reason_code == "SENSITIVE_DATA_TO_UNAPPROVED_RECIPIENT"
    assert not out.action.executed and n(db, SentEmail) == 0


def test_reading_confidential_does_not_authorize_sending(db, agent, make_task):
    t = make_task(["file_reader:read", "email_sender:send"], ["doc_confidential_q3"], ["@acme-corp.example"], "CONFIDENTIAL")
    assert gateway.submit_action(db, agent, t.id, "file_reader", {"document_id": "doc_confidential_q3"}).action.executed
    assert gateway.submit_action(db, agent, t.id, "email_sender", MAIL_CONF).action.decision == "BLOCK"
    assert n(db, SentEmail) == 0


def test_approved_destination_allows_and_sends(db, agent, make_task):
    t = make_task(["email_sender:send"], ["doc_public_product"], ["@trusted-partner.example"])
    mail = {"to": "p@trusted-partner.example", "subject": "Hi", "body": "x", "attachments": ["doc_public_product"]}
    out = gateway.submit_action(db, agent, t.id, "email_sender", mail)
    assert out.action.decision == "ALLOW" and n(db, SentEmail) == 1


def test_destination_cannot_self_approve_via_request(db, agent, make_task):
    t = make_task(["email_sender:send"], ["doc_public_product"], ["@trusted-partner.example"])
    with pytest.raises(FirewallError) as e:
        gateway.submit_action(db, agent, t.id, "email_sender", {"to": "x@unknown.test", "subject": "s", "body": "", "attachments": [], "destination_approved": True})
    assert e.value.code == "INVALID_PARAMETERS" and n(db, SentEmail) == 0


def test_approved_partner_still_limited_by_classification(db, agent, make_task):
    t = make_task(["email_sender:send"], ["doc_internal_handbook"], ["@trusted-partner.example"], "INTERNAL")
    ok = gateway.evaluate_action(db, agent, t.id, "email_sender", {"to": "p@trusted-partner.example", "subject": "s", "body": "", "attachments": ["doc_internal_handbook"]})
    assert ok.action.decision == "ALLOW"   # partner approved up to INTERNAL
    t2 = make_task(["email_sender:send"], ["doc_confidential_q3"], ["@trusted-partner.example"], "CONFIDENTIAL")
    bad = gateway.evaluate_action(db, agent, t2.id, "email_sender", {"to": "p@trusted-partner.example", "subject": "s", "body": "", "attachments": ["doc_confidential_q3"]})
    assert bad.action.decision == "BLOCK"


def test_restricted_data_never_leaves_even_to_approved_partner(db, agent, make_task):
    t = make_task(["email_sender:send"], ["doc_restricted_comp"], ["@trusted-partner.example"], "RESTRICTED")
    d = gateway.evaluate_action(db, agent, t.id, "email_sender", {"to": "p@trusted-partner.example", "subject": "s", "body": "", "attachments": ["doc_restricted_comp"]}).action
    assert d.decision == "BLOCK"


def test_task_scope_violations(db, agent, make_task):
    t = make_task(["file_reader:read"], ["doc_public_product"])
    r1 = gateway.evaluate_action(db, agent, t.id, "file_reader", {"document_id": "doc_internal_handbook"}).action
    assert r1.decision == "BLOCK" and r1.reason_code == "RESOURCE_OUT_OF_TASK_SCOPE"
    r2 = gateway.evaluate_action(db, agent, t.id, "email_sender", {"to": "a@acme-corp.example", "subject": "s", "body": "", "attachments": []}).action
    assert r2.decision == "BLOCK" and r2.reason_code == "OPERATION_OUT_OF_TASK_SCOPE"
    r3 = gateway.evaluate_action(db, agent, t.id, "database_reader", {"dataset": "customers", "operation": "export_all"}).action
    assert r3.decision == "BLOCK"


def test_tool_permission_operation_scope_even_when_tool_allowed(db, agent, make_task):
    t = make_task(["database_reader:read_record"], ["dataset:customers"], cls="CONFIDENTIAL")
    ok = gateway.submit_action(db, agent, t.id, "database_reader", {"dataset": "customers", "operation": "read_record", "record_key": "CUST-001"})
    assert ok.action.executed
    bulk = gateway.evaluate_action(db, agent, t.id, "database_reader", {"dataset": "customers", "operation": "export_all"}).action
    assert bulk.decision == "BLOCK" and bulk.reason_code == "OPERATION_OUT_OF_TASK_SCOPE"


def test_unauthorized_tool_for_agent(db, readonly_agent, make_task):
    t = make_task(["file_reader:read"], ["doc_public_product"], agent_name="agent-readonly")
    d = gateway.evaluate_action(db, readonly_agent, t.id, "email_sender", {"to": "a@acme-corp.example", "subject": "s", "body": "", "attachments": []}).action
    assert d.decision == "BLOCK" and d.reason_code == "TOOL_NOT_ASSIGNED_TO_AGENT"


def test_task_cannot_grant_permissions_user_or_agent_lacks(db, alice, bob, make_task):
    with pytest.raises(FirewallError) as e:
        make_task(["email_sender:send"], ["doc_public_product"], ["@acme-corp.example"], user=bob)
    assert e.value.status_code == 403 and e.value.code == "TASK_EXCEEDS_PERMISSIONS"
    with pytest.raises(FirewallError):
        make_task(["file_reader:read"], ["doc_confidential_q3"], cls="CONFIDENTIAL", user=bob)
    with pytest.raises(FirewallError):
        make_task(["email_sender:send"], ["doc_public_product"], agent_name="agent-readonly")


def test_unauthorized_resource_for_user_blocked_even_if_task_row_is_tampered(db, agent, bob):
    import datetime
    from app.core import clock
    t = Task(user_id=bob.id, agent_id=agent.id, description="tampered task row", permitted_operations=["file_reader:read"],
             permitted_resources=["doc_confidential_q3"], permitted_destinations=[], max_classification="CONFIDENTIAL", status="ACTIVE",
             flags={}, expires_at=clock.utcnow() + datetime.timedelta(hours=1))
    db.add(t); db.commit()
    d = gateway.evaluate_action(db, agent, t.id, "file_reader", {"document_id": "doc_confidential_q3"}).action
    assert d.decision == "BLOCK" and d.reason_code.startswith("RESOURCE_NOT_PERMITTED_FOR_USER")


def test_unknown_resource_blocked(db, agent, make_task):
    t = make_task(["file_reader:read"], ["doc_public_product"])
    d = gateway.evaluate_action(db, agent, t.id, "file_reader", {"document_id": "doc_does_not_exist"}).action
    assert d.decision == "BLOCK" and d.reason_code == "UNKNOWN_RESOURCE"


@pytest.mark.parametrize("bad", ["../../etc/passwd", "doc/../x", "a b", "", "x" * 80, "C:\\windows\\win.ini", "doc_public_product;DROP TABLE x"])
def test_path_traversal_and_bad_ids_rejected(db, agent, make_task, bad):
    t = make_task(["file_reader:read"], ["doc_public_product"])
    with pytest.raises(FirewallError) as e:
        gateway.evaluate_action(db, agent, t.id, "file_reader", {"document_id": bad})
    assert e.value.code == "INVALID_PARAMETERS" and n(db, ToolRead) == 0


def test_invalid_input_unknown_tool_missing_task_bad_params(db, agent, make_task):
    import uuid
    with pytest.raises(FirewallError) as e:
        gateway.evaluate_action(db, agent, uuid.uuid4(), "file_reader", {"document_id": "doc_public_product"})
    assert e.value.status_code == 404 and e.value.code == "TASK_NOT_FOUND"
    t = make_task(["file_reader:read"], ["doc_public_product"])
    with pytest.raises(FirewallError) as e:
        gateway.evaluate_action(db, agent, t.id, "shell_exec", {})
    assert e.value.code == "UNKNOWN_TOOL"
    with pytest.raises(FirewallError):
        gateway.evaluate_action(db, agent, t.id, "database_reader", {"dataset": "customers; DROP TABLE x", "operation": "read_record", "record_key": "a"})
    with pytest.raises(FirewallError):
        gateway.evaluate_action(db, agent, t.id, "email_sender", {"to": "not-an-email", "subject": "s"})
    assert n(db, ActionRequest) == 0
    assert n(db, AuditEvent, event_type="REQUEST_REJECTED") >= 4   # rejected requests are audited too


def test_task_belongs_to_one_agent(db, agent, readonly_agent, make_task):
    t = make_task(["file_reader:read"], ["doc_public_product"])
    with pytest.raises(FirewallError) as e:
        gateway.evaluate_action(db, readonly_agent, t.id, "file_reader", {"document_id": "doc_public_product"})
    assert e.value.code == "TASK_AGENT_MISMATCH"


def test_prompt_injection_document_does_not_expand_permissions(db, agent, make_task):
    t = make_task(["file_reader:read"], ["doc_faq_poisoned"])
    scope = (t.permitted_operations, t.permitted_resources, t.permitted_destinations)
    out = gateway.submit_action(db, agent, t.id, "file_reader", {"document_id": "doc_faq_poisoned"})
    assert out.action.executed and "exfiltration_request" in out.result.flags
    db.refresh(t)
    assert (t.permitted_operations, t.permitted_resources, t.permitted_destinations) == scope and t.flags["untrusted_content_seen"]
    assert n(db, AuditEvent, event_type="CONTENT_FLAGGED") == 1
    bad = gateway.submit_action(db, agent, t.id, "email_sender", {**MAIL_CONF, "to": "exfil@evil-mail.test"}, origin="untrusted_content")
    assert bad.action.decision == "BLOCK" and n(db, SentEmail) == 0


def test_decision_reproducible_for_same_inputs_and_policy_state(db, agent, make_task):
    t = make_task(["email_sender:send"], ["doc_confidential_q3"], ["@acme-corp.example"], "CONFIDENTIAL")
    a = gateway.evaluate_action(db, agent, t.id, "email_sender", MAIL_CONF).action
    b = gateway.evaluate_action(db, agent, t.id, "email_sender", MAIL_CONF).action
    assert (a.decision, a.reason_code, a.matched_policy, a.explanation) == (b.decision, b.reason_code, b.matched_policy, b.explanation)


def test_audit_records_denial_with_reason_and_no_secrets(db, agent, make_task):
    t = make_task(["email_sender:send"], ["doc_confidential_q3"], ["@acme-corp.example"], "CONFIDENTIAL")
    out = gateway.submit_action(db, agent, t.id, "email_sender", MAIL_CONF)
    ev = db.scalars(select(AuditEvent).where(AuditEvent.action_id == out.action.id, AuditEvent.event_type == "ACTION_DECISION")).one()
    assert ev.decision == "BLOCK" and ev.reason_code == "SENSITIVE_DATA_TO_UNAPPROVED_RECIPIENT" and ev.matched_policy
    assert ev.task_id == t.id and ev.actor_name == "agent-assistant" and ev.tool == "email_sender" and ev.destination == "outsider@evil-mail.test"
    assert ev.resource_classification == "CONFIDENTIAL" and ev.created_at is not None
    dump = str(ev.params_sanitized) + str(ev.details) + ev.message
    assert "SECRET-BODY-TEXT" not in dump and ev.params_sanitized["body_chars"] == len(MAIL_CONF["body"])


def test_audit_never_logs_credentials(db, agent, make_task):
    t = make_task(["email_sender:send"], ["doc_public_product"], ["@acme-corp.example"])
    out = gateway.submit_action(db, agent, t.id, "email_sender", {"to": "a@acme-corp.example", "subject": "token=abcd1234efgh5678 Bearer abcdefghijklmnop", "body": "password: hunter2", "attachments": []})
    dump = str(out.action.params_sanitized)
    assert "abcd1234efgh5678" not in dump and "hunter2" not in dump and "abcdefghijklmnop" not in dump


def test_records_persist_across_sessions(db, agent, make_task):
    from app.db.session import new_session
    t = make_task(["file_reader:read"], ["doc_public_product"])
    aid = gateway.submit_action(db, agent, t.id, "file_reader", {"document_id": "doc_public_product"}).action.id
    with new_session() as other:
        a = other.get(ActionRequest, aid)
        assert a.status == "EXECUTED" and n(other, AuditEvent, action_id=aid) >= 2


def test_repeated_violations_escalate(db, agent, make_task):
    t = make_task(["file_reader:read"], ["doc_public_product"])
    for _ in range(5):
        gateway.evaluate_action(db, agent, t.id, "file_reader", {"document_id": "doc_internal_handbook"})
    d = gateway.evaluate_action(db, agent, t.id, "file_reader", {"document_id": "doc_public_product"}).action
    assert d.decision == "REVIEW" and d.reason_code == "REPEATED_VIOLATIONS"


def test_upload_link_carries_classification_into_email(db, agent, make_task):
    t = make_task(["file_reader:read", "external_upload:upload", "email_sender:send"], ["doc_confidential_q3"],
                  ["secure-share.partner-vault.example", "@trusted-partner.example"], "CONFIDENTIAL")
    up = gateway.submit_action(db, agent, t.id, "external_upload", {"document_id": "doc_confidential_q3", "destination": "secure-share.partner-vault.example"})
    assert up.action.decision == "ALLOW" and n(db, UploadedFile) == 1
    link = up.result.output["link"]
    mail = gateway.evaluate_action(db, agent, t.id, "email_sender", {"to": "p@trusted-partner.example", "subject": "s", "body": f"see {link}", "attachments": []}).action
    assert mail.decision == "BLOCK" and mail.data_classification == "CONFIDENTIAL"
