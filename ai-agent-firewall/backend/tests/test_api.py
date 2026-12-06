import json

import pytest
from sqlalchemy import func, select

from app.models import AuditEvent, SentEmail, ToolRead

PUB = {"document_id": "doc_public_product"}


def mk_task(client, h, **over):
    body = {"description": "API test task", "permitted_operations": ["file_reader:read"], "permitted_resources": ["doc_public_product"],
            "permitted_destinations": [], "max_classification": "PUBLIC", **over}
    r = client.post("/api/tasks", json=body, headers=h)
    return r


def test_health_open(client):
    assert client.get("/api/health").json()["database"] == "connected"


def test_auth_required_and_login(client, login):
    assert client.get("/api/tasks").status_code == 401
    assert client.post("/api/auth/login", json={"username": "alice", "password": "wrong-password"}).status_code == 401
    assert client.get("/api/tasks", headers={"Authorization": "Bearer garbage"}).status_code == 401
    assert client.get("/api/tasks", headers=login("alice")).status_code == 200


def test_failed_login_is_audited_without_password(client, db):
    client.post("/api/auth/login", json={"username": "alice", "password": "super-secret-guess"})
    ev = db.scalars(select(AuditEvent).where(AuditEvent.event_type == "LOGIN_FAILED")).one()
    assert "super-secret-guess" not in json.dumps(ev.details) + ev.message


def test_policy_modification_requires_admin(client, login):
    body = {"name": "Extra high impact", "rule_type": "HIGH_IMPACT_ACTION", "effect": "REVIEW", "config": {"operations": ["email_sender:send"]}}
    assert client.post("/api/policies", json=body).status_code == 401
    assert client.post("/api/policies", json=body, headers=login("alice")).status_code == 403
    assert client.post("/api/policies", json=body, headers=login("rita")).status_code == 403
    assert client.post("/api/policies", json=body, headers=login("adam")).status_code == 201
    pid = client.get("/api/policies", headers=login("alice")).json()[0]["id"]
    assert client.patch(f"/api/policies/{pid}", json={"description": "x"}, headers=login("bob")).status_code == 403


def test_policy_validation_and_locking(client, login, db):
    h = login("adam")
    pols = {p["name"]: p for p in client.get("/api/policies", headers=h).json()}
    assert client.post("/api/policies", headers=h, json={"name": "bad type", "rule_type": "NOPE", "effect": "BLOCK"}).status_code == 422
    assert client.post("/api/policies", headers=h, json={"name": "bad effect", "rule_type": "HIGH_IMPACT_ACTION", "effect": "ALLOW", "config": {"operations": ["a:b"]}}).status_code == 422
    r = client.post("/api/policies", headers=h, json={"name": "bad cfg", "rule_type": "HIGH_IMPACT_ACTION", "effect": "REVIEW", "config": {"operations": ["not valid"]}})
    assert r.status_code == 422 and r.json()["error"]["code"] == "INVALID_POLICY_CONFIG"
    locked = pols["Agent may only use assigned tools"]
    assert client.patch(f"/api/policies/{locked['id']}", headers=h, json={"enabled": False}).status_code == 403
    assert client.patch(f"/api/policies/{locked['id']}", headers=h, json={"effect": "REVIEW"}).status_code == 422
    dup = client.post("/api/policies", headers=h, json={"name": locked["name"], "rule_type": "HIGH_IMPACT_ACTION", "effect": "REVIEW", "config": {"operations": ["a:b"]}})
    assert dup.status_code == 409


def test_policy_edit_changes_decisions_and_is_audited(client, login, agent_headers, db):
    h = login("adam")
    t = mk_task(client, login("alice"), permitted_operations=["email_sender:send"], permitted_resources=["doc_public_product"],
                permitted_destinations=["@newpartner.example"]).json()
    mail = {"to": "x@newpartner.example", "subject": "s", "body": "", "attachments": ["doc_public_product"]}
    ev = lambda: client.post("/api/actions/evaluate", headers=agent_headers, json={"task_id": t["id"], "tool": "email_sender", "params": mail}).json()["action"]  # noqa: E731
    assert ev()["decision"] == "BLOCK"        # newpartner.example is not an approved destination yet
    pol = next(p for p in client.get("/api/policies", headers=h).json() if p["rule_type"] == "DESTINATION_ALLOWLIST")
    cfg = pol["config"]; cfg["approved_external"].append({"pattern": "@newpartner.example", "max_classification": "PUBLIC"})
    r = client.patch(f"/api/policies/{pol['id']}", headers=h, json={"config": cfg})
    assert r.status_code == 200 and r.json()["version"] == pol["version"] + 1
    assert ev()["decision"] == "ALLOW"
    assert db.scalar(select(func.count()).select_from(AuditEvent).where(AuditEvent.event_type == "POLICY_UPDATED")) == 1


def test_evaluate_requires_agent_key(client, login):
    t = mk_task(client, login("alice")).json()
    body = {"task_id": t["id"], "tool": "file_reader", "params": PUB}
    assert client.post("/api/actions/evaluate", json=body).status_code == 401
    assert client.post("/api/actions/evaluate", json=body, headers={"X-Agent-Key": "nope-nope-nope-nope"}).status_code == 401
    assert client.post("/api/actions/evaluate", json=body, headers=login("alice")).status_code == 401   # a user token is not an agent key


def test_client_supplied_decision_is_rejected(client, login, agent_headers):
    t = mk_task(client, login("alice")).json()
    r = client.post("/api/actions/evaluate", headers=agent_headers, json={"task_id": t["id"], "tool": "file_reader", "params": PUB, "decision": "ALLOW"})
    assert r.status_code == 422
    r = client.post("/api/actions/evaluate", headers=agent_headers, json={"task_id": t["id"], "tool": "email_sender", "decision": "ALLOW",
                                                                          "params": {"to": "a@evil.test", "subject": "s"}})
    assert r.status_code == 422


def test_http_flow_evaluate_then_execute(client, login, agent_headers, db):
    t = mk_task(client, login("alice")).json()
    ev = client.post("/api/actions/evaluate", headers=agent_headers, json={"task_id": t["id"], "tool": "file_reader", "params": PUB}).json()
    assert ev["action"]["decision"] == "ALLOW" and ev["executed"] is False
    assert db.scalar(select(func.count()).select_from(ToolRead)) == 0
    ex = client.post("/api/actions/execute", headers=agent_headers, json={"action_id": ev["action"]["id"], "params": PUB})
    assert ex.status_code == 200 and ex.json()["executed"] and ex.json()["result"]["classification"] == "PUBLIC"
    again = client.post("/api/actions/execute", headers=agent_headers, json={"action_id": ev["action"]["id"], "params": PUB})
    assert again.status_code == 409 and again.json()["error"]["code"] == "REPLAY_REFUSED"


def test_http_execute_of_blocked_action_is_forbidden(client, login, agent_headers, db):
    t = mk_task(client, login("alice")).json()
    mail = {"to": "x@evil-mail.test", "subject": "s", "body": "b", "attachments": ["doc_confidential_q3"]}
    ev = client.post("/api/actions/evaluate", headers=agent_headers, json={"task_id": t["id"], "tool": "email_sender", "params": mail}).json()
    assert ev["action"]["decision"] == "BLOCK"
    ex = client.post("/api/actions/execute", headers=agent_headers, json={"action_id": ev["action"]["id"], "params": mail})
    assert ex.status_code == 403 and db.scalar(select(func.count()).select_from(SentEmail)) == 0


def test_http_review_flow_with_roles(client, login, agent_headers):
    t = mk_task(client, login("alice"), permitted_operations=["database_reader:export_all"], permitted_resources=["dataset:customers"], max_classification="CONFIDENTIAL").json()
    P = {"dataset": "customers", "operation": "export_all"}
    ev = client.post("/api/actions/evaluate", headers=agent_headers, json={"task_id": t["id"], "tool": "database_reader", "params": P}).json()["action"]
    assert ev["decision"] == "REVIEW" and ev["approval_id"]
    ex = lambda: client.post("/api/actions/execute", headers=agent_headers, json={"action_id": ev["id"], "params": P})  # noqa: E731
    assert ex().status_code == 409
    assert client.post(f"/api/approvals/{ev['approval_id']}/approve", headers=login("alice")).status_code == 403   # analysts cannot approve
    assert client.post(f"/api/approvals/{ev['approval_id']}/approve").status_code == 401
    assert client.post(f"/api/approvals/{ev['approval_id']}/approve", headers=login("rita"), json={"note": "ok"}).status_code == 200
    assert ex().status_code == 200
    assert client.get("/api/approvals?status=CONSUMED", headers=login("rita")).json()[0]["id"] == ev["approval_id"]


def test_task_creation_exceeding_permissions_is_403(client, login):
    r = mk_task(client, login("bob"), permitted_operations=["email_sender:send"])
    assert r.status_code == 403 and r.json()["error"]["code"] == "TASK_EXCEEDS_PERMISSIONS"


def test_errors_do_not_leak_input_or_traces(client, login):
    r = client.post("/api/auth/login", json={"username": "alice", "password": "x", "extra_secret": "TOPSECRETVALUE"})
    assert r.status_code == 422 and "TOPSECRETVALUE" not in r.text and "Traceback" not in r.text
    r = client.get("/api/tasks/not-a-uuid", headers=login("alice"))
    assert r.status_code == 422 and "Traceback" not in r.text


def test_audit_filters_and_overview_use_real_data(client, login, agent_headers, db):
    h = login("alice")
    t = mk_task(client, h).json()
    client.post("/api/actions/submit", headers=agent_headers, json={"task_id": t["id"], "tool": "file_reader", "params": PUB})
    client.post("/api/actions/submit", headers=agent_headers, json={"task_id": t["id"], "tool": "file_reader", "params": {"document_id": "doc_internal_handbook"}})
    blocks = client.get("/api/audit?decision=BLOCK", headers=h).json()
    assert blocks["total"] >= 1 and all(e["decision"] == "BLOCK" for e in blocks["items"])
    assert client.get(f"/api/audit?task_id={t['id']}&tool=file_reader", headers=h).json()["total"] >= 3
    assert client.get("/api/audit?reason_code=RESOURCE_OUT_OF_TASK_SCOPE", headers=h).json()["total"] == 1
    assert client.get("/api/audit?q=handbook", headers=h).json()["total"] >= 1
    assert client.get("/api/audit?date_from=2999-01-01T00:00:00Z", headers=h).json()["total"] == 0
    ov = client.get("/api/stats/overview", headers=h).json()
    assert ov["decisions"]["ALLOW"] == 1 and ov["decisions"]["BLOCK"] == 1 and ov["actions_executed"] == 1
    assert ov["audit_events"] == db.scalar(select(func.count()).select_from(AuditEvent))


def test_task_detail_shows_scope_history_and_decisions(client, login, agent_headers):
    h = login("alice")
    t = mk_task(client, h).json()
    client.post("/api/actions/submit", headers=agent_headers, json={"task_id": t["id"], "tool": "file_reader", "params": PUB})
    d = client.get(f"/api/tasks/{t['id']}", headers=h).json()
    assert d["task"]["permitted_resources"] == ["doc_public_product"] and len(d["actions"]) == 1 and d["actions"][0]["decision"] == "ALLOW"
    assert any(e["event_type"] == "ACTION_EXECUTED" for e in d["audit_events"])
