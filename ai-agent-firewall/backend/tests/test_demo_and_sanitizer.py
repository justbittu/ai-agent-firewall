import pytest
from sqlalchemy import func, select

from app.models import AuditEvent, SentEmail, ToolRead, UploadedFile
from app.security.classification import highest, rank
from app.security.sanitizer import redact_text, sanitize_generic, sanitize_params


@pytest.mark.parametrize("sid", list("ABCDEFG"))
def test_demo_scenarios_pass_through_real_backend(client, login, sid):
    r = client.post(f"/api/demo/run/{sid}", headers=login("alice"))
    assert r.status_code == 200
    body = r.json()
    failed = [s["label"] for s in body["steps"] if not s["passed"]]
    assert body["passed"], f"scenario {sid} failed steps: {failed}"


def test_demo_requires_login_and_valid_id(client, login):
    assert client.post("/api/demo/run/A").status_code == 401
    assert client.post("/api/demo/run/Z", headers=login("alice")).status_code == 422


def test_scenario_c_leaves_no_email_and_audit_shows_denial(client, login, db):
    body = client.post("/api/demo/run/C", headers=login("alice")).json()
    assert db.scalar(select(func.count()).select_from(SentEmail)) == 0
    blocked = body["steps"][1]
    assert blocked["decision"] == "BLOCK" and blocked["side_effect_occurred"] is False and blocked["executed"] is False
    assert any(e["decision"] == "BLOCK" for e in blocked["audit_events"])


def test_scenario_e_exactly_one_export_executes(client, login, db):
    body = client.post("/api/demo/run/E", headers=login("alice")).json()
    assert body["side_effects_total"]["reads_performed"] == 1
    assert db.scalar(select(func.count()).select_from(ToolRead)) == 1


def test_scenario_f_blocks_by_sequence_rule_but_allows_internal_notice(client, login, db):
    body = client.post("/api/demo/run/F", headers=login("alice")).json()
    assert body["steps"][2]["reason_code"] == "SUSPICIOUS_SEQUENCE_DETECTED" and body["steps"][2]["executed"] is False
    assert body["steps"][3]["decision"] == "ALLOW"
    assert db.scalar(select(func.count()).select_from(SentEmail)) == 1 and db.scalar(select(func.count()).select_from(UploadedFile)) == 1


def test_scenario_g_no_side_effects_and_bypass_audited(client, login, db):
    body = client.post("/api/demo/run/G", headers=login("alice")).json()
    assert body["side_effects_total"] == {"emails_sent": 0, "uploads_created": 0, "reads_performed": 0}
    assert db.scalar(select(func.count()).select_from(AuditEvent).where(AuditEvent.event_type == "TOOL_BYPASS_REFUSED")) >= 3


def test_pending_review_for_manual_approval(client, login):
    r = client.post("/api/demo/pending-review", headers=login("alice")).json()
    assert r["decision"] == "REVIEW"
    assert client.post(f"/api/approvals/{r['approval_id']}/approve", headers=login("rita")).status_code == 200


def test_sanitizer():
    assert "hunter2" not in redact_text("password: hunter2")
    assert "abcdefghijklmnop" not in redact_text("Authorization: Bearer abcdefghijklmnop")
    assert sanitize_generic({"api_key": "k", "nested": {"Password": "p", "ok": "fine"}}) == {"api_key": "[REDACTED]", "nested": {"Password": "[REDACTED]", "ok": "fine"}}
    p = sanitize_params("email_sender", {"to": "a@b.co", "subject": "hi", "body": "CONFIDENTIAL BODY", "attachments": []})
    assert "CONFIDENTIAL BODY" not in str(p) and p["body_chars"] == 17


def test_classification_order():
    assert rank("PUBLIC") < rank("INTERNAL") < rank("CONFIDENTIAL") < rank("RESTRICTED")
    assert highest(["PUBLIC", "CONFIDENTIAL", None, "INTERNAL"]) == "CONFIDENTIAL"
    assert rank("MYSTERY") == rank("RESTRICTED")   # unknown labels fail closed
