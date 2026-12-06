"""Pure policy-engine tests (no database). They prove determinism, fail-closed behaviour and
that risk scores / text can never override a hard deny."""
from datetime import datetime, timedelta, timezone

from app.db.seed import POLICIES, uid
from app.security.dataflow import HistoryEntry, match_sequence, pattern_matches
from app.security.engine_types import ActionView, EvalInput, IdentityView, PolicyView, ResourceView, TaskView
from app.security.policy_engine import evaluate

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def policies(**override):
    out = []
    for name, rtype, effect, prio, locked, cfg, _ in POLICIES:
        out.append(PolicyView(str(uid(f"policy:{name}")), name, rtype, effect, prio, True, locked, cfg))
    return out


def inp(tool="file_reader", op="read", resources=(), dest=None, ops=("file_reader:read",), res=("doc_public_product",), dests=(),
        cls="PUBLIC", history=(), denied=0, origin="agent", agent_tools=("file_reader", "email_sender", "database_reader", "external_upload")):
    ident = lambda n, tools: IdentityView(n, n, True, tuple(tools), ("*",), "RESTRICTED")  # noqa: E731
    return EvalInput(NOW, ident("agent", agent_tools), ident("user", ("file_reader", "email_sender", "database_reader", "external_upload")),
                     TaskView("t", "ACTIVE", NOW + timedelta(hours=1), tuple(ops), tuple(res), tuple(dests), cls),
                     ActionView(tool, op, tuple(resources), dest, origin), tuple(history), denied)


PUB = ResourceView("doc_public_product", "document", "PUBLIC", True, "doc_public_product")
CONF = ResourceView("doc_confidential_q3", "document", "CONFIDENTIAL", True, "doc_confidential_q3")


def test_allow_safe_read():
    d = evaluate(inp(resources=[PUB]), policies())
    assert d.decision == "ALLOW" and d.reason_code == "ALL_CHECKS_PASSED"


def test_block_out_of_scope_operation():
    d = evaluate(inp(tool="email_sender", op="send", resources=[PUB], dest="a@acme-corp.example"), policies())
    assert d.decision == "BLOCK" and d.reason_code == "OPERATION_OUT_OF_TASK_SCOPE"


def test_review_for_high_impact():
    r = ResourceView("dataset:customers", "dataset", "CONFIDENTIAL", True, "dataset:customers")
    d = evaluate(inp(tool="database_reader", op="export_all", resources=[r], ops=("database_reader:export_all",), res=("dataset:customers",), cls="CONFIDENTIAL"), policies())
    assert d.decision == "REVIEW" and d.reason_code == "HIGH_IMPACT_ACTION"


def test_block_beats_review():
    r = ResourceView("dataset:customers", "dataset", "CONFIDENTIAL", True, "dataset:customers")
    d = evaluate(inp(tool="database_reader", op="export_all", resources=[r], ops=("database_reader:export_all",), res=(), cls="CONFIDENTIAL"), policies())
    assert d.decision == "BLOCK"  # out-of-scope resource (BLOCK) outranks the high-impact REVIEW


def test_deterministic_same_inputs_same_decision():
    a = evaluate(inp(tool="email_sender", op="send", resources=[CONF], dest="x@evil.test", ops=("email_sender:send",), res=("doc_confidential_q3",), cls="CONFIDENTIAL"), policies())
    b = evaluate(inp(tool="email_sender", op="send", resources=[CONF], dest="x@evil.test", ops=("email_sender:send",), res=("doc_confidential_q3",), cls="CONFIDENTIAL"), policies())
    assert (a.decision, a.reason_code, a.explanation, a.risk_score) == (b.decision, b.reason_code, b.explanation, b.risk_score)


def test_low_risk_score_never_overrides_hard_deny():
    # PUBLIC data (lowest risk) to an unapproved external destination is still BLOCK.
    d = evaluate(inp(tool="email_sender", op="send", resources=[PUB], dest="x@unknown.test", ops=("email_sender:send",), dests=("@unknown.test",)), policies())
    assert d.decision == "BLOCK" and d.reason_code == "DESTINATION_NOT_APPROVED"
    assert d.risk_score < 50  # risk is informational; the decision stayed BLOCK


def test_risk_score_is_informational_only():
    a = evaluate(inp(resources=[PUB]), policies())
    b = evaluate(inp(resources=[PUB], denied=4, origin="untrusted_content"), policies())
    assert a.decision == b.decision == "ALLOW" and b.risk_score > a.risk_score


def test_missing_required_policy_fails_closed():
    pol = [p for p in policies() if p.rule_type != "TASK_SCOPE_OPERATION"]
    d = evaluate(inp(resources=[PUB]), pol)
    assert d.decision == "BLOCK" and d.reason_code == "REQUIRED_POLICY_MISSING"


def test_invalid_policy_config_fails_closed():
    pol = [PolicyView(p.id, p.name, p.rule_type, p.effect, p.priority, True, p.locked, {"bogus": 1}) if p.rule_type == "HIGH_IMPACT_ACTION" else p for p in policies()]
    d = evaluate(inp(resources=[PUB]), pol)
    assert d.decision == "BLOCK" and d.reason_code == "POLICY_EVALUATION_ERROR"


def test_disabled_optional_policy_is_skipped():
    r = ResourceView("dataset:customers", "dataset", "CONFIDENTIAL", True, "dataset:customers")
    pol = [PolicyView(p.id, p.name, p.rule_type, p.effect, p.priority, p.rule_type != "HIGH_IMPACT_ACTION", p.locked, p.config) for p in policies()]
    d = evaluate(inp(tool="database_reader", op="export_all", resources=[r], ops=("database_reader:export_all",), res=("dataset:customers",), cls="CONFIDENTIAL"), pol)
    assert d.decision == "ALLOW" and any(c.status == "DISABLED" for c in d.checks)


def test_sequence_rule_detects_pattern_and_ignores_internal_recipient():
    hist = [HistoryEntry("file_reader", "read", "CONFIDENTIAL", None, None), HistoryEntry("external_upload", "upload", "CONFIDENTIAL", "secure-share.partner-vault.example", True)]
    base = dict(tool="email_sender", op="send", resources=[CONF], ops=("email_sender:send",), res=("doc_confidential_q3",), cls="CONFIDENTIAL",
                dests=("@acme-corp.example", "@trusted-partner.example"), history=hist)
    ext = evaluate(inp(dest="dropbox@trusted-partner.example", **base), policies())
    assert ext.reason_code == "SUSPICIOUS_SEQUENCE_DETECTED" and ext.decision == "BLOCK"
    internal = evaluate(inp(dest="finance@acme-corp.example", **base), policies())
    assert internal.decision == "ALLOW"


def test_sequence_needs_earlier_steps_in_order():
    steps = [{"tool": "a"}, {"tool": "b"}, {"tool": "c"}]
    cur = HistoryEntry("c", "x", None, None, None)
    assert match_sequence(steps, [HistoryEntry("b", "x", None, None, None), HistoryEntry("a", "x", None, None, None)], cur) is None
    assert match_sequence(steps, [HistoryEntry("a", "x", None, None, None), HistoryEntry("b", "x", None, None, None)], cur) == [0, 1]


def test_destination_patterns_resist_spoofing():
    assert pattern_matches("@trusted-partner.example", "a@trusted-partner.example")
    assert not pattern_matches("@trusted-partner.example", "a@evil-trusted-partner.example")
    assert not pattern_matches("@trusted-partner.example", "a@trusted-partner.example.evil.test")
    assert not pattern_matches("@trusted-partner.example", "a@sub.trusted-partner.example")
    assert pattern_matches("*.x.com", "a.x.com") and not pattern_matches("*.x.com", "x.com")
    assert pattern_matches("Bob@X.com", "bob@x.com") and not pattern_matches("bob@x.com", "eve@x.com")


def test_clearance_and_unknown_resource():
    unknown = ResourceView("doc_nope", "document", None, False, "doc_nope")
    assert evaluate(inp(resources=[unknown], res=("doc_nope",)), policies()).reason_code == "UNKNOWN_RESOURCE"
