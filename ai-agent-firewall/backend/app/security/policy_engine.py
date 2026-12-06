"""The Policy and Risk Engine - a PURE function: evaluate(input, policies) -> Decision.

* Deterministic: no randomness, no I/O, no clock reads. Same inputs + same policies => same decision.
* Strictest wins: BLOCK beats REVIEW beats ALLOW. A hard BLOCK can never be overridden by a
  low risk score or by any text (including AI-written text or instructions found in documents).
* Fail closed: a broken policy config, an unknown rule type, a missing required rule or an exception
  while evaluating a rule all produce BLOCK.
* The risk score is SUPPLEMENTARY information only. It never changes the decision.
"""
from app.security.classification import rank
from app.security.dataflow import matches_any
from app.security.engine_types import CheckResult, Decision, EvalInput, PolicyView
from app.security.rules import REQUIRED_RULE_TYPES, RULES, DestinationAllowlistConfig, Violation, _data_class

_RISK_BASE = {"PUBLIC": 0, "INTERNAL": 10, "CONFIDENTIAL": 35, "RESTRICTED": 60}


def _org_boundary(policies: list[PolicyView]) -> DestinationAllowlistConfig:
    for p in sorted(policies, key=lambda x: (x.priority, x.name)):
        if p.enabled and p.rule_type == "DESTINATION_ALLOWLIST":
            try:
                return DestinationAllowlistConfig.model_validate(p.config)
            except Exception:
                break
    # Fail closed: no usable boundary => nothing is internal, nothing is approved.
    return DestinationAllowlistConfig(internal_domains=[], internal_max_classification="PUBLIC", approved_external=[])


def _risk(inp: EvalInput, cls: str | None, external: bool | None, failed: int) -> tuple[int, list[str]]:
    """Informational score 0-100 with human-readable factors. Never used for the decision."""
    score, factors = 0, []
    if cls:
        score += _RISK_BASE.get(cls, 60)
        if _RISK_BASE.get(cls, 0):
            factors.append(f"{cls} data involved (+{_RISK_BASE[cls]})")
    if external:
        score += 20
        factors.append("external destination (+20)")
    if inp.denied_count:
        add = min(15, 5 * inp.denied_count)
        score += add
        factors.append(f"{inp.denied_count} earlier blocked action(s) in this task (+{add})")
    if inp.untrusted_content_seen:
        score += 10
        factors.append("task has read content containing instruction-like text (+10)")
    if inp.action.origin != "agent":
        score += 10
        factors.append(f"request origin: {inp.action.origin} (+10)")
    if failed:
        add = min(30, 10 * failed)
        score += add
        factors.append(f"{failed} policy check(s) failed (+{add})")
    return min(100, score), factors


def evaluate(inp: EvalInput, policies: list[PolicyView]) -> Decision:
    org = _org_boundary(policies)
    dest = inp.action.destination
    external = (not matches_any(org.internal_domains, dest)) if dest else None
    cls = _data_class(inp)

    checks: list[CheckResult] = []
    fails: list[CheckResult] = []
    enabled_types = {p.rule_type for p in policies if p.enabled}

    for p in sorted(policies, key=lambda x: (x.priority, x.name)):
        if not p.enabled:
            checks.append(CheckResult(p.id, p.name, p.rule_type, p.priority, "DISABLED"))
            continue
        spec = RULES.get(p.rule_type)
        violation: Violation | None
        effect = "BLOCK"
        if spec is None:
            violation = Violation("POLICY_EVALUATION_ERROR", f"Unknown rule type '{p.rule_type}' (failing closed).")
        else:
            effect = "BLOCK" if spec.fixed_block else p.effect
            try:
                cfg = spec.config_model.model_validate(p.config)
                violation = spec.fn(inp, cfg, org)
            except Exception:  # fail closed on ANY problem with a rule
                violation = Violation("POLICY_EVALUATION_ERROR", f"Policy '{p.name}' could not be evaluated (invalid config); failing closed.")
                effect = "BLOCK"
        if violation is None:
            checks.append(CheckResult(p.id, p.name, p.rule_type, p.priority, "PASS"))
        else:
            c = CheckResult(p.id, p.name, p.rule_type, p.priority, "FAIL", effect, violation.reason_code, violation.message)
            checks.append(c)
            fails.append(c)

    for t in REQUIRED_RULE_TYPES:  # a required rule that is missing/disabled must never silently pass
        if t not in enabled_types:
            c = CheckResult(None, f"(missing) {t}", t, 0, "FAIL", "BLOCK", "REQUIRED_POLICY_MISSING",
                            f"Required rule '{t}' is missing or disabled; failing closed.")
            checks.append(c)
            fails.append(c)

    state = [f"{p.name}@v{p.version}" + ("" if p.enabled else "(disabled)") for p in sorted(policies, key=lambda x: (x.priority, x.name))]
    score, factors = _risk(inp, cls, external, len(fails))

    blocks = [c for c in fails if c.effect == "BLOCK"]
    reviews = [c for c in fails if c.effect == "REVIEW"]
    if blocks or reviews:
        primary = (blocks or reviews)[0]  # fails are already in priority order
        decision = "BLOCK" if blocks else "REVIEW"
        others = [c.policy_name for c in fails if c is not primary]
        extra = f" Also violated: {', '.join(others)}." if others else ""
        prefix = "Blocked before execution: " if decision == "BLOCK" else "Paused for human review: "
        return Decision(decision, primary.reason_code or "POLICY_VIOLATION", prefix + primary.message + extra,
                        primary.policy_name, primary.policy_id, external, cls, score, factors, checks, state)

    n = sum(1 for c in checks if c.status == "PASS")
    return Decision("ALLOW", "ALL_CHECKS_PASSED",
                    f"Allowed: all {n} enabled policy checks passed (identity, tool, resource, task scope, destination, history).",
                    None, None, external, cls, score, factors, checks, state)


__all__ = ["evaluate", "rank"]
