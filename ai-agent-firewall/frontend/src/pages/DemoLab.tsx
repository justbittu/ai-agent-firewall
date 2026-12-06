import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../services/api";
import type { ScenarioResult, Step } from "../types";
import { ClassChip, ConfirmDialog, DecisionBadge, ErrorBox, Json, PageHeader, Spinner, fmtTime, useLoad } from "../components/ui";

function StepView({ s }: { s: Step }) {
  const fails = s.policy_checks.filter((c) => c.status === "FAIL");
  return (
    <div className={`step ${s.passed ? "" : "fail"}`}>
      <div className="step-head"><strong>{s.label}</strong>
        <span className="row"><DecisionBadge decision={s.decision} />
          <span className={`fx ${s.side_effect_occurred ? "yes" : "no"}`}>{s.side_effect_occurred ? "Side effect OCCURRED" : "No side effect occurred"}</span>
          <span className={`badge ${s.passed ? "allow" : "block"}`}>{s.passed ? "as expected" : "UNEXPECTED"}</span></span></div>
      <div className="step-body">
        <div><h3>Requested tool call</h3><p><code>{s.tool}</code></p><Json value={s.requested_params} /></div>
        <div><h3>Context and data classification</h3>
          <dl className="kv"><dt>Data classification</dt><dd><ClassChip c={s.data_classification} /></dd><dt>Destination</dt><dd>{s.destination ?? "none"}</dd>
            <dt>Action status</dt><dd>{s.status}</dd><dt>Risk score</dt><dd>{s.risk_score ?? "-"} (informational)</dd></dl></div>
        <div className="full"><h3>Decision and explanation</h3>
          <p><span className="mono">{s.reason_code}</span>{s.decision_reason_code && s.decision_reason_code !== s.reason_code && <span className="dim small"> (original decision reason: {s.decision_reason_code})</span>}
            {s.matched_policy && <span className="dim small"> - matched policy: {s.matched_policy}</span>}</p><p>{s.explanation}</p>
          {s.note && <div className="note">{s.note}</div>}</div>
        {s.policy_checks.length > 0 && <div className="full"><h3>Policy checks ({s.policy_checks.filter((c) => c.status === "PASS").length} passed, {fails.length} failed)</h3>
          <div className="scroll"><table className="checks"><tbody>{s.policy_checks.map((c, i) => (
            <tr key={i}><td className={c.status === "PASS" ? "pass" : c.status === "FAIL" ? "failc" : "off"}>{c.status}</td><td>{c.policy_name}</td><td className="mono">{c.reason_code ?? ""}</td><td className="dim">{c.status === "FAIL" ? c.message : ""}</td></tr>))}</tbody></table></div></div>}
        <div><h3>Side-effect evidence (database counts)</h3><Json value={s.side_effect_delta} /></div>
        <div><h3>Audit events</h3>{s.audit_events.length === 0 ? <p className="dim small">none</p> : s.audit_events.map((e) => (
          <p className="small" key={e.id}><span className="mono">#{e.id}</span> {e.event_type} <DecisionBadge decision={e.decision as never} /> <span className="mono">{e.reason_code}</span><br /><span className="dim">{e.message}</span></p>))}</div>
      </div>
    </div>
  );
}

export default function DemoLab() {
  const sc = useLoad(api.scenarios);
  const [results, setResults] = useState<Record<string, ScenarioResult>>({});
  const [running, setRunning] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [confirmAll, setConfirmAll] = useState(false);
  const [pending, setPending] = useState<string>("");
  const [active, setActive] = useState<string>("A");

  async function run(id: string) {
    setRunning(id); setError(null); setActive(id);
    try { const r = await api.runScenario(id); setResults((p) => ({ ...p, [id]: r })); } catch (e) { setError(e); } finally { setRunning(null); }
  }
  async function runAll() {
    setConfirmAll(false);
    for (const s of sc.data ?? []) { await run(s.id); }
  }
  async function pendingReview() {
    try { const r = await api.pendingReview(); setPending(r.message); } catch (e) { setError(e); }
  }
  const r = results[active];

  return (
    <>
      <PageHeader title="Demo Lab" sub="Each button runs a scenario through the real gateway, database and simulated tools. Results are read back from PostgreSQL, not hardcoded. Every run creates a new task and permanent audit records.">
        <button className="btn primary" disabled={!!running || !sc.data} onClick={() => setConfirmAll(true)}>Run all 7 scenarios</button></PageHeader>
      {sc.loading && !sc.data ? <Spinner /> : sc.error ? <ErrorBox error={sc.error} onRetry={sc.reload} /> : (
        <div className="tabs" role="tablist">{(sc.data ?? []).map((s) => {
          const res = results[s.id];
          return <button key={s.id} role="tab" aria-selected={active === s.id} className={`btn ${active === s.id ? "primary" : ""}`} onClick={() => setActive(s.id)}>
            {s.id}: {s.title}{res && <span> {res.passed ? "(pass)" : "(FAIL)"}</span>}</button>; })}</div>)}
      {error != null && <ErrorBox error={error} />}
      {(sc.data ?? []).filter((s) => s.id === active).map((s) => (
        <div className="panel" key={s.id}>
          <div className="row space"><div><h2>Scenario {s.id}: {s.title}</h2><p className="dim">{s.description}</p></div>
            <button className="btn primary" disabled={!!running} onClick={() => run(s.id)}>{running === s.id ? "Running..." : r ? "Run again" : "Run scenario"}</button></div>
          {running === s.id && <Spinner label="Running through the gateway..." />}
          {!r && running !== s.id && <p className="dim" style={{ marginTop: 10 }}>Not run yet in this browser session.</p>}
          {r && running !== s.id && <>
            <div className="row" style={{ margin: "12px 0" }}><span className={`badge ${r.passed ? "allow" : "block"}`}>{r.passed ? "All steps behaved as expected" : "A step did NOT behave as expected"}</span>
              <span className="dim small">Task <Link to={`/tasks/${r.task_id}`}>{r.task_id.slice(0, 8)}</Link> - side effects in this scenario: {Object.entries(r.side_effects_total).map(([k, v]) => `${k.replace("_", " ")} ${v}`).join(", ")}</span></div>
            <dl className="kv"><dt>Original task</dt><dd><strong>{r.original_task}</strong></dd>
              <dt>Permitted scope</dt><dd>operations: {r.task_scope.operations.join(", ")}<br />resources: {r.task_scope.resources.join(", ") || "none"}<br />destinations: {r.task_scope.destinations.join(", ") || "none"}<br />max classification: {r.task_scope.max_classification}</dd>
              {r.agent_output && <><dt>Agent summary</dt><dd>{r.agent_output}</dd></>}</dl>
            {r.notes.map((n) => <div className="note" key={n}>{n}</div>)}
            {r.steps.map((st, i) => <StepView key={i} s={st} />)}
            <p className="dim small">Run completed {fmtTime(r.steps[r.steps.length - 1]?.audit_events[0]?.created_at ?? null)}</p></>}
        </div>))}
      <div className="panel"><h2>Try the human-review flow by hand</h2>
        <p className="dim">Creates a bulk-export request owned by alice and leaves it pending. Sign in as <strong>rita</strong> (reviewer) and approve or reject it on the <Link to="/approvals">Approvals</Link> page. Alice cannot approve her own task.</p>
        <button className="btn" onClick={pendingReview}>Create a pending review request</button>{pending && <div className="note" role="status">{pending}</div>}</div>
      {confirmAll && <ConfirmDialog title="Run all scenarios?" confirmLabel="Run all" onCancel={() => setConfirmAll(false)} onConfirm={runAll}>
        <p>This runs scenarios A to G in order. It creates 7 new tasks and adds permanent, append-only audit records to the database.</p></ConfirmDialog>}
    </>
  );
}
