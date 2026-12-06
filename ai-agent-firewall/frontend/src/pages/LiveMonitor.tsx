import { Fragment, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../services/api";
import { ClassChip, DecisionBadge, Empty, ErrorBox, ExecutionBadge, Json, PageHeader, Spinner, fmtTime, shortId, useLoad } from "../components/ui";

export default function LiveMonitor() {
  const [filter, setFilter] = useState("");
  const [paused, setPaused] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const { data, error, loading, reload } = useLoad(() => api.actions({ decision: filter || undefined, limit: 60 }), [filter], 3000, paused);

  return (
    <>
      <PageHeader title="Live Action Monitor" sub="Every intercepted tool call. 'Requested' is what the agent asked for; 'Executed' shows whether a side effect really happened. Polls the backend every 3 seconds.">
        <select aria-label="Filter by decision" value={filter} onChange={(e) => setFilter(e.target.value)} style={{ width: 150 }}>
          <option value="">All decisions</option><option>ALLOW</option><option>REVIEW</option><option>BLOCK</option></select>
        <button className="btn" onClick={() => setPaused(!paused)}>{paused ? "Resume polling" : "Pause polling"}</button>
        <button className="btn" onClick={reload}>Refresh</button>
      </PageHeader>
      {loading && !data ? <Spinner /> : error && !data ? <ErrorBox error={error} onRetry={reload} /> : !data || data.length === 0 ?
        <Empty>No intercepted actions yet. Run a scenario in the <Link to="/demo">Demo Lab</Link>.</Empty> : (
        <div className="panel scroll"><table>
          <thead><tr><th>Time</th><th>Requested action</th><th>Data</th><th>Decision</th><th>Executed?</th><th>Reason</th></tr></thead>
          <tbody>{data.map((a) => (
            <Fragment key={a.id}>
              <tr className="click" onClick={() => setOpen(open === a.id ? null : a.id)} tabIndex={0} onKeyDown={(e) => e.key === "Enter" && setOpen(open === a.id ? null : a.id)}>
                <td className="small">{fmtTime(a.created_at)}</td>
                <td><strong>{a.tool}</strong>:{a.operation}<div className="dim small">{a.destination ? `to ${a.destination}` : (a.params_sanitized.document_id as string) ?? (a.params_sanitized.dataset as string) ?? ""}</div></td>
                <td><ClassChip c={a.data_classification} /></td><td><DecisionBadge decision={a.decision} /></td>
                <td><ExecutionBadge a={a} /></td><td className="small mono">{a.reason_code}</td></tr>
              {open === a.id && (
                <tr><td colSpan={6}><div className="detail">
                  <p><strong>Explanation:</strong> {a.explanation}</p>
                  <p className="small dim">Matched policy: {a.matched_policy ?? "none (all checks passed)"} - risk score {a.risk_score}/100 (informational only) - task <Link to={`/tasks/${a.task_id}`}>{shortId(a.task_id)}</Link> - origin {a.origin}</p>
                  {a.risk_factors.length > 0 && <p className="small dim">Risk factors: {a.risk_factors.join("; ")}</p>}
                  <h3 style={{ marginTop: 8 }}>Sanitized parameters</h3><Json value={a.params_sanitized} />
                  <h3>Policy checks</h3>
                  <table className="checks"><tbody>{a.policy_checks.map((c, i) => (
                    <tr key={i}><td className={c.status === "PASS" ? "pass" : c.status === "FAIL" ? "failc" : "off"}>{c.status}</td><td>{c.policy_name}</td><td className="mono">{c.reason_code ?? ""}</td></tr>))}</tbody></table>
                </div></td></tr>)}
            </Fragment>))}</tbody></table></div>)}
    </>
  );
}
