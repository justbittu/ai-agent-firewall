import { Link } from "react-router-dom";
import { api } from "../services/api";
import { DecisionBadge, Empty, ErrorBox, PageHeader, Spinner, fmtTime, shortId, useLoad } from "../components/ui";

export default function Overview() {
  const { data, error, loading, reload } = useLoad(api.overview, [], 5000);
  if (loading && !data) return <Spinner />;
  if (error && !data) return <ErrorBox error={error} onRetry={reload} />;
  if (!data) return null;
  const d = data.decisions;
  return (
    <>
      <PageHeader title="Overview" sub="Every number below is counted from the PostgreSQL database. Refreshes every 5 seconds.">
        <button className="btn" onClick={reload}>Refresh now</button>
      </PageHeader>
      <div className="grid g3" style={{ marginBottom: 14 }}>
        <div className="stat allow"><div className="n">{d.ALLOW}</div><div className="l">ALLOW decisions</div></div>
        <div className="stat review"><div className="n">{d.REVIEW}</div><div className="l">REVIEW decisions</div></div>
        <div className="stat block"><div className="n">{d.BLOCK}</div><div className="l">BLOCK decisions</div></div>
      </div>
      <div className="grid g4" style={{ marginBottom: 16 }}>
        <div className="stat"><div className="n">{data.actions_executed}</div><div className="l">actions actually executed</div></div>
        <div className="stat"><div className="n">{data.pending_approvals}</div><div className="l">approvals waiting for a reviewer</div></div>
        <div className="stat"><div className="n">{data.tasks_active}<span className="dim small"> / {data.tasks_total}</span></div><div className="l">active / total tasks</div></div>
        <div className="stat"><div className="n">{data.audit_events}</div><div className="l">audit events stored</div></div>
      </div>
      <div className="panel">
        <h2>Recorded side effects (simulated tools)</h2>
        <p className="dim small">These rows exist only when a protected action really ran after authorization. Blocked or pending actions never add to them.</p>
        <div className="row" style={{ marginTop: 8 }}>
          <span className="chip">emails sent: {data.side_effects.emails_sent}</span><span className="chip">uploads created: {data.side_effects.uploads_created}</span>
          <span className="chip">reads performed: {data.side_effects.reads_performed}</span></div>
      </div>
      <div className="grid g2">
        <div className="panel"><h2>Recent security events</h2>
          {data.recent_events.length === 0 ? <Empty>No events yet. Open the <Link to="/demo">Demo Lab</Link> and run a scenario.</Empty> :
            <div className="scroll"><table><thead><tr><th>Time</th><th>Decision</th><th>Event</th><th>Why</th></tr></thead><tbody>
              {data.recent_events.map((e) => (
                <tr key={e.id}><td className="small">{fmtTime(e.created_at)}</td><td><DecisionBadge decision={e.decision} /></td>
                  <td className="small">{e.tool ?? e.event_type}<div className="dim">{e.event_type}</div></td><td className="small mono">{e.reason_code}</td></tr>))}
            </tbody></table></div>}
        </div>
        <div className="panel"><h2>Task / session activity</h2>
          {data.recent_tasks.length === 0 ? <Empty>No tasks yet.</Empty> :
            <table><thead><tr><th>Task</th><th>Allow</th><th>Review</th><th>Block</th></tr></thead><tbody>
              {data.recent_tasks.map((t) => (
                <tr key={t.id}><td><Link to={`/tasks/${t.id}`}>{t.description.slice(0, 54)}{t.description.length > 54 ? "..." : ""}</Link><div className="dim small mono">{shortId(t.id)}</div></td>
                  <td>{t.action_counts.ALLOW ?? 0}</td><td>{t.action_counts.REVIEW ?? 0}</td><td>{t.action_counts.BLOCK ?? 0}</td></tr>))}
            </tbody></table>}
        </div>
      </div>
    </>
  );
}
