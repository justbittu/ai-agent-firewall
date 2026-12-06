import { Link, useParams } from "react-router-dom";
import { api } from "../services/api";
import { ClassChip, DecisionBadge, Empty, ErrorBox, ExecutionBadge, PageHeader, Spinner, fmtTime, useLoad } from "../components/ui";

export default function TaskDetail() {
  const { id = "" } = useParams();
  const { data, error, loading, reload } = useLoad(() => api.task(id), [id], 5000);
  if (loading && !data) return <Spinner />;
  if (error && !data) return <ErrorBox error={error} onRetry={reload} />;
  if (!data) return null;
  const { task: t, actions, audit_events } = data;
  return (
    <>
      <PageHeader title="Task details" sub={t.description}><Link className="btn" to="/tasks">Back to tasks</Link></PageHeader>
      <div className="panel"><h2>Original scope (what the user authorized)</h2>
        <dl className="kv"><dt>Owner / agent</dt><dd>{t.user_name} / {t.agent_name}</dd><dt>Status</dt><dd>{t.status} (expires {fmtTime(t.expires_at)})</dd>
          <dt>Max classification</dt><dd><ClassChip c={t.max_classification} /></dd>
          <dt>Operations</dt><dd>{t.permitted_operations.map((o) => <span className="chip" key={o}>{o}</span>)}</dd>
          <dt>Resources</dt><dd>{t.permitted_resources.length ? t.permitted_resources.map((o) => <span className="chip" key={o}>{o}</span>) : "none"}</dd>
          <dt>Destinations</dt><dd>{t.permitted_destinations.length ? t.permitted_destinations.map((o) => <span className="chip" key={o}>{o}</span>) : "none"}</dd>
          <dt>Flags</dt><dd>{t.flags.untrusted_content_seen ? <span className="badge review">read content containing instruction-like text (permissions unchanged)</span> : "none"}</dd></dl></div>
      <div className="panel"><h2>Action history and decisions</h2>
        {actions.length === 0 ? <Empty>No actions have been requested for this task yet.</Empty> :
          <div className="scroll"><table><thead><tr><th>Time</th><th>Action</th><th>Data</th><th>Decision</th><th>Executed?</th><th>Explanation</th></tr></thead>
            <tbody>{actions.map((a) => (<tr key={a.id}><td className="small">{fmtTime(a.created_at)}</td><td><strong>{a.tool}</strong>:{a.operation}<div className="dim small">{a.destination ?? ""}</div></td>
              <td><ClassChip c={a.data_classification} /></td><td><DecisionBadge decision={a.decision} /></td><td><ExecutionBadge a={a} /></td>
              <td className="small">{a.explanation}<div className="mono dim">{a.reason_code}</div></td></tr>))}</tbody></table></div>}</div>
      <div className="panel"><h2>Audit trail for this task</h2>
        <div className="scroll"><table><thead><tr><th>#</th><th>Time</th><th>Event</th><th>Reason</th><th>Message</th></tr></thead>
          <tbody>{audit_events.map((e) => (<tr key={e.id}><td className="mono small">{e.id}</td><td className="small">{fmtTime(e.created_at)}</td><td className="small">{e.event_type}</td><td className="mono small">{e.reason_code}</td><td className="small">{e.message}</td></tr>))}</tbody></table></div></div>
    </>
  );
}
