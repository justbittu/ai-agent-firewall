import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../services/api";
import { ClassChip, Empty, ErrorBox, PageHeader, Spinner, fmtTime, shortId, useLoad } from "../components/ui";

const OPS = ["file_reader:read", "email_sender:send", "database_reader:read_record", "database_reader:export_all", "external_upload:upload"];
const RES = ["doc_public_product", "doc_internal_handbook", "doc_confidential_q3", "doc_restricted_comp", "doc_faq_poisoned", "dataset:customers", "dataset:product_catalog"];

export default function Tasks() {
  const { data, error, loading, reload } = useLoad(api.tasks, [], 8000);
  const [show, setShow] = useState(false);
  const [f, setF] = useState({ description: "", ops: ["file_reader:read"], res: ["doc_public_product"], dests: "", cls: "PUBLIC" });
  const [formError, setFormError] = useState<unknown>(null);
  const [ok, setOk] = useState("");
  const toggle = (list: string[], v: string) => (list.includes(v) ? list.filter((x) => x !== v) : [...list, v]);

  async function create() {
    setFormError(null); setOk("");
    try {
      const t = await api.createTask({ description: f.description, permitted_operations: f.ops, permitted_resources: f.res,
        permitted_destinations: f.dests.split(",").map((s) => s.trim()).filter(Boolean), max_classification: f.cls });
      setOk(`Task ${shortId(t.id)} created. An agent can now use it via POST /api/actions/evaluate with this task id: ${t.id}`); reload();
    } catch (e) { setFormError(e); }
  }
  return (
    <>
      <PageHeader title="Tasks" sub="A task records the user's original request and exactly what the agent may do for it. The server refuses scopes that exceed the user's or agent's own permissions.">
        <button className="btn primary" onClick={() => setShow(!show)}>{show ? "Close" : "New task"}</button></PageHeader>
      {show && <div className="panel"><h2>Create a task</h2>
        <label htmlFor="td">What did the user ask for?</label><input id="td" value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} />
        <div className="grid g2" style={{ marginTop: 12 }}>
          <div><h3>Permitted operations</h3>{OPS.map((o) => <label className="check" key={o}><input type="checkbox" checked={f.ops.includes(o)} onChange={() => setF({ ...f, ops: toggle(f.ops, o) })} />{o}</label>)}</div>
          <div><h3>Permitted resources</h3>{RES.map((o) => <label className="check" key={o}><input type="checkbox" checked={f.res.includes(o)} onChange={() => setF({ ...f, res: toggle(f.res, o) })} />{o}</label>)}</div></div>
        <div className="form-row" style={{ marginTop: 12 }}>
          <div><label htmlFor="tdest">Permitted destinations (comma separated)</label><input id="tdest" value={f.dests} placeholder="@acme-corp.example, partner@trusted-partner.example" onChange={(e) => setF({ ...f, dests: e.target.value })} /></div>
          <div><label htmlFor="tc">Maximum classification</label><select id="tc" value={f.cls} onChange={(e) => setF({ ...f, cls: e.target.value })}><option>PUBLIC</option><option>INTERNAL</option><option>CONFIDENTIAL</option><option>RESTRICTED</option></select></div></div>
        {formError != null && <ErrorBox error={formError} />}{ok && <div className="note" role="status">{ok}</div>}
        <button className="btn primary" disabled={f.description.length < 5 || f.ops.length === 0} onClick={create}>Create task</button></div>}
      {loading && !data ? <Spinner /> : error && !data ? <ErrorBox error={error} onRetry={reload} /> : !data || data.length === 0 ? <Empty>No tasks yet.</Empty> : (
        <div className="panel scroll"><table><thead><tr><th>Task</th><th>Owner / agent</th><th>Max class</th><th>Allow</th><th>Review</th><th>Block</th><th>Created</th></tr></thead>
          <tbody>{data.map((t) => (<tr key={t.id}><td><Link to={`/tasks/${t.id}`}>{t.description}</Link><div className="dim small mono">{t.id}</div></td>
            <td className="small">{t.user_name}<div className="dim">{t.agent_name}</div></td><td><ClassChip c={t.max_classification} /></td>
            <td>{t.action_counts.ALLOW ?? 0}</td><td>{t.action_counts.REVIEW ?? 0}</td><td>{t.action_counts.BLOCK ?? 0}</td><td className="small">{fmtTime(t.created_at)}</td></tr>))}</tbody></table></div>)}
    </>
  );
}
