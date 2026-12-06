import { Fragment, useState, type FormEvent } from "react";
import { api } from "../services/api";
import { ClassChip, DecisionBadge, Empty, ErrorBox, Json, PageHeader, Spinner, fmtTime, shortId, useLoad } from "../components/ui";

const PAGE = 50;
const EVENTS = ["ACTION_DECISION", "ACTION_EXECUTED", "EXECUTION_REFUSED", "APPROVAL_REQUESTED", "APPROVAL_APPROVED", "APPROVAL_REJECTED", "APPROVAL_EXPIRED",
  "APPROVAL_INVALIDATED", "PARAMS_MISMATCH", "TOOL_BYPASS_REFUSED", "REQUEST_REJECTED", "CONTENT_FLAGGED", "POLICY_CREATED", "POLICY_UPDATED", "TASK_CREATED", "LOGIN_FAILED"];

export default function AuditLogs() {
  const empty = { decision: "", task_id: "", tool: "", reason_code: "", event_type: "", q: "", date_from: "", date_to: "" };
  const [form, setForm] = useState(empty);
  const [applied, setApplied] = useState(empty);
  const [offset, setOffset] = useState(0);
  const [open, setOpen] = useState<number | null>(null);
  const iso = (v: string) => (v ? new Date(v).toISOString() : undefined);
  const { data, error, loading, reload } = useLoad(() => api.audit({
    decision: applied.decision, task_id: applied.task_id.trim(), tool: applied.tool, reason_code: applied.reason_code.trim(), event_type: applied.event_type,
    q: applied.q.trim(), date_from: iso(applied.date_from), date_to: iso(applied.date_to), limit: PAGE, offset }), [applied, offset]);
  const set = (k: keyof typeof empty) => (e: { target: { value: string } }) => setForm({ ...form, [k]: e.target.value });
  const submit = (e: FormEvent) => { e.preventDefault(); setOffset(0); setApplied(form); };

  return (
    <>
      <PageHeader title="Audit Logs" sub="Persisted, append-only records (the database rejects UPDATE and DELETE). Parameters are sanitized: no email bodies, document contents or credentials.">
        <button className="btn" onClick={reload}>Refresh</button></PageHeader>
      <form className="panel" onSubmit={submit}>
        <div className="form-row">
          <div><label htmlFor="f1">Decision</label><select id="f1" value={form.decision} onChange={set("decision")}><option value="">Any</option><option>ALLOW</option><option>REVIEW</option><option>BLOCK</option></select></div>
          <div><label htmlFor="f2">Tool</label><select id="f2" value={form.tool} onChange={set("tool")}><option value="">Any</option><option>file_reader</option><option>email_sender</option><option>database_reader</option><option>external_upload</option></select></div>
          <div><label htmlFor="f3">Event type</label><select id="f3" value={form.event_type} onChange={set("event_type")}><option value="">Any</option>{EVENTS.map((e) => <option key={e}>{e}</option>)}</select></div>
          <div><label htmlFor="f4">Reason code</label><input id="f4" value={form.reason_code} onChange={set("reason_code")} placeholder="e.g. DESTINATION_NOT_APPROVED" /></div>
        </div>
        <div className="form-row">
          <div><label htmlFor="f5">Task ID</label><input id="f5" value={form.task_id} onChange={set("task_id")} placeholder="full task UUID" /></div>
          <div><label htmlFor="f6">Search text</label><input id="f6" value={form.q} onChange={set("q")} placeholder="destination, policy, document..." /></div>
          <div><label htmlFor="f7">From</label><input id="f7" type="datetime-local" value={form.date_from} onChange={set("date_from")} /></div>
          <div><label htmlFor="f8">To</label><input id="f8" type="datetime-local" value={form.date_to} onChange={set("date_to")} /></div>
        </div>
        <div className="row"><button className="btn primary">Apply filters</button><button type="button" className="btn" onClick={() => { setForm(empty); setApplied(empty); setOffset(0); }}>Clear</button></div>
      </form>
      {loading && !data ? <Spinner /> : error ? <ErrorBox error={error} onRetry={reload} /> : !data || data.items.length === 0 ? <Empty>No audit events match these filters.</Empty> : (
        <div className="panel">
          <div className="row space small dim" style={{ marginBottom: 8 }}><span>{data.total} matching events</span>
            <span className="row"><button className="btn sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Previous</button>
              <span>{offset + 1}-{Math.min(offset + PAGE, data.total)}</span>
              <button className="btn sm" disabled={offset + PAGE >= data.total} onClick={() => setOffset(offset + PAGE)}>Next</button></span></div>
          <div className="scroll"><table><thead><tr><th>#</th><th>Time</th><th>Event</th><th>Decision</th><th>Tool / destination</th><th>Data</th><th>Reason</th></tr></thead>
            <tbody>{data.items.map((e) => (
              <Fragment key={e.id}>
                <tr className="click" onClick={() => setOpen(open === e.id ? null : e.id)} tabIndex={0} onKeyDown={(ev) => ev.key === "Enter" && setOpen(open === e.id ? null : e.id)}>
                  <td className="mono small">{e.id}</td><td className="small">{fmtTime(e.created_at)}</td><td className="small">{e.event_type}<div className="dim">{e.actor_name}</div></td>
                  <td><DecisionBadge decision={e.decision} /></td><td className="small">{e.tool}<div className="dim">{e.destination}</div></td><td><ClassChip c={e.resource_classification} /></td>
                  <td className="small mono">{e.reason_code}</td></tr>
                {open === e.id && <tr><td colSpan={7}><div className="detail">
                  <p>{e.message}</p><p className="small dim">Matched policy: {e.matched_policy ?? "-"} - task {e.task_id ? shortId(e.task_id) : "-"} - action {e.action_id ? shortId(e.action_id) : "-"}</p>
                  {e.params_sanitized && <><h3>Sanitized parameters</h3><Json value={e.params_sanitized} /></>}{e.details && <><h3>Details</h3><Json value={e.details} /></>}</div></td></tr>}
              </Fragment>))}</tbody></table></div></div>)}
    </>
  );
}
