import { useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "../App";
import { api } from "../services/api";
import type { Approval } from "../types";
import { ClassChip, ConfirmDialog, Empty, ErrorBox, Json, PageHeader, Spinner, fmtTime, shortId, useLoad } from "../components/ui";

export default function Approvals() {
  const { user } = useAuth();
  const canDecide = user.role === "REVIEWER" || user.role === "ADMIN";
  const [status, setStatus] = useState("PENDING");
  const { data, error, loading, reload } = useLoad(() => api.approvals(status || undefined), [status], 4000);
  const [target, setTarget] = useState<{ a: Approval; approve: boolean } | null>(null);
  const [note, setNote] = useState("");
  const [err, setErr] = useState<unknown>(null);
  const [msg, setMsg] = useState("");

  async function decide() {
    if (!target) return;
    const { a, approve } = target; setTarget(null); setErr(null);
    try { await (approve ? api.approve(a.id, note) : api.reject(a.id, note)); setMsg(`Approval ${shortId(a.id)} ${approve ? "approved" : "rejected"}. The agent must now execute the exact same parameters.`); setNote(""); reload(); }
    catch (e) { setErr(e); }
  }
  return (
    <>
      <PageHeader title="Approvals" sub="An approval is bound to one specific action and the hash of its exact parameters. It expires, can be used once, and is void if the parameters change.">
        <select aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)} style={{ width: 170 }}>
          <option value="PENDING">Pending</option><option value="APPROVED">Approved (unused)</option><option value="CONSUMED">Consumed</option><option value="REJECTED">Rejected</option>
          <option value="EXPIRED">Expired</option><option value="INVALIDATED">Invalidated</option><option value="">All</option></select></PageHeader>
      {!canDecide && <div className="warn">You are signed in as {user.role}. Only a REVIEWER or ADMIN can approve or reject; the server enforces this.</div>}
      {msg && <div className="note" role="status">{msg}</div>}{err != null && <ErrorBox error={err} />}
      {loading && !data ? <Spinner /> : error && !data ? <ErrorBox error={error} onRetry={reload} /> : !data || data.length === 0 ? <Empty>No {status.toLowerCase()} approvals. Create one from the <Link to="/demo">Demo Lab</Link>.</Empty> :
        data.map((a) => (
          <div className="panel" key={a.id}>
            <div className="row space"><div><strong>{a.action?.tool}:{a.action?.operation}</strong> <ClassChip c={a.action?.data_classification} />
              <div className="dim small">Approval {shortId(a.id)} - task <Link to={`/tasks/${a.task_id}`}>{shortId(a.task_id)}</Link> - requested {fmtTime(a.requested_at)} - expires {fmtTime(a.expires_at)}</div></div>
              <span className="row"><span className={`badge ${a.status === "PENDING" ? "review" : a.status === "APPROVED" || a.status === "CONSUMED" ? "allow" : "muted"}`}>{a.status}</span>
                {a.status === "PENDING" && canDecide && <><button className="btn sm primary" onClick={() => { setNote(""); setTarget({ a, approve: true }); }}>Approve</button>
                  <button className="btn sm danger" onClick={() => { setNote(""); setTarget({ a, approve: false }); }}>Reject</button></>}</span></div>
            <p style={{ marginTop: 8 }}>{a.action?.explanation}</p>
            <p className="small dim">Bound to parameter hash <span className="mono">{a.params_hash.slice(0, 16)}...</span>{a.decision_note && <> - reviewer note: {a.decision_note}</>}</p>
            {a.action && <Json value={a.action.params_sanitized} />}
          </div>))}
      {target && <ConfirmDialog title={target.approve ? "Approve this exact action?" : "Reject this action?"} confirmLabel={target.approve ? "Approve" : "Reject"} danger={!target.approve} onCancel={() => setTarget(null)} onConfirm={decide}>
        <p>{target.approve ? "The agent will be able to run this action once, with exactly these parameters, until the approval expires." : "The action will never execute."}</p>
        <label htmlFor="note" style={{ marginTop: 10 }}>Note (optional)</label><input id="note" maxLength={500} value={note} onChange={(e) => setNote(e.target.value)} /></ConfirmDialog>}
    </>
  );
}
