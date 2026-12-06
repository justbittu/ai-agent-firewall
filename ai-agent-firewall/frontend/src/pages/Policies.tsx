import { Fragment, useState } from "react";
import { useAuth } from "../App";
import { api, ApiError } from "../services/api";
import type { Policy } from "../types";
import { ConfirmDialog, Empty, ErrorBox, PageHeader, Spinner, fmtTime, useLoad } from "../components/ui";

const EXAMPLES: Record<string, object> = {
  HIGH_IMPACT_ACTION: { operations: ["database_reader:export_all"] },
  SUSPICIOUS_SEQUENCE: { name: "read_then_upload_then_external_email", steps: [{ tool: "file_reader", min_classification: "CONFIDENTIAL" }, { tool: "external_upload", external: true }, { tool: "email_sender", external: true }] },
  REPEATED_VIOLATIONS: { max_denied: 5 },
  SENSITIVE_EXTERNAL_TRANSFER: { min_classification: "CONFIDENTIAL", restricted_never_external: true },
  DESTINATION_ALLOWLIST: { internal_domains: ["acme-corp.example"], internal_max_classification: "CONFIDENTIAL", approved_external: [{ pattern: "@trusted-partner.example", max_classification: "INTERNAL" }] },
};

export default function Policies() {
  const { user } = useAuth();
  const isAdmin = user.role === "ADMIN";
  const { data, error, loading, reload } = useLoad(api.policies);
  const rt = useLoad(api.ruleTypes);
  const [open, setOpen] = useState<string | null>(null);
  const [draft, setDraft] = useState<{ effect: string; priority: number; enabled: boolean; description: string; config: string } | null>(null);
  const [confirm, setConfirm] = useState<{ kind: "save" | "create" } | null>(null);
  const [formError, setFormError] = useState<unknown>(null);
  const [msg, setMsg] = useState("");
  const [creating, setCreating] = useState(false);
  const [nw, setNw] = useState({ name: "", rule_type: "HIGH_IMPACT_ACTION", effect: "REVIEW", priority: 100, description: "", config: JSON.stringify(EXAMPLES.HIGH_IMPACT_ACTION, null, 2) });

  function edit(p: Policy) {
    if (open === p.id) { setOpen(null); return; }
    setOpen(p.id); setFormError(null); setMsg("");
    setDraft({ effect: p.effect, priority: p.priority, enabled: p.enabled, description: p.description, config: JSON.stringify(p.config, null, 2) });
  }
  const parse = (s: string) => { try { return JSON.parse(s); } catch { throw new ApiError(0, "JSON", "Config is not valid JSON."); } };

  async function save(p: Policy) {
    if (!draft) return;
    setConfirm(null); setFormError(null);
    try {
      await api.updatePolicy(p.id, { effect: draft.effect, priority: draft.priority, enabled: draft.enabled, description: draft.description, config: parse(draft.config) });
      setMsg(`'${p.name}' saved. The backend validated it and recorded an audit event.`); reload();
    } catch (e) { setFormError(e); }
  }
  async function create() {
    setConfirm(null); setFormError(null);
    try {
      await api.createPolicy({ name: nw.name, rule_type: nw.rule_type, effect: nw.effect, priority: nw.priority, description: nw.description, enabled: true, config: parse(nw.config) });
      setMsg(`Policy '${nw.name}' created.`); setCreating(false); reload();
    } catch (e) { setFormError(e); }
  }

  return (
    <>
      <PageHeader title="Policy Manager" sub="Rules are stored in PostgreSQL and evaluated by the backend engine. This page only sends proposed changes; the server validates them and enforces who may change what.">
        {isAdmin ? <button className="btn primary" onClick={() => { setCreating(!creating); setFormError(null); }}>{creating ? "Close form" : "New policy"}</button>
          : <span className="badge muted">Read-only: only ADMIN can change policies</span>}
      </PageHeader>
      {msg && <div className="note" role="status">{msg}</div>}
      {creating && isAdmin && (
        <div className="panel"><h2>Create policy</h2>
          <div className="form-row">
            <div><label htmlFor="nn">Name</label><input id="nn" value={nw.name} onChange={(e) => setNw({ ...nw, name: e.target.value })} /></div>
            <div><label htmlFor="nt">Rule type</label>
              <select id="nt" value={nw.rule_type} onChange={(e) => setNw({ ...nw, rule_type: e.target.value, config: JSON.stringify(EXAMPLES[e.target.value] ?? {}, null, 2) })}>
                {(rt.data ?? []).map((r) => <option key={r.rule_type}>{r.rule_type}</option>)}</select></div>
            <div><label htmlFor="ne">Effect</label><select id="ne" value={nw.effect} onChange={(e) => setNw({ ...nw, effect: e.target.value })}><option>REVIEW</option><option>BLOCK</option></select></div>
            <div><label htmlFor="np">Priority (lower runs first)</label><input id="np" type="number" min={1} max={1000} value={nw.priority} onChange={(e) => setNw({ ...nw, priority: Number(e.target.value) })} /></div>
          </div>
          <div className="form-row"><div><label htmlFor="nd">Description</label><input id="nd" value={nw.description} onChange={(e) => setNw({ ...nw, description: e.target.value })} /></div></div>
          <label htmlFor="nc">Config (JSON)</label><textarea id="nc" value={nw.config} onChange={(e) => setNw({ ...nw, config: e.target.value })} />
          {formError != null && <ErrorBox error={formError} />}
          <div className="row" style={{ marginTop: 10 }}><button className="btn primary" disabled={nw.name.length < 3} onClick={() => setConfirm({ kind: "create" })}>Create policy</button></div></div>)}
      {loading && !data ? <Spinner /> : error ? <ErrorBox error={error} onRetry={reload} /> : !data || data.length === 0 ? <Empty>No policies found. Run the seed script.</Empty> : (
        <div className="panel scroll"><table>
          <thead><tr><th>Priority</th><th>Policy</th><th>Scope / rule type</th><th>Effect</th><th>Status</th><th>Version</th></tr></thead>
          <tbody>{data.map((p) => (
            <Fragment key={p.id}>
              <tr className="click" onClick={() => edit(p)} tabIndex={0} onKeyDown={(e) => e.key === "Enter" && edit(p)}>
                <td className="mono">{p.priority}</td><td><strong>{p.name}</strong><div className="dim small">{p.description}</div></td>
                <td className="small mono">{p.rule_type}{p.locked && <div><span className="chip">core - cannot be disabled</span></div>}</td>
                <td><span className={`badge ${p.effect === "BLOCK" ? "block" : "review"}`}>{p.effect}</span></td>
                <td><span className={`badge ${p.enabled ? "allow" : "muted"}`}>{p.enabled ? "enabled" : "disabled"}</span></td>
                <td className="small">v{p.version}<div className="dim">{p.updated_by}, {fmtTime(p.updated_at)}</div></td></tr>
              {open === p.id && draft && (
                <tr><td colSpan={6}><div className="detail">
                  {!isAdmin && <div className="warn">You are signed in as {user.role}. You can read this policy but the server will refuse changes.</div>}
                  <div className="form-row">
                    <div><label htmlFor="ee">Effect</label><select id="ee" value={draft.effect} disabled={!isAdmin || (rt.data ?? []).find((r) => r.rule_type === p.rule_type)?.fixed_block} onChange={(e) => setDraft({ ...draft, effect: e.target.value })}><option>BLOCK</option><option>REVIEW</option></select></div>
                    <div><label htmlFor="ep">Priority</label><input id="ep" type="number" disabled={!isAdmin} value={draft.priority} onChange={(e) => setDraft({ ...draft, priority: Number(e.target.value) })} /></div>
                    <label className="check"><input type="checkbox" disabled={!isAdmin || p.locked} checked={draft.enabled} onChange={(e) => setDraft({ ...draft, enabled: e.target.checked })} />Enabled</label></div>
                  <div className="form-row"><div><label htmlFor="ed">Description</label><input id="ed" disabled={!isAdmin} value={draft.description} onChange={(e) => setDraft({ ...draft, description: e.target.value })} /></div></div>
                  <label htmlFor="ec">Config (JSON, validated by the backend)</label>
                  <textarea id="ec" disabled={!isAdmin} value={draft.config} onChange={(e) => setDraft({ ...draft, config: e.target.value })} />
                  {formError != null && <ErrorBox error={formError} />}
                  {isAdmin && <div className="row" style={{ marginTop: 10 }}><button className="btn primary" onClick={() => setConfirm({ kind: "save" })}>Save changes</button></div>}
                </div></td></tr>)}
            </Fragment>))}</tbody></table></div>)}
      {confirm?.kind === "save" && data && open && <ConfirmDialog title="Save policy changes?" confirmLabel="Save" onCancel={() => setConfirm(null)} onConfirm={() => save(data.find((x) => x.id === open)!)}>
        <p>This changes how the gateway decides future actions immediately. The change is validated by the server and written to the audit log.</p></ConfirmDialog>}
      {confirm?.kind === "create" && <ConfirmDialog title="Create this policy?" confirmLabel="Create" onCancel={() => setConfirm(null)} onConfirm={create}>
        <p>The policy takes effect for all new decisions as soon as the server accepts it.</p></ConfirmDialog>}
    </>
  );
}
