import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { ApiError } from "../services/api";
import type { Action, Decision } from "../types";

export const fmtTime = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : "-");
export const shortId = (id: string) => id.slice(0, 8);

export function DecisionBadge({ decision }: { decision: Decision | null | undefined }) {
  if (!decision) return <span className="badge muted">no decision</span>;
  return <span className={`badge ${decision.toLowerCase()}`}>{decision}</span>;
}

/** Makes the difference between "requested" and "really executed" impossible to miss. */
export function ExecutionBadge({ a }: { a: Pick<Action, "decision" | "executed" | "status"> }) {
  if (a.executed) return <span className="badge allow">Executed</span>;
  if (a.status === "PENDING_REVIEW" || a.status === "APPROVED") return <span className="badge review">Not executed - awaiting {a.status === "APPROVED" ? "execution" : "approval"}</span>;
  if (a.status === "AUTHORIZED") return <span className="badge muted">Authorized - not yet executed</span>;
  return <span className="badge muted">Not executed ({a.status.toLowerCase()})</span>;
}

export function Spinner({ label = "Loading..." }: { label?: string }) { return <div className="state" role="status"><span className="spin" />{label}</div>; }
export function Empty({ children }: { children: ReactNode }) { return <div className="state empty">{children}</div>; }
export function ErrorBox({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const e = error instanceof ApiError ? error : null;
  return (
    <div className="state error" role="alert">
      <strong>{e ? e.message : "Something went wrong."}</strong>
      {e && e.fields.length > 0 && <ul>{e.fields.map((f) => <li key={f}>{f}</li>)}</ul>}
      {onRetry && <button className="btn" onClick={onRetry}>Retry</button>}
    </div>
  );
}

export function Json({ value }: { value: unknown }) { return <pre className="json">{JSON.stringify(value, null, 2)}</pre>; }

export function PageHeader({ title, sub, children }: { title: string; sub?: string; children?: ReactNode }) {
  return <header className="page-head"><div><h1>{title}</h1>{sub && <p>{sub}</p>}</div><div className="head-actions">{children}</div></header>;
}

export function ConfirmDialog({ title, children, confirmLabel, danger, onConfirm, onCancel }:
  { title: string; children: ReactNode; confirmLabel: string; danger?: boolean; onConfirm: () => void; onCancel: () => void }) {
  const ref = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    ref.current?.focus();
    const k = (e: KeyboardEvent) => e.key === "Escape" && onCancel();
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [onCancel]);
  return (
    <div className="overlay" role="dialog" aria-modal="true" aria-label={title}>
      <div className="dialog">
        <h2>{title}</h2><div className="dialog-body">{children}</div>
        <div className="dialog-actions">
          <button className="btn" ref={ref} onClick={onCancel}>Cancel</button>
          <button className={`btn ${danger ? "danger" : "primary"}`} onClick={onConfirm}>{confirmLabel}</button>
        </div>
      </div>
    </div>
  );
}

/** Fetch + optional polling. Keeps the last good data visible while refreshing. */
export function useLoad<T>(fn: () => Promise<T>, deps: unknown[] = [], intervalMs?: number, paused = false) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const run = useCallback(async () => {
    try { setData(await fn()); setError(null); } catch (e) { setError(e); } finally { setLoading(false); }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  useEffect(() => { setLoading(true); run(); }, [run]);
  useEffect(() => {
    if (!intervalMs || paused) return;
    const t = setInterval(run, intervalMs);
    return () => clearInterval(t);
  }, [run, intervalMs, paused]);
  return { data, error, loading, reload: run };
}

export function ClassChip({ c }: { c: string | null | undefined }) { return c ? <span className={`chip cls-${c.toLowerCase()}`}>{c}</span> : <span className="chip">none</span>; }
