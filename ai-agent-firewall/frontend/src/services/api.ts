import type { Action, Approval, AuditEvent, Overview, Policy, RuleType, ScenarioInfo, ScenarioResult, Task, User } from "../types";

const TOKEN_KEY = "firewall_token";   // sessionStorage: cleared when the tab closes (demo-grade auth)
export const getToken = () => sessionStorage.getItem(TOKEN_KEY);
export const setToken = (t: string | null) => (t ? sessionStorage.setItem(TOKEN_KEY, t) : sessionStorage.removeItem(TOKEN_KEY));

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public details: Record<string, unknown> = {}) { super(message); }
  get fields(): string[] { return Array.isArray(this.details.fields) ? (this.details.fields as string[]) : []; }
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const token = getToken();
  if (token) headers["Authorization"] = `Bearer ${token}`;
  let res: Response;
  try {
    res = await fetch(`/api${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch {
    throw new ApiError(0, "NETWORK", "Cannot reach the backend. Is the FastAPI server running on port 8000?");
  }
  if (res.status === 401 && token) window.dispatchEvent(new Event("auth-expired"));
  const text = await res.text();
  const data = text ? JSON.parse(text) : null;
  if (!res.ok) {
    const e = data?.error;
    throw new ApiError(res.status, e?.code ?? "ERROR", e?.message ?? `Request failed (${res.status})`, e?.details ?? {});
  }
  return data as T;
}

const qs = (p: Record<string, string | number | undefined>) => {
  const u = new URLSearchParams();
  Object.entries(p).forEach(([k, v]) => { if (v !== undefined && v !== "") u.set(k, String(v)); });
  const s = u.toString();
  return s ? `?${s}` : "";
};

export const api = {
  login: (username: string, password: string) => request<{ access_token: string; user: User }>("POST", "/auth/login", { username, password }),
  me: () => request<User>("GET", "/auth/me"),
  overview: () => request<Overview>("GET", "/stats/overview"),
  tasks: () => request<Task[]>("GET", "/tasks"),
  task: (id: string) => request<{ task: Task; actions: Action[]; audit_events: AuditEvent[] }>("GET", `/tasks/${id}`),
  createTask: (b: unknown) => request<Task>("POST", "/tasks", b),
  actions: (p: { decision?: string; limit?: number }) => request<Action[]>("GET", `/actions${qs(p)}`),
  audit: (p: Record<string, string | number | undefined>) => request<{ items: AuditEvent[]; total: number }>("GET", `/audit${qs(p)}`),
  policies: () => request<Policy[]>("GET", "/policies"),
  ruleTypes: () => request<RuleType[]>("GET", "/policies/rule-types"),
  createPolicy: (b: unknown) => request<Policy>("POST", "/policies", b),
  updatePolicy: (id: string, b: unknown) => request<Policy>("PATCH", `/policies/${id}`, b),
  approvals: (status?: string) => request<Approval[]>("GET", `/approvals${qs({ status })}`),
  approve: (id: string, note: string) => request<Approval>("POST", `/approvals/${id}/approve`, { note: note || null }),
  reject: (id: string, note: string) => request<Approval>("POST", `/approvals/${id}/reject`, { note: note || null }),
  scenarios: () => request<ScenarioInfo[]>("GET", "/demo/scenarios"),
  runScenario: (id: string) => request<ScenarioResult>("POST", `/demo/run/${id}`),
  pendingReview: () => request<{ task_id: string; action_id: string; approval_id: string; message: string }>("POST", "/demo/pending-review"),
};
