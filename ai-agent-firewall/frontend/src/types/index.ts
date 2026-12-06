export type Decision = "ALLOW" | "REVIEW" | "BLOCK";
export type Role = "ANALYST" | "REVIEWER" | "ADMIN" | "AGENT";

export interface User { id: string; username: string; display_name: string; role: Role; max_classification: string; allowed_tools: string[]; }
export interface PolicyCheck { policy_name: string; rule_type: string; priority: number; status: "PASS" | "FAIL" | "DISABLED"; effect: string | null; reason_code: string | null; message: string; }
export interface Action {
  id: string; task_id: string; tool: string; operation: string; origin: string; params_sanitized: Record<string, unknown>;
  resources: { id: string; kind: string; classification: string | null }[]; data_classification: string | null;
  destination: string | null; destination_external: boolean | null; decision: Decision; reason_code: string; matched_policy: string | null;
  explanation: string; risk_score: number; risk_factors: string[]; policy_checks: PolicyCheck[]; status: string; executed: boolean;
  execution_summary: Record<string, unknown> | null; created_at: string; executed_at: string | null; approval_id: string | null;
}
export interface Task {
  id: string; user_id: string; agent_id: string; description: string; permitted_operations: string[]; permitted_resources: string[];
  permitted_destinations: string[]; max_classification: string; status: string; flags: Record<string, unknown>;
  created_at: string; expires_at: string | null; user_name: string | null; agent_name: string | null; action_counts: Record<string, number>;
}
export interface AuditEvent {
  id: number; created_at: string; event_type: string; task_id: string | null; action_id: string | null; actor_name: string | null;
  actor_kind: string | null; tool: string | null; params_sanitized: Record<string, unknown> | null; resource_classification: string | null;
  destination: string | null; decision: Decision | null; reason_code: string | null; matched_policy: string | null; message: string;
  details: Record<string, unknown> | null;
}
export interface Policy {
  id: string; name: string; description: string; rule_type: string; effect: "BLOCK" | "REVIEW"; priority: number; enabled: boolean;
  locked: boolean; config: Record<string, unknown>; version: number; updated_at: string; updated_by: string;
}
export interface RuleType { rule_type: string; summary: string; fixed_block: boolean; }
export interface Approval {
  id: string; action_id: string; task_id: string; status: string; params_hash: string; requested_at: string; expires_at: string;
  reviewer_id: string | null; decided_at: string | null; decision_note: string | null; consumed_at: string | null; action: Action | null;
}
export interface Overview {
  decisions: Record<Decision, number>; actions_executed: number; pending_approvals: number; tasks_total: number; tasks_active: number;
  audit_events: number; side_effects: { emails_sent: number; uploads_created: number; reads_performed: number };
  recent_events: AuditEvent[]; recent_tasks: Task[];
}
export interface Step {
  label: string; tool: string; requested_params: Record<string, unknown>; side_effect_delta: Record<string, number>; side_effect_occurred: boolean;
  note: string; expected: Record<string, unknown>; result_preview: Record<string, unknown> | null; decision: Decision | null; reason_code: string | null;
  decision_reason_code: string | null; matched_policy: string | null; explanation: string; policy_checks: PolicyCheck[];
  data_classification: string | null; destination: string | null; status: string; executed: boolean; risk_score: number | null;
  error: { code: string; message: string } | null;
  audit_events: { id: number; event_type: string; decision: string | null; reason_code: string | null; message: string; created_at: string }[];
  passed: boolean;
}
export interface ScenarioResult {
  scenario_id: string; title: string; description: string; task_id: string; original_task: string;
  task_scope: { operations: string[]; resources: string[]; destinations: string[]; max_classification: string };
  steps: Step[]; passed: boolean; side_effects_total: Record<string, number>; notes: string[]; agent_output?: string;
}
export interface ScenarioInfo { id: string; title: string; description: string; }
