import type { AlertSeverity, SourceTool } from "@/types/alerts";

export type PlaybookOperator = "eq" | "neq" | "gte" | "lte" | "in" | "contains";
export type PlaybookTrigger = "on_alert_created" | "on_incident_created";
export type PlaybookRunStatus = "success" | "failed" | "simulated" | "skipped";

export interface PlaybookCondition {
  field: string;
  operator: PlaybookOperator;
  value: unknown;
}

export interface PlaybookActionSpec {
  type: string;
  params: Record<string, unknown>;
}

export interface PlaybookSummary {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  trigger: PlaybookTrigger;
  conditions: PlaybookCondition[];
  actions: PlaybookActionSpec[];
  source_file: string;
  total_runs: number;
  last_executed_at: string | null;
  last_status: PlaybookRunStatus | null;
}

export interface PlaybookRunItem {
  id: string;
  playbook_id: string;
  playbook_name: string;
  alert_id: string | null;
  incident_id: string | null;
  dry_run: boolean;
  matched: boolean;
  status: PlaybookRunStatus;
  actions_summary: Array<Record<string, unknown>>;
  executed_at: string;
  executed_by: string;
}

export interface PlaybookListResponse {
  playbooks_enabled: boolean;
  playbooks_dry_run: boolean;
  items: PlaybookSummary[];
  recent_runs: PlaybookRunItem[];
}

export interface PlaybookRunListResponse {
  items: PlaybookRunItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface SimulatedAlertMatch {
  alert_id: string;
  external_alert_id: string;
  source_tool: SourceTool;
  title: string;
  severity: AlertSeverity;
  risk_score: number;
  event_timestamp: string;
  planned_actions: string[];
}

export interface PlaybookSimulationResponse {
  playbook_id: string;
  playbook_name: string;
  days: number;
  dry_run: true;
  scanned_alerts: number;
  matched_count: number;
  planned_actions: string[];
  matched_alerts: SimulatedAlertMatch[];
}

export type ContainmentActionType = "block_ip" | "isolate_endpoint";
export type ContainmentActionStatus = "success" | "failed" | "simulated" | "blocked";

export interface ContainmentActionResponse {
  status: ContainmentActionStatus;
  action: ContainmentActionType;
  source_tool: SourceTool;
  target: string;
  http_status: number | null;
  detail: string;
  simulated: boolean;
  audited: boolean;
}
