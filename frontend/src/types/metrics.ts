import type { AlertSeverity, SourceTool } from "@/types/alerts";

export interface SourceMetricsItem {
  source_tool: SourceTool;
  total_alerts: number;
  open_alerts: number;
  closed_alerts: number;
  false_positive_count: number;
  false_positive_rate_pct: number;
}

export interface SeverityMetricsItem {
  severity: AlertSeverity;
  count: number;
}

export interface AnalystProductivityItem {
  analyst_id: string | null;
  username: string;
  display_name: string;
  claimed_count: number;
  closed_count: number;
  total_actions: number;
}

export interface NoisyRuleMetricsItem {
  source_tool: SourceTool;
  rule_id: string;
  title: string;
  total_alerts: number;
  noisy_closures: number;
  false_positive_rate_pct: number;
}

export interface SocMetricsResponse {
  days: number;
  generated_at: string;
  total_alerts: number;
  open_alerts: number;
  closed_alerts: number;
  mtta_minutes: number | null;
  mttr_minutes: number | null;
  false_positive_rate_pct: number;
  auto_closed_count: number;
  by_source: SourceMetricsItem[];
  by_severity: SeverityMetricsItem[];
  by_analyst: AnalystProductivityItem[];
  top_noisy_rules: NoisyRuleMetricsItem[];
}
