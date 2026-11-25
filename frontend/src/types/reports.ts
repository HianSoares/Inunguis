import type { SourceTool } from "@/types/alerts";

export type TuningPriority = "high" | "medium" | "low";

export interface TuningRecommendationItem {
  source_tool: SourceTool;
  rule_id: string;
  fingerprint_hash: string;
  title: string;
  category: string;
  total_alerts: number;
  expected_baseline_count: number;
  closed_total: number;
  benign_or_fp_count: number;
  true_positive_count: number;
  noise_rate_percent: number;
  estimated_minutes_saved: number;
  estimated_hours_saved: number;
  priority: TuningPriority;
  learned_rule_id: string | null;
  learned_rule_status: string | null;
  spike_count: number;
  tuning_suggestion: string;
}

export interface SourceTuningSummary {
  source_tool: SourceTool;
  noisy_rules_count: number;
  total_alerts: number;
  expected_baseline_count: number;
  benign_or_fp_count: number;
  noise_rate_percent: number;
  estimated_minutes_saved: number;
  estimated_hours_saved: number;
}

export interface TuningReportResponse {
  generated_at: string;
  window_days: number;
  minutes_per_alert_estimate: number;
  total_noisy_rules: number;
  total_noisy_alerts: number;
  total_estimated_minutes_saved: number;
  total_estimated_hours_saved: number;
  by_source: SourceTuningSummary[];
  items: TuningRecommendationItem[];
}

export interface TuningReportQuery {
  days?: number;
  source_tool?: SourceTool;
  limit?: number;
}
