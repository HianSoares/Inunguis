import type { SourceTool } from "@/types/alerts";

export type LearnedRuleStatus = "pending_approval" | "active" | "expired" | "revoked";

export type RuleClassification = "benign_expected" | "false_positive";

export type AllowedTtlDays = 30 | 60 | 90;

export type GovernanceRole =
  | "soc_analyst_n1"
  | "soc_analyst_n2"
  | "detection_engineer"
  | "admin";

export interface LearnedRule {
  id: string;
  fingerprint_hash: string;
  source_tool: SourceTool;
  rule_name: string;
  pattern_summary: Record<string, unknown>;
  default_classification: RuleClassification;
  justification_template: string;
  status: LearnedRuleStatus;
  ttl_days: number;
  activated_at: string | null;
  expires_at: string | null;
  ttl_remaining_days: number | null;
  baseline_count_per_hour: number;
  spike_multiplier: number;
  spike_min_absolute: number;
  hit_count: number;
  spike_count: number;
  created_by: string;
  created_by_username: string | null;
  approved_by: string | null;
  approved_by_username: string | null;
  created_at: string;
  updated_at: string;
}

export interface LearnedRuleListResponse {
  items: LearnedRule[];
  total: number;
  limit: number;
  offset: number;
  counts_by_status: Record<string, number>;
}

export interface LearnedRuleQuery {
  status?: LearnedRuleStatus;
  source_tool?: SourceTool;
  search?: string;
  limit?: number;
  offset?: number;
}

export interface ApproveLearnedRulePayload {
  ttl_days: AllowedTtlDays;
  baseline_count_per_hour?: number;
  spike_multiplier?: number;
  spike_min_absolute?: number;
  justification?: string;
}

export interface RenewLearnedRulePayload {
  ttl_days: AllowedTtlDays;
  justification?: string;
}

export interface UpdateSpikeConfigPayload {
  baseline_count_per_hour: number;
  spike_multiplier: number;
  spike_min_absolute: number;
  justification?: string;
}

export interface RevokeLearnedRulePayload {
  justification: string;
}
