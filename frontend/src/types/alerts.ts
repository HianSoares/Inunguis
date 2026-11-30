export type SourceTool = "qradar" | "trend_vision_one" | "wazuh";

export type AlertSeverity = "critical" | "high" | "medium" | "low" | "info";

export type QueueType = "triage" | "expected_baseline";

export type AlertStatus = "open" | "in_progress" | "closed" | "reopened";

export type AlertStatusFilter = AlertStatus | "active";

export type EntityType =
  | "ip"
  | "hostname"
  | "user"
  | "hash_sha256"
  | "hash_md5"
  | "domain"
  | "url"
  | "process";

export type CriticalityTier = "tier_0" | "tier_1" | "tier_2" | "tier_3" | "unknown";

export type TriageAction = "claim" | "close" | "reopen" | "escalate";

export type TriageClassification =
  | "true_positive"
  | "benign_expected"
  | "false_positive"
  | "inconclusive";

export interface AlertEntitySummary {
  id: string;
  entity_type: EntityType;
  entity_value: string;
  criticality_tier: CriticalityTier;
  is_correlatable: boolean;
  role: string;
}

export interface TriageHistoryItem {
  id: string;
  alert_id: string | null;
  incident_id: string | null;
  analyst_id: string;
  analyst_username: string | null;
  action: TriageAction;
  classification: TriageClassification | null;
  justification: string;
  previous_queue: QueueType | null;
  new_queue: QueueType | null;
  created_at: string;
}

export interface AlertSummary {
  id: string;
  source_tool: SourceTool;
  external_alert_id: string;
  rule_id: string | null;
  title: string;
  category: string;
  severity: AlertSeverity;
  risk_score: number;
  queue_type: QueueType;
  status: AlertStatus;
  spike_detected: boolean;
  matched_rule_id: string | null;
  matched_rule_name: string | null;
  matched_rule_expires_at: string | null;
  matched_rule_ttl_remaining_days: number | null;
  mitre_tactics: string[];
  mitre_techniques: string[];
  event_timestamp: string;
  ingested_at: string;
  closed_at: string | null;
}

export type IocVerdict = "malicious" | "suspicious" | "benign" | "clean" | "skipped";

export interface AbuseIpdbSummary {
  status?: string;
  abuse_confidence_score?: number;
  total_reports?: number;
  country_code?: string | null;
  isp?: string | null;
  cached?: boolean;
}

export interface VirusTotalSummary {
  status?: string;
  malicious?: number;
  suspicious?: number;
  harmless?: number;
  undetected?: number;
  total_engines?: number;
  cached?: boolean;
}

export interface GreyNoiseSummary {
  status?: string;
  noise?: boolean;
  riot?: boolean;
  classification?: string;
  name?: string | null;
  cached?: boolean;
}

export interface ThreatIntelIocResult {
  entity_type: string;
  value: string;
  verdict: IocVerdict;
  skipped_reason?: string | null;
  providers: {
    abuseipdb?: AbuseIpdbSummary;
    virustotal?: VirusTotalSummary;
    greynoise?: GreyNoiseSummary;
  };
}

export interface ThreatIntelContextBlock {
  enabled?: boolean;
  bonus_score?: number;
  reasons?: string[];
  iocs?: ThreatIntelIocResult[];
}

export interface AdIdentityContext {
  query: string;
  entity_type: "user" | "hostname";
  found: boolean;
  sam_account_name: string | null;
  display_name: string | null;
  department: string | null;
  title: string | null;
  enabled: boolean | null;
  is_privileged: boolean;
  matched_privileged_groups: string[];
  ou: string | null;
  cached?: boolean;
}

export interface AdContextBlock {
  enabled?: boolean;
  configured?: boolean;
  bonus_score?: number;
  reasons?: string[];
  identities?: AdIdentityContext[];
}

export interface AlertEnrichmentContext {
  enriched_at?: string;
  threat_intel?: ThreatIntelContextBlock;
  ad_context?: AdContextBlock;
  risk_factors?: string[];
}

export interface AlertDetail extends AlertSummary {
  fingerprint_hash: string;
  description: string | null;
  base_severity_score: number;
  asset_criticality_score: number;
  correlation_bonus_score: number;
  historical_factor_score: number;
  enrichment_bonus_score?: number;
  enrichment_context?: AlertEnrichmentContext;
  normalized_ocsf: Record<string, unknown>;
  raw_payload: Record<string, unknown>;
  entities: AlertEntitySummary[];
  triage_history: TriageHistoryItem[];
}

export interface AlertEnrichmentResponse {
  alert: AlertDetail;
  risk_score_before: number;
  risk_score_after: number;
  enrichment_bonus_score: number;
  threat_intel_enabled: boolean;
  ad_enrichment_enabled: boolean;
}

export interface AlertListResponse {
  items: AlertSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface TriageRequestPayload {
  action: TriageAction;
  classification?: TriageClassification | null;
  justification: string;
  sync_to_source?: boolean;
}

export interface CloseAlertRequestPayload {
  classification: TriageClassification;
  justification: string;
  sync_to_source?: boolean;
}

export interface WritebackResult {
  status: "success" | "failed" | "skipped";
  source_tool: SourceTool;
  external_alert_id: string;
  http_status: number | null;
  detail: string;
}

export interface ReopenAlertPayload {
  justification: string;
}

export interface TriageResponse {
  alert: AlertDetail;
  triage_entry: TriageHistoryItem;
  writeback_result?: WritebackResult | null;
}

export interface AlertListQuery {
  queue_type?: QueueType;
  severity?: AlertSeverity;
  source_tool?: SourceTool;
  status?: AlertStatusFilter;
  search?: string;
  limit?: number;
  offset?: number;
}

export interface SimilarAlertItem {
  alert_id: string;
  external_alert_id: string;
  source_tool: SourceTool;
  title: string;
  category: string;
  severity: AlertSeverity;
  risk_score: number;
  similarity_score: number;
  classification: TriageClassification;
  justification: string;
  analyst_username: string | null;
  analyst_display_name: string | null;
  triaged_at: string;
  event_timestamp: string;
  id?: string | null;
  external_id?: string | null;
  resolution?: TriageClassification | null;
  closing_note?: string | null;
  closed_by?: string | null;
  closed_at?: string | null;
  match_type?: "vector" | "heuristic";
}

export interface SimilarAlertsResponse {
  alert_id: string;
  model_name: string;
  match_type?: "vector" | "heuristic" | "none";
  items: SimilarAlertItem[];
  total: number;
  layer2_soft_reduction_eligible: boolean;
  matching_benign_count: number;
}

export interface SimilarAlertsQuery {
  limit?: number;
  min_similarity?: number;
}
