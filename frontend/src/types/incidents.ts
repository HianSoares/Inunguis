import type {
  AlertSeverity,
  AlertStatus,
  CriticalityTier,
  EntityType,
  SourceTool,
  TriageHistoryItem,
} from "@/types/alerts";

export type IncidentStatus = "open" | "in_progress" | "closed";

export interface SharedEntitySummary {
  id: string;
  entity_type: EntityType;
  entity_value: string;
  criticality_tier: CriticalityTier;
  is_correlatable: boolean;
  alert_count: number;
}

export interface IncidentTimelineAlert {
  id: string;
  source_tool: SourceTool;
  external_alert_id: string;
  title: string;
  category: string;
  severity: AlertSeverity;
  risk_score: number;
  status: AlertStatus;
  spike_detected: boolean;
  mitre_tactics: string[];
  mitre_techniques: string[];
  event_timestamp: string;
  linked_at: string;
  correlation_reason: Record<string, unknown>;
}

export interface IncidentSummary {
  id: string;
  title: string;
  status: IncidentStatus;
  risk_score_max: number;
  source_tools: SourceTool[];
  mitre_tactics: string[];
  alert_count: number;
  first_seen_at: string;
  last_seen_at: string;
  created_at: string;
  updated_at: string;
}

export interface IncidentDetail extends IncidentSummary {
  shared_entities: SharedEntitySummary[];
  alerts: IncidentTimelineAlert[];
  triage_history: TriageHistoryItem[];
}

export interface IncidentListResponse {
  items: IncidentSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface IncidentTriageResponse {
  incident: IncidentDetail;
  affected_alerts_count: number;
  triage_entries_created: number;
}

export interface IncidentListQuery {
  status?: IncidentStatus;
  source_tool?: SourceTool;
  search?: string;
  limit?: number;
  offset?: number;
}
