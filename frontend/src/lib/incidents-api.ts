import { extractApiErrorDetail } from "@/lib/alerts-api";
import { ApiClientError, resolveApiBaseUrl } from "@/lib/api-client";
import { getBearerAuthHeader } from "@/lib/auth-session";
import type {
  AlertSeverity,
  AlertStatus,
  CriticalityTier,
  EntityType,
  QueueType,
  SourceTool,
  TriageAction,
  TriageClassification,
  TriageHistoryItem,
  TriageRequestPayload,
} from "@/types/alerts";
import type {
  IncidentDetail,
  IncidentListQuery,
  IncidentListResponse,
  IncidentStatus,
  IncidentSummary,
  IncidentTimelineAlert,
  IncidentTriageResponse,
  SharedEntitySummary,
} from "@/types/incidents";

const INCIDENTS_TIMEOUT_MS = 10000;

const INCIDENT_STATUSES: ReadonlySet<string> = new Set<IncidentStatus>([
  "open",
  "in_progress",
  "closed",
]);
const SOURCE_TOOLS: ReadonlySet<string> = new Set<SourceTool>([
  "qradar",
  "trend_vision_one",
  "wazuh",
]);
const ALERT_SEVERITIES: ReadonlySet<string> = new Set<AlertSeverity>([
  "critical",
  "high",
  "medium",
  "low",
  "info",
]);
const ALERT_STATUSES: ReadonlySet<string> = new Set<AlertStatus>([
  "open",
  "in_progress",
  "closed",
  "reopened",
]);
const ENTITY_TYPES: ReadonlySet<string> = new Set<EntityType>([
  "ip",
  "hostname",
  "user",
  "hash_sha256",
  "hash_md5",
  "domain",
  "url",
  "process",
]);
const CRITICALITY_TIERS: ReadonlySet<string> = new Set<CriticalityTier>([
  "tier_0",
  "tier_1",
  "tier_2",
  "tier_3",
  "unknown",
]);
const QUEUE_TYPES: ReadonlySet<string> = new Set<QueueType>(["triage", "expected_baseline"]);
const TRIAGE_ACTIONS: ReadonlySet<string> = new Set<TriageAction>([
  "claim",
  "close",
  "reopen",
  "escalate",
]);
const TRIAGE_CLASSIFICATIONS: ReadonlySet<string> = new Set<TriageClassification>([
  "true_positive",
  "benign_expected",
  "false_positive",
  "inconclusive",
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isInSet<T extends string>(value: unknown, allowed: ReadonlySet<string>): value is T {
  return typeof value === "string" && allowed.has(value);
}

function isSharedEntitySummary(value: unknown): value is SharedEntitySummary {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.id === "string" &&
    isInSet<EntityType>(value.entity_type, ENTITY_TYPES) &&
    typeof value.entity_value === "string" &&
    isInSet<CriticalityTier>(value.criticality_tier, CRITICALITY_TIERS) &&
    typeof value.is_correlatable === "boolean" &&
    typeof value.alert_count === "number"
  );
}

function isTimelineAlert(value: unknown): value is IncidentTimelineAlert {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.id === "string" &&
    isInSet<SourceTool>(value.source_tool, SOURCE_TOOLS) &&
    typeof value.external_alert_id === "string" &&
    typeof value.title === "string" &&
    typeof value.category === "string" &&
    isInSet<AlertSeverity>(value.severity, ALERT_SEVERITIES) &&
    typeof value.risk_score === "number" &&
    isInSet<AlertStatus>(value.status, ALERT_STATUSES) &&
    typeof value.spike_detected === "boolean" &&
    isStringArray(value.mitre_tactics) &&
    isStringArray(value.mitre_techniques) &&
    typeof value.event_timestamp === "string" &&
    typeof value.linked_at === "string" &&
    isRecord(value.correlation_reason)
  );
}

function isTriageHistoryItem(value: unknown): value is TriageHistoryItem {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.id === "string" &&
    isNullableString(value.alert_id) &&
    isNullableString(value.incident_id) &&
    typeof value.analyst_id === "string" &&
    isNullableString(value.analyst_username) &&
    isInSet<TriageAction>(value.action, TRIAGE_ACTIONS) &&
    (value.classification === null ||
      isInSet<TriageClassification>(value.classification, TRIAGE_CLASSIFICATIONS)) &&
    typeof value.justification === "string" &&
    (value.previous_queue === null || isInSet<QueueType>(value.previous_queue, QUEUE_TYPES)) &&
    (value.new_queue === null || isInSet<QueueType>(value.new_queue, QUEUE_TYPES)) &&
    typeof value.created_at === "string"
  );
}

export function isIncidentSummary(value: unknown): value is IncidentSummary {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.id === "string" &&
    typeof value.title === "string" &&
    isInSet<IncidentStatus>(value.status, INCIDENT_STATUSES) &&
    typeof value.risk_score_max === "number" &&
    Array.isArray(value.source_tools) &&
    value.source_tools.every((item) => isInSet<SourceTool>(item, SOURCE_TOOLS)) &&
    isStringArray(value.mitre_tactics) &&
    typeof value.alert_count === "number" &&
    typeof value.first_seen_at === "string" &&
    typeof value.last_seen_at === "string" &&
    typeof value.created_at === "string" &&
    typeof value.updated_at === "string"
  );
}

export function isIncidentDetail(value: unknown): value is IncidentDetail {
  if (!isIncidentSummary(value) || !isRecord(value)) {
    return false;
  }
  return (
    Array.isArray(value.shared_entities) &&
    value.shared_entities.every(isSharedEntitySummary) &&
    Array.isArray(value.alerts) &&
    value.alerts.every(isTimelineAlert) &&
    Array.isArray(value.triage_history) &&
    value.triage_history.every(isTriageHistoryItem)
  );
}

export function isIncidentListResponse(value: unknown): value is IncidentListResponse {
  if (!isRecord(value)) {
    return false;
  }
  return (
    Array.isArray(value.items) &&
    value.items.every(isIncidentSummary) &&
    typeof value.total === "number" &&
    typeof value.limit === "number" &&
    typeof value.offset === "number"
  );
}

export function isIncidentTriageResponse(value: unknown): value is IncidentTriageResponse {
  if (!isRecord(value)) {
    return false;
  }
  return (
    isIncidentDetail(value.incident) &&
    typeof value.affected_alerts_count === "number" &&
    typeof value.triage_entries_created === "number"
  );
}

async function requestJson<T>(
  path: string,
  options: {
    method: "GET" | "POST";
    body?: string;
    signal?: AbortSignal;
    validator: (value: unknown) => value is T;
    endpointLabel: string;
  },
): Promise<T> {
  const baseUrl = resolveApiBaseUrl();
  const timeoutController = new AbortController();
  const timeoutId = setTimeout(() => timeoutController.abort(), INCIDENTS_TIMEOUT_MS);

  const forwardAbort = (): void => {
    timeoutController.abort();
  };

  if (options.signal) {
    if (options.signal.aborted) {
      clearTimeout(timeoutId);
      throw new ApiClientError("Requisição cancelada pelo cliente.");
    }
    options.signal.addEventListener("abort", forwardAbort, { once: true });
  }

  try {
    const headers: Record<string, string> = {
      Accept: "application/json",
      ...getBearerAuthHeader(),
    };
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }

    const response = await fetch(`${baseUrl}${path}`, {
      method: options.method,
      headers,
      body: options.body,
      cache: "no-store",
      signal: timeoutController.signal,
    });

    let rawJson: unknown = null;
    try {
      rawJson = await response.json();
    } catch {
      if (!response.ok) {
        throw new ApiClientError(
          `Erro HTTP ${response.status} ao consultar ${options.endpointLabel}.`,
          response.status,
        );
      }
      throw new ApiClientError(
        `Falha ao interpretar JSON retornado por ${options.endpointLabel}.`,
        response.status,
      );
    }

    if (!response.ok) {
      const detail = extractApiErrorDetail(rawJson);
      throw new ApiClientError(
        detail ?? `Erro HTTP ${response.status} em ${options.endpointLabel}.`,
        response.status,
      );
    }

    if (!options.validator(rawJson)) {
      throw new ApiClientError(
        `Contrato de resposta inválido retornado por ${options.endpointLabel}.`,
        response.status,
      );
    }

    return rawJson;
  } catch (err: unknown) {
    if (err instanceof ApiClientError) {
      throw err;
    }
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new ApiClientError(
        `Tempo limite excedido ao comunicar com ${options.endpointLabel}.`,
      );
    }
    throw new ApiClientError(
      "Não foi possível conectar à API FastAPI. Verifique se o backend está em execução.",
    );
  } finally {
    clearTimeout(timeoutId);
    if (options.signal) {
      options.signal.removeEventListener("abort", forwardAbort);
    }
  }
}

export async function fetchIncidents(
  query: IncidentListQuery = {},
  signal?: AbortSignal,
): Promise<IncidentListResponse> {
  const params = new URLSearchParams();
  if (query.status) {
    params.set("status", query.status);
  }
  if (query.source_tool) {
    params.set("source_tool", query.source_tool);
  }
  if (query.search && query.search.trim().length > 0) {
    params.set("search", query.search.trim());
  }
  if (query.limit !== undefined) {
    params.set("limit", String(query.limit));
  }
  if (query.offset !== undefined) {
    params.set("offset", String(query.offset));
  }

  const queryString = params.toString();
  const path = queryString ? `/api/v1/incidents?${queryString}` : "/api/v1/incidents";

  return requestJson<IncidentListResponse>(path, {
    method: "GET",
    signal,
    validator: isIncidentListResponse,
    endpointLabel: "/api/v1/incidents",
  });
}

export async function fetchIncidentDetail(
  incidentId: string,
  signal?: AbortSignal,
): Promise<IncidentDetail> {
  const encodedId = encodeURIComponent(incidentId);
  return requestJson<IncidentDetail>(`/api/v1/incidents/${encodedId}`, {
    method: "GET",
    signal,
    validator: isIncidentDetail,
    endpointLabel: `/api/v1/incidents/${encodedId}`,
  });
}

export async function submitIncidentTriage(
  incidentId: string,
  payload: TriageRequestPayload,
  signal?: AbortSignal,
): Promise<IncidentTriageResponse> {
  const encodedId = encodeURIComponent(incidentId);
  return requestJson<IncidentTriageResponse>(`/api/v1/incidents/${encodedId}/triage`, {
    method: "POST",
    body: JSON.stringify(payload),
    signal,
    validator: isIncidentTriageResponse,
    endpointLabel: `/api/v1/incidents/${encodedId}/triage`,
  });
}
