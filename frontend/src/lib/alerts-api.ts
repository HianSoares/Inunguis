import { ApiClientError, resolveApiBaseUrl } from "@/lib/api-client";
import { getBearerAuthHeader } from "@/lib/auth-session";
import type {
  AlertDetail,
  AlertEnrichmentResponse,
  AlertEntitySummary,
  AlertListQuery,
  AlertListResponse,
  AlertSeverity,
  AlertStatus,
  AlertSummary,
  CloseAlertRequestPayload,
  CriticalityTier,
  EntityType,
  QueueType,
  ReopenAlertPayload,
  SimilarAlertItem,
  SimilarAlertsQuery,
  SimilarAlertsResponse,
  SourceTool,
  TriageAction,
  TriageClassification,
  TriageHistoryItem,
  TriageRequestPayload,
  TriageResponse,
  WritebackResult,
} from "@/types/alerts";

const ALERTS_TIMEOUT_MS = 10000;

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
const QUEUE_TYPES: ReadonlySet<string> = new Set<QueueType>(["triage", "expected_baseline"]);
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

function isAlertEntitySummary(value: unknown): value is AlertEntitySummary {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.id === "string" &&
    isInSet<EntityType>(value.entity_type, ENTITY_TYPES) &&
    typeof value.entity_value === "string" &&
    isInSet<CriticalityTier>(value.criticality_tier, CRITICALITY_TIERS) &&
    typeof value.is_correlatable === "boolean" &&
    typeof value.role === "string"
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

export function isAlertSummary(value: unknown): value is AlertSummary {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.id === "string" &&
    isInSet<SourceTool>(value.source_tool, SOURCE_TOOLS) &&
    typeof value.external_alert_id === "string" &&
    isNullableString(value.rule_id) &&
    typeof value.title === "string" &&
    typeof value.category === "string" &&
    isInSet<AlertSeverity>(value.severity, ALERT_SEVERITIES) &&
    typeof value.risk_score === "number" &&
    isInSet<QueueType>(value.queue_type, QUEUE_TYPES) &&
    isInSet<AlertStatus>(value.status, ALERT_STATUSES) &&
    typeof value.spike_detected === "boolean" &&
    isNullableString(value.matched_rule_id) &&
    isNullableString(value.matched_rule_name) &&
    isNullableString(value.matched_rule_expires_at) &&
    (value.matched_rule_ttl_remaining_days === null ||
      typeof value.matched_rule_ttl_remaining_days === "number") &&
    isStringArray(value.mitre_tactics) &&
    isStringArray(value.mitre_techniques) &&
    typeof value.event_timestamp === "string" &&
    typeof value.ingested_at === "string" &&
    isNullableString(value.closed_at)
  );
}

export function isAlertDetail(value: unknown): value is AlertDetail {
  if (!isAlertSummary(value) || !isRecord(value)) {
    return false;
  }
  return (
    typeof value.fingerprint_hash === "string" &&
    isNullableString(value.description) &&
    typeof value.base_severity_score === "number" &&
    typeof value.asset_criticality_score === "number" &&
    typeof value.correlation_bonus_score === "number" &&
    typeof value.historical_factor_score === "number" &&
    (value.enrichment_bonus_score === undefined ||
      typeof value.enrichment_bonus_score === "number") &&
    (value.enrichment_context === undefined || isRecord(value.enrichment_context)) &&
    isRecord(value.normalized_ocsf) &&
    isRecord(value.raw_payload) &&
    Array.isArray(value.entities) &&
    value.entities.every(isAlertEntitySummary) &&
    Array.isArray(value.triage_history) &&
    value.triage_history.every(isTriageHistoryItem)
  );
}

export function isAlertEnrichmentResponse(
  value: unknown,
): value is AlertEnrichmentResponse {
  if (!isRecord(value)) {
    return false;
  }
  return (
    isAlertDetail(value.alert) &&
    typeof value.risk_score_before === "number" &&
    typeof value.risk_score_after === "number" &&
    typeof value.enrichment_bonus_score === "number" &&
    typeof value.threat_intel_enabled === "boolean" &&
    typeof value.ad_enrichment_enabled === "boolean"
  );
}

export function isAlertListResponse(value: unknown): value is AlertListResponse {
  if (!isRecord(value)) {
    return false;
  }
  return (
    Array.isArray(value.items) &&
    value.items.every(isAlertSummary) &&
    typeof value.total === "number" &&
    typeof value.limit === "number" &&
    typeof value.offset === "number"
  );
}

function isWritebackResult(value: unknown): value is WritebackResult {
  if (!isRecord(value)) {
    return false;
  }
  return (
    (value.status === "success" || value.status === "failed" || value.status === "skipped") &&
    isInSet<SourceTool>(value.source_tool, SOURCE_TOOLS) &&
    typeof value.external_alert_id === "string" &&
    (value.http_status === null || typeof value.http_status === "number") &&
    typeof value.detail === "string"
  );
}

export function isTriageResponse(value: unknown): value is TriageResponse {
  if (!isRecord(value)) {
    return false;
  }
  return (
    isAlertDetail(value.alert) &&
    isTriageHistoryItem(value.triage_entry) &&
    (value.writeback_result === undefined ||
      value.writeback_result === null ||
      isWritebackResult(value.writeback_result))
  );
}

export function isSimilarAlertItem(value: unknown): value is SimilarAlertItem {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.alert_id === "string" &&
    typeof value.external_alert_id === "string" &&
    isInSet<SourceTool>(value.source_tool, SOURCE_TOOLS) &&
    typeof value.title === "string" &&
    typeof value.category === "string" &&
    isInSet<AlertSeverity>(value.severity, ALERT_SEVERITIES) &&
    typeof value.risk_score === "number" &&
    typeof value.similarity_score === "number" &&
    isInSet<TriageClassification>(value.classification, TRIAGE_CLASSIFICATIONS) &&
    typeof value.justification === "string" &&
    isNullableString(value.analyst_username) &&
    isNullableString(value.analyst_display_name) &&
    typeof value.triaged_at === "string" &&
    typeof value.event_timestamp === "string"
  );
}

export function isSimilarAlertsResponse(value: unknown): value is SimilarAlertsResponse {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.alert_id === "string" &&
    typeof value.model_name === "string" &&
    Array.isArray(value.items) &&
    value.items.every(isSimilarAlertItem) &&
    typeof value.total === "number" &&
    typeof value.layer2_soft_reduction_eligible === "boolean" &&
    typeof value.matching_benign_count === "number"
  );
}

export function extractApiErrorDetail(raw: unknown): string | null {
  if (!isRecord(raw)) {
    return null;
  }
  if (typeof raw.detail === "string" && raw.detail.trim().length > 0) {
    return raw.detail.trim();
  }
  if (Array.isArray(raw.detail) && raw.detail.length > 0) {
    const first = raw.detail[0];
    if (isRecord(first) && typeof first.msg === "string") {
      return first.msg;
    }
  }
  return null;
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
  const timeoutId = setTimeout(() => timeoutController.abort(), ALERTS_TIMEOUT_MS);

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

export async function fetchAlerts(
  query: AlertListQuery = {},
  signal?: AbortSignal,
): Promise<AlertListResponse> {
  const params = new URLSearchParams();
  if (query.queue_type) {
    params.set("queue_type", query.queue_type);
  }
  if (query.severity) {
    params.set("severity", query.severity);
  }
  if (query.source_tool) {
    params.set("source_tool", query.source_tool);
  }
  if (query.status) {
    params.set("status", query.status);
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
  const path = queryString ? `/api/v1/alerts?${queryString}` : "/api/v1/alerts";

  return requestJson<AlertListResponse>(path, {
    method: "GET",
    signal,
    validator: isAlertListResponse,
    endpointLabel: "/api/v1/alerts",
  });
}

export async function fetchExpectedAlerts(
  query: Omit<AlertListQuery, "queue_type"> = {},
  signal?: AbortSignal,
): Promise<AlertListResponse> {
  const params = new URLSearchParams();
  if (query.severity) {
    params.set("severity", query.severity);
  }
  if (query.source_tool) {
    params.set("source_tool", query.source_tool);
  }
  if (query.status) {
    params.set("status", query.status);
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
  const path = queryString
    ? `/api/v1/alerts/expected?${queryString}`
    : "/api/v1/alerts/expected";

  return requestJson<AlertListResponse>(path, {
    method: "GET",
    signal,
    validator: isAlertListResponse,
    endpointLabel: "/api/v1/alerts/expected",
  });
}

export async function fetchAlertDetail(
  alertId: string,
  signal?: AbortSignal,
): Promise<AlertDetail> {
  const encodedId = encodeURIComponent(alertId);
  return requestJson<AlertDetail>(`/api/v1/alerts/${encodedId}`, {
    method: "GET",
    signal,
    validator: isAlertDetail,
    endpointLabel: `/api/v1/alerts/${encodedId}`,
  });
}

export async function submitAlertTriage(
  alertId: string,
  payload: TriageRequestPayload,
  signal?: AbortSignal,
): Promise<TriageResponse> {
  const encodedId = encodeURIComponent(alertId);
  return requestJson<TriageResponse>(`/api/v1/alerts/${encodedId}/triage`, {
    method: "POST",
    body: JSON.stringify(payload),
    signal,
    validator: isTriageResponse,
    endpointLabel: `/api/v1/alerts/${encodedId}/triage`,
  });
}

export async function closeAlertWithWriteback(
  alertId: string,
  payload: CloseAlertRequestPayload,
  signal?: AbortSignal,
): Promise<TriageResponse> {
  const encodedId = encodeURIComponent(alertId);
  return requestJson<TriageResponse>(`/api/v1/alerts/${encodedId}/close`, {
    method: "POST",
    body: JSON.stringify(payload),
    signal,
    validator: isTriageResponse,
    endpointLabel: `/api/v1/alerts/${encodedId}/close`,
  });
}

export async function reopenAlertToTriage(
  alertId: string,
  payload: ReopenAlertPayload,
  signal?: AbortSignal,
): Promise<TriageResponse> {
  const encodedId = encodeURIComponent(alertId);
  return requestJson<TriageResponse>(`/api/v1/alerts/${encodedId}/reopen`, {
    method: "POST",
    body: JSON.stringify(payload),
    signal,
    validator: isTriageResponse,
    endpointLabel: `/api/v1/alerts/${encodedId}/reopen`,
  });
}

export async function fetchSimilarAlerts(
  alertId: string,
  query: SimilarAlertsQuery = {},
  signal?: AbortSignal,
): Promise<SimilarAlertsResponse> {
  const encodedId = encodeURIComponent(alertId);
  const params = new URLSearchParams();
  if (query.limit !== undefined) {
    params.set("limit", String(query.limit));
  }
  if (query.min_similarity !== undefined) {
    params.set("min_similarity", String(query.min_similarity));
  }
  const queryString = params.toString();
  const basePath = `/api/v1/alerts/${encodedId}/similar`;
  const path = queryString ? `${basePath}?${queryString}` : basePath;

  return requestJson<SimilarAlertsResponse>(path, {
    method: "GET",
    signal,
    validator: isSimilarAlertsResponse,
    endpointLabel: basePath,
  });
}

export async function enrichAlertIocs(
  alertId: string,
  signal?: AbortSignal,
): Promise<AlertEnrichmentResponse> {
  const encodedId = encodeURIComponent(alertId);
  const path = `/api/v1/alerts/${encodedId}/enrich`;
  return requestJson<AlertEnrichmentResponse>(path, {
    method: "POST",
    signal,
    validator: isAlertEnrichmentResponse,
    endpointLabel: path,
  });
}
