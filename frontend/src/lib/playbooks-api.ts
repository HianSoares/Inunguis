import { extractApiErrorDetail } from "@/lib/alerts-api";
import { ApiClientError } from "@/lib/api-client";
import { getBearerAuthHeader } from "@/lib/auth-session";
import type { AlertSeverity, SourceTool } from "@/types/alerts";
import type {
  ContainmentActionResponse,
  PlaybookActionSpec,
  PlaybookCondition,
  PlaybookListResponse,
  PlaybookOperator,
  PlaybookRunItem,
  PlaybookRunListResponse,
  PlaybookRunStatus,
  PlaybookSimulationResponse,
  PlaybookSummary,
  SimulatedAlertMatch,
} from "@/types/playbooks";

const DEFAULT_API_BASE_URL = "http://localhost:8000";
const REQUEST_TIMEOUT_MS = 15000;

const OPERATORS: ReadonlySet<PlaybookOperator> = new Set([
  "eq",
  "neq",
  "gte",
  "lte",
  "in",
  "contains",
]);
const RUN_STATUSES: ReadonlySet<PlaybookRunStatus> = new Set([
  "success",
  "failed",
  "simulated",
  "skipped",
]);
const SOURCE_TOOLS: ReadonlySet<SourceTool> = new Set([
  "qradar",
  "trend_vision_one",
  "wazuh",
]);
const SEVERITIES: ReadonlySet<AlertSeverity> = new Set([
  "critical",
  "high",
  "medium",
  "low",
  "info",
]);

function resolveApiBaseUrl(): string {
  const configured = process.env.NEXT_PUBLIC_API_URL?.trim();
  if (!configured) {
    return DEFAULT_API_BASE_URL;
  }
  return configured.replace(/\/+$/, "");
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isPlaybookCondition(value: unknown): value is PlaybookCondition {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.field === "string" &&
    typeof value.operator === "string" &&
    OPERATORS.has(value.operator as PlaybookOperator) &&
    "value" in value
  );
}

function isPlaybookActionSpec(value: unknown): value is PlaybookActionSpec {
  if (!isRecord(value)) {
    return false;
  }
  return typeof value.type === "string" && isRecord(value.params);
}

function isPlaybookRunItem(value: unknown): value is PlaybookRunItem {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.id === "string" &&
    typeof value.playbook_id === "string" &&
    typeof value.playbook_name === "string" &&
    (value.alert_id === null || typeof value.alert_id === "string") &&
    (value.incident_id === null || typeof value.incident_id === "string") &&
    typeof value.dry_run === "boolean" &&
    typeof value.matched === "boolean" &&
    typeof value.status === "string" &&
    RUN_STATUSES.has(value.status as PlaybookRunStatus) &&
    Array.isArray(value.actions_summary) &&
    typeof value.executed_at === "string" &&
    typeof value.executed_by === "string"
  );
}

function isPlaybookSummary(value: unknown): value is PlaybookSummary {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.id === "string" &&
    typeof value.name === "string" &&
    typeof value.description === "string" &&
    typeof value.enabled === "boolean" &&
    (value.trigger === "on_alert_created" || value.trigger === "on_incident_created") &&
    Array.isArray(value.conditions) &&
    value.conditions.every(isPlaybookCondition) &&
    Array.isArray(value.actions) &&
    value.actions.every(isPlaybookActionSpec) &&
    typeof value.source_file === "string" &&
    typeof value.total_runs === "number" &&
    (value.last_executed_at === null || typeof value.last_executed_at === "string") &&
    (value.last_status === null ||
      (typeof value.last_status === "string" &&
        RUN_STATUSES.has(value.last_status as PlaybookRunStatus)))
  );
}

function isPlaybookListResponse(value: unknown): value is PlaybookListResponse {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.playbooks_enabled === "boolean" &&
    typeof value.playbooks_dry_run === "boolean" &&
    Array.isArray(value.items) &&
    value.items.every(isPlaybookSummary) &&
    Array.isArray(value.recent_runs) &&
    value.recent_runs.every(isPlaybookRunItem)
  );
}

function isPlaybookRunListResponse(value: unknown): value is PlaybookRunListResponse {
  if (!isRecord(value)) {
    return false;
  }
  return (
    Array.isArray(value.items) &&
    value.items.every(isPlaybookRunItem) &&
    typeof value.total === "number" &&
    typeof value.limit === "number" &&
    typeof value.offset === "number"
  );
}

function isSimulatedAlertMatch(value: unknown): value is SimulatedAlertMatch {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.alert_id === "string" &&
    typeof value.external_alert_id === "string" &&
    typeof value.source_tool === "string" &&
    SOURCE_TOOLS.has(value.source_tool as SourceTool) &&
    typeof value.title === "string" &&
    typeof value.severity === "string" &&
    SEVERITIES.has(value.severity as AlertSeverity) &&
    typeof value.risk_score === "number" &&
    typeof value.event_timestamp === "string" &&
    Array.isArray(value.planned_actions)
  );
}

function isPlaybookSimulationResponse(value: unknown): value is PlaybookSimulationResponse {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.playbook_id === "string" &&
    typeof value.playbook_name === "string" &&
    typeof value.days === "number" &&
    value.dry_run === true &&
    typeof value.scanned_alerts === "number" &&
    typeof value.matched_count === "number" &&
    Array.isArray(value.planned_actions) &&
    Array.isArray(value.matched_alerts) &&
    value.matched_alerts.every(isSimulatedAlertMatch)
  );
}

function isContainmentActionResponse(value: unknown): value is ContainmentActionResponse {
  if (!isRecord(value)) {
    return false;
  }
  return (
    (value.status === "success" ||
      value.status === "failed" ||
      value.status === "simulated" ||
      value.status === "blocked") &&
    (value.action === "block_ip" || value.action === "isolate_endpoint") &&
    typeof value.source_tool === "string" &&
    SOURCE_TOOLS.has(value.source_tool as SourceTool) &&
    typeof value.target === "string" &&
    (value.http_status === null || typeof value.http_status === "number") &&
    typeof value.detail === "string" &&
    typeof value.simulated === "boolean" &&
    typeof value.audited === "boolean"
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
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  const forwardAbort = (): void => controller.abort();

  if (options.signal) {
    if (options.signal.aborted) {
      clearTimeout(timer);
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
    const resp = await fetch(`${resolveApiBaseUrl()}${path}`, {
      method: options.method,
      headers,
      body: options.body,
      cache: "no-store",
      signal: controller.signal,
    });

    const raw: unknown = await resp.json().catch(() => null);
    if (!resp.ok) {
      const detail = extractApiErrorDetail(raw);
      throw new ApiClientError(
        detail ?? `Erro HTTP ${resp.status} em ${options.endpointLabel}.`,
        resp.status,
      );
    }
    if (!options.validator(raw)) {
      throw new ApiClientError(
        `Contrato inválido retornado por ${options.endpointLabel}.`,
        resp.status,
      );
    }
    return raw;
  } catch (err: unknown) {
    if (err instanceof ApiClientError) {
      throw err;
    }
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new ApiClientError(`Timeout ao consultar ${options.endpointLabel}.`);
    }
    throw new ApiClientError("Falha de rede ao comunicar com o backend.");
  } finally {
    clearTimeout(timer);
    options.signal?.removeEventListener("abort", forwardAbort);
  }
}

export async function fetchPlaybooks(signal?: AbortSignal): Promise<PlaybookListResponse> {
  return requestJson<PlaybookListResponse>("/api/v1/playbooks", {
    method: "GET",
    signal,
    validator: isPlaybookListResponse,
    endpointLabel: "/api/v1/playbooks",
  });
}

export async function fetchPlaybookRuns(
  limit = 50,
  offset = 0,
  signal?: AbortSignal,
): Promise<PlaybookRunListResponse> {
  const path = `/api/v1/playbooks/runs?limit=${limit}&offset=${offset}`;
  return requestJson<PlaybookRunListResponse>(path, {
    method: "GET",
    signal,
    validator: isPlaybookRunListResponse,
    endpointLabel: "/api/v1/playbooks/runs",
  });
}

export async function simulatePlaybook(
  playbookId: string,
  days = 7,
  signal?: AbortSignal,
): Promise<PlaybookSimulationResponse> {
  const encodedId = encodeURIComponent(playbookId);
  const path = `/api/v1/playbooks/${encodedId}/simulate?days=${days}`;
  return requestJson<PlaybookSimulationResponse>(path, {
    method: "POST",
    signal,
    validator: isPlaybookSimulationResponse,
    endpointLabel: `/api/v1/playbooks/${encodedId}/simulate`,
  });
}

export async function containBlockIp(
  alertId: string,
  payload: { ip: string; reason: string; confirm: boolean },
  signal?: AbortSignal,
): Promise<ContainmentActionResponse> {
  const encodedId = encodeURIComponent(alertId);
  const path = `/api/v1/alerts/${encodedId}/contain/block-ip`;
  return requestJson<ContainmentActionResponse>(path, {
    method: "POST",
    body: JSON.stringify(payload),
    signal,
    validator: isContainmentActionResponse,
    endpointLabel: path,
  });
}

export async function containIsolateEndpoint(
  alertId: string,
  payload: { endpoint: string; reason: string; confirm: boolean },
  signal?: AbortSignal,
): Promise<ContainmentActionResponse> {
  const encodedId = encodeURIComponent(alertId);
  const path = `/api/v1/alerts/${encodedId}/contain/isolate-endpoint`;
  return requestJson<ContainmentActionResponse>(path, {
    method: "POST",
    body: JSON.stringify(payload),
    signal,
    validator: isContainmentActionResponse,
    endpointLabel: path,
  });
}
