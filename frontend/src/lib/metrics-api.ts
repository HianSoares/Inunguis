import { extractApiErrorDetail } from "@/lib/alerts-api";
import { ApiClientError, resolveApiBaseUrl } from "@/lib/api-client";
import { getBearerAuthHeader } from "@/lib/auth-session";
import type { AlertSeverity, SourceTool } from "@/types/alerts";
import type {
  AnalystProductivityItem,
  NoisyRuleMetricsItem,
  SeverityMetricsItem,
  SocMetricsResponse,
  SourceMetricsItem,
} from "@/types/metrics";

const METRICS_TIMEOUT_MS = 10000;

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

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isSourceMetricsItem(value: unknown): value is SourceMetricsItem {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.source_tool === "string" &&
    SOURCE_TOOLS.has(value.source_tool as SourceTool) &&
    typeof value.total_alerts === "number" &&
    typeof value.open_alerts === "number" &&
    typeof value.closed_alerts === "number" &&
    typeof value.false_positive_count === "number" &&
    typeof value.false_positive_rate_pct === "number"
  );
}

function isSeverityMetricsItem(value: unknown): value is SeverityMetricsItem {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.severity === "string" &&
    SEVERITIES.has(value.severity as AlertSeverity) &&
    typeof value.count === "number"
  );
}

function isAnalystProductivityItem(value: unknown): value is AnalystProductivityItem {
  if (!isRecord(value)) {
    return false;
  }
  return (
    (value.analyst_id === null || typeof value.analyst_id === "string") &&
    typeof value.username === "string" &&
    typeof value.display_name === "string" &&
    typeof value.claimed_count === "number" &&
    typeof value.closed_count === "number" &&
    typeof value.total_actions === "number"
  );
}

function isNoisyRuleMetricsItem(value: unknown): value is NoisyRuleMetricsItem {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.source_tool === "string" &&
    SOURCE_TOOLS.has(value.source_tool as SourceTool) &&
    typeof value.rule_id === "string" &&
    typeof value.title === "string" &&
    typeof value.total_alerts === "number" &&
    typeof value.noisy_closures === "number" &&
    typeof value.false_positive_rate_pct === "number"
  );
}

export function isSocMetricsResponse(value: unknown): value is SocMetricsResponse {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.days === "number" &&
    typeof value.generated_at === "string" &&
    typeof value.total_alerts === "number" &&
    typeof value.open_alerts === "number" &&
    typeof value.closed_alerts === "number" &&
    (value.mtta_minutes === null || typeof value.mtta_minutes === "number") &&
    (value.mttr_minutes === null || typeof value.mttr_minutes === "number") &&
    typeof value.false_positive_rate_pct === "number" &&
    typeof value.auto_closed_count === "number" &&
    Array.isArray(value.by_source) &&
    value.by_source.every(isSourceMetricsItem) &&
    Array.isArray(value.by_severity) &&
    value.by_severity.every(isSeverityMetricsItem) &&
    Array.isArray(value.by_analyst) &&
    value.by_analyst.every(isAnalystProductivityItem) &&
    Array.isArray(value.top_noisy_rules) &&
    value.top_noisy_rules.every(isNoisyRuleMetricsItem)
  );
}

export async function fetchSocMetrics(
  days = 30,
  signal?: AbortSignal,
): Promise<SocMetricsResponse> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), METRICS_TIMEOUT_MS);
  const forwardAbort = (): void => controller.abort();

  if (signal) {
    if (signal.aborted) {
      clearTimeout(timer);
      throw new ApiClientError("Requisição cancelada pelo cliente.");
    }
    signal.addEventListener("abort", forwardAbort, { once: true });
  }

  const endpoint = `/api/v1/metrics/soc?days=${encodeURIComponent(String(days))}`;
  try {
    const resp = await fetch(`${resolveApiBaseUrl()}${endpoint}`, {
      method: "GET",
      headers: {
        Accept: "application/json",
        ...getBearerAuthHeader(),
      },
      cache: "no-store",
      signal: controller.signal,
    });
    const raw: unknown = await resp.json().catch(() => null);
    if (!resp.ok) {
      throw new ApiClientError(
        extractApiErrorDetail(raw) ?? `Erro HTTP ${resp.status} ao carregar métricas SOC.`,
        resp.status,
      );
    }
    if (!isSocMetricsResponse(raw)) {
      throw new ApiClientError("Contrato inválido retornado por /api/v1/metrics/soc.", resp.status);
    }
    return raw;
  } catch (err: unknown) {
    if (err instanceof ApiClientError) {
      throw err;
    }
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new ApiClientError("Tempo limite excedido ao carregar métricas SOC.");
    }
    throw new ApiClientError("Falha de rede ao consultar /api/v1/metrics/soc.");
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", forwardAbort);
  }
}
