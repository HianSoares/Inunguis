import { extractApiErrorDetail } from "@/lib/alerts-api";
import { ApiClientError, resolveApiBaseUrl } from "@/lib/api-client";
import { getBearerAuthHeader } from "@/lib/auth-session";
import type { SourceTool } from "@/types/alerts";
import type {
  SourceTuningSummary,
  TuningPriority,
  TuningRecommendationItem,
  TuningReportQuery,
  TuningReportResponse,
} from "@/types/reports";

const REPORTS_TIMEOUT_MS = 12000;

const SOURCE_TOOLS: ReadonlySet<string> = new Set<SourceTool>([
  "qradar",
  "trend_vision_one",
  "wazuh",
]);
const PRIORITIES: ReadonlySet<string> = new Set<TuningPriority>(["high", "medium", "low"]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isInSet<T extends string>(value: unknown, allowed: ReadonlySet<string>): value is T {
  return typeof value === "string" && allowed.has(value);
}

export function isTuningRecommendationItem(value: unknown): value is TuningRecommendationItem {
  if (!isRecord(value)) {
    return false;
  }
  return (
    isInSet<SourceTool>(value.source_tool, SOURCE_TOOLS) &&
    typeof value.rule_id === "string" &&
    typeof value.fingerprint_hash === "string" &&
    typeof value.title === "string" &&
    typeof value.category === "string" &&
    typeof value.total_alerts === "number" &&
    typeof value.expected_baseline_count === "number" &&
    typeof value.closed_total === "number" &&
    typeof value.benign_or_fp_count === "number" &&
    typeof value.true_positive_count === "number" &&
    typeof value.noise_rate_percent === "number" &&
    typeof value.estimated_minutes_saved === "number" &&
    typeof value.estimated_hours_saved === "number" &&
    isInSet<TuningPriority>(value.priority, PRIORITIES) &&
    isNullableString(value.learned_rule_id) &&
    isNullableString(value.learned_rule_status) &&
    typeof value.spike_count === "number" &&
    typeof value.tuning_suggestion === "string"
  );
}

export function isSourceTuningSummary(value: unknown): value is SourceTuningSummary {
  if (!isRecord(value)) {
    return false;
  }
  return (
    isInSet<SourceTool>(value.source_tool, SOURCE_TOOLS) &&
    typeof value.noisy_rules_count === "number" &&
    typeof value.total_alerts === "number" &&
    typeof value.expected_baseline_count === "number" &&
    typeof value.benign_or_fp_count === "number" &&
    typeof value.noise_rate_percent === "number" &&
    typeof value.estimated_minutes_saved === "number" &&
    typeof value.estimated_hours_saved === "number"
  );
}

export function isTuningReportResponse(value: unknown): value is TuningReportResponse {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.generated_at === "string" &&
    typeof value.window_days === "number" &&
    typeof value.minutes_per_alert_estimate === "number" &&
    typeof value.total_noisy_rules === "number" &&
    typeof value.total_noisy_alerts === "number" &&
    typeof value.total_estimated_minutes_saved === "number" &&
    typeof value.total_estimated_hours_saved === "number" &&
    Array.isArray(value.by_source) &&
    value.by_source.every(isSourceTuningSummary) &&
    Array.isArray(value.items) &&
    value.items.every(isTuningRecommendationItem)
  );
}

function buildTuningQueryString(
  query: TuningReportQuery,
  format: "json" | "csv",
): string {
  const params = new URLSearchParams();
  params.set("format", format);
  if (query.days !== undefined) {
    params.set("days", String(query.days));
  }
  if (query.source_tool) {
    params.set("source_tool", query.source_tool);
  }
  if (query.limit !== undefined) {
    params.set("limit", String(query.limit));
  }
  return params.toString();
}

export async function fetchTuningReport(
  query: TuningReportQuery = {},
  signal?: AbortSignal,
): Promise<TuningReportResponse> {
  const baseUrl = resolveApiBaseUrl();
  const timeoutController = new AbortController();
  const timeoutId = setTimeout(() => timeoutController.abort(), REPORTS_TIMEOUT_MS);

  const forwardAbort = (): void => {
    timeoutController.abort();
  };

  if (signal) {
    if (signal.aborted) {
      clearTimeout(timeoutId);
      throw new ApiClientError("Requisição cancelada pelo cliente.");
    }
    signal.addEventListener("abort", forwardAbort, { once: true });
  }

  const queryString = buildTuningQueryString(query, "json");
  try {
    const response = await fetch(`${baseUrl}/api/v1/reports/tuning?${queryString}`, {
      method: "GET",
      headers: {
        Accept: "application/json",
        ...getBearerAuthHeader(),
      },
      cache: "no-store",
      signal: timeoutController.signal,
    });

    const rawJson: unknown = await response.json().catch(() => null);
    if (!response.ok) {
      const detail = extractApiErrorDetail(rawJson);
      throw new ApiClientError(
        detail ?? `Erro HTTP ${response.status} ao gerar relatório de tuning.`,
        response.status,
      );
    }

    if (!isTuningReportResponse(rawJson)) {
      throw new ApiClientError(
        "Contrato inválido retornado por /api/v1/reports/tuning.",
        response.status,
      );
    }
    return rawJson;
  } catch (err: unknown) {
    if (err instanceof ApiClientError) {
      throw err;
    }
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new ApiClientError("Tempo limite excedido ao consultar relatório de tuning.");
    }
    throw new ApiClientError(
      "Não foi possível conectar à API FastAPI para gerar o relatório de tuning.",
    );
  } finally {
    clearTimeout(timeoutId);
    if (signal) {
      signal.removeEventListener("abort", forwardAbort);
    }
  }
}

export async function downloadTuningReportExport(
  query: TuningReportQuery,
  format: "csv" | "json",
): Promise<void> {
  const baseUrl = resolveApiBaseUrl();
  const queryString = buildTuningQueryString(query, format);
  const response = await fetch(`${baseUrl}/api/v1/reports/tuning?${queryString}`, {
    method: "GET",
    headers: {
      ...getBearerAuthHeader(),
    },
    cache: "no-store",
  });

  if (!response.ok) {
    throw new ApiClientError(
      `Falha HTTP ${response.status} ao exportar relatório (${format.toUpperCase()}).`,
      response.status,
    );
  }

  const blob = await response.blob();
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = objectUrl;
  link.download = `hub-soar-tuning-report-${query.days ?? 30}d.${format}`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(objectUrl);
}
