import { getBearerAuthHeader } from "@/lib/auth-session";
import type { SourceTool } from "@/types/alerts";
import type {
  DependencyHealthState,
  DependencyStatus,
  ReadinessResponse,
  ReadinessResult,
} from "@/types/health";

const DEFAULT_API_BASE_URL = "http://localhost:8000";
const DEFAULT_TIMEOUT_MS = 8000;
const SYNC_TIMEOUT_MS = 20000;

export class ApiClientError extends Error {
  readonly statusCode: number | null;

  constructor(message: string, statusCode: number | null = null) {
    super(message);
    this.name = "ApiClientError";
    this.statusCode = statusCode;
  }
}

export interface IngestionSyncSourceSummary {
  source_tool: SourceTool;
  status: "ok" | "error" | "skipped";
  fetched: number;
  created: number;
  deduplicated: number;
  auto_closed: number;
  error_detail: string | null;
}

export interface IngestionSyncResponse {
  mode: "sync" | "async";
  mock_mode: boolean;
  task_id: string | null;
  skipped_due_to_lock: boolean;
  total_fetched: number;
  total_created: number;
  total_deduplicated: number;
  total_auto_closed: number;
  sources: IngestionSyncSourceSummary[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isDependencyState(value: unknown): value is DependencyHealthState {
  return value === "ok" || value === "error";
}

function isDependencyStatus(value: unknown): value is DependencyStatus {
  if (!isRecord(value)) {
    return false;
  }
  return isDependencyState(value.postgres) && isDependencyState(value.redis);
}

export function isReadinessResponse(value: unknown): value is ReadinessResponse {
  if (!isRecord(value)) {
    return false;
  }
  return (
    (value.status === "ready" || value.status === "degraded") &&
    typeof value.service === "string" &&
    typeof value.version === "string" &&
    typeof value.environment === "string" &&
    typeof value.timestamp === "string" &&
    isDependencyStatus(value.dependencies) &&
    (value.writeback_enabled === undefined || typeof value.writeback_enabled === "boolean") &&
    (value.notifications_enabled === undefined ||
      typeof value.notifications_enabled === "boolean") &&
    (value.playbooks_enabled === undefined || typeof value.playbooks_enabled === "boolean") &&
    (value.playbooks_dry_run === undefined || typeof value.playbooks_dry_run === "boolean") &&
    (value.containment_enabled === undefined ||
      typeof value.containment_enabled === "boolean")
  );
}

function isSourceSyncSummary(value: unknown): value is IngestionSyncSourceSummary {
  if (!isRecord(value)) {
    return false;
  }
  const validTool =
    value.source_tool === "qradar" ||
    value.source_tool === "trend_vision_one" ||
    value.source_tool === "wazuh";
  const validStatus =
    value.status === "ok" || value.status === "error" || value.status === "skipped";
  return (
    validTool &&
    validStatus &&
    typeof value.fetched === "number" &&
    typeof value.created === "number" &&
    typeof value.deduplicated === "number" &&
    (value.auto_closed === undefined || typeof value.auto_closed === "number") &&
    (value.error_detail === null ||
      value.error_detail === undefined ||
      typeof value.error_detail === "string")
  );
}

function isIngestionSyncResponse(value: unknown): value is IngestionSyncResponse {
  if (!isRecord(value)) {
    return false;
  }
  return (
    (value.mode === "sync" || value.mode === "async") &&
    typeof value.mock_mode === "boolean" &&
    (value.task_id === null ||
      value.task_id === undefined ||
      typeof value.task_id === "string") &&
    (value.skipped_due_to_lock === undefined ||
      typeof value.skipped_due_to_lock === "boolean") &&
    typeof value.total_fetched === "number" &&
    typeof value.total_created === "number" &&
    typeof value.total_deduplicated === "number" &&
    (value.total_auto_closed === undefined || typeof value.total_auto_closed === "number") &&
    Array.isArray(value.sources) &&
    value.sources.every(isSourceSyncSummary)
  );
}

export function resolveApiBaseUrl(): string {
  const rawUrl = process.env.NEXT_PUBLIC_API_URL?.trim() || DEFAULT_API_BASE_URL;
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new ApiClientError("NEXT_PUBLIC_API_URL inválida na configuração do cliente.");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new ApiClientError("NEXT_PUBLIC_API_URL deve usar esquema HTTP ou HTTPS.");
  }
  return parsed.toString().replace(/\/+$/, "");
}

export async function fetchReadinessStatus(
  signal?: AbortSignal,
): Promise<ReadinessResult> {
  const baseUrl = resolveApiBaseUrl();
  const timeoutController = new AbortController();
  const timeoutId = setTimeout(() => timeoutController.abort(), DEFAULT_TIMEOUT_MS);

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

  try {
    const response = await fetch(`${baseUrl}/health/ready`, {
      method: "GET",
      headers: {
        Accept: "application/json",
      },
      cache: "no-store",
      signal: timeoutController.signal,
    });

    const isExpectedStatus = response.status === 200 || response.status === 503;
    if (!isExpectedStatus) {
      throw new ApiClientError(
        `Resposta inesperada da API (/health/ready): HTTP ${response.status}.`,
        response.status,
      );
    }

    let rawJson: unknown;
    try {
      rawJson = await response.json();
    } catch {
      throw new ApiClientError(
        "Falha ao interpretar JSON retornado pelo backend.",
        response.status,
      );
    }

    if (!isReadinessResponse(rawJson)) {
      throw new ApiClientError(
        "Contrato de resposta inválido retornado por /health/ready.",
        response.status,
      );
    }

    return {
      httpStatus: response.status,
      correlationId: response.headers.get("x-correlation-id"),
      data: rawJson,
    };
  } catch (err: unknown) {
    if (err instanceof ApiClientError) {
      throw err;
    }
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new ApiClientError("Tempo limite excedido ao consultar /health/ready.");
    }
    throw new ApiClientError(
      "Não foi possível conectar à API FastAPI. Verifique se o backend está em execução.",
    );
  } finally {
    clearTimeout(timeoutId);
    if (signal) {
      signal.removeEventListener("abort", forwardAbort);
    }
  }
}

export async function triggerIngestionSync(
  signal?: AbortSignal,
): Promise<IngestionSyncResponse> {
  const baseUrl = resolveApiBaseUrl();
  const timeoutController = new AbortController();
  const timeoutId = setTimeout(() => timeoutController.abort(), SYNC_TIMEOUT_MS);

  const forwardAbort = (): void => {
    timeoutController.abort();
  };

  if (signal) {
    if (signal.aborted) {
      clearTimeout(timeoutId);
      throw new ApiClientError("Sincronização cancelada pelo cliente.");
    }
    signal.addEventListener("abort", forwardAbort, { once: true });
  }

  try {
    const response = await fetch(`${baseUrl}/api/v1/ingestion/sync`, {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        ...getBearerAuthHeader(),
      },
      body: JSON.stringify({ mode: "sync" }),
      cache: "no-store",
      signal: timeoutController.signal,
    });

    let rawJson: unknown = null;
    try {
      rawJson = await response.json();
    } catch {
      throw new ApiClientError(
        `Erro HTTP ${response.status} ao sincronizar conectores.`,
        response.status,
      );
    }

    if (!response.ok) {
      const detail =
        isRecord(rawJson) && typeof rawJson.detail === "string"
          ? rawJson.detail
          : `Erro HTTP ${response.status} ao sincronizar conectores.`;
      throw new ApiClientError(detail, response.status);
    }

    if (!isIngestionSyncResponse(rawJson)) {
      throw new ApiClientError(
        "Contrato inválido retornado por /api/v1/ingestion/sync.",
        response.status,
      );
    }

    return {
      ...rawJson,
      skipped_due_to_lock: rawJson.skipped_due_to_lock ?? false,
      total_auto_closed: rawJson.total_auto_closed ?? 0,
      sources: rawJson.sources.map((src) => ({
        ...src,
        auto_closed: src.auto_closed ?? 0,
      })),
    };
  } catch (err: unknown) {
    if (err instanceof ApiClientError) {
      throw err;
    }
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new ApiClientError("Tempo limite excedido ao sincronizar conectores.");
    }
    throw new ApiClientError("Não foi possível conectar à API FastAPI para sincronização.");
  } finally {
    clearTimeout(timeoutId);
    if (signal) {
      signal.removeEventListener("abort", forwardAbort);
    }
  }
}
