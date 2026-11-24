import type {
  DependencyHealthState,
  DependencyStatus,
  ReadinessResponse,
  ReadinessResult,
} from "@/types/health";

const DEFAULT_API_BASE_URL = "http://localhost:8000";
const DEFAULT_TIMEOUT_MS = 8000;

export class ApiClientError extends Error {
  readonly statusCode: number | null;

  constructor(message: string, statusCode: number | null = null) {
    super(message);
    this.name = "ApiClientError";
    this.statusCode = statusCode;
  }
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
    isDependencyStatus(value.dependencies)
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
