import { extractApiErrorDetail } from "@/lib/alerts-api";
import { ApiClientError, resolveApiBaseUrl } from "@/lib/api-client";
import { getBearerAuthHeader } from "@/lib/auth-session";
import type { SourceTool } from "@/types/alerts";
import type {
  ApproveLearnedRulePayload,
  GovernanceRole,
  LearnedRule,
  LearnedRuleListResponse,
  LearnedRuleQuery,
  LearnedRuleStatus,
  RenewLearnedRulePayload,
  RevokeLearnedRulePayload,
  RuleClassification,
  UpdateSpikeConfigPayload,
} from "@/types/learned-rules";

const RULES_TIMEOUT_MS = 10000;

const SOURCE_TOOLS: ReadonlySet<string> = new Set<SourceTool>([
  "qradar",
  "trend_vision_one",
  "wazuh",
]);
const RULE_STATUSES: ReadonlySet<string> = new Set<LearnedRuleStatus>([
  "pending_approval",
  "active",
  "expired",
  "revoked",
]);
const RULE_CLASSIFICATIONS: ReadonlySet<string> = new Set<RuleClassification>([
  "benign_expected",
  "false_positive",
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isInSet<T extends string>(value: unknown, allowed: ReadonlySet<string>): value is T {
  return typeof value === "string" && allowed.has(value);
}

function isNumberRecord(value: unknown): value is Record<string, number> {
  if (!isRecord(value)) {
    return false;
  }
  return Object.values(value).every((v) => typeof v === "number");
}

export function isLearnedRule(value: unknown): value is LearnedRule {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.id === "string" &&
    typeof value.fingerprint_hash === "string" &&
    isInSet<SourceTool>(value.source_tool, SOURCE_TOOLS) &&
    typeof value.rule_name === "string" &&
    isRecord(value.pattern_summary) &&
    isInSet<RuleClassification>(value.default_classification, RULE_CLASSIFICATIONS) &&
    typeof value.justification_template === "string" &&
    isInSet<LearnedRuleStatus>(value.status, RULE_STATUSES) &&
    typeof value.ttl_days === "number" &&
    isNullableString(value.activated_at) &&
    isNullableString(value.expires_at) &&
    (value.ttl_remaining_days === null || typeof value.ttl_remaining_days === "number") &&
    typeof value.baseline_count_per_hour === "number" &&
    typeof value.spike_multiplier === "number" &&
    typeof value.spike_min_absolute === "number" &&
    typeof value.hit_count === "number" &&
    typeof value.spike_count === "number" &&
    typeof value.created_by === "string" &&
    isNullableString(value.created_by_username) &&
    isNullableString(value.approved_by) &&
    isNullableString(value.approved_by_username) &&
    typeof value.created_at === "string" &&
    typeof value.updated_at === "string"
  );
}

export function isLearnedRuleListResponse(value: unknown): value is LearnedRuleListResponse {
  if (!isRecord(value)) {
    return false;
  }
  return (
    Array.isArray(value.items) &&
    value.items.every(isLearnedRule) &&
    typeof value.total === "number" &&
    typeof value.limit === "number" &&
    typeof value.offset === "number" &&
    isNumberRecord(value.counts_by_status)
  );
}

async function requestRulesJson<T>(
  path: string,
  options: {
    method: "GET" | "POST" | "PATCH";
    body?: string;
    actorRole?: GovernanceRole;
    signal?: AbortSignal;
    validator: (value: unknown) => value is T;
    endpointLabel: string;
  },
): Promise<T> {
  const baseUrl = resolveApiBaseUrl();
  const timeoutController = new AbortController();
  const timeoutId = setTimeout(() => timeoutController.abort(), RULES_TIMEOUT_MS);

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
    if (options.actorRole !== undefined) {
      headers["X-User-Role"] = options.actorRole;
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
          `Erro HTTP ${response.status} em ${options.endpointLabel}.`,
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

export async function fetchLearnedRules(
  query: LearnedRuleQuery = {},
  signal?: AbortSignal,
): Promise<LearnedRuleListResponse> {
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
  const path = queryString
    ? `/api/v1/learned-rules?${queryString}`
    : "/api/v1/learned-rules";

  return requestRulesJson<LearnedRuleListResponse>(path, {
    method: "GET",
    signal,
    validator: isLearnedRuleListResponse,
    endpointLabel: "/api/v1/learned-rules",
  });
}

export async function approveLearnedRule(
  ruleId: string,
  payload: ApproveLearnedRulePayload,
  actorRole: GovernanceRole,
): Promise<LearnedRule> {
  const encodedId = encodeURIComponent(ruleId);
  return requestRulesJson<LearnedRule>(`/api/v1/learned-rules/${encodedId}/approve`, {
    method: "POST",
    body: JSON.stringify(payload),
    actorRole,
    validator: isLearnedRule,
    endpointLabel: `/api/v1/learned-rules/${encodedId}/approve`,
  });
}

export async function renewLearnedRule(
  ruleId: string,
  payload: RenewLearnedRulePayload,
  actorRole: GovernanceRole,
): Promise<LearnedRule> {
  const encodedId = encodeURIComponent(ruleId);
  return requestRulesJson<LearnedRule>(`/api/v1/learned-rules/${encodedId}/renew`, {
    method: "POST",
    body: JSON.stringify(payload),
    actorRole,
    validator: isLearnedRule,
    endpointLabel: `/api/v1/learned-rules/${encodedId}/renew`,
  });
}

export async function updateLearnedRuleSpikeConfig(
  ruleId: string,
  payload: UpdateSpikeConfigPayload,
  actorRole: GovernanceRole,
): Promise<LearnedRule> {
  const encodedId = encodeURIComponent(ruleId);
  return requestRulesJson<LearnedRule>(`/api/v1/learned-rules/${encodedId}/spike-config`, {
    method: "PATCH",
    body: JSON.stringify(payload),
    actorRole,
    validator: isLearnedRule,
    endpointLabel: `/api/v1/learned-rules/${encodedId}/spike-config`,
  });
}

export async function revokeLearnedRule(
  ruleId: string,
  payload: RevokeLearnedRulePayload,
  actorRole: GovernanceRole,
): Promise<LearnedRule> {
  const encodedId = encodeURIComponent(ruleId);
  return requestRulesJson<LearnedRule>(`/api/v1/learned-rules/${encodedId}/revoke`, {
    method: "POST",
    body: JSON.stringify(payload),
    actorRole,
    validator: isLearnedRule,
    endpointLabel: `/api/v1/learned-rules/${encodedId}/revoke`,
  });
}
