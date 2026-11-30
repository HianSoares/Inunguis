import { extractApiErrorDetail } from "@/lib/alerts-api";
import { ApiClientError, resolveApiBaseUrl } from "@/lib/api-client";
import { clearAuthSession, getBearerAuthHeader, saveAuthSession } from "@/lib/auth-session";
import type {
  AuthProvider,
  AuthTokenResponse,
  AuthUserProfile,
  LoginPayload,
  OidcCallbackPayload,
  OidcConfigResponse,
  UserRole,
} from "@/types/auth";

const AUTH_TIMEOUT_MS = 10000;

const AUTH_PROVIDERS: ReadonlySet<string> = new Set<AuthProvider>(["local", "ldap", "oidc"]);
const USER_ROLES: ReadonlySet<string> = new Set<UserRole>([
  "soc_analyst_n1",
  "soc_analyst_n2",
  "detection_engineer",
  "admin",
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isInSet<T extends string>(value: unknown, allowed: ReadonlySet<string>): value is T {
  return typeof value === "string" && allowed.has(value);
}

export function isAuthUserProfile(value: unknown): value is AuthUserProfile {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.id === "string" &&
    typeof value.username === "string" &&
    typeof value.email === "string" &&
    typeof value.display_name === "string" &&
    isInSet<UserRole>(value.role, USER_ROLES) &&
    isInSet<AuthProvider>(value.auth_provider, AUTH_PROVIDERS)
  );
}

export function isAuthTokenResponse(value: unknown): value is AuthTokenResponse {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.access_token === "string" &&
    typeof value.refresh_token === "string" &&
    typeof value.token_type === "string" &&
    typeof value.expires_in_seconds === "number" &&
    isAuthUserProfile(value.user)
  );
}

async function requestAuthJson<T>(
  path: string,
  options: {
    method: "GET" | "POST";
    body?: string;
    includeBearer?: boolean;
    validator: (value: unknown) => value is T;
    endpointLabel: string;
  },
): Promise<T> {
  const baseUrl = resolveApiBaseUrl();
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), AUTH_TIMEOUT_MS);

  try {
    const headers: Record<string, string> = {
      Accept: "application/json",
      ...(options.includeBearer ? getBearerAuthHeader() : {}),
    };
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }

    const response = await fetch(`${baseUrl}${path}`, {
      method: options.method,
      headers,
      body: options.body,
      cache: "no-store",
      signal: controller.signal,
    });

    const rawJson: unknown = await response.json().catch(() => null);
    if (!response.ok) {
      const detail = extractApiErrorDetail(rawJson);
      throw new ApiClientError(
        detail ?? `Erro HTTP ${response.status} em ${options.endpointLabel}.`,
        response.status,
      );
    }

    if (!options.validator(rawJson)) {
      throw new ApiClientError(
        `Contrato inválido retornado por ${options.endpointLabel}.`,
        response.status,
      );
    }
    return rawJson;
  } catch (err: unknown) {
    if (err instanceof ApiClientError) {
      throw err;
    }
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new ApiClientError(`Tempo limite excedido ao comunicar com ${options.endpointLabel}.`);
    }
    throw new ApiClientError(
      "Não foi possível conectar à API de autenticação FastAPI.",
    );
  } finally {
    clearTimeout(timeoutId);
  }
}

export async function loginUser(payload: LoginPayload): Promise<AuthTokenResponse> {
  const result = await requestAuthJson<AuthTokenResponse>("/api/v1/auth/login", {
    method: "POST",
    body: JSON.stringify(payload),
    validator: isAuthTokenResponse,
    endpointLabel: "/api/v1/auth/login",
  });
  saveAuthSession({
    accessToken: result.access_token,
    refreshToken: result.refresh_token,
    user: result.user,
  });
  return result;
}

export async function fetchCurrentUser(): Promise<AuthUserProfile> {
  return requestAuthJson<AuthUserProfile>("/api/v1/auth/me", {
    method: "GET",
    includeBearer: true,
    validator: isAuthUserProfile,
    endpointLabel: "/api/v1/auth/me",
  });
}

export function isOidcConfigResponse(value: unknown): value is OidcConfigResponse {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.enabled === "boolean" &&
    (value.authorize_url === null ||
      value.authorize_url === undefined ||
      typeof value.authorize_url === "string") &&
    (value.client_id === null ||
      value.client_id === undefined ||
      typeof value.client_id === "string") &&
    (value.redirect_uri === null ||
      value.redirect_uri === undefined ||
      typeof value.redirect_uri === "string")
  );
}

export async function fetchOidcConfig(): Promise<OidcConfigResponse> {
  return requestAuthJson<OidcConfigResponse>("/api/v1/auth/oidc/config", {
    method: "GET",
    validator: isOidcConfigResponse,
    endpointLabel: "/api/v1/auth/oidc/config",
  });
}

export async function completeOidcCallback(
  payload: OidcCallbackPayload,
): Promise<AuthTokenResponse> {
  const result = await requestAuthJson<AuthTokenResponse>("/api/v1/auth/oidc/callback", {
    method: "POST",
    body: JSON.stringify(payload),
    validator: isAuthTokenResponse,
    endpointLabel: "/api/v1/auth/oidc/callback",
  });
  saveAuthSession({
    accessToken: result.access_token,
    refreshToken: result.refresh_token,
    user: result.user,
  });
  return result;
}

export async function logoutUser(refreshToken?: string): Promise<void> {
  try {
    await requestAuthJson<Record<string, unknown>>("/api/v1/auth/logout", {
      method: "POST",
      body: JSON.stringify(refreshToken ? { refresh_token: refreshToken } : {}),
      includeBearer: true,
      validator: isRecord,
      endpointLabel: "/api/v1/auth/logout",
    });
  } finally {
    clearAuthSession();
  }
}
