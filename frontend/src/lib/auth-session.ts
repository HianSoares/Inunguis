import type { AuthUserProfile, StoredAuthSession } from "@/types/auth";

const AUTH_STORAGE_KEY = "hub_soar_auth_session";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function loadAuthSession(): StoredAuthSession | null {
  if (typeof window === "undefined") {
    return null;
  }
  const raw = window.sessionStorage.getItem(AUTH_STORAGE_KEY);
  if (!raw) {
    return null;
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!isRecord(parsed)) {
      return null;
    }
    const { accessToken, refreshToken, user } = parsed;
    if (
      typeof accessToken !== "string" ||
      typeof refreshToken !== "string" ||
      !isRecord(user) ||
      typeof user.username !== "string" ||
      typeof user.role !== "string"
    ) {
      return null;
    }
    return parsed as unknown as StoredAuthSession;
  } catch {
    return null;
  }
}

export function saveAuthSession(session: StoredAuthSession): void {
  if (typeof window === "undefined") {
    return;
  }
  window.sessionStorage.setItem(AUTH_STORAGE_KEY, JSON.stringify(session));
}

export function clearAuthSession(): void {
  if (typeof window === "undefined") {
    return;
  }
  window.sessionStorage.removeItem(AUTH_STORAGE_KEY);
}

export function getBearerAuthHeader(): Record<string, string> {
  const session = loadAuthSession();
  if (!session?.accessToken) {
    return {};
  }
  return { Authorization: `Bearer ${session.accessToken}` };
}

export function getStoredUserProfile(): AuthUserProfile | null {
  return loadAuthSession()?.user ?? null;
}
