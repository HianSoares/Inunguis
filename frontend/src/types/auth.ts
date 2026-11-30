export type AuthProvider = "local" | "ldap" | "oidc";

export type UserRole =
  | "soc_analyst_n1"
  | "soc_analyst_n2"
  | "detection_engineer"
  | "admin";

export interface AuthUserProfile {
  id: string;
  username: string;
  email: string;
  display_name: string;
  role: UserRole;
  auth_provider: AuthProvider;
}

export interface AuthTokenResponse {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in_seconds: number;
  user: AuthUserProfile;
}

export interface StoredAuthSession {
  accessToken: string;
  refreshToken: string;
  user: AuthUserProfile;
}

export interface LoginPayload {
  provider: AuthProvider;
  username: string;
  password?: string;
  id_token?: string;
}

export interface OidcConfigResponse {
  enabled: boolean;
  authorize_url: string | null;
  client_id: string | null;
  redirect_uri: string | null;
}

export interface OidcCallbackPayload {
  code: string;
  code_verifier: string;
  redirect_uri?: string;
}
