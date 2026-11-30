"""Pydantic v2 authentication schemas for /api/v1/auth endpoints."""

import uuid

from pydantic import BaseModel, Field

from app.models.enums import AuthProvider, UserRole


class LoginRequest(BaseModel):
    """Unified login payload supporting local, AD/LDAP, and OIDC/SSO providers."""

    provider: AuthProvider = AuthProvider.LOCAL
    username: str = Field(min_length=2, max_length=120)
    password: str | None = Field(default=None, min_length=1, max_length=256)
    id_token: str | None = Field(default=None, min_length=16, max_length=8192)


class RefreshTokenRequest(BaseModel):
    """Refresh token rotation payload."""

    refresh_token: str = Field(min_length=16, max_length=4096)


class LogoutRequest(BaseModel):
    """Optional refresh token submitted alongside Bearer access token on logout."""

    refresh_token: str | None = Field(default=None, min_length=16, max_length=4096)


class AuthUserProfile(BaseModel):
    """Authenticated operator profile returned by login and /auth/me."""

    id: uuid.UUID
    username: str
    email: str
    display_name: str
    role: UserRole
    auth_provider: AuthProvider


class AuthTokenResponse(BaseModel):
    """JWT token pair and authenticated operator profile."""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"  # noqa: S105
    expires_in_seconds: int
    user: AuthUserProfile


class LogoutResponse(BaseModel):
    """Logout acknowledgement confirming token revocation."""

    revoked: bool
    message: str


class OidcConfigResponse(BaseModel):
    """Public OIDC discovery configuration exposed safely to login UI (no secrets)."""

    enabled: bool
    authorize_url: str | None = None
    client_id: str | None = None
    redirect_uri: str | None = None


class OidcCallbackRequest(BaseModel):
    """Authorization Code + PKCE callback payload exchanged with the OIDC token endpoint."""

    code: str = Field(min_length=4, max_length=2048)
    code_verifier: str = Field(min_length=16, max_length=256)
    redirect_uri: str | None = Field(default=None, min_length=8, max_length=1024)
