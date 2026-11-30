"use client";

import { KeyRound, Lock, ShieldCheck, User } from "lucide-react";
import { useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";

import { ApiClientError } from "@/lib/api-client";
import { completeOidcCallback, fetchOidcConfig, loginUser } from "@/lib/auth-api";
import type { AuthProvider, OidcConfigResponse } from "@/types/auth";

const PKCE_STORAGE_KEY = "inunguis.oidc.pkce_verifier";

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) {
    binary += String.fromCharCode(b);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function generatePkceVerifier(): string {
  const bytes = new Uint8Array(32);
  window.crypto.getRandomValues(bytes);
  return toBase64Url(bytes);
}

async function computePkceChallenge(verifier: string): Promise<string> {
  const encoded = new TextEncoder().encode(verifier);
  const digest = await window.crypto.subtle.digest("SHA-256", encoded);
  return toBase64Url(new Uint8Array(digest));
}

export function LoginForm() {
  const router = useRouter();
  const [provider, setProvider] = useState<AuthProvider>("local");
  const [username, setUsername] = useState<string>("");
  const [password, setPassword] = useState<string>("");
  const [idToken, setIdToken] = useState<string>("");
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [isOidcPending, setIsOidcPending] = useState<boolean>(false);
  const [oidcConfig, setOidcConfig] = useState<OidcConfigResponse | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const handledCallbackRef = useRef<boolean>(false);

  useEffect(() => {
    let active = true;

    fetchOidcConfig()
      .then((cfg) => {
        if (active) {
          setOidcConfig(cfg);
        }
      })
      .catch(() => {
        if (active) {
          setOidcConfig({ enabled: false, authorize_url: null, client_id: null, redirect_uri: null });
        }
      });

    const params = new URLSearchParams(window.location.search);
    const authCode = params.get("code");
    const oidcError = params.get("error_description") ?? params.get("error");
    if (oidcError && active) {
      setErrorMessage(`Falha no SSO corporativo: ${oidcError}`);
      return () => {
        active = false;
      };
    }

    if (authCode && !handledCallbackRef.current) {
      handledCallbackRef.current = true;
      const storedVerifier = window.sessionStorage.getItem(PKCE_STORAGE_KEY);
      window.sessionStorage.removeItem(PKCE_STORAGE_KEY);
      if (!storedVerifier) {
        setErrorMessage("Sessão PKCE expirada ou ausente. Inicie o SSO novamente.");
        return () => {
          active = false;
        };
      }
      setIsOidcPending(true);
      completeOidcCallback({
        code: authCode,
        code_verifier: storedVerifier,
        redirect_uri: `${window.location.origin}/login`,
      })
        .then(() => {
          if (active) {
            router.replace("/inbox");
          }
        })
        .catch((err: unknown) => {
          if (active) {
            setErrorMessage(
              err instanceof ApiClientError
                ? err.message
                : "Falha ao validar callback OIDC/Keycloak.",
            );
            setIsOidcPending(false);
          }
        });
    }

    return () => {
      active = false;
    };
  }, [router]);

  const handleOidcRedirect = async (): Promise<void> => {
    if (!oidcConfig?.enabled || !oidcConfig.authorize_url || !oidcConfig.client_id) {
      return;
    }
    setErrorMessage(null);
    if (!window.crypto?.subtle) {
      setErrorMessage("Web Crypto (HTTPS ou localhost) é obrigatório para fluxo PKCE OIDC.");
      return;
    }

    setIsOidcPending(true);
    try {
      const verifier = generatePkceVerifier();
      const challenge = await computePkceChallenge(verifier);
      window.sessionStorage.setItem(PKCE_STORAGE_KEY, verifier);
      const redirectUri = oidcConfig.redirect_uri ?? `${window.location.origin}/login`;
      const query = new URLSearchParams({
        response_type: "code",
        client_id: oidcConfig.client_id,
        redirect_uri: redirectUri,
        scope: "openid profile email",
        code_challenge: challenge,
        code_challenge_method: "S256",
      });
      window.location.assign(`${oidcConfig.authorize_url}?${query.toString()}`);
    } catch {
      setErrorMessage("Não foi possível iniciar o redirecionamento SSO.");
      setIsOidcPending(false);
    }
  };

  const handleSubmit = async (
    event: React.FormEvent<HTMLFormElement>,
  ): Promise<void> => {
    event.preventDefault();
    setErrorMessage(null);

    const trimmedUser = username.trim();
    if (trimmedUser.length < 2) {
      setErrorMessage("Informe o nome de usuário corporativo.");
      return;
    }
    if (provider !== "oidc" && !password) {
      setErrorMessage("Informe a senha para autenticação.");
      return;
    }
    if (provider === "oidc" && idToken.trim().length < 16) {
      setErrorMessage("Informe a asserção JWT (id_token) emitida pelo provedor OIDC/SSO.");
      return;
    }

    setIsSubmitting(true);
    try {
      await loginUser({
        provider,
        username: trimmedUser,
        password: provider === "oidc" ? undefined : password,
        id_token: provider === "oidc" ? idToken.trim() : undefined,
      });
      router.push("/inbox");
    } catch (err: unknown) {
      const message =
        err instanceof ApiClientError
          ? err.message
          : "Falha ao autenticar no Inunguis.";
      setErrorMessage(message);
    } finally {
      setIsSubmitting(false);
    }
  };

  const busy = isSubmitting || isOidcPending;

  return (
    <form
      onSubmit={(event) => void handleSubmit(event)}
      className="space-y-4 rounded-md border border-white/[0.08] bg-[#13161C] p-5 text-xs"
    >
      {oidcConfig?.enabled && oidcConfig.authorize_url && (
        <div className="space-y-3 border-b border-white/[0.08] pb-4">
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleOidcRedirect()}
            className="flex h-9 w-full items-center justify-center gap-2 rounded border border-emerald-500/35 bg-emerald-500/10 text-xs font-semibold text-emerald-300 transition hover:bg-emerald-500/20 disabled:opacity-50"
          >
            <ShieldCheck className="h-4 w-4" strokeWidth={1.75} />
            <span>
              {isOidcPending ? "Validando SSO Corporativo..." : "Entrar com SSO Corporativo"}
            </span>
          </button>
          <p className="text-center font-mono text-[10px] uppercase tracking-wider text-zinc-500">
            ou utilize acesso local / diretório
          </p>
        </div>
      )}

      <div>
        <span className="block text-[11px] font-medium uppercase tracking-wider text-zinc-400">
          Provedor de Identidade
        </span>
        <div className="mt-2 grid grid-cols-3 gap-1.5 rounded border border-white/[0.08] bg-[#09090B] p-1">
          {(
            [
              { id: "local", label: "Local" },
              { id: "ldap", label: "AD / LDAP" },
              { id: "oidc", label: "OIDC / SSO" },
            ] as const
          ).map((opt) => (
            <button
              key={opt.id}
              type="button"
              onClick={() => {
                setProvider(opt.id);
                setErrorMessage(null);
              }}
              className={`rounded py-1.5 text-xs font-medium transition ${provider === opt.id
                  ? "bg-[#1A1E26] text-emerald-400 ring-1 ring-inset ring-emerald-500/30"
                  : "text-zinc-400 hover:text-zinc-200"
                }`}
            >
              {opt.label}
            </button>
          ))}
        </div>
      </div>

      {errorMessage && (
        <div
          role="alert"
          className="rounded border border-red-500/25 bg-red-500/10 p-3 text-xs text-red-300"
        >
          {errorMessage}
        </div>
      )}

      <div>
        <label
          htmlFor="login-username"
          className="block text-[11px] font-medium uppercase tracking-wider text-zinc-400"
        >
          Usuário
        </label>
        <div className="relative mt-1.5">
          <User
            className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500"
            strokeWidth={1.75}
          />
          <input
            id="login-username"
            type="text"
            autoComplete="username"
            value={username}
            disabled={busy}
            onChange={(event) => setUsername(event.target.value)}
            placeholder="analyst.n2"
            className="h-9 w-full rounded border border-white/[0.08] bg-[#09090B] pl-8 pr-3 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-emerald-500 focus:outline-none"
          />
        </div>
      </div>

      {provider !== "oidc" ? (
        <div>
          <label
            htmlFor="login-password"
            className="block text-[11px] font-medium uppercase tracking-wider text-zinc-400"
          >
            Senha
          </label>
          <div className="relative mt-1.5">
            <Lock
              className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500"
              strokeWidth={1.75}
            />
            <input
              id="login-password"
              type="password"
              autoComplete="current-password"
              value={password}
              disabled={busy}
              onChange={(event) => setPassword(event.target.value)}
              placeholder="••••••••••••"
              className="h-9 w-full rounded border border-white/[0.08] bg-[#09090B] pl-8 pr-3 text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-emerald-500 focus:outline-none"
            />
          </div>
        </div>
      ) : (
        <div>
          <label
            htmlFor="login-id-token"
            className="block text-[11px] font-medium uppercase tracking-wider text-zinc-400"
          >
            Token OIDC / SSO (JWT assertion)
          </label>
          <div className="relative mt-1.5">
            <KeyRound
              className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-zinc-500"
              strokeWidth={1.75}
            />
            <textarea
              id="login-id-token"
              rows={3}
              value={idToken}
              disabled={busy}
              onChange={(event) => setIdToken(event.target.value)}
              placeholder="Cole o id_token assinado pelo IdP corporativo..."
              className="w-full rounded border border-white/[0.08] bg-[#09090B] py-2 pl-8 pr-3 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-emerald-500 focus:outline-none"
            />
          </div>
        </div>
      )}

      <button
        type="submit"
        disabled={busy}
        className="h-9 w-full rounded bg-[#10B981] text-xs font-semibold text-zinc-950 transition hover:bg-[#059669] disabled:opacity-50"
      >
        {isSubmitting ? "Autenticando..." : "Entrar no Inunguis"}
      </button>
    </form>
  );
}
