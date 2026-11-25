"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

import { ApiClientError } from "@/lib/api-client";
import { loginUser } from "@/lib/auth-api";
import type { AuthProvider } from "@/types/auth";

export function LoginForm() {
  const router = useRouter();
  const [provider, setProvider] = useState<AuthProvider>("local");
  const [username, setUsername] = useState<string>("");
  const [password, setPassword] = useState<string>("");
  const [idToken, setIdToken] = useState<string>("");
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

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
          : "Falha ao autenticar no HUB SOAR.";
      setErrorMessage(message);
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <form
      onSubmit={(event) => void handleSubmit(event)}
      className="space-y-4 rounded-xl border border-soc-border bg-soc-surface p-6 text-xs shadow-xl"
    >
      <div>
        <span className="block font-semibold text-soc-muted">Provedor de Identidade</span>
        <div className="mt-2 grid grid-cols-3 gap-2">
          {(
            [
              { id: "local", label: "Local (Argon2id)" },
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
              className={`rounded-md border py-2 font-semibold transition ${
                provider === opt.id
                  ? "border-sky-400 bg-sky-500/20 text-sky-200"
                  : "border-soc-border bg-soc-bg text-soc-muted hover:text-white"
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
          className="rounded-md border border-severity-critical/50 bg-severity-critical/15 p-3 text-red-200"
        >
          {errorMessage}
        </div>
      )}

      <div>
        <label htmlFor="login-username" className="block font-semibold text-white">
          Usuário
        </label>
        <input
          id="login-username"
          type="text"
          autoComplete="username"
          value={username}
          disabled={isSubmitting}
          onChange={(event) => setUsername(event.target.value)}
          placeholder="Ex.: analyst.n2"
          className="mt-1 w-full rounded-md border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
        />
      </div>

      {provider !== "oidc" ? (
        <div>
          <label htmlFor="login-password" className="block font-semibold text-white">
            Senha
          </label>
          <input
            id="login-password"
            type="password"
            autoComplete="current-password"
            value={password}
            disabled={isSubmitting}
            onChange={(event) => setPassword(event.target.value)}
            placeholder="••••••••••••"
            className="mt-1 w-full rounded-md border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
          />
        </div>
      ) : (
        <div>
          <label htmlFor="login-id-token" className="block font-semibold text-white">
            Token OIDC / SSO (JWT assertion)
          </label>
          <textarea
            id="login-id-token"
            rows={3}
            value={idToken}
            disabled={isSubmitting}
            onChange={(event) => setIdToken(event.target.value)}
            placeholder="Cole o id_token assinado pelo IdP corporativo..."
            className="mt-1 w-full rounded-md border border-soc-border bg-soc-bg px-3 py-2 font-mono text-xs text-white"
          />
        </div>
      )}

      <button
        type="submit"
        disabled={isSubmitting}
        className="w-full rounded-md border border-emerald-500/50 bg-emerald-500/20 py-2.5 text-sm font-semibold text-emerald-200 transition hover:bg-emerald-500/30 disabled:opacity-50"
      >
        {isSubmitting ? "Autenticando..." : "Entrar no HUB SOAR"}
      </button>
    </form>
  );
}
