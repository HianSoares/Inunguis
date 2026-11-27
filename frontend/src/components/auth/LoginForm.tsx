"use client";

import { KeyRound, Lock, User } from "lucide-react";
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
          : "Falha ao autenticar no Inunguis.";
      setErrorMessage(message);
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <form
      onSubmit={(event) => void handleSubmit(event)}
      className="space-y-4 rounded-md border border-white/[0.08] bg-[#13161C] p-5 text-xs"
    >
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
              className={`rounded py-1.5 text-xs font-medium transition ${
                provider === opt.id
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
            disabled={isSubmitting}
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
              disabled={isSubmitting}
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
              disabled={isSubmitting}
              onChange={(event) => setIdToken(event.target.value)}
              placeholder="Cole o id_token assinado pelo IdP corporativo..."
              className="w-full rounded border border-white/[0.08] bg-[#09090B] py-2 pl-8 pr-3 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-emerald-500 focus:outline-none"
            />
          </div>
        </div>
      )}

      <button
        type="submit"
        disabled={isSubmitting}
        className="h-9 w-full rounded bg-[#10B981] text-xs font-semibold text-zinc-950 transition hover:bg-[#059669] disabled:opacity-50"
      >
        {isSubmitting ? "Autenticando..." : "Entrar no Inunguis"}
      </button>
    </form>
  );
}
