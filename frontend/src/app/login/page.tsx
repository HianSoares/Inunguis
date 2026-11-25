import Link from "next/link";

import { LoginForm } from "@/components/auth/LoginForm";

export default function LoginPage() {
  return (
    <div className="flex min-h-screen items-center justify-center bg-soc-bg p-6 text-soc-text">
      <div className="w-full max-w-md space-y-6">
        <div className="text-center">
          <p className="text-xs font-semibold uppercase tracking-widest text-severity-low">
            SOC On-Premise • RBAC &amp; LGPD
          </p>
          <h1 className="mt-1 text-2xl font-bold text-white">Inunguis</h1>
          <p className="mt-1 text-xs text-soc-muted">
            Autenticação Local (Argon2id/JWT), Active Directory / LDAP ou OIDC / SSO
          </p>
        </div>

        <LoginForm />

        <div className="text-center text-xs text-soc-muted">
          <Link href="/" className="text-sky-300 hover:underline">
            ← Voltar ao Painel de Saúde da Plataforma
          </Link>
        </div>
      </div>
    </div>
  );
}
