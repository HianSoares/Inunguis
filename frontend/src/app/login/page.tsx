import { ArrowLeft } from "lucide-react";
import Link from "next/link";

import { LoginForm } from "@/components/auth/LoginForm";
import { BrandMark } from "@/components/ui/BrandMark";

export default function LoginPage() {
  return (
    <div className="flex min-h-screen items-center justify-center bg-[#09090B] p-6 text-zinc-200">
      <div className="w-full max-w-md space-y-5">
        <div className="flex flex-col items-center text-center">
          <div className="mb-3 rounded-lg border border-white/[0.08] bg-[#000000] p-3">
            <BrandMark variant="emblem" size={64} priority />
          </div>
          <div className="flex items-center gap-2">
            <h1 className="text-lg font-semibold tracking-tight text-zinc-100">
              INUNGUIS
            </h1>
            <span className="rounded border border-emerald-500/25 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-emerald-400">
              SOAR
            </span>
          </div>
          <p className="mt-1 text-xs text-zinc-400">
            Autenticação Local (Argon2id), AD/LDAP ou OIDC/SSO · 100% On-Premise
          </p>
        </div>

        <LoginForm />

        <div className="text-center text-xs">
          <Link
            href="/"
            className="inline-flex items-center gap-1.5 text-zinc-400 transition hover:text-zinc-100"
          >
            <ArrowLeft className="h-3.5 w-3.5" strokeWidth={1.75} />
            <span>Saúde da Plataforma</span>
          </Link>
        </div>
      </div>
    </div>
  );
}
