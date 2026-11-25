import Link from "next/link";
import type { ReactNode } from "react";

import { SessionBadge } from "@/components/layout/SessionBadge";

type ActivePath =
  | "/"
  | "/inbox"
  | "/expected"
  | "/incidents"
  | "/rules"
  | "/reports/tuning";

interface NavItem {
  label: string;
  href: ActivePath | null;
  badge: string;
}

const NAV_ITEMS: readonly NavItem[] = [
  { label: "Status da Plataforma", href: "/", badge: "Ativo" },
  { label: "Inbox de Triagem", href: "/inbox", badge: "Ativo" },
  { label: "Comportamento Esperado", href: "/expected", badge: "Ativo" },
  { label: "Incidentes Cross-Tool", href: "/incidents", badge: "Ativo" },
  { label: "Regras Aprendidas", href: "/rules", badge: "Ativo" },
  { label: "Tuning na Origem", href: "/reports/tuning", badge: "Ativo" },
];

interface SocShellProps {
  children: ReactNode;
  activePath?: ActivePath;
  title?: string;
  subtitle?: string;
}

export function SocShell({
  children,
  activePath = "/",
  title = "Painel de Prontidão & Saúde da Infraestrutura",
  subtitle = "Monitoramento local de FastAPI, PostgreSQL 16 (pgvector) e Redis 7",
}: SocShellProps) {
  return (
    <div className="flex min-h-screen flex-col bg-soc-bg text-soc-text lg:flex-row">
      <aside className="w-full border-b border-soc-border bg-soc-surface lg:w-72 lg:border-b-0 lg:border-r">
        <div className="flex items-center justify-between border-b border-soc-border px-5 py-4">
          <div>
            <p className="text-xs font-semibold uppercase tracking-widest text-severity-low">
              SOC On-Premise
            </p>
            <h1 className="text-lg font-bold tracking-tight text-white">HUB SOAR</h1>
          </div>
          <span className="rounded border border-soc-border bg-soc-surfaceAlt px-2 py-0.5 text-xs font-medium text-soc-muted">
            v0.1.0
          </span>
        </div>

        <nav aria-label="Navegação principal" className="space-y-1 p-3">
          {NAV_ITEMS.map((item) =>
            item.href ? (
              <Link
                key={item.label}
                href={item.href}
                className={`flex items-center justify-between rounded-md px-3 py-2 text-sm font-medium transition ${item.href === activePath
                  ? "border border-sky-500/40 bg-sky-500/10 text-white"
                  : "text-soc-muted hover:bg-soc-surfaceAlt hover:text-white"
                  }`}
              >
                <span>{item.label}</span>
                <span className="rounded bg-emerald-500/20 px-2 py-0.5 text-xs text-emerald-300">
                  {item.badge}
                </span>
              </Link>
            ) : (
              <div
                key={item.label}
                aria-disabled="true"
                className="flex cursor-not-allowed items-center justify-between rounded-md px-3 py-2 text-sm text-soc-muted/60"
              >
                <span>{item.label}</span>
                <span className="rounded border border-soc-border px-2 py-0.5 text-[11px] text-soc-muted/70">
                  {item.badge}
                </span>
              </div>
            ),
          )}
        </nav>

        <div className="border-t border-soc-border px-5 py-4 text-xs text-soc-muted">
          <p className="font-semibold text-soc-text">Fontes Integradas</p>
          <ul className="mt-2 space-y-1">
            <li>• IBM QRadar</li>
            <li>• Trend Vision One</li>
            <li>• Wazuh Indexer</li>
          </ul>
        </div>
      </aside>

      <div className="flex flex-1 flex-col">
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-soc-border bg-soc-surface/70 px-6 py-4">
          <div>
            <h2 className="text-base font-semibold text-white">{title}</h2>
            <p className="text-xs text-soc-muted">{subtitle}</p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-2 rounded-full border border-soc-border bg-soc-surfaceAlt px-3 py-1 text-xs text-soc-muted">
              <span className="h-2 w-2 rounded-full bg-emerald-400" />
              Execução 100% On-Premise
            </span>
            <SessionBadge />
          </div>
        </header>

        <main className="flex-1 p-6">{children}</main>
      </div>
    </div>
  );
}
