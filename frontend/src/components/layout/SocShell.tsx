import {
  Activity,
  BarChart3,
  BookOpenCheck,
  Gauge,
  Inbox,
  Layers,
  ShieldCheck,
  Workflow,
  type LucideIcon,
} from "lucide-react";
import Link from "next/link";
import type { ReactNode } from "react";

import { SessionBadge } from "@/components/layout/SessionBadge";
import { SidebarFooterControls } from "@/components/layout/SidebarFooterControls";
import { BrandMark } from "@/components/ui/BrandMark";

type ActivePath =
  | "/"
  | "/inbox"
  | "/expected"
  | "/incidents"
  | "/rules"
  | "/playbooks"
  | "/metrics"
  | "/reports/tuning";

interface NavItem {
  label: string;
  href: ActivePath;
  icon: LucideIcon;
  sectionLabel: string;
}

interface NavGroup {
  groupLabel: string;
  items: readonly NavItem[];
}

const NAV_GROUPS: readonly NavGroup[] = [
  {
    groupLabel: "Operations",
    items: [
      { label: "Inbox de Triagem", href: "/inbox", icon: Inbox, sectionLabel: "Inbox" },
      { label: "Incidentes", href: "/incidents", icon: Layers, sectionLabel: "Incidents" },
      {
        label: "Baseline Esperado",
        href: "/expected",
        icon: ShieldCheck,
        sectionLabel: "Expected",
      },
    ],
  },
  {
    groupLabel: "Intelligence",
    items: [
      { label: "Métricas SOC", href: "/metrics", icon: Gauge, sectionLabel: "Metrics" },
      { label: "Regras Aprendidas", href: "/rules", icon: BookOpenCheck, sectionLabel: "Rules" },
      { label: "Playbooks SOAR", href: "/playbooks", icon: Workflow, sectionLabel: "Playbooks" },
      {
        label: "Analytics de Tuning",
        href: "/reports/tuning",
        icon: BarChart3,
        sectionLabel: "Tuning",
      },
    ],
  },
  {
    groupLabel: "System",
    items: [
      { label: "Saúde da Plataforma", href: "/", icon: Activity, sectionLabel: "Health" },
    ],
  },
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
  title = "Prontidão da Infraestrutura",
  subtitle = "FastAPI, PostgreSQL 16 (pgvector) e Redis 7",
}: SocShellProps) {
  const activeSection =
    NAV_GROUPS.flatMap((g) => g.items).find((item) => item.href === activePath)?.sectionLabel ??
    "Console";

  return (
    <div className="flex min-h-screen flex-col bg-[#09090B] text-zinc-200 lg:flex-row">
      <aside className="flex w-full shrink-0 flex-col border-b border-white/[0.08] bg-[#0E1014] lg:sticky lg:top-0 lg:h-screen lg:w-56 lg:border-b-0 lg:border-r">
        <div className="flex h-[50px] items-center justify-between border-b border-white/[0.08] px-3.5">
          <Link href="/inbox" className="flex items-center gap-2.5">
            <BrandMark variant="mark" size={26} priority />
            <div className="flex items-center gap-1.5">
              <span className="text-sm font-semibold tracking-tight text-zinc-100">
                INUNGUIS
              </span>
              <span className="rounded border border-emerald-500/25 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium leading-none text-emerald-400">
                SOAR
              </span>
            </div>
          </Link>
        </div>

        <nav
          aria-label="Navegação principal"
          className="flex-1 space-y-4 overflow-y-auto px-2.5 py-3"
        >
          {NAV_GROUPS.map((group) => (
            <div key={group.groupLabel}>
              <p className="mb-1 px-2 text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
                {group.groupLabel}
              </p>
              <div className="space-y-0.5">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  const isActive = item.href === activePath;
                  return (
                    <Link
                      key={item.href}
                      href={item.href}
                      className={`flex items-center gap-2.5 rounded-r border-l-2 px-2.5 py-1.5 text-[13px] font-medium transition-colors ${
                        isActive
                          ? "border-[#10B981] bg-[#1A1E26] text-zinc-100"
                          : "border-transparent text-zinc-400 hover:bg-[#1A1E26]/60 hover:text-zinc-200"
                      }`}
                    >
                      <Icon
                        className={`h-4 w-4 shrink-0 ${
                          isActive ? "text-emerald-400" : "text-zinc-500"
                        }`}
                        strokeWidth={1.75}
                      />
                      <span className="truncate">{item.label}</span>
                    </Link>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        <SidebarFooterControls />
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex min-h-[50px] flex-wrap items-center justify-between gap-3 border-b border-white/[0.08] bg-[#0E1014] px-5 py-2">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className="font-mono text-[11px] text-zinc-500">
                inunguis / {activeSection.toLowerCase()}
              </span>
              <span className="text-zinc-700">·</span>
              <h1 className="truncate text-sm font-semibold text-zinc-100">{title}</h1>
            </div>
            <p className="hidden truncate text-[11px] text-zinc-500 sm:block">{subtitle}</p>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <span className="inline-flex h-7 items-center gap-1.5 rounded border border-white/[0.08] bg-[#13161C] px-2.5 text-[11px] font-medium text-zinc-400">
              <span className="h-1.5 w-1.5 rounded-full bg-[#10B981]" />
              <span>On-Premise</span>
            </span>
            <SessionBadge />
          </div>
        </header>

        <main className="flex-1 p-5">{children}</main>
      </div>
    </div>
  );
}
