"use client";

import { Activity, Database, RefreshCw, Server } from "lucide-react";
import { useCallback, useEffect, useState } from "react";

import { EmptyState } from "@/components/ui/EmptyState";
import { KpiStrip, type KpiStripItem } from "@/components/ui/KpiStrip";
import { TableSkeleton } from "@/components/ui/TableSkeleton";
import { ApiClientError, fetchReadinessStatus } from "@/lib/api-client";
import type { DependencyHealthState, ReadinessResult } from "@/types/health";

type DashboardState =
  | { kind: "loading" }
  | { kind: "empty" }
  | { kind: "error"; message: string; statusCode: number | null }
  | { kind: "ready"; result: ReadinessResult }
  | { kind: "degraded"; result: ReadinessResult };

const AUTO_REFRESH_INTERVAL_MS = 30000;

interface SeverityBand {
  label: string;
  range: string;
  badgeClass: string;
  sla: string;
  role: string;
}

const SEVERITY_BANDS: readonly SeverityBand[] = [
  {
    label: "Critical",
    range: "80–100",
    badgeClass: "border-red-500/25 bg-red-500/10 text-red-400",
    sla: "SLA ≤ 15 min",
    role: "Escalonamento imediato N2 / Spike Override",
  },
  {
    label: "High",
    range: "60–79",
    badgeClass: "border-orange-500/25 bg-orange-500/10 text-orange-400",
    sla: "SLA ≤ 1 h",
    role: "Investigação prioritária na Inbox",
  },
  {
    label: "Medium",
    range: "35–59",
    badgeClass: "border-amber-500/25 bg-amber-500/10 text-amber-400",
    sla: "SLA ≤ 4 h",
    role: "Triagem padrão N1 com apoio pgvector",
  },
  {
    label: "Low",
    range: "0–34",
    badgeClass: "border-sky-500/25 bg-sky-500/10 text-sky-400",
    sla: "SLA ≤ 24 h",
    role: "Baseline / baixo risco / candidatos a tuning",
  },
];

function DependencyStatusRow({
  name,
  subtitle,
  state,
  icon: Icon,
}: {
  name: string;
  subtitle: string;
  state: DependencyHealthState;
  icon: typeof Server;
}) {
  const isOk = state === "ok";
  return (
    <div className="flex items-center justify-between gap-3 p-4">
      <div className="flex items-center gap-3">
        <div className="flex h-8 w-8 items-center justify-center rounded border border-white/[0.08] bg-[#09090B]">
          <Icon
            className={`h-4 w-4 ${isOk ? "text-emerald-400" : "text-red-400"}`}
            strokeWidth={1.75}
          />
        </div>
        <div>
          <p className="text-xs font-semibold text-zinc-100">{name}</p>
          <p className="text-[11px] text-zinc-500">{subtitle}</p>
        </div>
      </div>
      <span
        className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[11px] font-medium uppercase ${
          isOk
            ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-400"
            : "border-red-500/25 bg-red-500/10 text-red-400"
        }`}
      >
        <span className={`h-1.5 w-1.5 rounded-full ${isOk ? "bg-[#10B981]" : "bg-red-400"}`} />
        <span>{isOk ? "Healthy" : "Down"}</span>
      </span>
    </div>
  );
}

export function SystemStatusDashboard() {
  const [state, setState] = useState<DashboardState>({ kind: "loading" });
  const [refreshTick, setRefreshTick] = useState<number>(0);

  const triggerManualRefresh = useCallback((): void => {
    setState({ kind: "loading" });
    setRefreshTick((prev) => prev + 1);
  }, []);

  useEffect(() => {
    const controller = new AbortController();

    async function loadStatus(): Promise<void> {
      try {
        const result = await fetchReadinessStatus(controller.signal);
        if (controller.signal.aborted) {
          return;
        }
        if (!result.data.service) {
          setState({ kind: "empty" });
          return;
        }
        setState({
          kind: result.data.status === "ready" ? "ready" : "degraded",
          result,
        });
      } catch (err: unknown) {
        if (controller.signal.aborted) {
          return;
        }
        const message =
          err instanceof ApiClientError
            ? err.message
            : "Erro inesperado ao consultar o status do sistema.";
        const statusCode = err instanceof ApiClientError ? err.statusCode : null;
        setState({ kind: "error", message, statusCode });
      }
    }

    void loadStatus();

    const timer = setInterval(() => {
      void loadStatus();
    }, AUTO_REFRESH_INTERVAL_MS);

    return () => {
      controller.abort();
      clearInterval(timer);
    };
  }, [refreshTick]);

  const hasResult = state.kind === "ready" || state.kind === "degraded";
  const kpiItems: readonly KpiStripItem[] = hasResult
    ? [
        {
          id: "api-status",
          label: "Readiness",
          value: state.kind === "ready" ? "READY" : "DEGRADED",
          hint: `HTTP ${state.result.httpStatus}`,
          tone: state.kind === "ready" ? "emerald" : "high",
        },
        {
          id: "postgres",
          label: "PostgreSQL + pgvector",
          value: state.result.data.dependencies.postgres.toUpperCase(),
          hint: "port 5432",
          tone: state.result.data.dependencies.postgres === "ok" ? "emerald" : "critical",
        },
        {
          id: "redis",
          label: "Redis 7 Broker",
          value: state.result.data.dependencies.redis.toUpperCase(),
          hint: "port 6379",
          tone: state.result.data.dependencies.redis === "ok" ? "emerald" : "critical",
        },
        {
          id: "environment",
          label: "Ambiente / Versão",
          value: state.result.data.version,
          hint: state.result.data.environment,
          tone: "sky",
        },
      ]
    : [
        { id: "api-status", label: "Readiness", value: "—" },
        { id: "postgres", label: "PostgreSQL + pgvector", value: "—" },
        { id: "redis", label: "Redis 7 Broker", value: "—" },
        { id: "environment", label: "Ambiente / Versão", value: "—" },
      ];

  return (
    <div className="space-y-4">
      <KpiStrip items={kpiItems} />

      <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-white/[0.08] bg-[#13161C] px-4 py-2.5">
        <div className="flex items-center gap-2 text-xs">
          <Activity className="h-4 w-4 text-emerald-400" strokeWidth={1.75} />
          <span className="font-medium text-zinc-200">
            Telemetria Backend (<code className="font-mono text-zinc-400">/health/ready</code>)
          </span>
          <span className="hidden text-zinc-500 sm:inline">
            · polling automático 30s
          </span>
        </div>
        <button
          type="button"
          onClick={triggerManualRefresh}
          className="inline-flex h-8 items-center gap-1.5 rounded border border-white/[0.08] bg-[#1A1E26] px-3 text-xs font-medium text-zinc-200 transition hover:border-emerald-500/40 hover:text-emerald-300"
        >
          <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />
          <span>Atualizar Status</span>
        </button>
      </div>

      {state.kind === "loading" && <TableSkeleton rows={3} cols={3} />}

      {state.kind === "empty" && (
        <EmptyState
          title="Sem telemetria de prontidão"
          description="Nenhum dado retornado por /health/ready no momento."
        />
      )}

      {state.kind === "error" && (
        <div
          role="alert"
          className="rounded-md border border-red-500/25 bg-red-500/10 p-4 text-xs"
        >
          <p className="font-semibold text-red-300">Falha ao verificar prontidão</p>
          <p className="mt-1 text-red-200/80">{state.message}</p>
          {state.statusCode !== null && (
            <p className="mt-1 font-mono text-[11px] text-red-300/75">
              HTTP {state.statusCode}
            </p>
          )}
        </div>
      )}

      {hasResult && (
        <div className="space-y-4">
          <div className="grid divide-y divide-white/[0.08] overflow-hidden rounded-md border border-white/[0.08] bg-[#13161C] md:grid-cols-3 md:divide-x md:divide-y-0">
            <DependencyStatusRow
              name="FastAPI Backend"
              subtitle="API REST & Middleware"
              state="ok"
              icon={Server}
            />
            <DependencyStatusRow
              name="PostgreSQL 16 + pgvector"
              subtitle="Alertas, Regras & Embeddings"
              state={state.result.data.dependencies.postgres}
              icon={Database}
            />
            <DependencyStatusRow
              name="Redis 7"
              subtitle="Broker Celery & Janelas Spike"
              state={state.result.data.dependencies.redis}
              icon={Activity}
            />
          </div>

          <div className="flex flex-wrap items-center gap-4 rounded-md border border-white/[0.08] bg-[#13161C] px-4 py-2.5 font-mono text-[11px] text-zinc-400">
            <span>service={state.result.data.service}</span>
            <span>version={state.result.data.version}</span>
            <span>utc={state.result.data.timestamp}</span>
            {state.result.correlationId && (
              <span>correlation_id={state.result.correlationId}</span>
            )}
          </div>
        </div>
      )}

      <section className="overflow-hidden rounded-md border border-white/[0.08] bg-[#13161C]">
        <div className="border-b border-white/[0.08] bg-[#0E1014] px-4 py-2.5">
          <h4 className="text-[11px] font-semibold uppercase tracking-wider text-zinc-300">
            Matriz de Severidade &amp; SLA — Risk Score Dinâmico (0–100)
          </h4>
        </div>
        <table className="min-w-full divide-y divide-white/[0.08] text-left text-xs">
          <thead className="bg-[#09090B] text-[11px] uppercase tracking-wider text-zinc-500">
            <tr>
              <th className="px-4 py-2 font-medium">Severidade</th>
              <th className="px-4 py-2 font-medium">Faixa Score</th>
              <th className="px-4 py-2 font-medium">SLA Alvo</th>
              <th className="px-4 py-2 font-medium">Diretriz Operacional</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-white/[0.06]">
            {SEVERITY_BANDS.map((band) => (
              <tr key={band.label} className="hover:bg-[#1A1E26]/60">
                <td className="px-4 py-2">
                  <span
                    className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[11px] font-medium ${band.badgeClass}`}
                  >
                    {band.label}
                  </span>
                </td>
                <td className="px-4 py-2 font-mono tabular-nums text-zinc-200">
                  {band.range}
                </td>
                <td className="px-4 py-2 font-mono tabular-nums text-zinc-300">{band.sla}</td>
                <td className="px-4 py-2 text-zinc-400">{band.role}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}
