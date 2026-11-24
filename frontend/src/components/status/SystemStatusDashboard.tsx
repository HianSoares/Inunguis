"use client";

import { useCallback, useEffect, useState } from "react";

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
}

const SEVERITY_BANDS: readonly SeverityBand[] = [
  {
    label: "Crítico",
    range: "80–100",
    badgeClass: "border-severity-critical/40 bg-severity-critical/15 text-red-300",
    sla: "SLA ≤ 15 min",
  },
  {
    label: "Alto",
    range: "60–79",
    badgeClass: "border-severity-high/40 bg-severity-high/15 text-orange-300",
    sla: "SLA ≤ 1 h",
  },
  {
    label: "Médio",
    range: "35–59",
    badgeClass: "border-severity-medium/40 bg-severity-medium/15 text-yellow-300",
    sla: "SLA ≤ 4 h",
  },
  {
    label: "Baixo",
    range: "0–34",
    badgeClass: "border-severity-low/40 bg-severity-low/15 text-sky-300",
    sla: "SLA ≤ 24 h",
  },
];

function DependencyCard({
  name,
  subtitle,
  state,
}: {
  name: string;
  subtitle: string;
  state: DependencyHealthState;
}) {
  const isOk = state === "ok";
  return (
    <div className="rounded-lg border border-soc-border bg-soc-surface p-4">
      <div className="flex items-center justify-between gap-2">
        <div>
          <p className="text-sm font-semibold text-white">{name}</p>
          <p className="text-xs text-soc-muted">{subtitle}</p>
        </div>
        <span
          className={`rounded-full border px-2.5 py-0.5 text-xs font-semibold uppercase ${
            isOk
              ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
              : "border-severity-critical/40 bg-severity-critical/15 text-red-300"
          }`}
        >
          {isOk ? "OK" : "Indisponível"}
        </span>
      </div>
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

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-lg border border-soc-border bg-soc-surface p-5">
        <div>
          <h3 className="text-base font-semibold text-white">Conectividade Backend (/health/ready)</h3>
          <p className="text-xs text-soc-muted">
            Atualização automática a cada 30 segundos ou sob demanda.
          </p>
        </div>
        <button
          type="button"
          onClick={triggerManualRefresh}
          className="rounded-md border border-soc-border bg-soc-surfaceAlt px-4 py-2 text-sm font-medium text-white transition hover:border-sky-500/50 hover:bg-soc-border/40"
        >
          Atualizar Status
        </button>
      </div>

      {state.kind === "loading" && (
        <div
          role="status"
          className="rounded-lg border border-soc-border bg-soc-surface p-6 text-sm text-soc-muted"
        >
          Consultando disponibilidade da API FastAPI, PostgreSQL 16 e Redis 7...
        </div>
      )}

      {state.kind === "empty" && (
        <div className="rounded-lg border border-soc-border bg-soc-surface p-6 text-sm text-soc-muted">
          Nenhum dado de telemetria de prontidão retornado pelo servidor no momento.
        </div>
      )}

      {state.kind === "error" && (
        <div
          role="alert"
          className="rounded-lg border border-severity-critical/50 bg-severity-critical/10 p-5"
        >
          <p className="text-sm font-semibold text-red-300">Falha ao verificar prontidão</p>
          <p className="mt-1 text-sm text-red-200/90">{state.message}</p>
          {state.statusCode !== null && (
            <p className="mt-2 text-xs text-red-300/80">Código HTTP: {state.statusCode}</p>
          )}
        </div>
      )}

      {(state.kind === "ready" || state.kind === "degraded") && (
        <div className="space-y-4">
          <div
            className={`rounded-lg border p-5 ${
              state.kind === "ready"
                ? "border-emerald-500/40 bg-emerald-500/10"
                : "border-severity-high/50 bg-severity-high/10"
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <p className="text-xs uppercase tracking-wider text-soc-muted">Estado Geral</p>
                <p className="text-lg font-bold text-white">
                  {state.kind === "ready"
                    ? "Plataforma Pronta (Operacional)"
                    : "Plataforma Degradada (Dependência Indisponível)"}
                </p>
              </div>
              <span className="rounded border border-soc-border bg-soc-surface px-3 py-1 text-xs font-mono text-soc-text">
                HTTP {state.result.httpStatus} · {state.result.data.environment}
              </span>
            </div>
            <div className="mt-3 flex flex-wrap gap-4 text-xs text-soc-muted">
              <span>Serviço: {state.result.data.service}</span>
              <span>Versão: {state.result.data.version}</span>
              <span>Timestamp UTC: {state.result.data.timestamp}</span>
              {state.result.correlationId && (
                <span>Correlation ID: {state.result.correlationId}</span>
              )}
            </div>
          </div>

          <div className="grid gap-4 md:grid-cols-3">
            <DependencyCard
              name="FastAPI Backend"
              subtitle="API REST & Middleware"
              state="ok"
            />
            <DependencyCard
              name="PostgreSQL 16 + pgvector"
              subtitle="Alertas, Regras & Embeddings"
              state={state.result.data.dependencies.postgres}
            />
            <DependencyCard
              name="Redis 7"
              subtitle="Broker Celery & Janelas de Spike"
              state={state.result.data.dependencies.redis}
            />
          </div>
        </div>
      )}

      <section className="rounded-lg border border-soc-border bg-soc-surface p-5">
        <h4 className="text-sm font-semibold text-white">
          Tokens de Prioridade — Risk Score Dinâmico (0–100)
        </h4>
        <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {SEVERITY_BANDS.map((band) => (
            <div
              key={band.label}
              className={`rounded-md border px-3 py-2.5 ${band.badgeClass}`}
            >
              <div className="flex items-center justify-between text-xs font-semibold">
                <span>{band.label}</span>
                <span>{band.range}</span>
              </div>
              <p className="mt-1 text-[11px] opacity-90">{band.sla}</p>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
