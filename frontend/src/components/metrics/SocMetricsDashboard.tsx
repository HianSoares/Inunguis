"use client";

import { RefreshCw } from "lucide-react";
import { useCallback, useEffect, useState } from "react";

import { SeverityBadge, SourceToolBadge } from "@/components/alerts/AlertBadges";
import { EmptyState } from "@/components/ui/EmptyState";
import { KpiStrip } from "@/components/ui/KpiStrip";
import { TableSkeleton } from "@/components/ui/TableSkeleton";
import { ApiClientError } from "@/lib/api-client";
import { fetchSocMetrics } from "@/lib/metrics-api";
import type { AlertSeverity } from "@/types/alerts";
import type { SocMetricsResponse } from "@/types/metrics";

type MetricsState =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; data: SocMetricsResponse };

const WINDOW_OPTIONS: readonly number[] = [7, 14, 30, 90];

const SEVERITY_BAR_COLORS: Record<AlertSeverity, string> = {
  critical: "bg-red-500",
  high: "bg-orange-500",
  medium: "bg-amber-400",
  low: "bg-sky-500",
  info: "bg-zinc-500",
};

function formatDurationMinutes(minutes: number | null): string {
  if (minutes === null) {
    return "—";
  }
  if (minutes < 60) {
    return `${minutes.toFixed(1)} min`;
  }
  const hours = minutes / 60;
  return `${hours.toFixed(1)} h`;
}

export function SocMetricsDashboard() {
  const [days, setDays] = useState<number>(30);
  const [state, setState] = useState<MetricsState>({ kind: "loading" });
  const [reloadTick, setReloadTick] = useState<number>(0);

  const triggerReload = useCallback((): void => {
    setState({ kind: "loading" });
    setReloadTick((prev) => prev + 1);
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    setState({ kind: "loading" });

    fetchSocMetrics(days, controller.signal)
      .then((data) => {
        if (!controller.signal.aborted) {
          setState({ kind: "ready", data });
        }
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) {
          return;
        }
        setState({
          kind: "error",
          message:
            err instanceof ApiClientError
              ? err.message
              : "Falha ao carregar métricas operacionais.",
        });
      });

    return () => controller.abort();
  }, [days, reloadTick]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-white/[0.08] bg-[#13161C] px-4 py-2.5 text-xs">
        <div className="flex items-center gap-1.5">
          <span className="mr-2 text-[11px] font-medium uppercase tracking-wider text-zinc-400">
            Janela de Análise
          </span>
          {WINDOW_OPTIONS.map((opt) => (
            <button
              key={opt}
              type="button"
              onClick={() => setDays(opt)}
              className={`rounded border px-2.5 py-1 font-mono text-[11px] font-medium tabular-nums transition ${
                days === opt
                  ? "border-emerald-500/40 bg-[#1A1E26] text-emerald-400"
                  : "border-white/[0.08] bg-[#09090B] text-zinc-400 hover:text-zinc-200"
              }`}
            >
              {opt}d
            </button>
          ))}
        </div>

        <button
          type="button"
          onClick={triggerReload}
          className="inline-flex items-center gap-1.5 rounded border border-white/[0.08] bg-[#1A1E26] px-2.5 py-1 text-xs font-medium text-zinc-300 transition hover:text-zinc-100"
        >
          <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />
          <span>Atualizar</span>
        </button>
      </div>

      {state.kind === "loading" && <TableSkeleton rows={6} cols={4} />}

      {state.kind === "error" && (
        <div
          role="alert"
          className="rounded-md border border-red-500/25 bg-red-500/10 p-4 text-xs"
        >
          <p className="font-semibold text-red-300">Falha ao carregar Métricas SOC</p>
          <p className="mt-1 text-red-200/80">{state.message}</p>
          <button
            type="button"
            onClick={triggerReload}
            className="mt-3 rounded border border-red-500/30 bg-red-500/15 px-3 py-1 font-medium text-red-200 hover:bg-red-500/25"
          >
            Tentar novamente
          </button>
        </div>
      )}

      {state.kind === "ready" && (
        <>
          <KpiStrip
            items={[
              {
                id: "mtta",
                label: "MTTA Médio",
                value: formatDurationMinutes(state.data.mtta_minutes),
                hint: "1ª triagem",
                tone: "sky",
              },
              {
                id: "mttr",
                label: "MTTR Médio",
                value: formatDurationMinutes(state.data.mttr_minutes),
                hint: `${state.data.closed_alerts} fechados`,
                tone: "emerald",
              },
              {
                id: "fp_rate",
                label: "Taxa Falso Positivo",
                value: `${state.data.false_positive_rate_pct.toFixed(1)}%`,
                hint: "FP + Esperado",
                tone: state.data.false_positive_rate_pct >= 50 ? "amber" : "default",
              },
              {
                id: "auto_closed",
                label: "Fechamentos Automáticos",
                value: state.data.auto_closed_count,
                hint: `${state.data.total_alerts} totais`,
                tone: "default",
              },
            ]}
          />

          <div className="grid gap-4 lg:grid-cols-2">
            <section className="rounded-md border border-white/[0.08] bg-[#13161C] p-4">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-200">
                Distribuição por Fonte ({state.data.days}d)
              </h2>
              <div className="mt-3 overflow-x-auto rounded border border-white/[0.08] bg-[#09090B]">
                <table className="min-w-full divide-y divide-white/[0.06] text-left text-xs">
                  <thead className="bg-[#0E1014] text-[10px] uppercase tracking-wider text-zinc-500">
                    <tr>
                      <th className="px-3 py-2 font-medium">Fonte</th>
                      <th className="px-3 py-2 text-right font-medium">Total</th>
                      <th className="px-3 py-2 text-right font-medium">Abertos</th>
                      <th className="px-3 py-2 text-right font-medium">Fechados</th>
                      <th className="px-3 py-2 text-right font-medium">Taxa FP</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/[0.06] font-mono tabular-nums">
                    {state.data.by_source.map((item) => (
                      <tr key={item.source_tool} className="hover:bg-[#13161C]">
                        <td className="px-3 py-2 font-sans">
                          <SourceToolBadge source={item.source_tool} />
                        </td>
                        <td className="px-3 py-2 text-right text-zinc-200">{item.total_alerts}</td>
                        <td className="px-3 py-2 text-right text-amber-400">{item.open_alerts}</td>
                        <td className="px-3 py-2 text-right text-emerald-400">
                          {item.closed_alerts}
                        </td>
                        <td className="px-3 py-2 text-right text-zinc-300">
                          {item.false_positive_rate_pct.toFixed(1)}%
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>

            <section className="rounded-md border border-white/[0.08] bg-[#13161C] p-4">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-200">
                Volume por Severidade
              </h2>
              <div className="mt-3 space-y-2.5 rounded border border-white/[0.08] bg-[#09090B] p-3.5">
                {state.data.by_severity.map((row) => {
                  const pct =
                    state.data.total_alerts > 0
                      ? Math.round((row.count / state.data.total_alerts) * 100)
                      : 0;
                  return (
                    <div key={row.severity} className="space-y-1">
                      <div className="flex items-center justify-between text-xs">
                        <SeverityBadge severity={row.severity} />
                        <span className="font-mono tabular-nums text-zinc-300">
                          {row.count} ({pct}%)
                        </span>
                      </div>
                      <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/[0.06]">
                        <div
                          className={`h-full ${SEVERITY_BAR_COLORS[row.severity]}`}
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            </section>
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <section className="rounded-md border border-white/[0.08] bg-[#13161C] p-4">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-200">
                Produtividade por Analista
              </h2>
              {state.data.by_analyst.length === 0 ? (
                <div className="mt-3">
                  <EmptyState
                    title="Sem ações de analistas no período"
                    description="Assuma ou encerre alertas para visualizar métricas individuais."
                  />
                </div>
              ) : (
                <div className="mt-3 overflow-x-auto rounded border border-white/[0.08] bg-[#09090B]">
                  <table className="min-w-full divide-y divide-white/[0.06] text-left text-xs">
                    <thead className="bg-[#0E1014] text-[10px] uppercase tracking-wider text-zinc-500">
                      <tr>
                        <th className="px-3 py-2 font-medium">Analista</th>
                        <th className="px-3 py-2 text-right font-medium">Assumidos</th>
                        <th className="px-3 py-2 text-right font-medium">Fechados</th>
                        <th className="px-3 py-2 text-right font-medium">Ações Totais</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/[0.06] font-mono tabular-nums">
                      {state.data.by_analyst.map((analyst) => (
                        <tr key={analyst.username} className="hover:bg-[#13161C]">
                          <td className="px-3 py-2 font-sans">
                            <span className="font-medium text-zinc-100">
                              {analyst.display_name}
                            </span>
                            <span className="ml-1.5 font-mono text-[10px] text-zinc-500">
                              @{analyst.username}
                            </span>
                          </td>
                          <td className="px-3 py-2 text-right text-zinc-300">
                            {analyst.claimed_count}
                          </td>
                          <td className="px-3 py-2 text-right text-emerald-400">
                            {analyst.closed_count}
                          </td>
                          <td className="px-3 py-2 text-right text-zinc-200">
                            {analyst.total_actions}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            <section className="rounded-md border border-white/[0.08] bg-[#13161C] p-4">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-200">
                Top Regras Candidatas a Tuning
              </h2>
              {state.data.top_noisy_rules.length === 0 ? (
                <div className="mt-3">
                  <EmptyState
                    title="Nenhuma regra ruidosa registrada"
                    description="Fechamentos como Falso Positivo ou Esperado alimentam este ranking."
                  />
                </div>
              ) : (
                <div className="mt-3 overflow-x-auto rounded border border-white/[0.08] bg-[#09090B]">
                  <table className="min-w-full divide-y divide-white/[0.06] text-left text-xs">
                    <thead className="bg-[#0E1014] text-[10px] uppercase tracking-wider text-zinc-500">
                      <tr>
                        <th className="px-3 py-2 font-medium">Regra</th>
                        <th className="px-3 py-2 font-medium">Fonte</th>
                        <th className="px-3 py-2 text-right font-medium">Ruído</th>
                        <th className="px-3 py-2 text-right font-medium">% FP</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/[0.06] font-mono tabular-nums">
                      {state.data.top_noisy_rules.map((rule) => (
                        <tr key={`${rule.source_tool}-${rule.rule_id}`} className="hover:bg-[#13161C]">
                          <td className="max-w-[220px] px-3 py-2 font-sans">
                            <p className="truncate font-medium text-zinc-100">{rule.title}</p>
                            <p className="font-mono text-[10px] text-zinc-500">{rule.rule_id}</p>
                          </td>
                          <td className="px-3 py-2 font-sans">
                            <SourceToolBadge source={rule.source_tool} />
                          </td>
                          <td className="px-3 py-2 text-right text-amber-400">
                            {rule.noisy_closures}/{rule.total_alerts}
                          </td>
                          <td className="px-3 py-2 text-right text-zinc-300">
                            {rule.false_positive_rate_pct.toFixed(1)}%
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </div>
        </>
      )}
    </div>
  );
}
