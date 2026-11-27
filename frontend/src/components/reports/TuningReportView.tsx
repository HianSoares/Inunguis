"use client";

import { Check, Copy, Download, FileJson, RefreshCw } from "lucide-react";
import { useCallback, useEffect, useState } from "react";

import { formatTimestampPtBr, SourceToolBadge } from "@/components/alerts/AlertBadges";
import { EmptyState } from "@/components/ui/EmptyState";
import { KpiStrip, type KpiStripItem } from "@/components/ui/KpiStrip";
import { TableSkeleton } from "@/components/ui/TableSkeleton";
import { ApiClientError } from "@/lib/api-client";
import { downloadTuningReportExport, fetchTuningReport } from "@/lib/reports-api";
import type { SourceTool } from "@/types/alerts";
import type { TuningPriority, TuningReportResponse } from "@/types/reports";

type ReportState =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; data: TuningReportResponse };

const PRIORITY_META: Record<TuningPriority, { label: string; badgeClass: string }> = {
  high: {
    label: "Alta",
    badgeClass: "border-red-500/25 bg-red-500/10 text-red-400",
  },
  medium: {
    label: "Média",
    badgeClass: "border-amber-500/25 bg-amber-500/10 text-amber-400",
  },
  low: {
    label: "Baixa",
    badgeClass: "border-sky-500/25 bg-sky-500/10 text-sky-400",
  },
};

export function TuningReportView() {
  const [days, setDays] = useState<number>(30);
  const [sourceFilter, setSourceFilter] = useState<SourceTool | "">("");
  const [state, setState] = useState<ReportState>({ kind: "loading" });
  const [reloadTick, setReloadTick] = useState<number>(0);
  const [copiedRuleId, setCopiedRuleId] = useState<string | null>(null);
  const [exportFeedback, setExportFeedback] = useState<{
    kind: "success" | "error";
    message: string;
  } | null>(null);
  const [isExporting, setIsExporting] = useState<"csv" | "json" | null>(null);

  const reloadReport = useCallback((): void => {
    setState({ kind: "loading" });
    setReloadTick((prev) => prev + 1);
  }, []);

  useEffect(() => {
    const controller = new AbortController();

    async function loadReport(): Promise<void> {
      setState({ kind: "loading" });
      try {
        const data = await fetchTuningReport(
          {
            days,
            source_tool: sourceFilter || undefined,
            limit: 100,
          },
          controller.signal,
        );
        if (controller.signal.aborted) {
          return;
        }
        setState({ kind: "ready", data });
      } catch (err: unknown) {
        if (controller.signal.aborted) {
          return;
        }
        const message =
          err instanceof ApiClientError
            ? err.message
            : "Erro inesperado ao carregar relatório de tuning.";
        setState({ kind: "error", message });
      }
    }

    void loadReport();
    return () => {
      controller.abort();
    };
  }, [days, sourceFilter, reloadTick]);

  const handleExport = async (format: "csv" | "json"): Promise<void> => {
    setIsExporting(format);
    setExportFeedback(null);
    try {
      await downloadTuningReportExport(
        {
          days,
          source_tool: sourceFilter || undefined,
          limit: 200,
        },
        format,
      );
      setExportFeedback({
        kind: "success",
        message:
          format === "csv"
            ? "Exportação CSV concluída com proteção anti-Formula Injection."
            : "Exportação JSON concluída com sucesso.",
      });
    } catch (err: unknown) {
      const message =
        err instanceof ApiClientError
          ? err.message
          : `Não foi possível exportar em ${format.toUpperCase()}.`;
      setExportFeedback({ kind: "error", message });
    } finally {
      setIsExporting(null);
    }
  };

  const handleCopyRuleId = async (ruleId: string): Promise<void> => {
    if (typeof navigator === "undefined" || !navigator.clipboard) {
      return;
    }
    try {
      await navigator.clipboard.writeText(ruleId);
      setCopiedRuleId(ruleId);
      setTimeout(() => setCopiedRuleId(null), 1500);
    } catch {
      setCopiedRuleId(null);
    }
  };

  const kpiItems: readonly KpiStripItem[] =
    state.kind === "ready"
      ? [
          {
            id: "noisy-rules",
            label: "Candidatos a Tuning",
            value: state.data.total_noisy_rules,
            hint: `${days}d`,
            tone: "amber",
          },
          {
            id: "noisy-alerts",
            label: "Alertas Benigno/FP + Baseline",
            value: state.data.total_noisy_alerts,
            hint: "eventos",
            tone: "default",
          },
          {
            id: "hours-saved",
            label: "Economia Estimada",
            value: `${state.data.total_estimated_hours_saved}h`,
            hint: `${state.data.total_estimated_minutes_saved}m`,
            tone: "emerald",
          },
          {
            id: "generated-at",
            label: "Gerado em",
            value: formatTimestampPtBr(state.data.generated_at),
            hint: `${state.data.minutes_per_alert_estimate}m/alerta`,
            tone: "sky",
          },
        ]
      : [
          { id: "noisy-rules", label: "Candidatos a Tuning", value: "—" },
          { id: "noisy-alerts", label: "Alertas Benigno/FP + Baseline", value: "—" },
          { id: "hours-saved", label: "Economia Estimada", value: "—", tone: "emerald" },
          { id: "generated-at", label: "Gerado em", value: "—" },
        ];

  return (
    <div className="space-y-4">
      <KpiStrip items={kpiItems} />

      <section className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-white/[0.08] bg-[#13161C] p-2.5 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <select
            id="tuning-days"
            aria-label="Janela analisada"
            value={days}
            onChange={(event) => setDays(Number.parseInt(event.target.value, 10))}
            className="h-8 rounded border border-white/[0.08] bg-[#09090B] px-2.5 text-xs text-zinc-200 focus:border-emerald-500 focus:outline-none"
          >
            <option value={7}>Janela: 7 dias</option>
            <option value={30}>Janela: 30 dias</option>
            <option value={90}>Janela: 90 dias</option>
          </select>

          <select
            id="tuning-source"
            aria-label="Ferramenta origem"
            value={sourceFilter}
            onChange={(event) => setSourceFilter(event.target.value as SourceTool | "")}
            className="h-8 rounded border border-white/[0.08] bg-[#09090B] px-2.5 text-xs text-zinc-200 focus:border-emerald-500 focus:outline-none"
          >
            <option value="">Fonte: Todas</option>
            <option value="qradar">IBM QRadar</option>
            <option value="trend_vision_one">Trend Vision One</option>
            <option value="wazuh">Wazuh Indexer</option>
          </select>

          <button
            type="button"
            onClick={reloadReport}
            className="inline-flex h-8 items-center gap-1.5 rounded border border-white/[0.08] bg-[#1A1E26] px-2.5 text-xs font-medium text-zinc-200 transition hover:border-emerald-500/40 hover:text-emerald-300"
          >
            <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />
            <span>Atualizar</span>
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={isExporting !== null}
            onClick={() => void handleExport("json")}
            className="inline-flex h-8 items-center gap-1.5 rounded border border-white/[0.08] bg-[#1A1E26] px-3 text-xs font-medium text-zinc-200 transition hover:text-zinc-100 disabled:opacity-50"
          >
            <FileJson className="h-3.5 w-3.5 text-zinc-400" strokeWidth={1.75} />
            <span>{isExporting === "json" ? "Exportando..." : "Exportar JSON"}</span>
          </button>
          <button
            type="button"
            disabled={isExporting !== null}
            onClick={() => void handleExport("csv")}
            className="inline-flex h-8 items-center gap-1.5 rounded bg-[#10B981] px-3 text-xs font-semibold text-zinc-950 transition hover:bg-[#059669] disabled:opacity-50"
          >
            <Download className="h-3.5 w-3.5" strokeWidth={1.75} />
            <span>{isExporting === "csv" ? "Exportando..." : "Exportar CSV"}</span>
          </button>
        </div>
      </section>

      {exportFeedback && (
        <div
          role="status"
          className={`rounded-md border px-4 py-2.5 text-xs font-medium ${
            exportFeedback.kind === "success"
              ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-300"
              : "border-red-500/25 bg-red-500/10 text-red-300"
          }`}
        >
          {exportFeedback.message}
        </div>
      )}

      {state.kind === "loading" && <TableSkeleton rows={6} cols={5} />}

      {state.kind === "error" && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-4 rounded-md border border-red-500/25 bg-red-500/10 p-4 text-xs"
        >
          <div>
            <p className="font-semibold text-red-300">
              Falha ao carregar relatório de tuning na origem
            </p>
            <p className="mt-0.5 text-red-200/80">{state.message}</p>
          </div>
          <button
            type="button"
            onClick={reloadReport}
            className="rounded border border-red-500/30 bg-red-500/15 px-3 py-1.5 font-medium text-red-200 hover:bg-red-500/25"
          >
            Tentar novamente
          </button>
        </div>
      )}

      {state.kind === "ready" && (
        <>
          {state.data.by_source.length > 0 && (
            <section className="grid divide-y divide-white/[0.08] overflow-hidden rounded-md border border-white/[0.08] bg-[#13161C] md:grid-cols-3 md:divide-x md:divide-y-0">
              {state.data.by_source.map((summary) => (
                <div key={summary.source_tool} className="p-3.5 text-xs">
                  <div className="flex items-center justify-between">
                    <SourceToolBadge source={summary.source_tool} />
                    <span className="font-mono font-semibold tabular-nums text-emerald-400">
                      -{summary.estimated_hours_saved}h
                    </span>
                  </div>
                  <dl className="mt-3 grid grid-cols-2 gap-x-4 gap-y-1.5">
                    <div className="flex items-center justify-between">
                      <dt className="text-zinc-500">Regras</dt>
                      <dd className="font-mono tabular-nums text-zinc-200">
                        {summary.noisy_rules_count}
                      </dd>
                    </div>
                    <div className="flex items-center justify-between">
                      <dt className="text-zinc-500">Ruído</dt>
                      <dd className="font-mono tabular-nums text-zinc-200">
                        {summary.noise_rate_percent}%
                      </dd>
                    </div>
                    <div className="flex items-center justify-between">
                      <dt className="text-zinc-500">Baseline</dt>
                      <dd className="font-mono tabular-nums text-zinc-300">
                        {summary.expected_baseline_count}
                      </dd>
                    </div>
                    <div className="flex items-center justify-between">
                      <dt className="text-zinc-500">Benigno/FP</dt>
                      <dd className="font-mono tabular-nums text-zinc-300">
                        {summary.benign_or_fp_count}
                      </dd>
                    </div>
                  </dl>
                </div>
              ))}
            </section>
          )}

          {state.data.items.length === 0 ? (
            <EmptyState
              title="Nenhum padrão ruidoso encontrado"
              description="Encerramentos como Falso Positivo / Benigno ou alertas na fila Comportamento Esperado alimentarão este ranking."
            />
          ) : (
            <div className="overflow-x-auto rounded-md border border-white/[0.08] bg-[#13161C]">
              <table className="min-w-full divide-y divide-white/[0.08] text-left">
                <thead className="sticky top-0 z-10 bg-[#0E1014] text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                  <tr>
                    <th className="px-3 py-2.5">Prioridade</th>
                    <th className="px-3 py-2.5">Fonte / Rule ID</th>
                    <th className="px-3 py-2.5">Regra &amp; Recomendação na Origem</th>
                    <th className="px-3 py-2.5">Ruído</th>
                    <th className="px-3 py-2.5 text-right">Economia</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.06] text-xs">
                  {state.data.items.map((item) => {
                    const prio = PRIORITY_META[item.priority];
                    const isCopied = copiedRuleId === item.rule_id;
                    return (
                      <tr
                        key={`${item.source_tool}-${item.fingerprint_hash}`}
                        className="transition-colors hover:bg-[#1A1E26]/80"
                      >
                        <td className="whitespace-nowrap px-3 py-2.5 align-top">
                          <span
                            className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[11px] font-medium ${prio.badgeClass}`}
                          >
                            {prio.label}
                          </span>
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 align-top">
                          <div className="space-y-1">
                            <SourceToolBadge source={item.source_tool} />
                            <div className="flex items-center gap-1">
                              <span className="font-mono text-[11px] text-zinc-300">
                                {item.rule_id}
                              </span>
                              <button
                                type="button"
                                onClick={() => void handleCopyRuleId(item.rule_id)}
                                title="Copiar Rule ID"
                                className="rounded p-0.5 text-zinc-500 hover:bg-white/[0.06] hover:text-zinc-200"
                              >
                                {isCopied ? (
                                  <Check className="h-3 w-3 text-emerald-400" strokeWidth={1.75} />
                                ) : (
                                  <Copy className="h-3 w-3" strokeWidth={1.75} />
                                )}
                              </button>
                            </div>
                          </div>
                        </td>
                        <td className="max-w-lg px-3 py-2.5 align-top">
                          <p className="font-medium text-zinc-100">{item.title}</p>
                          <p className="mt-0.5 text-[11px] text-zinc-400">
                            {item.tuning_suggestion}
                          </p>
                          <p className="mt-1 font-mono text-[10px] text-zinc-500">
                            {item.category} · {item.fingerprint_hash}
                            {item.learned_rule_status && ` · L1: ${item.learned_rule_status}`}
                          </p>
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 align-top font-mono tabular-nums">
                          <span className="text-zinc-200">{item.noise_rate_percent}%</span>
                          <p className="text-[11px] text-zinc-500">
                            {item.total_alerts} alertas
                          </p>
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 text-right align-top font-mono font-semibold tabular-nums text-emerald-400">
                          {item.estimated_minutes_saved} min
                          <p className="text-[11px] font-normal text-zinc-500">
                            {item.estimated_hours_saved}h
                          </p>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  );
}
