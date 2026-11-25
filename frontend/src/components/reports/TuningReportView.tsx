"use client";

import { useCallback, useEffect, useState } from "react";

import { formatTimestampPtBr, SourceToolBadge } from "@/components/alerts/AlertBadges";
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
    label: "Prioridade Alta",
    badgeClass: "border-severity-critical/50 bg-severity-critical/15 text-red-200",
  },
  medium: {
    label: "Prioridade Média",
    badgeClass: "border-amber-500/40 bg-amber-500/15 text-amber-200",
  },
  low: {
    label: "Prioridade Baixa",
    badgeClass: "border-sky-500/40 bg-sky-500/15 text-sky-200",
  },
};

export function TuningReportView() {
  const [days, setDays] = useState<number>(30);
  const [sourceFilter, setSourceFilter] = useState<SourceTool | "">("");
  const [state, setState] = useState<ReportState>({ kind: "loading" });
  const [reloadTick, setReloadTick] = useState<number>(0);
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

  return (
    <div className="space-y-6">
      {/* Controls & Export Actions */}
      <section className="flex flex-wrap items-end justify-between gap-4 rounded-lg border border-soc-border bg-soc-surface p-4 text-xs">
        <div className="flex flex-wrap items-end gap-4">
          <div>
            <label htmlFor="tuning-days" className="block text-soc-muted">
              Janela Analisada
            </label>
            <select
              id="tuning-days"
              value={days}
              onChange={(event) => setDays(Number.parseInt(event.target.value, 10))}
              className="mt-1 rounded-md border border-soc-border bg-soc-bg px-3 py-2 text-white"
            >
              <option value={7}>Últimos 7 dias</option>
              <option value={30}>Últimos 30 dias</option>
              <option value={90}>Últimos 90 dias</option>
            </select>
          </div>

          <div>
            <label htmlFor="tuning-source" className="block text-soc-muted">
              Ferramenta Origem
            </label>
            <select
              id="tuning-source"
              value={sourceFilter}
              onChange={(event) => setSourceFilter(event.target.value as SourceTool | "")}
              className="mt-1 rounded-md border border-soc-border bg-soc-bg px-3 py-2 text-white"
            >
              <option value="">Todas (QRadar + Trend V1 + Wazuh)</option>
              <option value="qradar">IBM QRadar</option>
              <option value="trend_vision_one">Trend Vision One</option>
              <option value="wazuh">Wazuh Indexer</option>
            </select>
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={isExporting !== null}
            onClick={() => void handleExport("csv")}
            className="rounded-md border border-emerald-500/50 bg-emerald-500/20 px-4 py-2 font-semibold text-emerald-200 transition hover:bg-emerald-500/30 disabled:opacity-50"
          >
            {isExporting === "csv" ? "Exportando CSV..." : "Exportar CSV Seguro"}
          </button>
          <button
            type="button"
            disabled={isExporting !== null}
            onClick={() => void handleExport("json")}
            className="rounded-md border border-sky-500/50 bg-sky-500/20 px-4 py-2 font-semibold text-sky-200 transition hover:bg-sky-500/30 disabled:opacity-50"
          >
            {isExporting === "json" ? "Exportando JSON..." : "Exportar JSON"}
          </button>
        </div>
      </section>

      {exportFeedback && (
        <div
          role="status"
          className={`rounded-lg border px-4 py-3 text-xs font-medium ${
            exportFeedback.kind === "success"
              ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
              : "border-severity-critical/50 bg-severity-critical/10 text-red-200"
          }`}
        >
          {exportFeedback.message}
        </div>
      )}

      {state.kind === "loading" && (
        <div
          aria-live="polite"
          className="rounded-lg border border-soc-border bg-soc-surface p-8 text-center text-sm text-soc-muted"
        >
          Calculando ranking de regras ruidosas e economia de triagem...
        </div>
      )}

      {state.kind === "error" && (
        <div
          role="alert"
          className="rounded-lg border border-severity-critical/50 bg-severity-critical/10 p-6 text-xs"
        >
          <p className="font-semibold text-red-200">
            Falha ao carregar relatório de tuning na origem
          </p>
          <p className="mt-1 text-red-100/90">{state.message}</p>
          <button
            type="button"
            onClick={reloadReport}
            className="mt-3 rounded border border-red-400/50 bg-red-500/20 px-3 py-1.5 font-semibold text-red-100 hover:bg-red-500/30"
          >
            Tentar novamente
          </button>
        </div>
      )}

      {state.kind === "ready" && (
        <>
          {/* KPI Summary */}
          <section className="grid gap-3 sm:grid-cols-4">
            <div className="rounded-lg border border-soc-border bg-soc-surface p-4">
              <p className="text-xs text-soc-muted">Regras Ruidosas Ranqueadas</p>
              <p className="mt-1 font-mono text-2xl font-bold text-white">
                {state.data.total_noisy_rules}
              </p>
            </div>
            <div className="rounded-lg border border-soc-border bg-soc-surface p-4">
              <p className="text-xs text-soc-muted">Alertas Benigno/FP + Baseline</p>
              <p className="mt-1 font-mono text-2xl font-bold text-white">
                {state.data.total_noisy_alerts}
              </p>
            </div>
            <div className="rounded-lg border border-soc-border bg-soc-surface p-4">
              <p className="text-xs text-soc-muted">Economia Estimada de Triagem</p>
              <p className="mt-1 font-mono text-2xl font-bold text-emerald-300">
                {state.data.total_estimated_hours_saved}h
              </p>
              <p className="text-[11px] text-soc-muted">
                ({state.data.total_estimated_minutes_saved} min •{" "}
                {state.data.minutes_per_alert_estimate} min/alerta)
              </p>
            </div>
            <div className="rounded-lg border border-soc-border bg-soc-surface p-4">
              <p className="text-xs text-soc-muted">Gerado em</p>
              <p className="mt-1 font-mono text-sm font-semibold text-white">
                {formatTimestampPtBr(state.data.generated_at)}
              </p>
            </div>
          </section>

          {/* Breakdown by Tool */}
          {state.data.by_source.length > 0 && (
            <section className="grid gap-3 md:grid-cols-3">
              {state.data.by_source.map((summary) => (
                <div
                  key={summary.source_tool}
                  className="rounded-lg border border-soc-border bg-soc-surface p-4 text-xs"
                >
                  <div className="flex items-center justify-between">
                    <SourceToolBadge source={summary.source_tool} />
                    <span className="font-mono font-semibold text-emerald-300">
                      -{summary.estimated_hours_saved}h economizadas
                    </span>
                  </div>
                  <dl className="mt-3 grid grid-cols-2 gap-2">
                    <div>
                      <dt className="text-soc-muted">Regras Ruidosas</dt>
                      <dd className="font-mono font-semibold text-white">
                        {summary.noisy_rules_count}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-soc-muted">Taxa de Ruído</dt>
                      <dd className="font-mono font-semibold text-white">
                        {summary.noise_rate_percent}%
                      </dd>
                    </div>
                    <div>
                      <dt className="text-soc-muted">Expected Baseline</dt>
                      <dd className="font-mono text-white">
                        {summary.expected_baseline_count}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-soc-muted">Fechados Benigno/FP</dt>
                      <dd className="font-mono text-white">
                        {summary.benign_or_fp_count}
                      </dd>
                    </div>
                  </dl>
                </div>
              ))}
            </section>
          )}

          {/* Recommendations List */}
          {state.data.items.length === 0 ? (
            <div className="rounded-lg border border-soc-border bg-soc-surface p-8 text-center text-xs text-soc-muted">
              Nenhum padrão ruidoso encontrado na janela selecionada. Encerramentos como Falso
              Positivo / Benigno ou alertas na fila Comportamento Esperado alimentarão este
              ranking automaticamente.
            </div>
          ) : (
            <div className="space-y-3">
              {state.data.items.map((item) => {
                const prio = PRIORITY_META[item.priority];
                return (
                  <article
                    key={`${item.source_tool}-${item.fingerprint_hash}`}
                    className="rounded-lg border border-soc-border bg-soc-surface p-5 text-xs"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="space-y-1.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <SourceToolBadge source={item.source_tool} />
                          <span
                            className={`inline-flex items-center rounded border px-2 py-0.5 font-semibold ${prio.badgeClass}`}
                          >
                            {prio.label}
                          </span>
                          <span className="rounded border border-soc-border bg-soc-bg px-2 py-0.5 font-mono text-soc-muted">
                            Regra: {item.rule_id}
                          </span>
                          {item.learned_rule_status && (
                            <span className="rounded border border-sky-500/40 bg-sky-500/15 px-2 py-0.5 text-sky-200">
                              Camada 1: {item.learned_rule_status}
                            </span>
                          )}
                        </div>
                        <h3 className="text-sm font-semibold text-white">{item.title}</h3>
                        <p className="font-mono text-[11px] text-soc-muted">
                          {item.category} • Fingerprint {item.fingerprint_hash}
                        </p>
                      </div>

                      <div className="text-right font-mono">
                        <p className="text-sm font-bold text-emerald-300">
                          {item.estimated_minutes_saved} min ({item.estimated_hours_saved}h)
                        </p>
                        <p className="text-[11px] text-soc-muted">
                          Ruído: {item.noise_rate_percent}% ({item.total_alerts} alertas)
                        </p>
                      </div>
                    </div>

                    <div className="mt-3 rounded border border-sky-500/30 bg-sky-500/10 p-3 text-soc-text">
                      <p className="font-semibold text-sky-200">
                        Recomendação Técnica na Origem
                      </p>
                      <p className="mt-1">{item.tuning_suggestion}</p>
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </>
      )}
    </div>
  );
}
