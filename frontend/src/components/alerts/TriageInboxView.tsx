"use client";

import { ChevronLeft, ChevronRight, ExternalLink, RefreshCw, Search, X } from "lucide-react";
import Link from "next/link";
import { useCallback, useEffect, useState } from "react";

import {
  AlertStatusBadge,
  formatRelativeTimePtBr,
  formatTimestampPtBr,
  RiskScoreBar,
  SeverityBadge,
  SourceToolBadge,
  SpikeAlertBanner,
  SpikeBadge,
} from "@/components/alerts/AlertBadges";
import { AlertInspectionDrawer } from "@/components/alerts/AlertInspectionDrawer";
import { EmptyState } from "@/components/ui/EmptyState";
import { KpiStrip, type KpiStripItem } from "@/components/ui/KpiStrip";
import { TableSkeleton } from "@/components/ui/TableSkeleton";
import { fetchAlerts } from "@/lib/alerts-api";
import { ApiClientError } from "@/lib/api-client";
import type {
  AlertDetail,
  AlertListResponse,
  AlertSeverity,
  AlertStatusFilter,
  SourceTool,
} from "@/types/alerts";

const PAGE_LIMIT = 20;
const AUTO_POLL_INTERVAL_MS = 30000;

type InboxState =
  | { kind: "loading" }
  | { kind: "error"; message: string; statusCode: number | null }
  | { kind: "empty"; total: number }
  | { kind: "ready"; data: AlertListResponse };

export function TriageInboxView() {
  const [searchInput, setSearchInput] = useState<string>("");
  const [appliedSearch, setAppliedSearch] = useState<string>("");
  const [sourceFilter, setSourceFilter] = useState<SourceTool | "">("");
  const [severityFilter, setSeverityFilter] = useState<AlertSeverity | "">("");
  const [statusFilter, setStatusFilter] = useState<AlertStatusFilter | "">("active");
  const [offset, setOffset] = useState<number>(0);
  const [refreshTick, setRefreshTick] = useState<number>(0);
  const [silentRefreshTick, setSilentRefreshTick] = useState<number>(0);
  const [state, setState] = useState<InboxState>({ kind: "loading" });
  const [inspectedAlertId, setInspectedAlertId] = useState<string | null>(null);

  const refresh = useCallback((): void => {
    setState({ kind: "loading" });
    setRefreshTick((prev) => prev + 1);
  }, []);

  const clearFilters = useCallback((): void => {
    setState({ kind: "loading" });
    setSearchInput("");
    setAppliedSearch("");
    setSourceFilter("");
    setSeverityFilter("");
    setStatusFilter("active");
    setOffset(0);
    setRefreshTick((prev) => prev + 1);
  }, []);

  useEffect(() => {
    const controller = new AbortController();

    async function loadInbox(): Promise<void> {
      try {
        const result = await fetchAlerts(
          {
            queue_type: "triage",
            source_tool: sourceFilter || undefined,
            severity: severityFilter || undefined,
            status: statusFilter || undefined,
            search: appliedSearch || undefined,
            limit: PAGE_LIMIT,
            offset,
          },
          controller.signal,
        );
        if (controller.signal.aborted) {
          return;
        }
        if (result.items.length === 0) {
          setState({ kind: "empty", total: result.total });
          return;
        }
        setState({ kind: "ready", data: result });
      } catch (err: unknown) {
        if (controller.signal.aborted) {
          return;
        }
        const message =
          err instanceof ApiClientError
            ? err.message
            : "Erro inesperado ao carregar a Inbox de triagem.";
        const statusCode = err instanceof ApiClientError ? err.statusCode : null;
        setState({ kind: "error", message, statusCode });
      }
    }

    void loadInbox();
    return () => {
      controller.abort();
    };
  }, [
    appliedSearch,
    sourceFilter,
    severityFilter,
    statusFilter,
    offset,
    refreshTick,
    silentRefreshTick,
  ]);

  useEffect(() => {
    const intervalId = window.setInterval(() => {
      if (document.visibilityState === "visible") {
        setSilentRefreshTick((prev) => prev + 1);
      }
    }, AUTO_POLL_INTERVAL_MS);

    const handleManualSyncCompleted = (): void => {
      setSilentRefreshTick((prev) => prev + 1);
    };
    window.addEventListener("inunguis:sync-completed", handleManualSyncCompleted);

    return () => {
      window.clearInterval(intervalId);
      window.removeEventListener("inunguis:sync-completed", handleManualSyncCompleted);
    };
  }, []);

  const handleSearchSubmit = (event: React.FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    setState({ kind: "loading" });
    setOffset(0);
    setAppliedSearch(searchInput.trim());
  };

  const handleAlertUpdated = useCallback((updated: AlertDetail): void => {
    setState((prev) => {
      if (prev.kind !== "ready") {
        return prev;
      }
      return {
        ...prev,
        data: {
          ...prev.data,
          items: prev.data.items.map((item) =>
            item.id === updated.id ? { ...item, ...updated } : item,
          ),
        },
      };
    });
  }, []);

  const items = state.kind === "ready" ? state.data.items : [];
  const totalCount =
    state.kind === "ready" ? state.data.total : state.kind === "empty" ? state.total : 0;
  const criticalOrHighCount = items.filter(
    (item) => item.risk_score >= 80 || item.severity === "critical" || item.severity === "high",
  ).length;
  const spikeCount = items.filter((item) => item.spike_detected).length;
  const topScore = items.length > 0 ? Math.max(...items.map((item) => item.risk_score)) : 0;

  const kpiItems: readonly KpiStripItem[] = [
    {
      id: "total",
      label: statusFilter === "active" ? "Ativos na Fila" : "Total na Fila",
      value: totalCount,
      hint: "triage queue",
      tone: "default",
    },
    {
      id: "critical-high",
      label: "Críticos / Altos",
      value: criticalOrHighCount,
      hint: "na página",
      tone: criticalOrHighCount > 0 ? "critical" : "default",
    },
    {
      id: "spikes",
      label: "Spikes Ativos",
      value: spikeCount,
      hint: "score ≥ 85",
      tone: spikeCount > 0 ? "amber" : "default",
    },
    {
      id: "top-score",
      label: "Risk Score Máx",
      value: topScore,
      hint: "0–100",
      tone: topScore >= 80 ? "critical" : topScore >= 60 ? "high" : "emerald",
    },
  ];

  const hasActiveFilters = Boolean(
    appliedSearch || sourceFilter || severityFilter || statusFilter !== "active",
  );

  return (
    <div className="space-y-4">
      <KpiStrip items={kpiItems} />

      <section className="flex flex-wrap items-center gap-2 rounded-md border border-white/[0.08] bg-[#13161C] p-2.5">
        <form onSubmit={handleSearchSubmit} className="relative min-w-[240px] flex-1">
          <Search
            className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500"
            strokeWidth={1.75}
          />
          <input
            id="inbox-search"
            type="text"
            aria-label="Buscar alertas"
            value={searchInput}
            onChange={(event) => setSearchInput(event.target.value)}
            placeholder="Buscar por título, categoria ou ID externo (Enter)..."
            className="h-8 w-full rounded border border-white/[0.08] bg-[#09090B] pl-8 pr-3 text-xs text-zinc-100 placeholder:text-zinc-500 focus:border-emerald-500 focus:outline-none"
          />
        </form>

        <select
          id="inbox-source-filter"
          aria-label="Ferramenta origem"
          value={sourceFilter}
          onChange={(event) => {
            setState({ kind: "loading" });
            setOffset(0);
            setSourceFilter(event.target.value as SourceTool | "");
          }}
          className="h-8 rounded border border-white/[0.08] bg-[#09090B] px-2.5 text-xs text-zinc-200 focus:border-emerald-500 focus:outline-none"
        >
          <option value="">Fonte: Todas</option>
          <option value="qradar">QRadar</option>
          <option value="trend_vision_one">Trend V1</option>
          <option value="wazuh">Wazuh</option>
        </select>

        <select
          id="inbox-severity-filter"
          aria-label="Severidade base"
          value={severityFilter}
          onChange={(event) => {
            setState({ kind: "loading" });
            setOffset(0);
            setSeverityFilter(event.target.value as AlertSeverity | "");
          }}
          className="h-8 rounded border border-white/[0.08] bg-[#09090B] px-2.5 text-xs text-zinc-200 focus:border-emerald-500 focus:outline-none"
        >
          <option value="">Severidade: Todas</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>

        <select
          id="inbox-status-filter"
          aria-label="Status do alerta"
          value={statusFilter}
          onChange={(event) => {
            setState({ kind: "loading" });
            setOffset(0);
            setStatusFilter(event.target.value as AlertStatusFilter | "");
          }}
          className="h-8 rounded border border-white/[0.08] bg-[#09090B] px-2.5 text-xs text-zinc-200 focus:border-emerald-500 focus:outline-none"
        >
          <option value="active">Status: Ativos (Abertos / Em Triagem)</option>
          <option value="">Status: Todos</option>
          <option value="open">Aberto</option>
          <option value="in_progress">Em Triagem</option>
          <option value="reopened">Reaberto</option>
          <option value="closed">Fechados</option>
        </select>

        {hasActiveFilters && (
          <button
            type="button"
            onClick={clearFilters}
            className="inline-flex h-8 items-center gap-1 rounded border border-white/[0.08] bg-[#1A1E26] px-2.5 text-xs font-medium text-zinc-300 transition hover:text-zinc-100"
          >
            <X className="h-3.5 w-3.5" strokeWidth={1.75} />
            <span>Limpar</span>
          </button>
        )}

        <span
          title="Atualização silenciosa automática a cada 30 segundos"
          className="hidden h-8 items-center gap-1.5 rounded border border-white/[0.08] bg-[#09090B] px-2.5 font-mono text-[11px] text-zinc-400 sm:inline-flex"
        >
          <span className="h-1.5 w-1.5 rounded-full bg-[#10B981]" />
          <span>Auto 30s</span>
        </span>

        <button
          type="button"
          onClick={refresh}
          className="inline-flex h-8 items-center gap-1.5 rounded border border-white/[0.08] bg-[#1A1E26] px-2.5 text-xs font-medium text-zinc-200 transition hover:border-emerald-500/40 hover:text-emerald-300"
        >
          <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />
          <span>Atualizar</span>
        </button>
      </section>

      {state.kind === "loading" && <TableSkeleton rows={7} cols={6} />}

      {state.kind === "error" && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-4 rounded-md border border-red-500/25 bg-red-500/10 p-4 text-xs"
        >
          <div>
            <p className="font-semibold text-red-300">Falha ao carregar Inbox de Triagem</p>
            <p className="mt-0.5 text-red-200/80">{state.message}</p>
            {state.statusCode !== null && (
              <p className="mt-0.5 font-mono text-[11px] text-red-300/75">
                HTTP {state.statusCode}
              </p>
            )}
          </div>
          <button
            type="button"
            onClick={refresh}
            className="rounded border border-red-500/30 bg-red-500/15 px-3 py-1.5 font-medium text-red-200 hover:bg-red-500/25"
          >
            Tentar novamente
          </button>
        </div>
      )}

      {state.kind === "empty" && (
        <EmptyState
          title="Nenhum alerta na fila de triagem"
          description="Ajuste os filtros aplicados ou execute uma sincronização manual dos conectores na barra lateral."
          action={
            hasActiveFilters ? (
              <button
                type="button"
                onClick={clearFilters}
                className="rounded bg-[#10B981] px-3.5 py-1.5 text-xs font-semibold text-zinc-950 transition hover:bg-[#059669]"
              >
                Limpar filtros
              </button>
            ) : undefined
          }
        />
      )}

      {state.kind === "ready" && (
        <section className="space-y-3">
          <SpikeAlertBanner spikeCount={spikeCount} />

          <div className="overflow-x-auto rounded-md border border-white/[0.08] bg-[#13161C]">
            <table className="min-w-full divide-y divide-white/[0.08] text-left">
              <thead className="sticky top-0 z-10 bg-[#0E1014] text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                <tr>
                  <th scope="col" className="px-3 py-2.5">
                    Severidade
                  </th>
                  <th scope="col" className="px-3 py-2.5">
                    Risk Score
                  </th>
                  <th scope="col" className="px-3 py-2.5">
                    Título / Regra
                  </th>
                  <th scope="col" className="px-3 py-2.5">
                    Fonte
                  </th>
                  <th scope="col" className="px-3 py-2.5">
                    Status
                  </th>
                  <th scope="col" className="px-3 py-2.5">
                    Evento
                  </th>
                  <th scope="col" className="px-3 py-2.5 text-right">
                    Rota
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06] text-xs">
                {state.data.items.map((alert) => {
                  const isSelected = inspectedAlertId === alert.id;
                  return (
                    <tr
                      key={alert.id}
                      onClick={() => setInspectedAlertId(alert.id)}
                      className={`h-11 cursor-pointer transition-colors ${
                        isSelected
                          ? "bg-[#1A1E26]"
                          : alert.spike_detected
                            ? "border-l-2 border-l-red-500 bg-red-500/[0.04] hover:bg-red-500/[0.08]"
                            : "hover:bg-[#1A1E26]/80"
                      }`}
                    >
                      <td className="whitespace-nowrap px-3 py-2">
                        <SeverityBadge severity={alert.severity} />
                      </td>
                      <td className="whitespace-nowrap px-3 py-2">
                        <RiskScoreBar score={alert.risk_score} />
                      </td>
                      <td className="max-w-md px-3 py-2">
                        <div className="flex items-center gap-2">
                          <span className="truncate font-medium text-zinc-100">
                            {alert.title}
                          </span>
                          {alert.spike_detected && <SpikeBadge />}
                        </div>
                        <div className="mt-0.5 flex items-center gap-2 truncate font-mono text-[11px] text-zinc-500">
                          <span>{alert.external_alert_id}</span>
                          <span>·</span>
                          <span className="font-sans">{alert.category}</span>
                          {alert.mitre_tactics.length > 0 && (
                            <>
                              <span>·</span>
                              <span className="text-zinc-400">
                                {alert.mitre_tactics.slice(0, 2).join(", ")}
                              </span>
                            </>
                          )}
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-3 py-2">
                        <SourceToolBadge source={alert.source_tool} />
                      </td>
                      <td className="whitespace-nowrap px-3 py-2">
                        <AlertStatusBadge status={alert.status} />
                      </td>
                      <td
                        title={formatTimestampPtBr(alert.event_timestamp)}
                        className="whitespace-nowrap px-3 py-2 font-mono text-[11px] tabular-nums text-zinc-400"
                      >
                        {formatRelativeTimePtBr(alert.event_timestamp)}
                      </td>
                      <td
                        className="whitespace-nowrap px-3 py-2 text-right"
                        onClick={(event) => event.stopPropagation()}
                      >
                        <Link
                          href={`/inbox/${encodeURIComponent(alert.id)}`}
                          title="Abrir página completa"
                          className="inline-flex items-center gap-1 rounded border border-white/[0.08] bg-[#09090B] px-2 py-1 text-[11px] font-medium text-zinc-300 transition hover:bg-[#1A1E26] hover:text-zinc-100"
                        >
                          <ExternalLink className="h-3 w-3" strokeWidth={1.75} />
                        </Link>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-white/[0.08] bg-[#13161C] px-4 py-2.5 text-xs text-zinc-400">
            <span className="font-mono tabular-nums">
              {offset + 1}–{Math.min(offset + PAGE_LIMIT, state.data.total)} de{" "}
              {state.data.total} alertas
            </span>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                disabled={offset === 0}
                onClick={() => {
                  setState({ kind: "loading" });
                  setOffset((prev) => Math.max(0, prev - PAGE_LIMIT));
                }}
                className="inline-flex items-center gap-1 rounded border border-white/[0.08] bg-[#1A1E26] px-2.5 py-1 font-medium text-zinc-200 transition hover:text-zinc-100 disabled:cursor-not-allowed disabled:opacity-40"
              >
                <ChevronLeft className="h-3.5 w-3.5" strokeWidth={1.75} />
                <span>Anterior</span>
              </button>
              <button
                type="button"
                disabled={offset + PAGE_LIMIT >= state.data.total}
                onClick={() => {
                  setState({ kind: "loading" });
                  setOffset((prev) => prev + PAGE_LIMIT);
                }}
                className="inline-flex items-center gap-1 rounded border border-white/[0.08] bg-[#1A1E26] px-2.5 py-1 font-medium text-zinc-200 transition hover:text-zinc-100 disabled:cursor-not-allowed disabled:opacity-40"
              >
                <span>Próxima</span>
                <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.75} />
              </button>
            </div>
          </div>
        </section>
      )}

      <AlertInspectionDrawer
        alertId={inspectedAlertId}
        onClose={() => setInspectedAlertId(null)}
        onAlertUpdated={handleAlertUpdated}
      />
    </div>
  );
}
