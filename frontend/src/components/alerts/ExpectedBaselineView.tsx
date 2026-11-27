"use client";

import {
  ChevronLeft,
  ChevronRight,
  ExternalLink,
  RefreshCw,
  RotateCcw,
  Search,
  X,
} from "lucide-react";
import Link from "next/link";
import { useCallback, useEffect, useState } from "react";

import {
  AlertStatusBadge,
  formatRelativeTimePtBr,
  formatTimestampPtBr,
  RiskScoreBar,
  SeverityBadge,
  SourceToolBadge,
  TtlRemainingBadge,
} from "@/components/alerts/AlertBadges";
import { AlertInspectionDrawer } from "@/components/alerts/AlertInspectionDrawer";
import { ReopenAlertModal } from "@/components/alerts/ReopenAlertModal";
import { EmptyState } from "@/components/ui/EmptyState";
import { KpiStrip, type KpiStripItem } from "@/components/ui/KpiStrip";
import { TableSkeleton } from "@/components/ui/TableSkeleton";
import { fetchExpectedAlerts, reopenAlertToTriage } from "@/lib/alerts-api";
import { ApiClientError } from "@/lib/api-client";
import type {
  AlertListResponse,
  AlertSeverity,
  AlertSummary,
  SourceTool,
} from "@/types/alerts";

const PAGE_LIMIT = 20;

type ExpectedState =
  | { kind: "loading" }
  | { kind: "error"; message: string; statusCode: number | null }
  | { kind: "empty"; total: number }
  | { kind: "ready"; data: AlertListResponse };

export function ExpectedBaselineView() {
  const [searchInput, setSearchInput] = useState<string>("");
  const [appliedSearch, setAppliedSearch] = useState<string>("");
  const [sourceFilter, setSourceFilter] = useState<SourceTool | "">("");
  const [severityFilter, setSeverityFilter] = useState<AlertSeverity | "">("");
  const [offset, setOffset] = useState<number>(0);
  const [refreshTick, setRefreshTick] = useState<number>(0);
  const [state, setState] = useState<ExpectedState>({ kind: "loading" });

  const [inspectedAlertId, setInspectedAlertId] = useState<string | null>(null);
  const [selectedAlert, setSelectedAlert] = useState<AlertSummary | null>(null);
  const [isReopenSubmitting, setIsReopenSubmitting] = useState<boolean>(false);
  const [reopenError, setReopenError] = useState<string | null>(null);
  const [reopenSuccess, setReopenSuccess] = useState<{
    alertId: string;
    title: string;
  } | null>(null);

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
    setOffset(0);
    setRefreshTick((prev) => prev + 1);
  }, []);

  useEffect(() => {
    const controller = new AbortController();

    async function loadExpectedQueue(): Promise<void> {
      try {
        const result = await fetchExpectedAlerts(
          {
            source_tool: sourceFilter || undefined,
            severity: severityFilter || undefined,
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
            : "Erro inesperado ao carregar fila Comportamento Esperado.";
        const statusCode = err instanceof ApiClientError ? err.statusCode : null;
        setState({ kind: "error", message, statusCode });
      }
    }

    void loadExpectedQueue();
    return () => {
      controller.abort();
    };
  }, [appliedSearch, sourceFilter, severityFilter, offset, refreshTick]);

  const handleSearchSubmit = (event: React.FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    setState({ kind: "loading" });
    setOffset(0);
    setAppliedSearch(searchInput.trim());
  };

  const handleConfirmReopen = async (justification: string): Promise<void> => {
    if (!selectedAlert) {
      return;
    }
    setIsReopenSubmitting(true);
    setReopenError(null);
    setReopenSuccess(null);
    try {
      const response = await reopenAlertToTriage(selectedAlert.id, { justification });
      setReopenSuccess({
        alertId: response.alert.id,
        title: response.alert.title,
      });
      setSelectedAlert(null);
      setState({ kind: "loading" });
      setRefreshTick((prev) => prev + 1);
    } catch (err: unknown) {
      const message =
        err instanceof ApiClientError
          ? err.message
          : "Não foi possível reabrir o alerta para a triagem.";
      setReopenError(message);
    } finally {
      setIsReopenSubmitting(false);
    }
  };

  const items = state.kind === "ready" ? state.data.items : [];
  const totalCount =
    state.kind === "ready" ? state.data.total : state.kind === "empty" ? state.total : 0;
  const expiringSoonCount = items.filter(
    (item) =>
      item.matched_rule_ttl_remaining_days !== null &&
      item.matched_rule_ttl_remaining_days <= 7,
  ).length;
  const distinctSources = new Set(items.map((item) => item.source_tool)).size;

  const kpiItems: readonly KpiStripItem[] = [
    {
      id: "total",
      label: "Total Suprimidos",
      value: totalCount,
      hint: "expected_baseline",
      tone: "default",
    },
    {
      id: "expiring",
      label: "TTL ≤ 7 Dias",
      value: expiringSoonCount,
      hint: "na página",
      tone: expiringSoonCount > 0 ? "amber" : "default",
    },
    {
      id: "discount",
      label: "Supressão Camada 1",
      value: "-30 pts",
      hint: "auto-route",
      tone: "emerald",
    },
    {
      id: "sources",
      label: "Fontes Cobertas",
      value: distinctSources,
      hint: "na página",
      tone: "sky",
    },
  ];

  const hasActiveFilters = Boolean(appliedSearch || sourceFilter || severityFilter);

  return (
    <div className="space-y-4">
      <KpiStrip items={kpiItems} />

      {reopenSuccess && (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-emerald-500/25 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-300"
        >
          <span>
            Alerta <strong>{reopenSuccess.title}</strong> movido para a Inbox de Triagem
            com Risk Score restaurado.
          </span>
          <Link
            href={`/inbox/${encodeURIComponent(reopenSuccess.alertId)}`}
            className="rounded border border-emerald-500/30 bg-emerald-500/15 px-2.5 py-1 font-semibold text-emerald-200 hover:bg-emerald-500/25"
          >
            Abrir na Triagem
          </Link>
        </div>
      )}

      <section className="flex flex-wrap items-center gap-2 rounded-md border border-white/[0.08] bg-[#13161C] p-2.5">
        <form onSubmit={handleSearchSubmit} className="relative min-w-[240px] flex-1">
          <Search
            className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500"
            strokeWidth={1.75}
          />
          <input
            id="expected-search"
            type="text"
            aria-label="Buscar alertas em comportamento esperado"
            value={searchInput}
            onChange={(event) => setSearchInput(event.target.value)}
            placeholder="Buscar por título, categoria ou ID externo (Enter)..."
            className="h-8 w-full rounded border border-white/[0.08] bg-[#09090B] pl-8 pr-3 text-xs text-zinc-100 placeholder:text-zinc-500 focus:border-emerald-500 focus:outline-none"
          />
        </form>

        <select
          id="expected-source-filter"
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
          id="expected-severity-filter"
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

        <button
          type="button"
          onClick={refresh}
          className="inline-flex h-8 items-center gap-1.5 rounded border border-white/[0.08] bg-[#1A1E26] px-2.5 text-xs font-medium text-zinc-200 transition hover:border-emerald-500/40 hover:text-emerald-300"
        >
          <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />
          <span>Atualizar</span>
        </button>
      </section>

      {state.kind === "loading" && <TableSkeleton rows={6} cols={6} />}

      {state.kind === "error" && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-4 rounded-md border border-red-500/25 bg-red-500/10 p-4 text-xs"
        >
          <div>
            <p className="font-semibold text-red-300">
              Falha ao carregar Comportamento Esperado
            </p>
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
          title="Nenhum alerta em Comportamento Esperado"
          description="Alertas associados a regras Camada 1 ativas (TTL 30/60/90d) aparecerão suprimidos aqui."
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
                    Alerta &amp; Regra Camada 1
                  </th>
                  <th scope="col" className="px-3 py-2.5">
                    Fonte / Status
                  </th>
                  <th scope="col" className="px-3 py-2.5">
                    TTL Restante
                  </th>
                  <th scope="col" className="px-3 py-2.5">
                    Evento
                  </th>
                  <th scope="col" className="px-3 py-2.5 text-right">
                    Ações
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06] text-xs">
                {state.data.items.map((alert) => (
                  <tr
                    key={alert.id}
                    onClick={() => setInspectedAlertId(alert.id)}
                    className="h-11 cursor-pointer transition-colors hover:bg-[#1A1E26]/80"
                  >
                    <td className="whitespace-nowrap px-3 py-2">
                      <SeverityBadge severity={alert.severity} />
                    </td>
                    <td className="whitespace-nowrap px-3 py-2">
                      <RiskScoreBar score={alert.risk_score} />
                    </td>
                    <td className="max-w-md px-3 py-2">
                      <p className="truncate font-medium text-zinc-100">{alert.title}</p>
                      <div className="mt-0.5 flex flex-wrap items-center gap-1.5 font-mono text-[11px] text-zinc-500">
                        <span>{alert.external_alert_id}</span>
                        <span>·</span>
                        <span className="font-sans">{alert.category}</span>
                        {alert.matched_rule_name && (
                          <>
                            <span>·</span>
                            <span className="text-amber-400">{alert.matched_rule_name}</span>
                          </>
                        )}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2">
                      <div className="flex items-center gap-1.5">
                        <SourceToolBadge source={alert.source_tool} />
                        <AlertStatusBadge status={alert.status} />
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2">
                      <TtlRemainingBadge
                        days={alert.matched_rule_ttl_remaining_days}
                        expiresAt={alert.matched_rule_expires_at}
                      />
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
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => {
                            setReopenError(null);
                            setSelectedAlert(alert);
                          }}
                          className="inline-flex items-center gap-1 rounded border border-orange-500/30 bg-orange-500/10 px-2 py-1 text-[11px] font-medium text-orange-300 transition hover:bg-orange-500/20"
                        >
                          <RotateCcw className="h-3 w-3" strokeWidth={1.75} />
                          <span>Reabrir</span>
                        </button>
                        <Link
                          href={`/inbox/${encodeURIComponent(alert.id)}`}
                          title="Abrir página completa"
                          className="inline-flex items-center rounded border border-white/[0.08] bg-[#09090B] px-2 py-1 text-[11px] text-zinc-300 transition hover:bg-[#1A1E26] hover:text-zinc-100"
                        >
                          <ExternalLink className="h-3 w-3" strokeWidth={1.75} />
                        </Link>
                      </div>
                    </td>
                  </tr>
                ))}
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

      <ReopenAlertModal
        isOpen={selectedAlert !== null}
        alertTitle={selectedAlert?.title ?? ""}
        ruleName={selectedAlert?.matched_rule_name ?? null}
        isSubmitting={isReopenSubmitting}
        errorMessage={reopenError}
        onCloseModal={() => setSelectedAlert(null)}
        onConfirmReopen={handleConfirmReopen}
      />

      <AlertInspectionDrawer
        alertId={inspectedAlertId}
        onClose={() => setInspectedAlertId(null)}
        onAlertUpdated={() => refresh()}
      />
    </div>
  );
}
