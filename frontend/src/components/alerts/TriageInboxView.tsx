"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";

import {
  AlertStatusBadge,
  formatTimestampPtBr,
  RiskScoreBadge,
  SeverityBadge,
  SourceToolBadge,
  SpikeAlertBanner,
  SpikeBadge,
} from "@/components/alerts/AlertBadges";
import { fetchAlerts } from "@/lib/alerts-api";
import { ApiClientError } from "@/lib/api-client";
import type {
  AlertListResponse,
  AlertSeverity,
  AlertStatus,
  SourceTool,
} from "@/types/alerts";

const PAGE_LIMIT = 20;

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
  const [statusFilter, setStatusFilter] = useState<AlertStatus | "">("");
  const [offset, setOffset] = useState<number>(0);
  const [refreshTick, setRefreshTick] = useState<number>(0);
  const [state, setState] = useState<InboxState>({ kind: "loading" });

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
    setStatusFilter("");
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
  }, [appliedSearch, sourceFilter, severityFilter, statusFilter, offset, refreshTick]);

  const handleSearchSubmit = (event: React.FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    setState({ kind: "loading" });
    setOffset(0);
    setAppliedSearch(searchInput.trim());
  };

  const totalCount =
    state.kind === "ready" ? state.data.total : state.kind === "empty" ? state.total : 0;
  const criticalCount =
    state.kind === "ready"
      ? state.data.items.filter((item) => item.risk_score >= 80).length
      : 0;
  const spikeCount =
    state.kind === "ready"
      ? state.data.items.filter((item) => item.spike_detected).length
      : 0;

  return (
    <div className="space-y-6">
      {/* KPI summary */}
      <section className="grid gap-4 sm:grid-cols-3">
        <div className="rounded-lg border border-soc-border bg-soc-surface p-4">
          <p className="text-xs font-medium uppercase tracking-wide text-soc-muted">
            Total na Fila Triagem
          </p>
          <p className="mt-1 font-mono text-2xl font-bold text-white">{totalCount}</p>
        </div>
        <div className="rounded-lg border border-severity-critical/30 bg-soc-surface p-4">
          <p className="text-xs font-medium uppercase tracking-wide text-soc-muted">
            Críticos Nesta Página (Score ≥ 80)
          </p>
          <p className="mt-1 font-mono text-2xl font-bold text-red-300">{criticalCount}</p>
        </div>
        <div className="rounded-lg border border-amber-500/30 bg-soc-surface p-4">
          <p className="text-xs font-medium uppercase tracking-wide text-soc-muted">
            Alertas com Spike Nesta Página
          </p>
          <p className="mt-1 font-mono text-2xl font-bold text-amber-300">{spikeCount}</p>
        </div>
      </section>

      {/* Filters toolbar */}
      <section className="rounded-lg border border-soc-border bg-soc-surface p-4">
        <div className="flex flex-wrap items-end gap-3">
          <form onSubmit={handleSearchSubmit} className="min-w-[220px] flex-1">
            <label
              htmlFor="inbox-search"
              className="block text-xs font-medium text-soc-muted"
            >
              Buscar por título, categoria ou ID externo
            </label>
            <div className="mt-1 flex gap-2">
              <input
                id="inbox-search"
                type="text"
                value={searchInput}
                onChange={(event) => setSearchInput(event.target.value)}
                placeholder="Ex.: Kerberoasting, QR-100..."
                className="w-full rounded-md border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white placeholder:text-soc-muted/60 focus:border-sky-400 focus:outline-none"
              />
              <button
                type="submit"
                className="rounded-md border border-sky-500/40 bg-sky-500/15 px-3 py-2 text-xs font-semibold text-sky-200 transition hover:bg-sky-500/25"
              >
                Filtrar
              </button>
            </div>
          </form>

          <div>
            <label
              htmlFor="inbox-source-filter"
              className="block text-xs font-medium text-soc-muted"
            >
              Ferramenta Origem
            </label>
            <select
              id="inbox-source-filter"
              value={sourceFilter}
              onChange={(event) => {
                setState({ kind: "loading" });
                setOffset(0);
                setSourceFilter(event.target.value as SourceTool | "");
              }}
              className="mt-1 rounded-md border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white focus:border-sky-400 focus:outline-none"
            >
              <option value="">Todas as fontes</option>
              <option value="qradar">QRadar</option>
              <option value="trend_vision_one">Trend Vision One</option>
              <option value="wazuh">Wazuh</option>
            </select>
          </div>

          <div>
            <label
              htmlFor="inbox-severity-filter"
              className="block text-xs font-medium text-soc-muted"
            >
              Severidade Base
            </label>
            <select
              id="inbox-severity-filter"
              value={severityFilter}
              onChange={(event) => {
                setState({ kind: "loading" });
                setOffset(0);
                setSeverityFilter(event.target.value as AlertSeverity | "");
              }}
              className="mt-1 rounded-md border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white focus:border-sky-400 focus:outline-none"
            >
              <option value="">Todas</option>
              <option value="critical">Crítica</option>
              <option value="high">Alta</option>
              <option value="medium">Média</option>
              <option value="low">Baixa</option>
              <option value="info">Info</option>
            </select>
          </div>

          <div>
            <label
              htmlFor="inbox-status-filter"
              className="block text-xs font-medium text-soc-muted"
            >
              Status
            </label>
            <select
              id="inbox-status-filter"
              value={statusFilter}
              onChange={(event) => {
                setState({ kind: "loading" });
                setOffset(0);
                setStatusFilter(event.target.value as AlertStatus | "");
              }}
              className="mt-1 rounded-md border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white focus:border-sky-400 focus:outline-none"
            >
              <option value="">Todos</option>
              <option value="open">Aberto</option>
              <option value="in_progress">Em Triagem</option>
              <option value="reopened">Reaberto</option>
              <option value="closed">Encerrado</option>
            </select>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={clearFilters}
              className="rounded-md border border-soc-border bg-soc-surfaceAlt px-3 py-2 text-xs font-medium text-soc-text transition hover:text-white"
            >
              Limpar
            </button>
            <button
              type="button"
              onClick={refresh}
              className="rounded-md border border-soc-border bg-soc-surfaceAlt px-3 py-2 text-xs font-medium text-soc-text transition hover:border-sky-400 hover:text-white"
            >
              Atualizar
            </button>
          </div>
        </div>
      </section>

      {/* States: loading / error / empty / ready */}
      {state.kind === "loading" && (
        <div
          aria-live="polite"
          className="rounded-lg border border-soc-border bg-soc-surface p-8 text-center"
        >
          <p className="text-sm font-medium text-white">Carregando alertas priorizados...</p>
          <p className="mt-1 text-xs text-soc-muted">
            Consultando ordenação por Risk Score em /api/v1/alerts
          </p>
        </div>
      )}

      {state.kind === "error" && (
        <div
          role="alert"
          className="rounded-lg border border-severity-critical/50 bg-severity-critical/10 p-6"
        >
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <h3 className="text-sm font-semibold text-red-200">
                Falha ao carregar Inbox de Triagem
              </h3>
              <p className="mt-1 text-xs text-red-100/90">{state.message}</p>
              {state.statusCode !== null && (
                <p className="mt-1 font-mono text-xs text-red-200/80">
                  HTTP {state.statusCode}
                </p>
              )}
            </div>
            <button
              type="button"
              onClick={refresh}
              className="rounded-md border border-red-400/50 bg-red-500/20 px-3 py-1.5 text-xs font-semibold text-red-100 transition hover:bg-red-500/30"
            >
              Tentar novamente
            </button>
          </div>
        </div>
      )}

      {state.kind === "empty" && (
        <div className="rounded-lg border border-soc-border bg-soc-surface p-8 text-center">
          <p className="text-sm font-semibold text-white">
            Nenhum alerta encontrado na fila de triagem
          </p>
          <p className="mt-1 text-xs text-soc-muted">
            Ajuste os filtros aplicados ou execute uma sincronização de ingestão no backend.
          </p>
          {(appliedSearch || sourceFilter || severityFilter || statusFilter) && (
            <button
              type="button"
              onClick={clearFilters}
              className="mt-4 rounded-md border border-sky-500/40 bg-sky-500/15 px-4 py-2 text-xs font-semibold text-sky-200 transition hover:bg-sky-500/25"
            >
              Limpar filtros
            </button>
          )}
        </div>
      )}

      {state.kind === "ready" && (
        <section className="space-y-3">
          <SpikeAlertBanner spikeCount={spikeCount} />
          <div className="overflow-x-auto rounded-lg border border-soc-border bg-soc-surface">
            <table className="min-w-full divide-y divide-soc-border text-left text-sm">
              <thead className="bg-soc-surfaceAlt/80 text-xs uppercase tracking-wider text-soc-muted">
                <tr>
                  <th scope="col" className="px-4 py-3">
                    Risk Score
                  </th>
                  <th scope="col" className="px-4 py-3">
                    Alerta
                  </th>
                  <th scope="col" className="px-4 py-3">
                    Fonte / Severidade
                  </th>
                  <th scope="col" className="px-4 py-3">
                    Status
                  </th>
                  <th scope="col" className="px-4 py-3">
                    Evento
                  </th>
                  <th scope="col" className="px-4 py-3 text-right">
                    Ação
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-border">
                {state.data.items.map((alert) => (
                  <tr
                    key={alert.id}
                    className={`transition ${alert.spike_detected
                        ? "border-l-4 border-l-severity-critical bg-severity-critical/10 hover:bg-severity-critical/15"
                        : "hover:bg-soc-surfaceAlt/50"
                      }`}
                  >
                    <td className="whitespace-nowrap px-4 py-3 align-top">
                      <RiskScoreBadge score={alert.risk_score} />
                    </td>
                    <td className="px-4 py-3 align-top">
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <Link
                            href={`/inbox/${encodeURIComponent(alert.id)}`}
                            className="font-semibold text-white hover:text-sky-300 hover:underline"
                          >
                            {alert.title}
                          </Link>
                          {alert.spike_detected && <SpikeBadge />}
                        </div>
                        <div className="flex flex-wrap items-center gap-2 text-xs text-soc-muted">
                          <span className="font-mono">{alert.external_alert_id}</span>
                          <span>•</span>
                          <span>{alert.category}</span>
                          {alert.mitre_tactics.length > 0 && (
                            <>
                              <span>•</span>
                              <span className="rounded bg-soc-surfaceAlt px-1.5 py-0.5 text-[11px] text-sky-200">
                                {alert.mitre_tactics.slice(0, 2).join(", ")}
                              </span>
                            </>
                          )}
                        </div>
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 align-top">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <SourceToolBadge source={alert.source_tool} />
                        <SeverityBadge severity={alert.severity} />
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 align-top">
                      <AlertStatusBadge status={alert.status} />
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 align-top font-mono text-xs text-soc-muted">
                      {formatTimestampPtBr(alert.event_timestamp)}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-right align-top">
                      <Link
                        href={`/inbox/${encodeURIComponent(alert.id)}`}
                        className="inline-flex items-center rounded-md border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 text-xs font-semibold text-sky-200 transition hover:bg-sky-500/25"
                      >
                        Inspecionar
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-soc-border bg-soc-surface px-4 py-3 text-xs text-soc-muted">
            <span>
              Exibindo {offset + 1}–{Math.min(offset + PAGE_LIMIT, state.data.total)} de{" "}
              {state.data.total} alertas
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={offset === 0}
                onClick={() => {
                  setState({ kind: "loading" });
                  setOffset((prev) => Math.max(0, prev - PAGE_LIMIT));
                }}
                className="rounded-md border border-soc-border bg-soc-surfaceAlt px-3 py-1.5 font-medium text-soc-text transition hover:text-white disabled:cursor-not-allowed disabled:opacity-40"
              >
                Anterior
              </button>
              <button
                type="button"
                disabled={offset + PAGE_LIMIT >= state.data.total}
                onClick={() => {
                  setState({ kind: "loading" });
                  setOffset((prev) => prev + PAGE_LIMIT);
                }}
                className="rounded-md border border-soc-border bg-soc-surfaceAlt px-3 py-1.5 font-medium text-soc-text transition hover:text-white disabled:cursor-not-allowed disabled:opacity-40"
              >
                Próxima
              </button>
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
