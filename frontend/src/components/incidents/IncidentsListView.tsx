"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";

import {
  formatTimestampPtBr,
  RiskScoreBadge,
  SourceToolBadge,
} from "@/components/alerts/AlertBadges";
import { IncidentStatusBadge } from "@/components/incidents/IncidentStatusBadge";
import { ApiClientError } from "@/lib/api-client";
import { fetchIncidents } from "@/lib/incidents-api";
import type { SourceTool } from "@/types/alerts";
import type { IncidentListResponse, IncidentStatus } from "@/types/incidents";

const PAGE_LIMIT = 20;

type IncidentsState =
  | { kind: "loading" }
  | { kind: "error"; message: string; statusCode: number | null }
  | { kind: "empty"; total: number }
  | { kind: "ready"; data: IncidentListResponse };

export function IncidentsListView() {
  const [searchInput, setSearchInput] = useState<string>("");
  const [appliedSearch, setAppliedSearch] = useState<string>("");
  const [sourceFilter, setSourceFilter] = useState<SourceTool | "">("");
  const [statusFilter, setStatusFilter] = useState<IncidentStatus | "">("");
  const [offset, setOffset] = useState<number>(0);
  const [refreshTick, setRefreshTick] = useState<number>(0);
  const [state, setState] = useState<IncidentsState>({ kind: "loading" });

  const refresh = useCallback((): void => {
    setState({ kind: "loading" });
    setRefreshTick((prev) => prev + 1);
  }, []);

  const clearFilters = useCallback((): void => {
    setState({ kind: "loading" });
    setSearchInput("");
    setAppliedSearch("");
    setSourceFilter("");
    setStatusFilter("");
    setOffset(0);
    setRefreshTick((prev) => prev + 1);
  }, []);

  useEffect(() => {
    const controller = new AbortController();

    async function loadIncidents(): Promise<void> {
      try {
        const result = await fetchIncidents(
          {
            source_tool: sourceFilter || undefined,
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
            : "Erro inesperado ao carregar incidentes correlacionados.";
        const statusCode = err instanceof ApiClientError ? err.statusCode : null;
        setState({ kind: "error", message, statusCode });
      }
    }

    void loadIncidents();
    return () => {
      controller.abort();
    };
  }, [appliedSearch, sourceFilter, statusFilter, offset, refreshTick]);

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
      ? state.data.items.filter((item) => item.risk_score_max >= 80).length
      : 0;
  const totalCorrelatedAlerts =
    state.kind === "ready"
      ? state.data.items.reduce((acc, item) => acc + item.alert_count, 0)
      : 0;

  return (
    <div className="space-y-6">
      <section className="grid gap-4 sm:grid-cols-3">
        <div className="rounded-lg border border-soc-border bg-soc-surface p-4">
          <p className="text-xs font-medium uppercase tracking-wide text-soc-muted">
            Incidentes Correlacionados
          </p>
          <p className="mt-1 font-mono text-2xl font-bold text-white">{totalCount}</p>
        </div>
        <div className="rounded-lg border border-severity-critical/30 bg-soc-surface p-4">
          <p className="text-xs font-medium uppercase tracking-wide text-soc-muted">
            Críticos Nesta Página (Score ≥ 80)
          </p>
          <p className="mt-1 font-mono text-2xl font-bold text-red-300">{criticalCount}</p>
        </div>
        <div className="rounded-lg border border-sky-500/30 bg-soc-surface p-4">
          <p className="text-xs font-medium uppercase tracking-wide text-soc-muted">
            Alertas Agrupados (Página)
          </p>
          <p className="mt-1 font-mono text-2xl font-bold text-sky-300">
            {totalCorrelatedAlerts}
          </p>
        </div>
      </section>

      <section className="rounded-lg border border-soc-border bg-soc-surface p-4">
        <div className="flex flex-wrap items-end gap-3">
          <form onSubmit={handleSearchSubmit} className="min-w-[220px] flex-1">
            <label
              htmlFor="incidents-search"
              className="block text-xs font-medium text-soc-muted"
            >
              Buscar por título do incidente
            </label>
            <div className="mt-1 flex gap-2">
              <input
                id="incidents-search"
                type="text"
                value={searchInput}
                onChange={(event) => setSearchInput(event.target.value)}
                placeholder="Ex.: Kerberoasting, LSASS, Lateral..."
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
              htmlFor="incidents-source-filter"
              className="block text-xs font-medium text-soc-muted"
            >
              Ferramenta Envolvida
            </label>
            <select
              id="incidents-source-filter"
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
              htmlFor="incidents-status-filter"
              className="block text-xs font-medium text-soc-muted"
            >
              Status
            </label>
            <select
              id="incidents-status-filter"
              value={statusFilter}
              onChange={(event) => {
                setState({ kind: "loading" });
                setOffset(0);
                setStatusFilter(event.target.value as IncidentStatus | "");
              }}
              className="mt-1 rounded-md border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white focus:border-sky-400 focus:outline-none"
            >
              <option value="">Todos</option>
              <option value="open">Aberto</option>
              <option value="in_progress">Em Investigação</option>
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

      {state.kind === "loading" && (
        <div
          aria-live="polite"
          className="rounded-lg border border-soc-border bg-soc-surface p-8 text-center"
        >
          <p className="text-sm font-medium text-white">
            Carregando incidentes multi-ferramenta...
          </p>
          <p className="mt-1 text-xs text-soc-muted">
            Consultando correlações QRadar + Trend V1 + Wazuh em /api/v1/incidents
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
                Falha ao carregar Incidentes Cross-Tool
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
            Nenhum incidente correlacionado encontrado
          </p>
          <p className="mt-1 text-xs text-soc-muted">
            Alertas de múltiplas ferramentas compartilhando IP, Host, Usuário ou Hash na
            janela de 60 min aparecerão agrupados aqui.
          </p>
          {(appliedSearch || sourceFilter || statusFilter) && (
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
          <div className="overflow-x-auto rounded-lg border border-soc-border bg-soc-surface">
            <table className="min-w-full divide-y divide-soc-border text-left text-sm">
              <thead className="bg-soc-surfaceAlt/80 text-xs uppercase tracking-wider text-soc-muted">
                <tr>
                  <th scope="col" className="px-4 py-3">
                    Risk Score Máx
                  </th>
                  <th scope="col" className="px-4 py-3">
                    Incidente & Táticas MITRE
                  </th>
                  <th scope="col" className="px-4 py-3">
                    Ferramentas
                  </th>
                  <th scope="col" className="px-4 py-3">
                    Alertas / Status
                  </th>
                  <th scope="col" className="px-4 py-3">
                    Último Evento
                  </th>
                  <th scope="col" className="px-4 py-3 text-right">
                    Ação
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-border">
                {state.data.items.map((incident) => (
                  <tr
                    key={incident.id}
                    className="transition hover:bg-soc-surfaceAlt/50"
                  >
                    <td className="whitespace-nowrap px-4 py-3 align-top">
                      <RiskScoreBadge score={incident.risk_score_max} />
                    </td>
                    <td className="px-4 py-3 align-top">
                      <div className="space-y-1">
                        <Link
                          href={`/incidents/${encodeURIComponent(incident.id)}`}
                          className="font-semibold text-white hover:text-sky-300 hover:underline"
                        >
                          {incident.title}
                        </Link>
                        {incident.mitre_tactics.length > 0 && (
                          <div className="flex flex-wrap gap-1.5">
                            {incident.mitre_tactics.map((tactic) => (
                              <span
                                key={tactic}
                                className="rounded bg-soc-surfaceAlt px-1.5 py-0.5 font-mono text-[11px] text-sky-200"
                              >
                                {tactic}
                              </span>
                            ))}
                          </div>
                        )}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 align-top">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {incident.source_tools.map((tool) => (
                          <SourceToolBadge key={tool} source={tool} />
                        ))}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 align-top">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="rounded border border-soc-border bg-soc-surfaceAlt px-2 py-0.5 font-mono text-xs text-white">
                          {incident.alert_count} alertas
                        </span>
                        <IncidentStatusBadge status={incident.status} />
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 align-top font-mono text-xs text-soc-muted">
                      {formatTimestampPtBr(incident.last_seen_at)}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-right align-top">
                      <Link
                        href={`/incidents/${encodeURIComponent(incident.id)}`}
                        className="inline-flex items-center rounded-md border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 text-xs font-semibold text-sky-200 transition hover:bg-sky-500/25"
                      >
                        Ver Timeline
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
              {state.data.total} incidentes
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
