"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";

import {
  AlertStatusBadge,
  formatTimestampPtBr,
  RiskScoreBadge,
  SeverityBadge,
  SourceToolBadge,
  TtlRemainingBadge,
} from "@/components/alerts/AlertBadges";
import { ReopenAlertModal } from "@/components/alerts/ReopenAlertModal";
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

  const totalCount =
    state.kind === "ready" ? state.data.total : state.kind === "empty" ? state.total : 0;
  const expiringSoonCount =
    state.kind === "ready"
      ? state.data.items.filter(
          (item) =>
            item.matched_rule_ttl_remaining_days !== null &&
            item.matched_rule_ttl_remaining_days <= 7,
        ).length
      : 0;

  return (
    <div className="space-y-6">
      <section className="grid gap-4 sm:grid-cols-3">
        <div className="rounded-lg border border-soc-border bg-soc-surface p-4">
          <p className="text-xs font-medium uppercase tracking-wide text-soc-muted">
            Total em Comportamento Esperado
          </p>
          <p className="mt-1 font-mono text-2xl font-bold text-white">{totalCount}</p>
        </div>
        <div className="rounded-lg border border-amber-500/30 bg-soc-surface p-4">
          <p className="text-xs font-medium uppercase tracking-wide text-soc-muted">
            Regras com TTL ≤ 7 Dias (Página)
          </p>
          <p className="mt-1 font-mono text-2xl font-bold text-amber-300">
            {expiringSoonCount}
          </p>
        </div>
        <div className="rounded-lg border border-emerald-500/30 bg-soc-surface p-4">
          <p className="text-xs font-medium uppercase tracking-wide text-soc-muted">
            Supressão Camada 1
          </p>
          <p className="mt-1 font-mono text-2xl font-bold text-emerald-300">-30 pts</p>
        </div>
      </section>

      {reopenSuccess && (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-4 py-3 text-xs text-emerald-200"
        >
          <span>
            Alerta <strong>{reopenSuccess.title}</strong> movido para a Inbox de Triagem
            com Risk Score restaurado.
          </span>
          <Link
            href={`/inbox/${encodeURIComponent(reopenSuccess.alertId)}`}
            className="rounded border border-emerald-400/50 bg-emerald-500/20 px-3 py-1 font-semibold text-white hover:bg-emerald-500/30"
          >
            Abrir na Triagem →
          </Link>
        </div>
      )}

      {/* Filters toolbar */}
      <section className="rounded-lg border border-soc-border bg-soc-surface p-4">
        <div className="flex flex-wrap items-end gap-3">
          <form onSubmit={handleSearchSubmit} className="min-w-[220px] flex-1">
            <label
              htmlFor="expected-search"
              className="block text-xs font-medium text-soc-muted"
            >
              Buscar por título, categoria ou ID externo
            </label>
            <div className="mt-1 flex gap-2">
              <input
                id="expected-search"
                type="text"
                value={searchInput}
                onChange={(event) => setSearchInput(event.target.value)}
                placeholder="Ex.: Scanner agendado, WZ-..."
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
              htmlFor="expected-source-filter"
              className="block text-xs font-medium text-soc-muted"
            >
              Ferramenta Origem
            </label>
            <select
              id="expected-source-filter"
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
              htmlFor="expected-severity-filter"
              className="block text-xs font-medium text-soc-muted"
            >
              Severidade Base
            </label>
            <select
              id="expected-severity-filter"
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
            Carregando fila de Comportamento Esperado...
          </p>
          <p className="mt-1 text-xs text-soc-muted">
            Consultando /api/v1/alerts/expected e indicadores de TTL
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
                Falha ao carregar fila de Comportamento Esperado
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
            Nenhum alerta na fila de Comportamento Esperado
          </p>
          <p className="mt-1 text-xs text-soc-muted">
            Alertas associados a regras Camada 1 ativas (30/60/90 dias) aparecerão aqui.
          </p>
          {(appliedSearch || sourceFilter || severityFilter) && (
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
                    Risk Score
                  </th>
                  <th scope="col" className="px-4 py-3">
                    Alerta & Regra Vinculada
                  </th>
                  <th scope="col" className="px-4 py-3">
                    Fonte / Status
                  </th>
                  <th scope="col" className="px-4 py-3">
                    TTL Restante
                  </th>
                  <th scope="col" className="px-4 py-3">
                    Evento
                  </th>
                  <th scope="col" className="px-4 py-3 text-right">
                    Ações
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-border">
                {state.data.items.map((alert) => (
                  <tr key={alert.id} className="transition hover:bg-soc-surfaceAlt/50">
                    <td className="whitespace-nowrap px-4 py-3 align-top">
                      <RiskScoreBadge score={alert.risk_score} />
                    </td>
                    <td className="px-4 py-3 align-top">
                      <div className="space-y-1">
                        <Link
                          href={`/inbox/${encodeURIComponent(alert.id)}`}
                          className="font-semibold text-white hover:text-sky-300 hover:underline"
                        >
                          {alert.title}
                        </Link>
                        <div className="flex flex-wrap items-center gap-2 text-xs text-soc-muted">
                          <span className="font-mono">{alert.external_alert_id}</span>
                          <span>•</span>
                          <span>{alert.category}</span>
                        </div>
                        {alert.matched_rule_name && (
                          <p className="font-mono text-[11px] text-amber-200/90">
                            Regra: {alert.matched_rule_name}
                          </p>
                        )}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 align-top">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <SourceToolBadge source={alert.source_tool} />
                        <SeverityBadge severity={alert.severity} />
                        <AlertStatusBadge status={alert.status} />
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 align-top">
                      <TtlRemainingBadge
                        days={alert.matched_rule_ttl_remaining_days}
                        expiresAt={alert.matched_rule_expires_at}
                      />
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 align-top font-mono text-xs text-soc-muted">
                      {formatTimestampPtBr(alert.event_timestamp)}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-right align-top">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => {
                            setReopenError(null);
                            setSelectedAlert(alert);
                          }}
                          className="rounded-md border border-purple-500/50 bg-purple-500/20 px-3 py-1.5 text-xs font-semibold text-purple-200 transition hover:bg-purple-500/30"
                        >
                          Reabrir na Triagem
                        </button>
                        <Link
                          href={`/inbox/${encodeURIComponent(alert.id)}`}
                          className="rounded-md border border-soc-border bg-soc-surfaceAlt px-2.5 py-1.5 text-xs font-medium text-soc-text hover:text-white"
                        >
                          Detalhes
                        </Link>
                      </div>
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

      <ReopenAlertModal
        isOpen={selectedAlert !== null}
        alertTitle={selectedAlert?.title ?? ""}
        ruleName={selectedAlert?.matched_rule_name ?? null}
        isSubmitting={isReopenSubmitting}
        errorMessage={reopenError}
        onCloseModal={() => setSelectedAlert(null)}
        onConfirmReopen={handleConfirmReopen}
      />
    </div>
  );
}
