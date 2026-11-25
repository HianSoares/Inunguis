"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";

import {
  ACTION_LABELS,
  AlertStatusBadge,
  CLASSIFICATION_LABELS,
  CriticalityTierBadge,
  formatTimestampPtBr,
  RiskScoreBadge,
  SeverityBadge,
  SourceToolBadge,
  SpikeBadge,
} from "@/components/alerts/AlertBadges";
import { CloseAlertModal } from "@/components/alerts/CloseAlertModal";
import { SocMemoryPanel } from "@/components/alerts/SocMemoryPanel";
import { IncidentStatusBadge } from "@/components/incidents/IncidentStatusBadge";
import { ApiClientError } from "@/lib/api-client";
import { fetchIncidentDetail, submitIncidentTriage } from "@/lib/incidents-api";
import type { TriageClassification } from "@/types/alerts";
import type { IncidentDetail } from "@/types/incidents";

type DetailState =
  | { kind: "loading" }
  | { kind: "error"; message: string; statusCode: number | null }
  | { kind: "ready"; incident: IncidentDetail };

const MIN_REOPEN_JUSTIFICATION_LENGTH = 15;

export function IncidentDetailView({ incidentId }: { incidentId: string }) {
  const [state, setState] = useState<DetailState>({ kind: "loading" });
  const [reloadTick, setReloadTick] = useState<number>(0);
  const [selectedMemoryAlertId, setSelectedMemoryAlertId] = useState<string | null>(null);
  const [memoryRefreshTick, setMemoryRefreshTick] = useState<number>(0);

  const [isClaimSubmitting, setIsClaimSubmitting] = useState<boolean>(false);
  const [isCloseModalOpen, setIsCloseModalOpen] = useState<boolean>(false);
  const [isCloseSubmitting, setIsCloseSubmitting] = useState<boolean>(false);
  const [closeError, setCloseError] = useState<string | null>(null);

  const [reopenJustification, setReopenJustification] = useState<string>("");
  const [isReopenSubmitting, setIsReopenSubmitting] = useState<boolean>(false);
  const [actionFeedback, setActionFeedback] = useState<{
    kind: "success" | "error";
    message: string;
  } | null>(null);

  const reloadDetail = useCallback((): void => {
    setState({ kind: "loading" });
    setReloadTick((prev) => prev + 1);
    setMemoryRefreshTick((prev) => prev + 1);
  }, []);

  useEffect(() => {
    const controller = new AbortController();

    async function loadDetail(): Promise<void> {
      try {
        const incident = await fetchIncidentDetail(incidentId, controller.signal);
        if (controller.signal.aborted) {
          return;
        }
        setState({ kind: "ready", incident });
      } catch (err: unknown) {
        if (controller.signal.aborted) {
          return;
        }
        const message =
          err instanceof ApiClientError
            ? err.message
            : "Erro inesperado ao carregar detalhes do incidente.";
        const statusCode = err instanceof ApiClientError ? err.statusCode : null;
        setState({ kind: "error", message, statusCode });
      }
    }

    void loadDetail();
    return () => {
      controller.abort();
    };
  }, [incidentId, reloadTick]);

  const handleClaim = async (): Promise<void> => {
    setIsClaimSubmitting(true);
    setActionFeedback(null);
    try {
      const response = await submitIncidentTriage(incidentId, {
        action: "claim",
        justification: "Analista assumiu o incidente cross-tool para investigação unificada.",
      });
      setState({ kind: "ready", incident: response.incident });
      setMemoryRefreshTick((prev) => prev + 1);
      setActionFeedback({
        kind: "success",
        message: `Incidente assumido (${response.affected_alerts_count} alertas atualizados).`,
      });
    } catch (err: unknown) {
      const message =
        err instanceof ApiClientError
          ? err.message
          : "Não foi possível assumir o incidente.";
      setActionFeedback({ kind: "error", message });
    } finally {
      setIsClaimSubmitting(false);
    }
  };

  const handleConfirmClose = async (payload: {
    classification: TriageClassification;
    justification: string;
  }): Promise<void> => {
    setIsCloseSubmitting(true);
    setCloseError(null);
    setActionFeedback(null);
    try {
      const response = await submitIncidentTriage(incidentId, {
        action: "close",
        classification: payload.classification,
        justification: payload.justification,
      });
      setState({ kind: "ready", incident: response.incident });
      setIsCloseModalOpen(false);
      setMemoryRefreshTick((prev) => prev + 1);
      setActionFeedback({
        kind: "success",
        message: `Incidente e ${response.affected_alerts_count} alertas vinculados encerrados.`,
      });
    } catch (err: unknown) {
      const message =
        err instanceof ApiClientError
          ? err.message
          : "Erro ao registrar encerramento do incidente.";
      setCloseError(message);
    } finally {
      setIsCloseSubmitting(false);
    }
  };

  const handleReopen = async (event: React.FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault();
    const trimmed = reopenJustification.trim();
    if (trimmed.length < MIN_REOPEN_JUSTIFICATION_LENGTH) {
      setActionFeedback({
        kind: "error",
        message: `Informe ao menos ${MIN_REOPEN_JUSTIFICATION_LENGTH} caracteres para reabrir o incidente.`,
      });
      return;
    }

    setIsReopenSubmitting(true);
    setActionFeedback(null);
    try {
      const response = await submitIncidentTriage(incidentId, {
        action: "reopen",
        justification: trimmed,
      });
      setState({ kind: "ready", incident: response.incident });
      setReopenJustification("");
      setMemoryRefreshTick((prev) => prev + 1);
      setActionFeedback({
        kind: "success",
        message: `Incidente reaberto (${response.affected_alerts_count} alertas devolvidos à triagem).`,
      });
    } catch (err: unknown) {
      const message =
        err instanceof ApiClientError
          ? err.message
          : "Não foi possível reabrir o incidente.";
      setActionFeedback({ kind: "error", message });
    } finally {
      setIsReopenSubmitting(false);
    }
  };

  if (state.kind === "loading") {
    return (
      <div
        aria-live="polite"
        className="rounded-lg border border-soc-border bg-soc-surface p-8 text-center"
      >
        <p className="text-sm font-medium text-white">
          Carregando timeline do incidente correlacionado...
        </p>
        <p className="mt-1 font-mono text-xs text-soc-muted">{incidentId}</p>
      </div>
    );
  }

  if (state.kind === "error") {
    return (
      <div className="space-y-4">
        <Link
          href="/incidents"
          className="inline-flex items-center text-xs font-semibold text-sky-300 hover:underline"
        >
          ← Voltar para Incidentes Cross-Tool
        </Link>
        <div
          role="alert"
          className="rounded-lg border border-severity-critical/50 bg-severity-critical/10 p-6"
        >
          <h3 className="text-sm font-semibold text-red-200">
            {state.statusCode === 404
              ? "Incidente não encontrado"
              : "Falha ao carregar incidente"}
          </h3>
          <p className="mt-1 text-xs text-red-100/90">{state.message}</p>
          <button
            type="button"
            onClick={reloadDetail}
            className="mt-4 rounded-md border border-red-400/50 bg-red-500/20 px-3 py-1.5 text-xs font-semibold text-red-100 transition hover:bg-red-500/30"
          >
            Tentar novamente
          </button>
        </div>
      </div>
    );
  }

  const { incident } = state;
  const isClosed = incident.status === "closed";
  const highestRiskAlert =
    incident.alerts.length > 0
      ? incident.alerts.reduce((best, current) =>
          current.risk_score > best.risk_score ? current : best,
        )
      : null;
  const activeMemoryAlert =
    incident.alerts.find((item) => item.id === selectedMemoryAlertId) ?? highestRiskAlert;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link
          href="/incidents"
          className="inline-flex items-center rounded-md border border-soc-border bg-soc-surface px-3 py-1.5 text-xs font-semibold text-sky-300 transition hover:border-sky-400"
        >
          ← Voltar para Incidentes Cross-Tool
        </Link>

        <div className="flex flex-wrap items-center gap-2">
          {!isClosed && incident.status !== "in_progress" && (
            <button
              type="button"
              disabled={isClaimSubmitting}
              onClick={() => void handleClaim()}
              className="rounded-md border border-amber-500/50 bg-amber-500/15 px-4 py-2 text-xs font-semibold text-amber-200 transition hover:bg-amber-500/25 disabled:opacity-50"
            >
              {isClaimSubmitting ? "Assumindo..." : "Assumir Incidente"}
            </button>
          )}
          {!isClosed && (
            <button
              type="button"
              onClick={() => {
                setCloseError(null);
                setIsCloseModalOpen(true);
              }}
              className="rounded-md border border-emerald-500/50 bg-emerald-500/20 px-4 py-2 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-500/30"
            >
              Encerrar Incidente
            </button>
          )}
        </div>
      </div>

      {actionFeedback && (
        <div
          role="status"
          className={`rounded-lg border px-4 py-3 text-xs font-medium ${
            actionFeedback.kind === "success"
              ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
              : "border-severity-critical/50 bg-severity-critical/10 text-red-200"
          }`}
        >
          {actionFeedback.message}
        </div>
      )}

      {/* Incident Header */}
      <section className="rounded-lg border border-soc-border bg-soc-surface p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <RiskScoreBadge score={incident.risk_score_max} />
              <IncidentStatusBadge status={incident.status} />
              {incident.source_tools.map((tool) => (
                <SourceToolBadge key={tool} source={tool} />
              ))}
            </div>
            <h2 className="text-lg font-bold text-white">{incident.title}</h2>
            {incident.mitre_tactics.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5 text-xs">
                <span className="text-soc-muted">Táticas MITRE:</span>
                {incident.mitre_tactics.map((tactic) => (
                  <span
                    key={tactic}
                    className="rounded border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 font-mono text-[11px] text-sky-200"
                  >
                    {tactic}
                  </span>
                ))}
              </div>
            )}
          </div>

          <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-xs">
            <div>
              <dt className="text-soc-muted">Alertas Correlacionados</dt>
              <dd className="font-mono text-white">{incident.alert_count}</dd>
            </div>
            <div>
              <dt className="text-soc-muted">Fontes Distintas</dt>
              <dd className="font-mono text-white">{incident.source_tools.length}</dd>
            </div>
            <div>
              <dt className="text-soc-muted">Primeiro Evento</dt>
              <dd className="font-mono text-white">
                {formatTimestampPtBr(incident.first_seen_at)}
              </dd>
            </div>
            <div>
              <dt className="text-soc-muted">Último Evento</dt>
              <dd className="font-mono text-white">
                {formatTimestampPtBr(incident.last_seen_at)}
              </dd>
            </div>
          </dl>
        </div>
      </section>

      {isClosed && (
        <section className="rounded-lg border border-purple-500/40 bg-soc-surface p-5">
          <h3 className="text-sm font-semibold text-white">Reabrir Incidente Correlacionado</h3>
          <p className="mt-1 text-xs text-soc-muted">
            Reabrir devolve o incidente e seus {incident.alert_count} alertas vinculados à fila de
            triagem ativa.
          </p>
          <form onSubmit={(event) => void handleReopen(event)} className="mt-3 space-y-3">
            <textarea
              rows={2}
              value={reopenJustification}
              disabled={isReopenSubmitting}
              onChange={(event) => setReopenJustification(event.target.value)}
              placeholder="Justificativa para reabertura (mín. 15 caracteres)..."
              className="w-full rounded-md border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white placeholder:text-soc-muted/60 focus:border-purple-400 focus:outline-none"
            />
            <button
              type="submit"
              disabled={
                isReopenSubmitting ||
                reopenJustification.trim().length < MIN_REOPEN_JUSTIFICATION_LENGTH
              }
              className="rounded-md border border-purple-500/50 bg-purple-500/20 px-4 py-2 text-xs font-semibold text-purple-200 transition hover:bg-purple-500/30 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isReopenSubmitting ? "Reabrindo..." : "Confirmar Reabertura"}
            </button>
          </form>
        </section>
      )}

      {/* Chronological Multi-tool Timeline */}
      <section className="rounded-lg border border-soc-border bg-soc-surface p-5">
        <h3 className="text-sm font-semibold text-white">
          Timeline Cronológica Multi-Ferramenta
        </h3>
        {incident.alerts.length === 0 ? (
          <p className="mt-3 text-xs text-soc-muted">
            Nenhum alerta associado a este incidente.
          </p>
        ) : (
          <ol className="mt-4 space-y-3 border-l-2 border-sky-500/40 pl-4">
            {incident.alerts.map((alert) => (
              <li
                key={alert.id}
                className="relative rounded-md border border-soc-border bg-soc-bg/70 p-4"
              >
                <span className="absolute -left-[22px] top-5 h-2.5 w-2.5 rounded-full border border-sky-300 bg-sky-500" />
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <SourceToolBadge source={alert.source_tool} />
                      <SeverityBadge severity={alert.severity} />
                      <AlertStatusBadge status={alert.status} />
                      <RiskScoreBadge score={alert.risk_score} />
                      {alert.spike_detected && <SpikeBadge />}
                    </div>
                    <Link
                      href={`/inbox/${encodeURIComponent(alert.id)}`}
                      className="block text-sm font-semibold text-white hover:text-sky-300 hover:underline"
                    >
                      {alert.title}
                    </Link>
                    <p className="font-mono text-xs text-soc-muted">
                      {alert.external_alert_id} • {alert.category}
                    </p>
                  </div>

                  <div className="text-right font-mono text-xs text-soc-muted">
                    <p>{formatTimestampPtBr(alert.event_timestamp)}</p>
                    <Link
                      href={`/inbox/${encodeURIComponent(alert.id)}`}
                      className="mt-2 inline-block text-sky-300 hover:underline"
                    >
                      Inspecionar alerta →
                    </Link>
                  </div>
                </div>
              </li>
            ))}
          </ol>
        )}
      </section>

      {activeMemoryAlert && (
        <div className="space-y-3">
          {incident.alerts.length > 1 && (
            <div className="flex flex-wrap items-center gap-2 rounded-lg border border-soc-border bg-soc-surface px-4 py-2.5 text-xs">
              <span className="font-semibold text-soc-muted">
                Consultar Memória do SOC para alerta do incidente:
              </span>
              {incident.alerts.map((item) => {
                const isSelected = item.id === activeMemoryAlert.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setSelectedMemoryAlertId(item.id)}
                    className={`rounded border px-2.5 py-1 font-mono transition ${
                      isSelected
                        ? "border-sky-400 bg-sky-500/20 font-semibold text-sky-200"
                        : "border-soc-border bg-soc-bg text-soc-muted hover:text-white"
                    }`}
                  >
                    {item.external_alert_id} ({item.risk_score})
                  </button>
                );
              })}
            </div>
          )}
          <SocMemoryPanel
            alertId={activeMemoryAlert.id}
            contextLabel={`Alerta pivô: ${activeMemoryAlert.title}`}
            refreshKey={memoryRefreshTick}
          />
        </div>
      )}

      {/* Shared Entities & Triage History */}
      <div className="grid gap-6 lg:grid-cols-2">
        <section className="rounded-lg border border-soc-border bg-soc-surface p-5">
          <h3 className="text-sm font-semibold text-white">Entidades Pivô Compartilhadas</h3>
          {incident.shared_entities.length === 0 ? (
            <p className="mt-3 text-xs text-soc-muted">
              Nenhuma entidade pivô compartilhada entre múltiplos alertas.
            </p>
          ) : (
            <div className="mt-3 overflow-x-auto">
              <table className="min-w-full divide-y divide-soc-border text-left text-xs">
                <thead className="text-soc-muted">
                  <tr>
                    <th className="py-2 pr-3">Tipo</th>
                    <th className="py-2 pr-3">Valor</th>
                    <th className="py-2 pr-3">Alertas</th>
                    <th className="py-2">Criticidade</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-soc-border">
                  {incident.shared_entities.map((entity) => (
                    <tr key={entity.id}>
                      <td className="py-2 pr-3 font-mono text-sky-200">{entity.entity_type}</td>
                      <td className="py-2 pr-3 font-mono text-white">{entity.entity_value}</td>
                      <td className="py-2 pr-3 font-mono text-white">{entity.alert_count}</td>
                      <td className="py-2">
                        <CriticalityTierBadge tier={entity.criticality_tier} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="rounded-lg border border-soc-border bg-soc-surface p-5">
          <h3 className="text-sm font-semibold text-white">Histórico de Triagem do Incidente</h3>
          {incident.triage_history.length === 0 ? (
            <p className="mt-3 text-xs text-soc-muted">
              Nenhuma decisão registrada até o momento.
            </p>
          ) : (
            <ol className="mt-3 space-y-3">
              {incident.triage_history.map((item) => (
                <li
                  key={item.id}
                  className="rounded-md border border-soc-border bg-soc-bg/60 p-3 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-white">
                      {ACTION_LABELS[item.action]}
                    </span>
                    <span className="font-mono text-soc-muted">
                      {formatTimestampPtBr(item.created_at)}
                    </span>
                  </div>
                  <div className="mt-1 flex flex-wrap items-center gap-2 text-soc-muted">
                    <span>Analista: {item.analyst_username ?? item.analyst_id}</span>
                    {item.classification && (
                      <>
                        <span>•</span>
                        <span className="text-emerald-300">
                          {CLASSIFICATION_LABELS[item.classification]}
                        </span>
                      </>
                    )}
                  </div>
                  <p className="mt-2 text-soc-text">{item.justification}</p>
                </li>
              ))}
            </ol>
          )}
        </section>
      </div>

      <CloseAlertModal
        isOpen={isCloseModalOpen}
        alertTitle={incident.title}
        isSubmitting={isCloseSubmitting}
        errorMessage={closeError}
        onCloseModal={() => setIsCloseModalOpen(false)}
        onConfirmClose={handleConfirmClose}
      />
    </div>
  );
}
