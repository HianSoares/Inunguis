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
  TtlRemainingBadge,
} from "@/components/alerts/AlertBadges";
import { CloseAlertModal } from "@/components/alerts/CloseAlertModal";
import { CollapsibleJsonPanel } from "@/components/alerts/CollapsibleJsonPanel";
import { SocMemoryPanel } from "@/components/alerts/SocMemoryPanel";
import {
  fetchAlertDetail,
  reopenAlertToTriage,
  submitAlertTriage,
} from "@/lib/alerts-api";
import { ApiClientError } from "@/lib/api-client";
import type { AlertDetail, TriageClassification } from "@/types/alerts";

type DetailState =
  | { kind: "loading" }
  | { kind: "error"; message: string; statusCode: number | null }
  | { kind: "ready"; alert: AlertDetail };

const MIN_REOPEN_JUSTIFICATION_LENGTH = 15;

export function AlertDetailView({ alertId }: { alertId: string }) {
  const [state, setState] = useState<DetailState>({ kind: "loading" });
  const [reloadTick, setReloadTick] = useState<number>(0);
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
        const alert = await fetchAlertDetail(alertId, controller.signal);
        if (controller.signal.aborted) {
          return;
        }
        setState({ kind: "ready", alert });
      } catch (err: unknown) {
        if (controller.signal.aborted) {
          return;
        }
        const message =
          err instanceof ApiClientError
            ? err.message
            : "Erro inesperado ao carregar detalhes do alerta.";
        const statusCode = err instanceof ApiClientError ? err.statusCode : null;
        setState({ kind: "error", message, statusCode });
      }
    }

    void loadDetail();
    return () => {
      controller.abort();
    };
  }, [alertId, reloadTick]);

  const handleClaim = async (): Promise<void> => {
    setIsClaimSubmitting(true);
    setActionFeedback(null);
    try {
      const result = await submitAlertTriage(alertId, {
        action: "claim",
        justification: "Analista assumiu o alerta para investigação na Inbox SOC.",
      });
      setState({ kind: "ready", alert: result.alert });
      setMemoryRefreshTick((prev) => prev + 1);
      setActionFeedback({
        kind: "success",
        message: "Alerta assumido e marcado como Em Triagem.",
      });
    } catch (err: unknown) {
      const message =
        err instanceof ApiClientError
          ? err.message
          : "Não foi possível assumir o alerta.";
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
      const result = await submitAlertTriage(alertId, {
        action: "close",
        classification: payload.classification,
        justification: payload.justification,
      });
      setState({ kind: "ready", alert: result.alert });
      setIsCloseModalOpen(false);
      setMemoryRefreshTick((prev) => prev + 1);
      setActionFeedback({
        kind: "success",
        message: "Alerta encerrado e registrado na trilha auditável.",
      });
    } catch (err: unknown) {
      const message =
        err instanceof ApiClientError
          ? err.message
          : "Erro ao registrar encerramento do alerta.";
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
        message: `Informe ao menos ${MIN_REOPEN_JUSTIFICATION_LENGTH} caracteres para reabrir o alerta.`,
      });
      return;
    }

    setIsReopenSubmitting(true);
    setActionFeedback(null);
    try {
      const result = await reopenAlertToTriage(alertId, {
        justification: trimmed,
      });
      setState({ kind: "ready", alert: result.alert });
      setReopenJustification("");
      setMemoryRefreshTick((prev) => prev + 1);
      setActionFeedback({
        kind: "success",
        message: "Alerta reaberto e movido para a fila de triagem.",
      });
    } catch (err: unknown) {
      const message =
        err instanceof ApiClientError
          ? err.message
          : "Não foi possível reabrir o alerta.";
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
        <p className="text-sm font-medium text-white">Carregando detalhes do alerta...</p>
        <p className="mt-1 font-mono text-xs text-soc-muted">{alertId}</p>
      </div>
    );
  }

  if (state.kind === "error") {
    return (
      <div className="space-y-4">
        <Link
          href="/inbox"
          className="inline-flex items-center text-xs font-semibold text-sky-300 hover:underline"
        >
          ← Voltar para Inbox de Triagem
        </Link>
        <div
          role="alert"
          className="rounded-lg border border-severity-critical/50 bg-severity-critical/10 p-6"
        >
          <h3 className="text-sm font-semibold text-red-200">
            {state.statusCode === 404
              ? "Alerta não encontrado"
              : "Falha ao carregar detalhe do alerta"}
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

  const { alert } = state;
  const isClosed = alert.status === "closed";
  const isExpectedBaseline = alert.queue_type === "expected_baseline";
  const canReopen = isClosed || isExpectedBaseline;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link
          href="/inbox"
          className="inline-flex items-center rounded-md border border-soc-border bg-soc-surface px-3 py-1.5 text-xs font-semibold text-sky-300 transition hover:border-sky-400"
        >
          ← Voltar para Inbox de Triagem
        </Link>

        <div className="flex flex-wrap items-center gap-2">
          {!isClosed && alert.status !== "in_progress" && (
            <button
              type="button"
              disabled={isClaimSubmitting}
              onClick={() => void handleClaim()}
              className="rounded-md border border-amber-500/50 bg-amber-500/15 px-4 py-2 text-xs font-semibold text-amber-200 transition hover:bg-amber-500/25 disabled:opacity-50"
            >
              {isClaimSubmitting ? "Assumindo..." : "Assumir Alerta"}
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
              Encerrar Alerta
            </button>
          )}
        </div>
      </div>

      {actionFeedback && (
        <div
          role="status"
          className={`rounded-lg border px-4 py-3 text-xs font-medium ${actionFeedback.kind === "success"
              ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
              : "border-severity-critical/50 bg-severity-critical/10 text-red-200"
            }`}
        >
          {actionFeedback.message}
        </div>
      )}

      {alert.spike_detected && (
        <div
          role="alert"
          className="rounded-lg border border-severity-critical/60 bg-severity-critical/15 px-4 py-3 text-xs text-red-100"
        >
          <p className="font-semibold text-red-200">
            Quebra de Baseline Detectada (Spike Override Ativo)
          </p>
          <p className="mt-1 text-red-100/90">
            Este evento ultrapassou o limiar horário da regra aprendida associada. A
            supressão da Camada 1 foi anulada e o Risk Score mínimo de 85 foi forçado
            para priorização imediata na fila de triagem.
          </p>
        </div>
      )}

      {/* Alert Header & Risk Breakdown */}
      <section className="rounded-lg border border-soc-border bg-soc-surface p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <RiskScoreBadge score={alert.risk_score} />
              <SourceToolBadge source={alert.source_tool} />
              <SeverityBadge severity={alert.severity} />
              <AlertStatusBadge status={alert.status} />
              {alert.spike_detected && <SpikeBadge />}
            </div>
            <h2 className="text-lg font-bold text-white">{alert.title}</h2>
            {alert.description && (
              <p className="max-w-3xl text-sm text-soc-text">{alert.description}</p>
            )}
          </div>

          <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-xs">
            <div>
              <dt className="text-soc-muted">ID Externo</dt>
              <dd className="font-mono text-white">{alert.external_alert_id}</dd>
            </div>
            <div>
              <dt className="text-soc-muted">Categoria</dt>
              <dd className="text-white">{alert.category}</dd>
            </div>
            <div>
              <dt className="text-soc-muted">Evento</dt>
              <dd className="font-mono text-white">{formatTimestampPtBr(alert.event_timestamp)}</dd>
            </div>
            <div>
              <dt className="text-soc-muted">Ingestão</dt>
              <dd className="font-mono text-white">{formatTimestampPtBr(alert.ingested_at)}</dd>
            </div>
          </dl>
        </div>

        {/* Score components */}
        <div className="mt-5 grid gap-3 border-t border-soc-border pt-4 sm:grid-cols-4">
          <div className="rounded-md border border-soc-border bg-soc-bg/60 p-3">
            <p className="text-[11px] uppercase tracking-wide text-soc-muted">
              Severidade Base
            </p>
            <p className="mt-1 font-mono text-base font-semibold text-white">
              +{alert.base_severity_score}
            </p>
          </div>
          <div className="rounded-md border border-soc-border bg-soc-bg/60 p-3">
            <p className="text-[11px] uppercase tracking-wide text-soc-muted">
              Criticidade de Ativo
            </p>
            <p className="mt-1 font-mono text-base font-semibold text-white">
              +{alert.asset_criticality_score}
            </p>
          </div>
          <div className="rounded-md border border-soc-border bg-soc-bg/60 p-3">
            <p className="text-[11px] uppercase tracking-wide text-soc-muted">
              Bônus Correlação
            </p>
            <p className="mt-1 font-mono text-base font-semibold text-white">
              +{alert.correlation_bonus_score}
            </p>
          </div>
          <div className="rounded-md border border-soc-border bg-soc-bg/60 p-3">
            <p className="text-[11px] uppercase tracking-wide text-soc-muted">
              Fator Histórico
            </p>
            <p className="mt-1 font-mono text-base font-semibold text-white">
              {alert.historical_factor_score > 0
                ? `-${alert.historical_factor_score}`
                : "0"}
            </p>
          </div>
        </div>

        {alert.matched_rule_id && (
          <div className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-md border border-soc-border bg-soc-bg/60 px-3 py-2 text-xs">
            <div>
              <span className="text-soc-muted">Regra Camada 1 aplicada: </span>
              <span className="font-mono font-semibold text-amber-200">
                {alert.matched_rule_name ?? alert.matched_rule_id}
              </span>
            </div>
            <TtlRemainingBadge
              days={alert.matched_rule_ttl_remaining_days}
              expiresAt={alert.matched_rule_expires_at}
            />
          </div>
        )}
      </section>

      {/* Reopen Form when Closed or Expected Baseline */}
      {canReopen && (
        <section className="rounded-lg border border-purple-500/40 bg-soc-surface p-5">
          <h3 className="text-sm font-semibold text-white">Reabrir Alerta para Triagem</h3>
          <p className="mt-1 text-xs text-soc-muted">
            {isExpectedBaseline
              ? "Atualmente na fila Comportamento Esperado com desconto Camada 1. "
              : `Encerrado em ${alert.closed_at ? formatTimestampPtBr(alert.closed_at) : "—"}. `}
            Reabrir devolve o alerta para a fila principal de triagem com Risk Score restaurado.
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

      {/* SOC Memory Panel (Layer 2) */}
      <SocMemoryPanel alertId={alert.id} refreshKey={memoryRefreshTick} />

      {/* Entities & Triage History */}
      <div className="grid gap-6 lg:grid-cols-2">
        <section className="rounded-lg border border-soc-border bg-soc-surface p-5">
          <h3 className="text-sm font-semibold text-white">Entidades Vinculadas</h3>
          {alert.entities.length === 0 ? (
            <p className="mt-3 text-xs text-soc-muted">
              Nenhuma entidade extraída para este alerta.
            </p>
          ) : (
            <div className="mt-3 overflow-x-auto">
              <table className="min-w-full divide-y divide-soc-border text-left text-xs">
                <thead className="text-soc-muted">
                  <tr>
                    <th className="py-2 pr-3">Tipo</th>
                    <th className="py-2 pr-3">Valor</th>
                    <th className="py-2 pr-3">Papel</th>
                    <th className="py-2">Criticidade</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-soc-border">
                  {alert.entities.map((entity) => (
                    <tr key={`${entity.id}-${entity.role}`}>
                      <td className="py-2 pr-3 font-mono text-sky-200">{entity.entity_type}</td>
                      <td className="py-2 pr-3 font-mono text-white">{entity.entity_value}</td>
                      <td className="py-2 pr-3 text-soc-muted">{entity.role}</td>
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
          <h3 className="text-sm font-semibold text-white">Histórico de Triagem</h3>
          {alert.triage_history.length === 0 ? (
            <p className="mt-3 text-xs text-soc-muted">
              Nenhuma ação de triagem registrada até o momento.
            </p>
          ) : (
            <ol className="mt-3 space-y-3">
              {alert.triage_history.map((item) => (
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

      {/* Collapsible Payloads */}
      <div className="space-y-4">
        <CollapsibleJsonPanel
          title="Payload Normalizado (OCSF)"
          subtitle="Representação canônica Detection Finding (class_uid 2004)"
          data={alert.normalized_ocsf}
        />
        <CollapsibleJsonPanel
          title="Payload Bruto da Ferramenta de Origem"
          subtitle={`Evento original recebido de ${alert.source_tool}`}
          data={alert.raw_payload}
        />
      </div>

      <CloseAlertModal
        isOpen={isCloseModalOpen}
        alertTitle={alert.title}
        isSubmitting={isCloseSubmitting}
        errorMessage={closeError}
        onCloseModal={() => setIsCloseModalOpen(false)}
        onConfirmClose={handleConfirmClose}
      />
    </div>
  );
}
