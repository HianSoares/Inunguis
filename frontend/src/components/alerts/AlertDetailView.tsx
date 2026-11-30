"use client";

import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  RotateCcw,
  UserCheck,
} from "lucide-react";
import Link from "next/link";
import { useCallback, useEffect, useState } from "react";

import {
  ACTION_LABELS,
  AlertStatusBadge,
  CLASSIFICATION_LABELS,
  CriticalityTierBadge,
  formatRelativeTimePtBr,
  formatTimestampPtBr,
  RiskScoreBar,
  SeverityBadge,
  SourceToolBadge,
  SpikeBadge,
  TtlRemainingBadge,
} from "@/components/alerts/AlertBadges";
import { AlertContainmentPanel } from "@/components/alerts/AlertContainmentPanel";
import { AlertEnrichmentPanel } from "@/components/alerts/AlertEnrichmentPanel";
import { CloseAlertModal } from "@/components/alerts/CloseAlertModal";
import { CollapsibleJsonPanel } from "@/components/alerts/CollapsibleJsonPanel";
import { SocMemoryPanel } from "@/components/alerts/SocMemoryPanel";
import { TableSkeleton } from "@/components/ui/TableSkeleton";
import {
  closeAlertWithWriteback,
  fetchAlertDetail,
  reopenAlertToTriage,
  submitAlertTriage,
} from "@/lib/alerts-api";
import { ApiClientError, fetchReadinessStatus } from "@/lib/api-client";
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
  const [writebackEnabled, setWritebackEnabled] = useState<boolean>(false);
  const [containmentEnabled, setContainmentEnabled] = useState<boolean>(false);

  const [reopenJustification, setReopenJustification] = useState<string>("");
  const [isReopenSubmitting, setIsReopenSubmitting] = useState<boolean>(false);
  const [actionFeedback, setActionFeedback] = useState<{
    kind: "success" | "warning" | "error";
    message: string;
  } | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    fetchReadinessStatus(controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) {
          setWritebackEnabled(Boolean(res.data.writeback_enabled));
          setContainmentEnabled(Boolean(res.data.containment_enabled));
        }
      })
      .catch(() => {
        if (!controller.signal.aborted) {
          setWritebackEnabled(false);
          setContainmentEnabled(false);
        }
      });
    return () => {
      controller.abort();
    };
  }, []);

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
    sync_to_source: boolean;
  }): Promise<void> => {
    setIsCloseSubmitting(true);
    setCloseError(null);
    setActionFeedback(null);
    try {
      const result = await closeAlertWithWriteback(alertId, {
        classification: payload.classification,
        justification: payload.justification,
        sync_to_source: payload.sync_to_source,
      });
      setState({ kind: "ready", alert: result.alert });
      setIsCloseModalOpen(false);
      setMemoryRefreshTick((prev) => prev + 1);
      const wb = result.writeback_result;
      if (wb && wb.status === "failed") {
        setActionFeedback({
          kind: "warning",
          message: `Alerta encerrado localmente, mas falhou ao fechar na origem (${wb.detail}).`,
        });
      } else if (wb && wb.status === "success") {
        setActionFeedback({
          kind: "success",
          message: `Alerta encerrado localmente e sincronizado com a origem (${wb.detail}).`,
        });
      } else if (wb && wb.status === "skipped") {
        setActionFeedback({
          kind: "success",
          message: `Alerta encerrado localmente (write-back ignorado: ${wb.detail}).`,
        });
      } else {
        setActionFeedback({
          kind: "success",
          message: "Alerta encerrado e registrado na trilha auditável.",
        });
      }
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
    return <TableSkeleton rows={5} cols={4} />;
  }

  if (state.kind === "error") {
    return (
      <div className="space-y-4">
        <Link
          href="/inbox"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-zinc-400 transition hover:text-zinc-100"
        >
          <ArrowLeft className="h-3.5 w-3.5" strokeWidth={1.75} />
          <span>Voltar para Inbox de Triagem</span>
        </Link>
        <div
          role="alert"
          className="rounded-md border border-red-500/25 bg-red-500/10 p-4 text-xs"
        >
          <h3 className="font-semibold text-red-300">
            {state.statusCode === 404
              ? "Alerta não encontrado"
              : "Falha ao carregar detalhe do alerta"}
          </h3>
          <p className="mt-1 text-red-200/80">{state.message}</p>
          <button
            type="button"
            onClick={reloadDetail}
            className="mt-3 rounded border border-red-500/30 bg-red-500/15 px-3 py-1.5 font-medium text-red-200 hover:bg-red-500/25"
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
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link
          href="/inbox"
          className="inline-flex items-center gap-1.5 rounded border border-white/[0.08] bg-[#13161C] px-3 py-1.5 text-xs font-medium text-zinc-300 transition hover:bg-[#1A1E26] hover:text-zinc-100"
        >
          <ArrowLeft className="h-3.5 w-3.5" strokeWidth={1.75} />
          <span>Inbox de Triagem</span>
        </Link>

        <div className="flex flex-wrap items-center gap-2">
          {!isClosed && alert.status !== "in_progress" && (
            <button
              type="button"
              disabled={isClaimSubmitting}
              onClick={() => void handleClaim()}
              className="inline-flex items-center gap-1.5 rounded border border-white/[0.08] bg-[#1A1E26] px-3.5 py-1.5 text-xs font-medium text-zinc-200 transition hover:border-amber-500/40 hover:text-amber-300 disabled:opacity-50"
            >
              <UserCheck className="h-3.5 w-3.5" strokeWidth={1.75} />
              <span>{isClaimSubmitting ? "Assumindo..." : "Assumir Alerta"}</span>
            </button>
          )}
          {!isClosed && (
            <button
              type="button"
              onClick={() => {
                setCloseError(null);
                setIsCloseModalOpen(true);
              }}
              className="inline-flex items-center gap-1.5 rounded bg-[#10B981] px-3.5 py-1.5 text-xs font-semibold text-zinc-950 transition hover:bg-[#059669]"
            >
              <CheckCircle2 className="h-3.5 w-3.5" strokeWidth={1.75} />
              <span>Encerrar Alerta</span>
            </button>
          )}
        </div>
      </div>

      {actionFeedback && (
        <div
          role="status"
          className={`rounded-md border px-4 py-2.5 text-xs font-medium ${
            actionFeedback.kind === "success"
              ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-300"
              : actionFeedback.kind === "warning"
                ? "border-amber-500/30 bg-amber-500/10 text-amber-300"
                : "border-red-500/25 bg-red-500/10 text-red-300"
          }`}
        >
          {actionFeedback.message}
        </div>
      )}

      {alert.spike_detected && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-md border border-red-500/30 bg-red-500/10 px-4 py-3 text-xs text-red-200"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" strokeWidth={1.75} />
          <div>
            <p className="font-semibold text-red-300">
              Quebra de Baseline Detectada (Spike Override Ativo)
            </p>
            <p className="mt-0.5 text-red-200/80">
              Este evento ultrapassou o limiar horário da regra aprendida associada. A supressão
              da Camada 1 foi anulada e o Risk Score mínimo de 85 foi forçado.
            </p>
          </div>
        </div>
      )}

      <section className="rounded-md border border-white/[0.08] bg-[#13161C] p-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 flex-1 space-y-2">
            <div className="flex flex-wrap items-center gap-1.5">
              <SeverityBadge severity={alert.severity} />
              <RiskScoreBar score={alert.risk_score} showLabel />
              <SourceToolBadge source={alert.source_tool} />
              <AlertStatusBadge status={alert.status} />
              {alert.spike_detected && <SpikeBadge />}
            </div>
            <h2 className="text-base font-semibold text-zinc-100">{alert.title}</h2>
            {alert.description && (
              <p className="max-w-3xl text-xs text-zinc-400">{alert.description}</p>
            )}
          </div>

          <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-xs">
            <div>
              <dt className="text-[10px] uppercase tracking-wider text-zinc-500">ID Externo</dt>
              <dd className="font-mono text-zinc-200">{alert.external_alert_id}</dd>
            </div>
            <div>
              <dt className="text-[10px] uppercase tracking-wider text-zinc-500">Categoria</dt>
              <dd className="text-zinc-200">{alert.category}</dd>
            </div>
            <div>
              <dt className="text-[10px] uppercase tracking-wider text-zinc-500">Evento</dt>
              <dd
                title={formatTimestampPtBr(alert.event_timestamp)}
                className="font-mono tabular-nums text-zinc-200"
              >
                {formatTimestampPtBr(alert.event_timestamp)}
              </dd>
            </div>
            <div>
              <dt className="text-[10px] uppercase tracking-wider text-zinc-500">Ingestão</dt>
              <dd className="font-mono tabular-nums text-zinc-200">
                {formatTimestampPtBr(alert.ingested_at)}
              </dd>
            </div>
          </dl>
        </div>

        <div className="mt-4 grid grid-cols-2 divide-y divide-white/[0.08] overflow-hidden rounded border border-white/[0.08] bg-[#09090B] sm:grid-cols-5 sm:divide-x sm:divide-y-0">
          <div className="px-3.5 py-2.5">
            <p className="text-[10px] uppercase tracking-wider text-zinc-500">
              Severidade Base
            </p>
            <p className="mt-1 font-mono text-sm font-semibold tabular-nums text-zinc-100">
              +{alert.base_severity_score}
            </p>
          </div>
          <div className="px-3.5 py-2.5">
            <p className="text-[10px] uppercase tracking-wider text-zinc-500">
              Criticidade de Ativo
            </p>
            <p className="mt-1 font-mono text-sm font-semibold tabular-nums text-zinc-100">
              +{alert.asset_criticality_score}
            </p>
          </div>
          <div className="px-3.5 py-2.5">
            <p className="text-[10px] uppercase tracking-wider text-zinc-500">
              Bônus Correlação
            </p>
            <p className="mt-1 font-mono text-sm font-semibold tabular-nums text-zinc-100">
              +{alert.correlation_bonus_score}
            </p>
          </div>
          <div className="px-3.5 py-2.5">
            <p className="text-[10px] uppercase tracking-wider text-zinc-500">
              Intel / AD
            </p>
            <p className="mt-1 font-mono text-sm font-semibold tabular-nums text-amber-300">
              +{(alert.enrichment_bonus_score ?? 0)}
            </p>
          </div>
          <div className="px-3.5 py-2.5">
            <p className="text-[10px] uppercase tracking-wider text-zinc-500">
              Fator Histórico
            </p>
            <p className="mt-1 font-mono text-sm font-semibold tabular-nums text-zinc-100">
              {alert.historical_factor_score > 0
                ? `-${alert.historical_factor_score}`
                : "0"}
            </p>
          </div>
        </div>

        {alert.matched_rule_id && (
          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded border border-white/[0.08] bg-[#09090B] px-3.5 py-2 text-xs">
            <div>
              <span className="text-zinc-500">Regra Camada 1: </span>
              <span className="font-mono font-medium text-amber-400">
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

      {canReopen && (
        <section className="rounded-md border border-white/[0.08] bg-[#13161C] p-4">
          <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-zinc-200">
            <RotateCcw className="h-3.5 w-3.5 text-orange-400" strokeWidth={1.75} />
            <span>Reabrir Alerta para Triagem</span>
          </h3>
          <p className="mt-1 text-xs text-zinc-400">
            {isExpectedBaseline
              ? "Atualmente em Comportamento Esperado com desconto Camada 1. "
              : `Encerrado em ${alert.closed_at ? formatTimestampPtBr(alert.closed_at) : "—"}. `}
            Reabrir devolve o alerta à Inbox com Risk Score restaurado.
          </p>
          <form onSubmit={(event) => void handleReopen(event)} className="mt-3 space-y-2.5">
            <textarea
              rows={2}
              value={reopenJustification}
              disabled={isReopenSubmitting}
              onChange={(event) => setReopenJustification(event.target.value)}
              placeholder="Justificativa para reabertura (mín. 15 caracteres)..."
              className="w-full rounded border border-white/[0.08] bg-[#09090B] px-3 py-2 text-xs text-zinc-100 placeholder:text-zinc-500 focus:border-emerald-500 focus:outline-none"
            />
            <button
              type="submit"
              disabled={
                isReopenSubmitting ||
                reopenJustification.trim().length < MIN_REOPEN_JUSTIFICATION_LENGTH
              }
              className="rounded border border-orange-500/30 bg-orange-500/15 px-3.5 py-1.5 text-xs font-semibold text-orange-300 transition hover:bg-orange-500/25 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isReopenSubmitting ? "Reabrindo..." : "Confirmar Reabertura"}
            </button>
          </form>
        </section>
      )}

      <AlertContainmentPanel
        alert={alert}
        containmentEnabled={containmentEnabled}
        onContained={reloadDetail}
      />

      <AlertEnrichmentPanel
        alert={alert}
        onEnriched={(updated) => setState({ kind: "ready", alert: updated })}
      />

      <SocMemoryPanel alertId={alert.id} refreshKey={memoryRefreshTick} />

      <div className="grid gap-4 lg:grid-cols-2">
        <section className="rounded-md border border-white/[0.08] bg-[#13161C] p-4">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-200">
            Entidades Vinculadas
          </h3>
          {alert.entities.length === 0 ? (
            <p className="mt-3 text-xs text-zinc-500">
              Nenhuma entidade extraída para este alerta.
            </p>
          ) : (
            <div className="mt-3 overflow-x-auto rounded border border-white/[0.08] bg-[#09090B]">
              <table className="min-w-full divide-y divide-white/[0.08] text-left text-xs">
                <thead className="bg-[#0E1014] text-[11px] uppercase tracking-wider text-zinc-400">
                  <tr>
                    <th className="px-3 py-2 font-medium">Tipo</th>
                    <th className="px-3 py-2 font-medium">Valor</th>
                    <th className="px-3 py-2 font-medium">Papel</th>
                    <th className="px-3 py-2 font-medium">Criticidade</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.06]">
                  {alert.entities.map((entity) => (
                    <tr key={`${entity.id}-${entity.role}`} className="hover:bg-[#1A1E26]/60">
                      <td className="px-3 py-2 font-mono text-zinc-400">{entity.entity_type}</td>
                      <td className="px-3 py-2 font-mono text-zinc-100">{entity.entity_value}</td>
                      <td className="px-3 py-2 text-zinc-400">{entity.role}</td>
                      <td className="px-3 py-2">
                        <CriticalityTierBadge tier={entity.criticality_tier} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="rounded-md border border-white/[0.08] bg-[#13161C] p-4">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-200">
            Histórico de Triagem
          </h3>
          {alert.triage_history.length === 0 ? (
            <p className="mt-3 text-xs text-zinc-500">
              Nenhuma ação de triagem registrada até o momento.
            </p>
          ) : (
            <ol className="mt-3 divide-y divide-white/[0.06] rounded border border-white/[0.08] bg-[#09090B] p-3">
              {alert.triage_history.map((item) => (
                <li key={item.id} className="py-2.5 text-xs first:pt-0 last:pb-0">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-zinc-100">
                      {ACTION_LABELS[item.action]}
                    </span>
                    <span
                      title={formatTimestampPtBr(item.created_at)}
                      className="font-mono text-[11px] tabular-nums text-zinc-500"
                    >
                      {formatRelativeTimePtBr(item.created_at)}
                    </span>
                  </div>
                  <div className="mt-0.5 flex flex-wrap items-center gap-2 text-[11px] text-zinc-400">
                    <span>{item.analyst_username ?? item.analyst_id}</span>
                    {item.classification && (
                      <span className="text-emerald-400">
                        · {CLASSIFICATION_LABELS[item.classification]}
                      </span>
                    )}
                  </div>
                  <p className="mt-1 text-zinc-300">{item.justification}</p>
                </li>
              ))}
            </ol>
          )}
        </section>
      </div>

      <div className="space-y-3">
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
        sourceTool={alert.source_tool}
        writebackEnabled={writebackEnabled}
        isSubmitting={isCloseSubmitting}
        errorMessage={closeError}
        onCloseModal={() => setIsCloseModalOpen(false)}
        onConfirmClose={handleConfirmClose}
      />
    </div>
  );
}
