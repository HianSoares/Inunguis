"use client";

import { ArrowLeft, CheckCircle2, ExternalLink, RotateCcw, UserCheck } from "lucide-react";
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
} from "@/components/alerts/AlertBadges";
import { CloseAlertModal } from "@/components/alerts/CloseAlertModal";
import { SocMemoryPanel } from "@/components/alerts/SocMemoryPanel";
import { IncidentStatusBadge } from "@/components/incidents/IncidentStatusBadge";
import { TableSkeleton } from "@/components/ui/TableSkeleton";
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
    return <TableSkeleton rows={5} cols={4} />;
  }

  if (state.kind === "error") {
    return (
      <div className="space-y-4">
        <Link
          href="/incidents"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-zinc-400 hover:text-zinc-100"
        >
          <ArrowLeft className="h-3.5 w-3.5" strokeWidth={1.75} />
          <span>Voltar para Incidentes Cross-Tool</span>
        </Link>
        <div
          role="alert"
          className="rounded-md border border-red-500/25 bg-red-500/10 p-4 text-xs"
        >
          <h3 className="font-semibold text-red-300">
            {state.statusCode === 404
              ? "Incidente não encontrado"
              : "Falha ao carregar incidente"}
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
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link
          href="/incidents"
          className="inline-flex items-center gap-1.5 rounded border border-white/[0.08] bg-[#13161C] px-3 py-1.5 text-xs font-medium text-zinc-300 transition hover:bg-[#1A1E26] hover:text-zinc-100"
        >
          <ArrowLeft className="h-3.5 w-3.5" strokeWidth={1.75} />
          <span>Incidentes Cross-Tool</span>
        </Link>

        <div className="flex flex-wrap items-center gap-2">
          {!isClosed && incident.status !== "in_progress" && (
            <button
              type="button"
              disabled={isClaimSubmitting}
              onClick={() => void handleClaim()}
              className="inline-flex items-center gap-1.5 rounded border border-white/[0.08] bg-[#1A1E26] px-3.5 py-1.5 text-xs font-medium text-zinc-200 transition hover:border-amber-500/40 hover:text-amber-300 disabled:opacity-50"
            >
              <UserCheck className="h-3.5 w-3.5" strokeWidth={1.75} />
              <span>{isClaimSubmitting ? "Assumindo..." : "Assumir Incidente"}</span>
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
              <span>Encerrar Incidente</span>
            </button>
          )}
        </div>
      </div>

      {actionFeedback && (
        <div
          role="status"
          className={`rounded-md border px-4 py-2.5 text-xs font-medium ${actionFeedback.kind === "success"
              ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-300"
              : "border-red-500/25 bg-red-500/10 text-red-300"
            }`}
        >
          {actionFeedback.message}
        </div>
      )}

      <section className="rounded-md border border-white/[0.08] bg-[#13161C] p-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 flex-1 space-y-2">
            <div className="flex flex-wrap items-center gap-1.5">
              <RiskScoreBar score={incident.risk_score_max} showLabel />
              <IncidentStatusBadge status={incident.status} />
              {incident.source_tools.map((tool) => (
                <SourceToolBadge key={tool} source={tool} />
              ))}
            </div>
            <h2 className="text-base font-semibold text-zinc-100">{incident.title}</h2>
            {incident.mitre_tactics.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5 text-xs">
                <span className="text-[11px] uppercase tracking-wider text-zinc-500">
                  MITRE:
                </span>
                {incident.mitre_tactics.map((tactic) => (
                  <span
                    key={tactic}
                    className="rounded border border-white/[0.08] bg-[#09090B] px-1.5 py-0.5 font-mono text-[11px] text-zinc-300"
                  >
                    {tactic}
                  </span>
                ))}
              </div>
            )}
          </div>

          <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-xs">
            <div>
              <dt className="text-[10px] uppercase tracking-wider text-zinc-500">Alertas</dt>
              <dd className="font-mono tabular-nums text-zinc-200">{incident.alert_count}</dd>
            </div>
            <div>
              <dt className="text-[10px] uppercase tracking-wider text-zinc-500">Fontes</dt>
              <dd className="font-mono tabular-nums text-zinc-200">
                {incident.source_tools.length}
              </dd>
            </div>
            <div>
              <dt className="text-[10px] uppercase tracking-wider text-zinc-500">
                Primeiro Evento
              </dt>
              <dd className="font-mono tabular-nums text-zinc-200">
                {formatTimestampPtBr(incident.first_seen_at)}
              </dd>
            </div>
            <div>
              <dt className="text-[10px] uppercase tracking-wider text-zinc-500">
                Último Evento
              </dt>
              <dd className="font-mono tabular-nums text-zinc-200">
                {formatTimestampPtBr(incident.last_seen_at)}
              </dd>
            </div>
          </dl>
        </div>
      </section>

      {isClosed && (
        <section className="rounded-md border border-white/[0.08] bg-[#13161C] p-4">
          <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-zinc-200">
            <RotateCcw className="h-3.5 w-3.5 text-orange-400" strokeWidth={1.75} />
            <span>Reabrir Incidente Correlacionado</span>
          </h3>
          <p className="mt-1 text-xs text-zinc-400">
            Reabrir devolve o incidente e seus {incident.alert_count} alertas vinculados à fila
            de triagem ativa.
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

      <section className="rounded-md border border-white/[0.08] bg-[#13161C] p-4">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-200">
          Timeline Cronológica Multi-Ferramenta
        </h3>
        {incident.alerts.length === 0 ? (
          <p className="mt-3 text-xs text-zinc-500">
            Nenhum alerta associado a este incidente.
          </p>
        ) : (
          <ol className="mt-3 space-y-2.5 border-l border-white/[0.12] pl-4">
            {incident.alerts.map((alert) => (
              <li
                key={alert.id}
                className="relative rounded-md border border-white/[0.08] bg-[#09090B] p-3"
              >
                <span className="absolute -left-[21px] top-4 h-2 w-2 rounded-full bg-[#10B981]" />
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <SourceToolBadge source={alert.source_tool} />
                      <SeverityBadge severity={alert.severity} />
                      <AlertStatusBadge status={alert.status} />
                      <RiskScoreBar score={alert.risk_score} />
                      {alert.spike_detected && <SpikeBadge />}
                    </div>
                    <Link
                      href={`/inbox/${encodeURIComponent(alert.id)}`}
                      className="block text-[13px] font-medium text-zinc-100 hover:text-emerald-400"
                    >
                      {alert.title}
                    </Link>
                    <p className="font-mono text-[11px] text-zinc-500">
                      {alert.external_alert_id} · {alert.category}
                    </p>
                  </div>

                  <div className="shrink-0 text-right font-mono text-[11px] text-zinc-400">
                    <p
                      title={formatTimestampPtBr(alert.event_timestamp)}
                      className="tabular-nums"
                    >
                      {formatTimestampPtBr(alert.event_timestamp)}
                    </p>
                    <Link
                      href={`/inbox/${encodeURIComponent(alert.id)}`}
                      className="mt-1.5 inline-flex items-center gap-1 text-emerald-400 hover:underline"
                    >
                      <span>Inspecionar</span>
                      <ExternalLink className="h-3 w-3" strokeWidth={1.75} />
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
            <div className="flex flex-wrap items-center gap-1.5 rounded-md border border-white/[0.08] bg-[#13161C] px-3.5 py-2 text-xs">
              <span className="text-[11px] font-medium text-zinc-400">
                Alerta pivô para Memória SOC:
              </span>
              {incident.alerts.map((item) => {
                const isSelected = item.id === activeMemoryAlert.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setSelectedMemoryAlertId(item.id)}
                    className={`rounded border px-2 py-0.5 font-mono text-[11px] tabular-nums transition ${isSelected
                        ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                        : "border-white/[0.08] bg-[#09090B] text-zinc-400 hover:text-zinc-200"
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

      <div className="grid gap-4 lg:grid-cols-2">
        <section className="rounded-md border border-white/[0.08] bg-[#13161C] p-4">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-200">
            Entidades Pivô Compartilhadas
          </h3>
          {incident.shared_entities.length === 0 ? (
            <p className="mt-3 text-xs text-zinc-500">
              Nenhuma entidade pivô compartilhada entre múltiplos alertas.
            </p>
          ) : (
            <div className="mt-3 overflow-x-auto rounded border border-white/[0.08] bg-[#09090B]">
              <table className="min-w-full divide-y divide-white/[0.08] text-left text-xs">
                <thead className="bg-[#0E1014] text-[11px] uppercase tracking-wider text-zinc-400">
                  <tr>
                    <th className="px-3 py-2 font-medium">Tipo</th>
                    <th className="px-3 py-2 font-medium">Valor</th>
                    <th className="px-3 py-2 font-medium">Alertas</th>
                    <th className="px-3 py-2 font-medium">Criticidade</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.06]">
                  {incident.shared_entities.map((entity) => (
                    <tr key={entity.id} className="hover:bg-[#1A1E26]/60">
                      <td className="px-3 py-2 font-mono text-zinc-400">{entity.entity_type}</td>
                      <td className="px-3 py-2 font-mono text-zinc-100">{entity.entity_value}</td>
                      <td className="px-3 py-2 font-mono tabular-nums text-zinc-200">
                        {entity.alert_count}
                      </td>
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
            Histórico de Triagem do Incidente
          </h3>
          {incident.triage_history.length === 0 ? (
            <p className="mt-3 text-xs text-zinc-500">
              Nenhuma decisão registrada até o momento.
            </p>
          ) : (
            <ol className="mt-3 divide-y divide-white/[0.06] rounded border border-white/[0.08] bg-[#09090B] p-3">
              {incident.triage_history.map((item) => (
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
