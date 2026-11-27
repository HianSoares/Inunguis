"use client";

import {
  BrainCircuit,
  CheckCircle2,
  Cpu,
  History,
  Layers,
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
} from "@/components/alerts/AlertBadges";
import { CloseAlertModal } from "@/components/alerts/CloseAlertModal";
import { SocMemoryPanel } from "@/components/alerts/SocMemoryPanel";
import { IncidentStatusBadge } from "@/components/incidents/IncidentStatusBadge";
import { SlideOverDrawer } from "@/components/ui/SlideOverDrawer";
import { ApiClientError } from "@/lib/api-client";
import { fetchIncidentDetail, submitIncidentTriage } from "@/lib/incidents-api";
import type { TriageClassification } from "@/types/alerts";
import type { IncidentDetail } from "@/types/incidents";

type DrawerTab = "timeline" | "entities" | "memory" | "actions";

type DrawerState =
  | { kind: "idle" }
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; incident: IncidentDetail };

interface IncidentInspectionDrawerProps {
  incidentId: string | null;
  onClose: () => void;
  onIncidentUpdated?: (incident: IncidentDetail) => void;
}

const MIN_REOPEN_JUSTIFICATION_LENGTH = 15;

export function IncidentInspectionDrawer({
  incidentId,
  onClose,
  onIncidentUpdated,
}: IncidentInspectionDrawerProps) {
  const [activeTab, setActiveTab] = useState<DrawerTab>("timeline");
  const [state, setState] = useState<DrawerState>({ kind: "idle" });
  const [reloadTick, setReloadTick] = useState<number>(0);
  const [selectedMemoryAlertId, setSelectedMemoryAlertId] = useState<string | null>(null);
  const [memoryTick, setMemoryTick] = useState<number>(0);

  const [isClaimSubmitting, setIsClaimSubmitting] = useState<boolean>(false);
  const [isCloseModalOpen, setIsCloseModalOpen] = useState<boolean>(false);
  const [isCloseSubmitting, setIsCloseSubmitting] = useState<boolean>(false);
  const [closeError, setCloseError] = useState<string | null>(null);
  const [reopenJustification, setReopenJustification] = useState<string>("");
  const [isReopenSubmitting, setIsReopenSubmitting] = useState<boolean>(false);
  const [feedback, setFeedback] = useState<{
    kind: "success" | "error";
    text: string;
  } | null>(null);

  useEffect(() => {
    if (!incidentId) {
      setState({ kind: "idle" });
      return;
    }

    setActiveTab("timeline");
    setSelectedMemoryAlertId(null);
    setFeedback(null);
    setReopenJustification("");
    setState({ kind: "loading" });

    const controller = new AbortController();
    fetchIncidentDetail(incidentId, controller.signal)
      .then((incident) => {
        if (!controller.signal.aborted) {
          setState({ kind: "ready", incident });
        }
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) {
          return;
        }
        setState({
          kind: "error",
          message:
            err instanceof ApiClientError
              ? err.message
              : "Falha ao carregar detalhes do incidente.",
        });
      });

    return () => {
      controller.abort();
    };
  }, [incidentId, reloadTick]);

  const reload = useCallback((): void => {
    setReloadTick((prev) => prev + 1);
    setMemoryTick((prev) => prev + 1);
  }, []);

  const handleClaim = async (): Promise<void> => {
    if (!incidentId) {
      return;
    }
    setIsClaimSubmitting(true);
    setFeedback(null);
    try {
      const response = await submitIncidentTriage(incidentId, {
        action: "claim",
        justification: "Analista assumiu o incidente cross-tool para investigação unificada.",
      });
      setState({ kind: "ready", incident: response.incident });
      setMemoryTick((prev) => prev + 1);
      onIncidentUpdated?.(response.incident);
      setFeedback({
        kind: "success",
        text: `Incidente assumido (${response.affected_alerts_count} alertas atualizados).`,
      });
    } catch (err: unknown) {
      setFeedback({
        kind: "error",
        text: err instanceof ApiClientError ? err.message : "Erro ao assumir incidente.",
      });
    } finally {
      setIsClaimSubmitting(false);
    }
  };

  const handleConfirmClose = async (payload: {
    classification: TriageClassification;
    justification: string;
  }): Promise<void> => {
    if (!incidentId) {
      return;
    }
    setIsCloseSubmitting(true);
    setCloseError(null);
    setFeedback(null);
    try {
      const response = await submitIncidentTriage(incidentId, {
        action: "close",
        classification: payload.classification,
        justification: payload.justification,
      });
      setState({ kind: "ready", incident: response.incident });
      setIsCloseModalOpen(false);
      setMemoryTick((prev) => prev + 1);
      onIncidentUpdated?.(response.incident);
      setFeedback({
        kind: "success",
        text: `Incidente e ${response.affected_alerts_count} alertas encerrados.`,
      });
    } catch (err: unknown) {
      setCloseError(
        err instanceof ApiClientError ? err.message : "Erro ao encerrar incidente.",
      );
    } finally {
      setIsCloseSubmitting(false);
    }
  };

  const handleReopen = async (event: React.FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault();
    if (!incidentId) {
      return;
    }
    const trimmed = reopenJustification.trim();
    if (trimmed.length < MIN_REOPEN_JUSTIFICATION_LENGTH) {
      setFeedback({
        kind: "error",
        text: `Informe ao menos ${MIN_REOPEN_JUSTIFICATION_LENGTH} caracteres para reabrir.`,
      });
      return;
    }
    setIsReopenSubmitting(true);
    setFeedback(null);
    try {
      const response = await submitIncidentTriage(incidentId, {
        action: "reopen",
        justification: trimmed,
      });
      setState({ kind: "ready", incident: response.incident });
      setReopenJustification("");
      setMemoryTick((prev) => prev + 1);
      onIncidentUpdated?.(response.incident);
      setFeedback({
        kind: "success",
        text: `Incidente reaberto (${response.affected_alerts_count} alertas devolvidos à triagem).`,
      });
    } catch (err: unknown) {
      setFeedback({
        kind: "error",
        text: err instanceof ApiClientError ? err.message : "Erro ao reabrir incidente.",
      });
    } finally {
      setIsReopenSubmitting(false);
    }
  };

  const incident = state.kind === "ready" ? state.incident : null;
  const isClosed = incident?.status === "closed";
  const highestRiskAlert =
    incident && incident.alerts.length > 0
      ? incident.alerts.reduce((best, curr) =>
          curr.risk_score > best.risk_score ? curr : best,
        )
      : null;
  const activeMemoryAlert =
    incident?.alerts.find((item) => item.id === selectedMemoryAlertId) ?? highestRiskAlert;

  const tabs: ReadonlyArray<{
    id: DrawerTab;
    label: string;
    icon: typeof Layers;
    count?: number;
  }> = [
    {
      id: "timeline",
      label: "Timeline",
      icon: Layers,
      count: incident ? incident.alerts.length : undefined,
    },
    {
      id: "entities",
      label: "Shared Entities",
      icon: Cpu,
      count: incident ? incident.shared_entities.length : undefined,
    },
    { id: "memory", label: "SOC Memory", icon: BrainCircuit },
    {
      id: "actions",
      label: "History & Actions",
      icon: History,
      count: incident ? incident.triage_history.length : undefined,
    },
  ];

  return (
    <>
      <SlideOverDrawer
        isOpen={incidentId !== null}
        onClose={onClose}
        title={incident ? incident.title : "Carregando incidente..."}
        subtitle={
          incident
            ? `${incident.alert_count} alertas · ${formatTimestampPtBr(incident.first_seen_at)} → ${formatTimestampPtBr(incident.last_seen_at)}`
            : incidentId ?? undefined
        }
        fullPageHref={incidentId ? `/incidents/${encodeURIComponent(incidentId)}` : undefined}
        headerBadges={
          incident ? (
            <>
              <RiskScoreBar score={incident.risk_score_max} />
              <IncidentStatusBadge status={incident.status} />
              {incident.source_tools.map((tool) => (
                <SourceToolBadge key={tool} source={tool} />
              ))}
            </>
          ) : undefined
        }
        headerActions={
          incident && !isClosed ? (
            <div className="flex items-center gap-1.5">
              {incident.status !== "in_progress" && (
                <button
                  type="button"
                  disabled={isClaimSubmitting}
                  onClick={() => void handleClaim()}
                  className="inline-flex items-center gap-1 rounded border border-white/[0.08] bg-[#1A1E26] px-2.5 py-1 text-xs font-medium text-zinc-200 transition hover:border-amber-500/40 hover:text-amber-300 disabled:opacity-50"
                >
                  <UserCheck className="h-3.5 w-3.5" strokeWidth={1.75} />
                  <span>{isClaimSubmitting ? "Assumindo..." : "Assumir"}</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  setCloseError(null);
                  setIsCloseModalOpen(true);
                }}
                className="inline-flex items-center gap-1 rounded bg-[#10B981] px-2.5 py-1 text-xs font-semibold text-zinc-950 transition hover:bg-[#059669]"
              >
                <CheckCircle2 className="h-3.5 w-3.5" strokeWidth={1.75} />
                <span>Encerrar</span>
              </button>
            </div>
          ) : undefined
        }
      >
        {state.kind === "loading" && (
          <div className="space-y-3 py-4">
            <div className="soc-skeleton h-16 rounded-md" />
            <div className="soc-skeleton h-28 rounded-md" />
            <div className="soc-skeleton h-40 rounded-md" />
          </div>
        )}

        {state.kind === "error" && (
          <div
            role="alert"
            className="rounded-md border border-red-500/25 bg-red-500/10 p-4 text-xs"
          >
            <p className="font-semibold text-red-300">Falha ao carregar incidente</p>
            <p className="mt-1 text-red-200/80">{state.message}</p>
            <button
              type="button"
              onClick={reload}
              className="mt-3 rounded border border-red-500/30 bg-red-500/15 px-3 py-1 text-xs font-medium text-red-200 hover:bg-red-500/25"
            >
              Tentar novamente
            </button>
          </div>
        )}

        {state.kind === "ready" && incident && (
          <div className="space-y-4">
            {feedback && (
              <div
                role="status"
                className={`rounded border px-3 py-2 text-xs font-medium ${
                  feedback.kind === "success"
                    ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-300"
                    : "border-red-500/25 bg-red-500/10 text-red-300"
                }`}
              >
                {feedback.text}
              </div>
            )}

            <div className="flex flex-wrap gap-1 border-b border-white/[0.08] pb-2">
              {tabs.map((tab) => {
                const Icon = tab.icon;
                const isSelected = activeTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setActiveTab(tab.id)}
                    className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1.5 text-xs font-medium transition ${
                      isSelected
                        ? "border border-emerald-500/30 bg-[#1A1E26] text-zinc-100"
                        : "border border-transparent text-zinc-400 hover:bg-[#1A1E26]/60 hover:text-zinc-200"
                    }`}
                  >
                    <Icon
                      className={`h-3.5 w-3.5 ${isSelected ? "text-emerald-400" : "text-zinc-500"}`}
                      strokeWidth={1.75}
                    />
                    <span>{tab.label}</span>
                    {tab.count !== undefined && (
                      <span className="rounded bg-white/[0.06] px-1.5 py-0.2 font-mono text-[10px] tabular-nums text-zinc-400">
                        {tab.count}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>

            {activeTab === "timeline" && (
              <div className="space-y-3">
                {incident.mitre_tactics.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5 rounded border border-white/[0.08] bg-[#09090B] px-3 py-2 text-xs">
                    <span className="text-[11px] uppercase tracking-wider text-zinc-500">
                      MITRE:
                    </span>
                    {incident.mitre_tactics.map((tactic) => (
                      <span
                        key={tactic}
                        className="rounded border border-white/[0.08] bg-[#13161C] px-1.5 py-0.5 font-mono text-[11px] text-zinc-300"
                      >
                        {tactic}
                      </span>
                    ))}
                  </div>
                )}

                <ol className="space-y-2.5 border-l border-white/[0.12] pl-3.5">
                  {incident.alerts.map((item) => (
                    <li
                      key={item.id}
                      className="relative rounded-md border border-white/[0.08] bg-[#09090B] p-3 text-xs"
                    >
                      <span className="absolute -left-[19px] top-4 h-2 w-2 rounded-full bg-[#10B981]" />
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="min-w-0 space-y-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <SourceToolBadge source={item.source_tool} />
                            <SeverityBadge severity={item.severity} />
                            <RiskScoreBar score={item.risk_score} />
                            <AlertStatusBadge status={item.status} />
                            {item.spike_detected && <SpikeBadge />}
                          </div>
                          <Link
                            href={`/inbox/${encodeURIComponent(item.id)}`}
                            className="block font-medium text-zinc-100 hover:text-emerald-400"
                          >
                            {item.title}
                          </Link>
                          <p className="font-mono text-[11px] text-zinc-500">
                            {item.external_alert_id} · {item.category}
                          </p>
                        </div>
                        <span
                          title={formatTimestampPtBr(item.event_timestamp)}
                          className="shrink-0 font-mono text-[11px] tabular-nums text-zinc-500"
                        >
                          {formatRelativeTimePtBr(item.event_timestamp)}
                        </span>
                      </div>
                    </li>
                  ))}
                </ol>
              </div>
            )}

            {activeTab === "entities" && (
              <div className="overflow-hidden rounded-md border border-white/[0.08] bg-[#09090B]">
                {incident.shared_entities.length === 0 ? (
                  <p className="p-4 text-xs text-zinc-400">
                    Nenhuma entidade pivô compartilhada.
                  </p>
                ) : (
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
                          <td className="px-3 py-2 font-mono text-zinc-400">
                            {entity.entity_type}
                          </td>
                          <td className="px-3 py-2 font-mono text-zinc-100">
                            {entity.entity_value}
                          </td>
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
                )}
              </div>
            )}

            {activeTab === "memory" && activeMemoryAlert && (
              <div className="space-y-3">
                {incident.alerts.length > 1 && (
                  <div className="flex flex-wrap items-center gap-1.5 rounded border border-white/[0.08] bg-[#09090B] p-2.5 text-xs">
                    <span className="text-[11px] text-zinc-400">Alerta pivô:</span>
                    {incident.alerts.map((item) => {
                      const isSelected = item.id === activeMemoryAlert.id;
                      return (
                        <button
                          key={item.id}
                          type="button"
                          onClick={() => setSelectedMemoryAlertId(item.id)}
                          className={`rounded border px-2 py-0.5 font-mono text-[11px] tabular-nums transition ${
                            isSelected
                              ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                              : "border-white/[0.08] bg-[#13161C] text-zinc-400 hover:text-zinc-200"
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
                  contextLabel={activeMemoryAlert.title}
                  refreshKey={memoryTick}
                />
              </div>
            )}

            {activeTab === "actions" && (
              <div className="space-y-4">
                {isClosed && (
                  <form
                    onSubmit={(event) => void handleReopen(event)}
                    className="space-y-2.5 rounded-md border border-white/[0.08] bg-[#09090B] p-3.5"
                  >
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-zinc-100">
                      <RotateCcw className="h-3.5 w-3.5 text-orange-400" strokeWidth={1.75} />
                      <span>Reabrir Incidente ({incident.alert_count} alertas)</span>
                    </div>
                    <textarea
                      rows={2}
                      value={reopenJustification}
                      disabled={isReopenSubmitting}
                      onChange={(event) => setReopenJustification(event.target.value)}
                      placeholder="Justificativa técnica (mín. 15 caracteres)..."
                      className="w-full rounded border border-white/[0.08] bg-[#13161C] px-3 py-2 text-xs text-zinc-100 placeholder:text-zinc-500 focus:border-emerald-500 focus:outline-none"
                    />
                    <button
                      type="submit"
                      disabled={
                        isReopenSubmitting ||
                        reopenJustification.trim().length < MIN_REOPEN_JUSTIFICATION_LENGTH
                      }
                      className="rounded border border-orange-500/30 bg-orange-500/15 px-3 py-1.5 text-xs font-semibold text-orange-300 transition hover:bg-orange-500/25 disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      {isReopenSubmitting ? "Reabrindo..." : "Confirmar Reabertura"}
                    </button>
                  </form>
                )}

                <div className="rounded-md border border-white/[0.08] bg-[#09090B] p-3.5">
                  <p className="text-[11px] font-semibold uppercase tracking-wider text-zinc-400">
                    Histórico do Incidente
                  </p>
                  {incident.triage_history.length === 0 ? (
                    <p className="mt-2 text-xs text-zinc-500">
                      Nenhuma decisão registrada até o momento.
                    </p>
                  ) : (
                    <ol className="mt-2.5 divide-y divide-white/[0.06]">
                      {incident.triage_history.map((item) => (
                        <li key={item.id} className="py-2.5 text-xs first:pt-0 last:pb-0">
                          <div className="flex items-center justify-between gap-2">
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
                          <p className="mt-0.5 text-[11px] text-zinc-400">
                            <span>{item.analyst_username ?? item.analyst_id}</span>
                            {item.classification && (
                              <span className="ml-2 text-emerald-400">
                                · {CLASSIFICATION_LABELS[item.classification]}
                              </span>
                            )}
                          </p>
                          <p className="mt-1 text-zinc-300">{item.justification}</p>
                        </li>
                      ))}
                    </ol>
                  )}
                </div>
              </div>
            )}
          </div>
        )}
      </SlideOverDrawer>

      {incident && (
        <CloseAlertModal
          isOpen={isCloseModalOpen}
          alertTitle={incident.title}
          isSubmitting={isCloseSubmitting}
          errorMessage={closeError}
          onCloseModal={() => setIsCloseModalOpen(false)}
          onConfirmClose={handleConfirmClose}
        />
      )}
    </>
  );
}
