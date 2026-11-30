"use client";

import {
  AlertTriangle,
  BrainCircuit,
  CheckCircle2,
  Code2,
  Cpu,
  History,
  LayoutList,
  RotateCcw,
  ShieldCheck,
  UserCheck,
} from "lucide-react";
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
import { SocMemoryPanel } from "@/components/alerts/SocMemoryPanel";
import { JsonViewer } from "@/components/ui/JsonViewer";
import { SlideOverDrawer } from "@/components/ui/SlideOverDrawer";
import {
  closeAlertWithWriteback,
  fetchAlertDetail,
  reopenAlertToTriage,
  submitAlertTriage,
} from "@/lib/alerts-api";
import { ApiClientError, fetchReadinessStatus } from "@/lib/api-client";
import type { AlertDetail, TriageClassification } from "@/types/alerts";

type DrawerTab = "overview" | "entities" | "intel" | "memory" | "payload" | "timeline";

type DrawerState =
  | { kind: "idle" }
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; alert: AlertDetail };

interface AlertInspectionDrawerProps {
  alertId: string | null;
  onClose: () => void;
  onAlertUpdated?: (alert: AlertDetail) => void;
}

const MIN_REOPEN_JUSTIFICATION_LENGTH = 15;

export function AlertInspectionDrawer({
  alertId,
  onClose,
  onAlertUpdated,
}: AlertInspectionDrawerProps) {
  const [activeTab, setActiveTab] = useState<DrawerTab>("overview");
  const [state, setState] = useState<DrawerState>({ kind: "idle" });
  const [reloadTick, setReloadTick] = useState<number>(0);
  const [memoryTick, setMemoryTick] = useState<number>(0);

  const [isClaimSubmitting, setIsClaimSubmitting] = useState<boolean>(false);
  const [isCloseModalOpen, setIsCloseModalOpen] = useState<boolean>(false);
  const [isCloseSubmitting, setIsCloseSubmitting] = useState<boolean>(false);
  const [closeError, setCloseError] = useState<string | null>(null);
  const [writebackEnabled, setWritebackEnabled] = useState<boolean>(false);
  const [containmentEnabled, setContainmentEnabled] = useState<boolean>(false);
  const [reopenJustification, setReopenJustification] = useState<string>("");
  const [isReopenSubmitting, setIsReopenSubmitting] = useState<boolean>(false);
  const [feedback, setFeedback] = useState<{
    kind: "success" | "warning" | "error";
    text: string;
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

  useEffect(() => {
    if (!alertId) {
      setState({ kind: "idle" });
      return;
    }

    setActiveTab("overview");
    setFeedback(null);
    setReopenJustification("");
    setState({ kind: "loading" });

    const controller = new AbortController();
    fetchAlertDetail(alertId, controller.signal)
      .then((alert) => {
        if (!controller.signal.aborted) {
          setState({ kind: "ready", alert });
        }
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) {
          return;
        }
        const message =
          err instanceof ApiClientError
            ? err.message
            : "Falha ao carregar detalhes do alerta.";
        setState({ kind: "error", message });
      });

    return () => {
      controller.abort();
    };
  }, [alertId, reloadTick]);

  const reload = useCallback((): void => {
    setReloadTick((prev) => prev + 1);
    setMemoryTick((prev) => prev + 1);
  }, []);

  const handleClaim = async (): Promise<void> => {
    if (!alertId) {
      return;
    }
    setIsClaimSubmitting(true);
    setFeedback(null);
    try {
      const response = await submitAlertTriage(alertId, {
        action: "claim",
        justification: "Analista assumiu o alerta para investigação na Inbox SOC.",
      });
      setState({ kind: "ready", alert: response.alert });
      setMemoryTick((prev) => prev + 1);
      onAlertUpdated?.(response.alert);
      setFeedback({
        kind: "success",
        text: "Alerta assumido e marcado como Em Triagem.",
      });
    } catch (err: unknown) {
      setFeedback({
        kind: "error",
        text: err instanceof ApiClientError ? err.message : "Erro ao assumir alerta.",
      });
    } finally {
      setIsClaimSubmitting(false);
    }
  };

  const handleConfirmClose = async (payload: {
    classification: TriageClassification;
    justification: string;
    sync_to_source: boolean;
  }): Promise<void> => {
    if (!alertId) {
      return;
    }
    setIsCloseSubmitting(true);
    setCloseError(null);
    setFeedback(null);
    try {
      const response = await closeAlertWithWriteback(alertId, {
        classification: payload.classification,
        justification: payload.justification,
        sync_to_source: payload.sync_to_source,
      });
      setState({ kind: "ready", alert: response.alert });
      setIsCloseModalOpen(false);
      setMemoryTick((prev) => prev + 1);
      onAlertUpdated?.(response.alert);
      const wb = response.writeback_result;
      if (wb && wb.status === "failed") {
        setFeedback({
          kind: "warning",
          text: `Alerta encerrado localmente, mas falhou ao fechar na origem (${wb.detail}).`,
        });
      } else if (wb && wb.status === "success") {
        setFeedback({
          kind: "success",
          text: `Alerta encerrado localmente e sincronizado com a origem (${wb.detail}).`,
        });
      } else if (wb && wb.status === "skipped") {
        setFeedback({
          kind: "success",
          text: `Alerta encerrado localmente (write-back ignorado: ${wb.detail}).`,
        });
      } else {
        setFeedback({
          kind: "success",
          text: "Alerta encerrado e registrado na trilha auditável.",
        });
      }
    } catch (err: unknown) {
      setCloseError(
        err instanceof ApiClientError ? err.message : "Erro ao encerrar alerta.",
      );
    } finally {
      setIsCloseSubmitting(false);
    }
  };

  const handleReopen = async (event: React.FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault();
    if (!alertId) {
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
      const response = await reopenAlertToTriage(alertId, { justification: trimmed });
      setState({ kind: "ready", alert: response.alert });
      setReopenJustification("");
      setMemoryTick((prev) => prev + 1);
      onAlertUpdated?.(response.alert);
      setFeedback({
        kind: "success",
        text: "Alerta reaberto e movido para a fila de triagem.",
      });
    } catch (err: unknown) {
      setFeedback({
        kind: "error",
        text: err instanceof ApiClientError ? err.message : "Erro ao reabrir alerta.",
      });
    } finally {
      setIsReopenSubmitting(false);
    }
  };

  const alert = state.kind === "ready" ? state.alert : null;
  const isClosed = alert?.status === "closed";
  const isExpectedBaseline = alert?.queue_type === "expected_baseline";
  const canReopen = Boolean(alert && (isClosed || isExpectedBaseline));

  const tabs: ReadonlyArray<{
    id: DrawerTab;
    label: string;
    icon: typeof LayoutList;
    count?: number;
  }> = [
      { id: "overview", label: "Overview", icon: LayoutList },
      {
        id: "entities",
        label: "Entities",
        icon: Cpu,
        count: alert ? alert.entities.length : undefined,
      },
      { id: "intel", label: "Intel & Contexto", icon: ShieldCheck },
      { id: "memory", label: "Casos Similares", icon: BrainCircuit },
      { id: "payload", label: "Payload JSON", icon: Code2 },
      {
        id: "timeline",
        label: "Timeline / Actions",
        icon: History,
        count: alert ? alert.triage_history.length : undefined,
      },
    ];

  return (
    <>
      <SlideOverDrawer
        isOpen={alertId !== null}
        onClose={onClose}
        title={alert ? alert.title : "Inspecionando alerta..."}
        subtitle={
          alert ? `${alert.external_alert_id} · ${alert.category}` : alertId ?? undefined
        }
        fullPageHref={alertId ? `/inbox/${encodeURIComponent(alertId)}` : undefined}
        headerBadges={
          alert ? (
            <>
              <SeverityBadge severity={alert.severity} />
              <RiskScoreBar score={alert.risk_score} />
              <SourceToolBadge source={alert.source_tool} />
              <AlertStatusBadge status={alert.status} />
              {alert.spike_detected && <SpikeBadge />}
            </>
          ) : undefined
        }
        headerActions={
          alert && !isClosed ? (
            <div className="flex items-center gap-1.5">
              {alert.status !== "in_progress" && (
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
            <p className="font-semibold text-red-300">Falha ao carregar alerta</p>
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

        {state.kind === "ready" && alert && (
          <div className="space-y-4">
            {feedback && (
              <div
                role="status"
                className={`rounded border px-3 py-2 text-xs font-medium ${feedback.kind === "success"
                    ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-300"
                    : feedback.kind === "warning"
                      ? "border-amber-500/30 bg-amber-500/10 text-amber-300"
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
                    className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1.5 text-xs font-medium transition ${isSelected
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

            {activeTab === "overview" && (
              <div className="space-y-4">
                {alert.spike_detected && (
                  <div
                    role="alert"
                    className="flex items-start gap-2.5 rounded-md border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-200"
                  >
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" strokeWidth={1.75} />
                    <div>
                      <p className="font-semibold text-red-300">
                        Quebra de Baseline Detectada (Spike Override)
                      </p>
                      <p className="mt-0.5 text-red-200/80">
                        Limiar horário excedido. Supressão Camada 1 anulada e Risk Score mínimo 85 aplicado.
                      </p>
                    </div>
                  </div>
                )}

                {alert.description && (
                  <div className="rounded-md border border-white/[0.08] bg-[#09090B] p-3 text-xs text-zinc-300">
                    {alert.description}
                  </div>
                )}

                <div className="grid grid-cols-2 divide-x divide-white/[0.08] overflow-hidden rounded-md border border-white/[0.08] bg-[#09090B] sm:grid-cols-5">
                  <div className="p-3">
                    <p className="text-[10px] uppercase tracking-wider text-zinc-500">
                      Severidade Base
                    </p>
                    <p className="mt-1 font-mono text-sm font-semibold tabular-nums text-zinc-100">
                      +{alert.base_severity_score}
                    </p>
                  </div>
                  <div className="p-3">
                    <p className="text-[10px] uppercase tracking-wider text-zinc-500">
                      Ativo Crítico
                    </p>
                    <p className="mt-1 font-mono text-sm font-semibold tabular-nums text-zinc-100">
                      +{alert.asset_criticality_score}
                    </p>
                  </div>
                  <div className="p-3">
                    <p className="text-[10px] uppercase tracking-wider text-zinc-500">
                      Correlação
                    </p>
                    <p className="mt-1 font-mono text-sm font-semibold tabular-nums text-zinc-100">
                      +{alert.correlation_bonus_score}
                    </p>
                  </div>
                  <div className="p-3">
                    <p className="text-[10px] uppercase tracking-wider text-zinc-500">
                      Intel / AD
                    </p>
                    <p className="mt-1 font-mono text-sm font-semibold tabular-nums text-amber-300">
                      +{(alert.enrichment_bonus_score ?? 0)}
                    </p>
                  </div>
                  <div className="p-3">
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

                <dl className="grid grid-cols-2 gap-3 rounded-md border border-white/[0.08] bg-[#09090B] p-3.5 text-xs">
                  <div>
                    <dt className="text-[10px] uppercase tracking-wider text-zinc-500">
                      ID Externo
                    </dt>
                    <dd className="mt-0.5 font-mono text-zinc-200">{alert.external_alert_id}</dd>
                  </div>
                  <div>
                    <dt className="text-[10px] uppercase tracking-wider text-zinc-500">
                      Rule ID
                    </dt>
                    <dd className="mt-0.5 font-mono text-zinc-200">{alert.rule_id ?? "—"}</dd>
                  </div>
                  <div>
                    <dt className="text-[10px] uppercase tracking-wider text-zinc-500">
                      Evento
                    </dt>
                    <dd className="mt-0.5 font-mono tabular-nums text-zinc-200">
                      {formatTimestampPtBr(alert.event_timestamp)}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[10px] uppercase tracking-wider text-zinc-500">
                      Ingestão
                    </dt>
                    <dd className="mt-0.5 font-mono tabular-nums text-zinc-200">
                      {formatTimestampPtBr(alert.ingested_at)}
                    </dd>
                  </div>
                  <div className="col-span-2">
                    <dt className="text-[10px] uppercase tracking-wider text-zinc-500">
                      Fingerprint SHA-256
                    </dt>
                    <dd className="mt-0.5 break-all font-mono text-[11px] text-zinc-400">
                      {alert.fingerprint_hash}
                    </dd>
                  </div>
                </dl>

                {alert.matched_rule_id && (
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-white/[0.08] bg-[#09090B] px-3.5 py-2.5 text-xs">
                    <div>
                      <span className="text-zinc-500">Regra Camada 1: </span>
                      <span className="font-mono font-medium text-amber-300">
                        {alert.matched_rule_name ?? alert.matched_rule_id}
                      </span>
                    </div>
                    <TtlRemainingBadge
                      days={alert.matched_rule_ttl_remaining_days}
                      expiresAt={alert.matched_rule_expires_at}
                    />
                  </div>
                )}

                {(alert.mitre_tactics.length > 0 || alert.mitre_techniques.length > 0) && (
                  <div className="rounded-md border border-white/[0.08] bg-[#09090B] p-3.5">
                    <p className="text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
                      MITRE ATT&amp;CK
                    </p>
                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {alert.mitre_tactics.map((tactic) => (
                        <span
                          key={tactic}
                          className="rounded border border-white/[0.08] bg-[#13161C] px-2 py-0.5 font-mono text-[11px] text-zinc-300"
                        >
                          {tactic}
                        </span>
                      ))}
                      {alert.mitre_techniques.map((tech) => (
                        <span
                          key={tech}
                          className="rounded border border-sky-500/25 bg-sky-500/10 px-2 py-0.5 font-mono text-[11px] text-sky-400"
                        >
                          {tech}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                <AlertContainmentPanel
                  alert={alert}
                  containmentEnabled={containmentEnabled}
                  onContained={reload}
                />
              </div>
            )}

            {activeTab === "entities" && (
              <div className="overflow-hidden rounded-md border border-white/[0.08] bg-[#09090B]">
                {alert.entities.length === 0 ? (
                  <p className="p-4 text-xs text-zinc-400">
                    Nenhuma entidade extraída para este alerta.
                  </p>
                ) : (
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
                          <td className="px-3 py-2 font-mono text-zinc-400">
                            {entity.entity_type}
                          </td>
                          <td className="px-3 py-2 font-mono text-zinc-100">
                            {entity.entity_value}
                          </td>
                          <td className="px-3 py-2 text-zinc-400">{entity.role}</td>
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

            {activeTab === "intel" && (
              <AlertEnrichmentPanel
                alert={alert}
                onEnriched={(updated) => {
                  setState({ kind: "ready", alert: updated });
                  onAlertUpdated?.(updated);
                }}
              />
            )}

            {activeTab === "memory" && (
              <SocMemoryPanel alertId={alert.id} refreshKey={memoryTick} />
            )}

            {activeTab === "payload" && (
              <div className="space-y-4">
                <div>
                  <p className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-zinc-400">
                    OCSF Normalized (Detection Finding · 2004)
                  </p>
                  <JsonViewer data={alert.normalized_ocsf} maxHeightClass="max-h-72" compactToolbar />
                </div>
                <div>
                  <p className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-zinc-400">
                    Raw Source Payload ({alert.source_tool})
                  </p>
                  <JsonViewer data={alert.raw_payload} maxHeightClass="max-h-72" compactToolbar />
                </div>
              </div>
            )}

            {activeTab === "timeline" && (
              <div className="space-y-4">
                {canReopen && (
                  <form
                    onSubmit={(event) => void handleReopen(event)}
                    className="space-y-2.5 rounded-md border border-white/[0.08] bg-[#09090B] p-3.5"
                  >
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-zinc-100">
                      <RotateCcw className="h-3.5 w-3.5 text-orange-400" strokeWidth={1.75} />
                      <span>Reabrir Alerta para Triagem</span>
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
                    Trilha de Decisões
                  </p>
                  {alert.triage_history.length === 0 ? (
                    <p className="mt-2 text-xs text-zinc-500">
                      Nenhuma ação de triagem registrada até o momento.
                    </p>
                  ) : (
                    <ol className="mt-2.5 divide-y divide-white/[0.06]">
                      {alert.triage_history.map((item) => (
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

      {alert && (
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
      )}
    </>
  );
}
