"use client";

import { Ban, Check, RefreshCw, Search, SlidersHorizontal, X } from "lucide-react";
import { useCallback, useEffect, useState } from "react";

import {
  formatRelativeTimePtBr,
  formatTimestampPtBr,
  SourceToolBadge,
  TtlRemainingBadge,
} from "@/components/alerts/AlertBadges";
import { EmptyState } from "@/components/ui/EmptyState";
import { KpiStrip, type KpiStripItem } from "@/components/ui/KpiStrip";
import { TableSkeleton } from "@/components/ui/TableSkeleton";
import { ApiClientError } from "@/lib/api-client";
import {
  approveLearnedRule,
  fetchLearnedRules,
  renewLearnedRule,
  revokeLearnedRule,
  updateLearnedRuleSpikeConfig,
} from "@/lib/learned-rules-api";
import type { SourceTool } from "@/types/alerts";
import type {
  AllowedTtlDays,
  GovernanceRole,
  LearnedRule,
  LearnedRuleListResponse,
  LearnedRuleStatus,
} from "@/types/learned-rules";

type ViewState =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; data: LearnedRuleListResponse };

type ActiveModal =
  | { kind: "approve"; rule: LearnedRule }
  | { kind: "renew"; rule: LearnedRule }
  | { kind: "spike"; rule: LearnedRule }
  | { kind: "revoke"; rule: LearnedRule }
  | null;

const STATUS_META: Record<
  LearnedRuleStatus,
  { label: string; badgeClass: string; tone: "amber" | "emerald" | "high" | "critical" }
> = {
  pending_approval: {
    label: "Aguardando N2",
    badgeClass: "border-amber-500/25 bg-amber-500/10 text-amber-400",
    tone: "amber",
  },
  active: {
    label: "Ativa",
    badgeClass: "border-emerald-500/25 bg-emerald-500/10 text-emerald-400",
    tone: "emerald",
  },
  expired: {
    label: "Expirada",
    badgeClass: "border-orange-500/25 bg-orange-500/10 text-orange-400",
    tone: "high",
  },
  revoked: {
    label: "Revogada",
    badgeClass: "border-red-500/25 bg-red-500/10 text-red-400",
    tone: "critical",
  },
};

const ROLE_OPTIONS: ReadonlyArray<{ value: GovernanceRole; label: string }> = [
  { value: "soc_analyst_n2", label: "RBAC: Analista N2" },
  { value: "detection_engineer", label: "RBAC: Detection Eng" },
  { value: "admin", label: "RBAC: Admin SOC" },
  { value: "soc_analyst_n1", label: "RBAC: Analista N1 (403)" },
];

const TTL_CHOICES: readonly AllowedTtlDays[] = [30, 60, 90];

export function RulesGovernanceView() {
  const [statusFilter, setStatusFilter] = useState<LearnedRuleStatus | "">("");
  const [sourceFilter, setSourceFilter] = useState<SourceTool | "">("");
  const [searchInput, setSearchInput] = useState<string>("");
  const [appliedSearch, setAppliedSearch] = useState<string>("");
  const [actorRole, setActorRole] = useState<GovernanceRole>("soc_analyst_n2");

  const [state, setState] = useState<ViewState>({ kind: "loading" });
  const [reloadTick, setReloadTick] = useState<number>(0);

  const [activeModal, setActiveModal] = useState<ActiveModal>(null);
  const [ttlChoice, setTtlChoice] = useState<AllowedTtlDays>(30);
  const [baselineInput, setBaselineInput] = useState<string>("5");
  const [multiplierInput, setMultiplierInput] = useState<string>("3.0");
  const [minAbsoluteInput, setMinAbsoluteInput] = useState<string>("15");
  const [modalJustification, setModalJustification] = useState<string>("");
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [modalError, setModalError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{
    kind: "success" | "error";
    message: string;
  } | null>(null);

  const reloadRules = useCallback((): void => {
    setState({ kind: "loading" });
    setReloadTick((prev) => prev + 1);
  }, []);

  useEffect(() => {
    const controller = new AbortController();

    async function loadRules(): Promise<void> {
      setState({ kind: "loading" });
      try {
        const data = await fetchLearnedRules(
          {
            status: statusFilter || undefined,
            source_tool: sourceFilter || undefined,
            search: appliedSearch || undefined,
            limit: 100,
          },
          controller.signal,
        );
        if (controller.signal.aborted) {
          return;
        }
        setState({ kind: "ready", data });
      } catch (err: unknown) {
        if (controller.signal.aborted) {
          return;
        }
        const message =
          err instanceof ApiClientError
            ? err.message
            : "Não foi possível carregar as regras aprendidas.";
        setState({ kind: "error", message });
      }
    }

    void loadRules();
    return () => {
      controller.abort();
    };
  }, [statusFilter, sourceFilter, appliedSearch, reloadTick]);

  const openModal = (modal: ActiveModal): void => {
    setModalError(null);
    setModalJustification("");
    if (modal !== null) {
      const candidateTtl = modal.rule.ttl_days;
      setTtlChoice(
        candidateTtl === 60 || candidateTtl === 90 ? candidateTtl : 30,
      );
      setBaselineInput(String(modal.rule.baseline_count_per_hour));
      setMultiplierInput(String(modal.rule.spike_multiplier));
      setMinAbsoluteInput(String(modal.rule.spike_min_absolute));
    }
    setActiveModal(modal);
  };

  const handleModalSubmit = async (
    event: React.FormEvent<HTMLFormElement>,
  ): Promise<void> => {
    event.preventDefault();
    if (activeModal === null) {
      return;
    }

    setIsSubmitting(true);
    setModalError(null);
    setFeedback(null);

    try {
      if (activeModal.kind === "approve") {
        await approveLearnedRule(
          activeModal.rule.id,
          {
            ttl_days: ttlChoice,
            justification: modalJustification.trim() || undefined,
          },
          actorRole,
        );
        setFeedback({
          kind: "success",
          message: `Regra aprovada com TTL obrigatório de ${ttlChoice} dias.`,
        });
      } else if (activeModal.kind === "renew") {
        await renewLearnedRule(
          activeModal.rule.id,
          {
            ttl_days: ttlChoice,
            justification: modalJustification.trim() || undefined,
          },
          actorRole,
        );
        setFeedback({
          kind: "success",
          message: `TTL renovado para ${ttlChoice} dias e registrado em audit_logs.`,
        });
      } else if (activeModal.kind === "spike") {
        const baseline = Number.parseInt(baselineInput, 10);
        const multiplier = Number.parseFloat(multiplierInput);
        const minAbs = Number.parseInt(minAbsoluteInput, 10);
        if (
          !Number.isFinite(baseline) ||
          baseline < 1 ||
          !Number.isFinite(multiplier) ||
          multiplier < 1.5 ||
          !Number.isFinite(minAbs) ||
          minAbs < 5
        ) {
          setModalError(
            "Informe baseline ≥ 1/h, multiplicador ≥ 1.50x e mínimo absoluto ≥ 5 eventos.",
          );
          setIsSubmitting(false);
          return;
        }
        await updateLearnedRuleSpikeConfig(
          activeModal.rule.id,
          {
            baseline_count_per_hour: baseline,
            spike_multiplier: multiplier,
            spike_min_absolute: minAbs,
            justification: modalJustification.trim() || undefined,
          },
          actorRole,
        );
        setFeedback({
          kind: "success",
          message: "Limiares de detecção de spike atualizados com sucesso.",
        });
      } else if (activeModal.kind === "revoke") {
        if (modalJustification.trim().length < 10) {
          setModalError("Informe uma justificativa com pelo menos 10 caracteres.");
          setIsSubmitting(false);
          return;
        }
        await revokeLearnedRule(
          activeModal.rule.id,
          { justification: modalJustification.trim() },
          actorRole,
        );
        setFeedback({
          kind: "success",
          message: "Regra revogada permanentemente e auditada.",
        });
      }

      setActiveModal(null);
      reloadRules();
    } catch (err: unknown) {
      const message =
        err instanceof ApiClientError
          ? err.message
          : "Erro ao executar operação de governança.";
      setModalError(message);
    } finally {
      setIsSubmitting(false);
    }
  };

  const counts = state.kind === "ready" ? state.data.counts_by_status : {};

  const kpiItems: readonly KpiStripItem[] = (
    ["pending_approval", "active", "expired", "revoked"] as const
  ).map((statusKey) => ({
    id: statusKey,
    label: STATUS_META[statusKey].label,
    value: counts[statusKey] ?? 0,
    hint: statusFilter === statusKey ? "filtrado" : "filtrar",
    tone: STATUS_META[statusKey].tone,
    active: statusFilter === statusKey,
    onClick: () => setStatusFilter((prev) => (prev === statusKey ? "" : statusKey)),
  }));

  return (
    <div className="space-y-4">
      <KpiStrip items={kpiItems} />

      <section className="flex flex-wrap items-center gap-2 rounded-md border border-white/[0.08] bg-[#13161C] p-2.5">
        <form
          onSubmit={(event) => {
            event.preventDefault();
            setAppliedSearch(searchInput.trim());
          }}
          className="relative min-w-[220px] flex-1"
        >
          <Search
            className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500"
            strokeWidth={1.75}
          />
          <input
            id="rules-search"
            type="text"
            aria-label="Buscar regras aprendidas"
            value={searchInput}
            onChange={(event) => setSearchInput(event.target.value)}
            placeholder="Buscar por nome ou fingerprint SHA-256 (Enter)..."
            className="h-8 w-full rounded border border-white/[0.08] bg-[#09090B] pl-8 pr-3 text-xs text-zinc-100 placeholder:text-zinc-500 focus:border-emerald-500 focus:outline-none"
          />
        </form>

        <select
          id="rules-status"
          aria-label="Status da regra"
          value={statusFilter}
          onChange={(event) =>
            setStatusFilter(event.target.value as LearnedRuleStatus | "")
          }
          className="h-8 rounded border border-white/[0.08] bg-[#09090B] px-2.5 text-xs text-zinc-200 focus:border-emerald-500 focus:outline-none"
        >
          <option value="">Status: Todos</option>
          <option value="pending_approval">Aguardando N2</option>
          <option value="active">Ativas</option>
          <option value="expired">Expiradas</option>
          <option value="revoked">Revogadas</option>
        </select>

        <select
          id="rules-source"
          aria-label="Ferramenta origem"
          value={sourceFilter}
          onChange={(event) =>
            setSourceFilter(event.target.value as SourceTool | "")
          }
          className="h-8 rounded border border-white/[0.08] bg-[#09090B] px-2.5 text-xs text-zinc-200 focus:border-emerald-500 focus:outline-none"
        >
          <option value="">Fonte: Todas</option>
          <option value="qradar">QRadar</option>
          <option value="trend_vision_one">Trend V1</option>
          <option value="wazuh">Wazuh</option>
        </select>

        <select
          id="rules-role"
          aria-label="Papel RBAC ativo"
          value={actorRole}
          onChange={(event) => setActorRole(event.target.value as GovernanceRole)}
          className="h-8 rounded border border-white/[0.08] bg-[#09090B] px-2.5 font-mono text-[11px] text-zinc-300 focus:border-emerald-500 focus:outline-none"
        >
          {ROLE_OPTIONS.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </select>

        <button
          type="button"
          onClick={reloadRules}
          className="inline-flex h-8 items-center gap-1.5 rounded border border-white/[0.08] bg-[#1A1E26] px-2.5 text-xs font-medium text-zinc-200 transition hover:border-emerald-500/40 hover:text-emerald-300"
        >
          <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />
          <span>Atualizar</span>
        </button>
      </section>

      {feedback && (
        <div
          role="status"
          className={`rounded-md border px-4 py-2.5 text-xs font-medium ${
            feedback.kind === "success"
              ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-300"
              : "border-red-500/25 bg-red-500/10 text-red-300"
          }`}
        >
          {feedback.message}
        </div>
      )}

      {state.kind === "loading" && <TableSkeleton rows={5} cols={6} />}

      {state.kind === "error" && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-4 rounded-md border border-red-500/25 bg-red-500/10 p-4 text-xs"
        >
          <div>
            <p className="font-semibold text-red-300">
              Falha ao consultar governança de regras aprendidas
            </p>
            <p className="mt-0.5 text-red-200/80">{state.message}</p>
          </div>
          <button
            type="button"
            onClick={reloadRules}
            className="rounded border border-red-500/30 bg-red-500/15 px-3 py-1.5 font-medium text-red-200 hover:bg-red-500/25"
          >
            Tentar novamente
          </button>
        </div>
      )}

      {state.kind === "ready" && state.data.items.length === 0 && (
        <EmptyState
          title="Nenhuma regra aprendida encontrada"
          description="Candidatas surgem automaticamente após 3 fechamentos consistentes de falsos positivos ou eventos benignos sem conflito TP."
        />
      )}

      {state.kind === "ready" && state.data.items.length > 0 && (
        <div className="overflow-x-auto rounded-md border border-white/[0.08] bg-[#13161C]">
          <table className="min-w-full divide-y divide-white/[0.08] text-left">
            <thead className="sticky top-0 z-10 bg-[#0E1014] text-[11px] font-medium uppercase tracking-wider text-zinc-400">
              <tr>
                <th className="px-3 py-2.5">Status</th>
                <th className="px-3 py-2.5">Regra &amp; Fingerprint</th>
                <th className="px-3 py-2.5">Fonte</th>
                <th className="px-3 py-2.5">TTL</th>
                <th className="px-3 py-2.5">Hits / Spikes</th>
                <th className="px-3 py-2.5">Limiar Spike</th>
                <th className="px-3 py-2.5">Atualizada</th>
                <th className="px-3 py-2.5 text-right">Governança</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06] text-xs">
              {state.data.items.map((rule) => {
                const statusMeta = STATUS_META[rule.status];
                const isPending = rule.status === "pending_approval";
                const canRenew = rule.status === "active" || rule.status === "expired";
                const canEditSpike = rule.status !== "revoked";
                const canRevoke = rule.status !== "revoked";

                return (
                  <tr key={rule.id} className="transition-colors hover:bg-[#1A1E26]/80">
                    <td className="whitespace-nowrap px-3 py-2.5 align-top">
                      <span
                        className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[11px] font-medium ${statusMeta.badgeClass}`}
                      >
                        {statusMeta.label}
                      </span>
                    </td>
                    <td className="max-w-sm px-3 py-2.5 align-top">
                      <p className="truncate font-medium text-zinc-100">{rule.rule_name}</p>
                      <p className="mt-0.5 truncate font-mono text-[11px] text-zinc-500">
                        {rule.fingerprint_hash}
                      </p>
                      <p className="mt-1 line-clamp-1 text-[11px] text-zinc-400">
                        {rule.justification_template}
                      </p>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2.5 align-top">
                      <SourceToolBadge source={rule.source_tool} />
                    </td>
                    <td className="whitespace-nowrap px-3 py-2.5 align-top">
                      <div className="space-y-1">
                        <TtlRemainingBadge
                          days={rule.ttl_remaining_days}
                          expiresAt={rule.expires_at}
                        />
                        <p className="font-mono text-[10px] tabular-nums text-zinc-500">
                          cfg: {rule.ttl_days}d
                        </p>
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2.5 align-top font-mono tabular-nums">
                      <span className="text-zinc-200">{rule.hit_count}</span>
                      <span className="text-zinc-500"> / </span>
                      <span className={rule.spike_count > 0 ? "text-red-400" : "text-zinc-400"}>
                        {rule.spike_count}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2.5 align-top font-mono text-[11px] tabular-nums text-zinc-300">
                      {rule.baseline_count_per_hour}/h · {rule.spike_multiplier}x · mín{" "}
                      {rule.spike_min_absolute}
                    </td>
                    <td
                      title={formatTimestampPtBr(rule.updated_at)}
                      className="whitespace-nowrap px-3 py-2.5 align-top font-mono text-[11px] tabular-nums text-zinc-400"
                    >
                      {formatRelativeTimePtBr(rule.updated_at)}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2.5 text-right align-top">
                      <div className="inline-flex items-center gap-1">
                        {isPending && (
                          <button
                            type="button"
                            onClick={() => openModal({ kind: "approve", rule })}
                            className="inline-flex items-center gap-1 rounded bg-[#10B981] px-2 py-1 text-[11px] font-semibold text-zinc-950 transition hover:bg-[#059669]"
                          >
                            <Check className="h-3 w-3" strokeWidth={2} />
                            <span>Aprovar</span>
                          </button>
                        )}
                        {canRenew && (
                          <button
                            type="button"
                            onClick={() => openModal({ kind: "renew", rule })}
                            className="inline-flex items-center gap-1 rounded border border-white/[0.08] bg-[#09090B] px-2 py-1 text-[11px] font-medium text-zinc-200 transition hover:bg-[#1A1E26]"
                          >
                            <RefreshCw className="h-3 w-3" strokeWidth={1.75} />
                            <span>TTL</span>
                          </button>
                        )}
                        {canEditSpike && (
                          <button
                            type="button"
                            onClick={() => openModal({ kind: "spike", rule })}
                            className="inline-flex items-center gap-1 rounded border border-white/[0.08] bg-[#09090B] px-2 py-1 text-[11px] font-medium text-zinc-300 transition hover:border-amber-500/40 hover:text-amber-300"
                          >
                            <SlidersHorizontal className="h-3 w-3" strokeWidth={1.75} />
                            <span>Spike</span>
                          </button>
                        )}
                        {canRevoke && (
                          <button
                            type="button"
                            onClick={() => openModal({ kind: "revoke", rule })}
                            className="inline-flex items-center gap-1 rounded border border-red-500/25 bg-red-500/10 px-2 py-1 text-[11px] font-medium text-red-400 transition hover:bg-red-500/20"
                          >
                            <Ban className="h-3 w-3" strokeWidth={1.75} />
                            <span>Revogar</span>
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {activeModal !== null && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
        >
          <div className="w-full max-w-lg rounded-md border border-white/[0.08] bg-[#13161C] text-xs">
            <div className="flex items-start justify-between gap-3 border-b border-white/[0.08] bg-[#0E1014] px-5 py-3.5">
              <div>
                <h3 className="text-sm font-semibold text-zinc-100">
                  {activeModal.kind === "approve" && "Aprovar Regra Camada 1"}
                  {activeModal.kind === "renew" && "Renovar TTL da Regra"}
                  {activeModal.kind === "spike" && "Ajustar Parâmetros de Spike"}
                  {activeModal.kind === "revoke" && "Revogar Regra Aprendida"}
                </h3>
                <p className="mt-0.5 text-zinc-400">{activeModal.rule.rule_name}</p>
              </div>
              <button
                type="button"
                disabled={isSubmitting}
                onClick={() => setActiveModal(null)}
                aria-label="Fechar modal"
                className="rounded border border-white/[0.08] bg-[#13161C] p-1 text-zinc-400 hover:bg-[#1A1E26] hover:text-zinc-100"
              >
                <X className="h-4 w-4" strokeWidth={1.75} />
              </button>
            </div>

            <form
              onSubmit={(event) => void handleModalSubmit(event)}
              className="space-y-4 p-5"
            >
              {modalError && (
                <div
                  role="alert"
                  className="rounded border border-red-500/25 bg-red-500/10 p-3 text-red-300"
                >
                  {modalError}
                </div>
              )}

              {(activeModal.kind === "approve" || activeModal.kind === "renew") && (
                <div>
                  <span className="block text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                    TTL Obrigatório
                  </span>
                  <div className="mt-2 grid grid-cols-3 gap-2">
                    {TTL_CHOICES.map((days) => (
                      <button
                        key={days}
                        type="button"
                        onClick={() => setTtlChoice(days)}
                        className={`rounded border py-2 font-mono font-semibold tabular-nums transition ${
                          ttlChoice === days
                            ? "border-emerald-500/50 bg-emerald-500/15 text-emerald-300"
                            : "border-white/[0.08] bg-[#09090B] text-zinc-400 hover:text-zinc-200"
                        }`}
                      >
                        {days} dias
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {activeModal.kind === "spike" && (
                <div className="grid gap-3 sm:grid-cols-3">
                  <div>
                    <label
                      htmlFor="spike-baseline"
                      className="block text-[11px] font-medium uppercase tracking-wider text-zinc-400"
                    >
                      Baseline / hora
                    </label>
                    <input
                      id="spike-baseline"
                      type="number"
                      min={1}
                      value={baselineInput}
                      onChange={(event) => setBaselineInput(event.target.value)}
                      className="mt-1 w-full rounded border border-white/[0.08] bg-[#09090B] px-3 py-2 font-mono text-zinc-100 focus:border-emerald-500 focus:outline-none"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="spike-mult"
                      className="block text-[11px] font-medium uppercase tracking-wider text-zinc-400"
                    >
                      Multiplicador (x)
                    </label>
                    <input
                      id="spike-mult"
                      type="number"
                      min={1.5}
                      max={50}
                      step={0.1}
                      value={multiplierInput}
                      onChange={(event) => setMultiplierInput(event.target.value)}
                      className="mt-1 w-full rounded border border-white/[0.08] bg-[#09090B] px-3 py-2 font-mono text-zinc-100 focus:border-emerald-500 focus:outline-none"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="spike-min-abs"
                      className="block text-[11px] font-medium uppercase tracking-wider text-zinc-400"
                    >
                      Mínimo absoluto
                    </label>
                    <input
                      id="spike-min-abs"
                      type="number"
                      min={5}
                      value={minAbsoluteInput}
                      onChange={(event) => setMinAbsoluteInput(event.target.value)}
                      className="mt-1 w-full rounded border border-white/[0.08] bg-[#09090B] px-3 py-2 font-mono text-zinc-100 focus:border-emerald-500 focus:outline-none"
                    />
                  </div>
                </div>
              )}

              <div>
                <label
                  htmlFor="rule-modal-justification"
                  className="block text-[11px] font-medium uppercase tracking-wider text-zinc-400"
                >
                  {activeModal.kind === "revoke"
                    ? "Justificativa da revogação (mín. 10 caracteres)"
                    : "Observação de auditoria (opcional)"}
                </label>
                <textarea
                  id="rule-modal-justification"
                  rows={3}
                  value={modalJustification}
                  disabled={isSubmitting}
                  onChange={(event) => setModalJustification(event.target.value)}
                  placeholder="Registre o motivo técnico desta decisão..."
                  className="mt-1.5 w-full rounded border border-white/[0.08] bg-[#09090B] px-3 py-2 text-zinc-100 placeholder:text-zinc-500 focus:border-emerald-500 focus:outline-none"
                />
              </div>

              <div className="flex justify-end gap-2 border-t border-white/[0.08] pt-4">
                <button
                  type="button"
                  disabled={isSubmitting}
                  onClick={() => setActiveModal(null)}
                  className="rounded border border-white/[0.08] bg-[#1A1E26] px-3.5 py-1.5 font-medium text-zinc-300 hover:text-zinc-100"
                >
                  Cancelar
                </button>
                <button
                  type="submit"
                  disabled={isSubmitting}
                  className="rounded bg-[#10B981] px-3.5 py-1.5 font-semibold text-zinc-950 transition hover:bg-[#059669] disabled:opacity-50"
                >
                  {isSubmitting ? "Salvando..." : "Confirmar"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
