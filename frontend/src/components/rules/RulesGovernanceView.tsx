"use client";

import { useCallback, useEffect, useState } from "react";

import {
  formatTimestampPtBr,
  SourceToolBadge,
  TtlRemainingBadge,
} from "@/components/alerts/AlertBadges";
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

const STATUS_META: Record<LearnedRuleStatus, { label: string; badgeClass: string }> = {
  pending_approval: {
    label: "Aguardando Aprovação N2",
    badgeClass: "border-amber-500/40 bg-amber-500/15 text-amber-200",
  },
  active: {
    label: "Ativa",
    badgeClass: "border-emerald-500/40 bg-emerald-500/15 text-emerald-200",
  },
  expired: {
    label: "TTL Expirado",
    badgeClass: "border-orange-500/40 bg-orange-500/15 text-orange-200",
  },
  revoked: {
    label: "Revogada",
    badgeClass: "border-severity-critical/50 bg-severity-critical/15 text-red-200",
  },
};

const ROLE_OPTIONS: ReadonlyArray<{ value: GovernanceRole; label: string }> = [
  { value: "soc_analyst_n2", label: "Analista N2 (Aprovador)" },
  { value: "detection_engineer", label: "Detection Engineer" },
  { value: "admin", label: "Admin SOC" },
  { value: "soc_analyst_n1", label: "Analista N1 (Somente Leitura / 403)" },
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

  return (
    <div className="space-y-6">
      {/* Status counters */}
      <section className="grid gap-3 sm:grid-cols-4">
        {(
          [
            "pending_approval",
            "active",
            "expired",
            "revoked",
          ] as const
        ).map((statusKey) => (
          <button
            key={statusKey}
            type="button"
            onClick={() =>
              setStatusFilter((prev) => (prev === statusKey ? "" : statusKey))
            }
            className={`rounded-lg border p-4 text-left transition ${
              statusFilter === statusKey
                ? "border-sky-400 bg-sky-500/10"
                : "border-soc-border bg-soc-surface hover:border-soc-muted"
            }`}
          >
            <p className="text-xs text-soc-muted">{STATUS_META[statusKey].label}</p>
            <p className="mt-1 font-mono text-2xl font-bold text-white">
              {counts[statusKey] ?? 0}
            </p>
          </button>
        ))}
      </section>

      {/* Filters & RBAC actor context */}
      <section className="rounded-lg border border-soc-border bg-soc-surface p-4">
        <div className="grid gap-3 lg:grid-cols-5">
          <div>
            <label htmlFor="rules-status" className="block text-xs text-soc-muted">
              Status
            </label>
            <select
              id="rules-status"
              value={statusFilter}
              onChange={(event) =>
                setStatusFilter(event.target.value as LearnedRuleStatus | "")
              }
              className="mt-1 w-full rounded-md border border-soc-border bg-soc-bg px-3 py-2 text-xs text-white"
            >
              <option value="">Todos os status</option>
              <option value="pending_approval">Aguardando Aprovação N2</option>
              <option value="active">Ativas</option>
              <option value="expired">Expiradas</option>
              <option value="revoked">Revogadas</option>
            </select>
          </div>

          <div>
            <label htmlFor="rules-source" className="block text-xs text-soc-muted">
              Ferramenta Origem
            </label>
            <select
              id="rules-source"
              value={sourceFilter}
              onChange={(event) =>
                setSourceFilter(event.target.value as SourceTool | "")
              }
              className="mt-1 w-full rounded-md border border-soc-border bg-soc-bg px-3 py-2 text-xs text-white"
            >
              <option value="">Todas as ferramentas</option>
              <option value="qradar">QRadar</option>
              <option value="trend_vision_one">Trend Vision One</option>
              <option value="wazuh">Wazuh</option>
            </select>
          </div>

          <form
            onSubmit={(event) => {
              event.preventDefault();
              setAppliedSearch(searchInput);
            }}
            className="lg:col-span-2"
          >
            <label htmlFor="rules-search" className="block text-xs text-soc-muted">
              Buscar por nome ou fingerprint SHA-256
            </label>
            <div className="mt-1 flex gap-2">
              <input
                id="rules-search"
                type="text"
                value={searchInput}
                onChange={(event) => setSearchInput(event.target.value)}
                placeholder="Ex.: wazuh:99010 ou scanner..."
                className="w-full rounded-md border border-soc-border bg-soc-bg px-3 py-2 text-xs text-white"
              />
              <button
                type="submit"
                className="rounded-md border border-sky-500/40 bg-sky-500/20 px-3 py-2 text-xs font-semibold text-sky-200 hover:bg-sky-500/30"
              >
                Filtrar
              </button>
            </div>
          </form>

          <div>
            <label htmlFor="rules-role" className="block text-xs text-soc-muted">
              Papel RBAC Ativo
            </label>
            <select
              id="rules-role"
              value={actorRole}
              onChange={(event) =>
                setActorRole(event.target.value as GovernanceRole)
              }
              className="mt-1 w-full rounded-md border border-soc-border bg-soc-bg px-3 py-2 text-xs text-white"
            >
              {ROLE_OPTIONS.map((option) => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </select>
          </div>
        </div>
      </section>

      {feedback && (
        <div
          role="status"
          className={`rounded-lg border px-4 py-3 text-xs font-medium ${
            feedback.kind === "success"
              ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
              : "border-severity-critical/50 bg-severity-critical/10 text-red-200"
          }`}
        >
          {feedback.message}
        </div>
      )}

      {state.kind === "loading" && (
        <div
          aria-live="polite"
          className="rounded-lg border border-soc-border bg-soc-surface p-8 text-center text-sm text-soc-muted"
        >
          Carregando regras aprendidas da Camada 1...
        </div>
      )}

      {state.kind === "error" && (
        <div
          role="alert"
          className="rounded-lg border border-severity-critical/50 bg-severity-critical/10 p-6 text-xs"
        >
          <p className="font-semibold text-red-200">
            Falha ao consultar governança de regras aprendidas
          </p>
          <p className="mt-1 text-red-100/90">{state.message}</p>
          <button
            type="button"
            onClick={reloadRules}
            className="mt-3 rounded border border-red-400/50 bg-red-500/20 px-3 py-1.5 font-semibold text-red-100 hover:bg-red-500/30"
          >
            Tentar novamente
          </button>
        </div>
      )}

      {state.kind === "ready" && state.data.items.length === 0 && (
        <div className="rounded-lg border border-soc-border bg-soc-surface p-8 text-center text-xs text-soc-muted">
          Nenhuma regra aprendida encontrada para os filtros atuais. Candidatas surgem
          automaticamente após 3 fechamentos consistentes de falsos positivos ou eventos
          benignos sem conflitos de verdadeiro positivo.
        </div>
      )}

      {state.kind === "ready" && state.data.items.length > 0 && (
        <div className="space-y-3">
          {state.data.items.map((rule) => {
            const statusMeta = STATUS_META[rule.status];
            const isPending = rule.status === "pending_approval";
            const canRenew = rule.status === "active" || rule.status === "expired";
            const canEditSpike = rule.status !== "revoked";
            const canRevoke = rule.status !== "revoked";

            return (
              <article
                key={rule.id}
                className="rounded-lg border border-soc-border bg-soc-surface p-5 text-xs"
              >
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`inline-flex items-center rounded border px-2 py-0.5 font-medium ${statusMeta.badgeClass}`}
                      >
                        {statusMeta.label}
                      </span>
                      <SourceToolBadge source={rule.source_tool} />
                      <TtlRemainingBadge
                        days={rule.ttl_remaining_days}
                        expiresAt={rule.expires_at}
                      />
                      <span className="rounded border border-soc-border bg-soc-bg px-2 py-0.5 font-mono text-[11px] text-soc-muted">
                        TTL configurado: {rule.ttl_days}d
                      </span>
                    </div>

                    <h3 className="text-sm font-semibold text-white">{rule.rule_name}</h3>
                    <p className="font-mono text-[11px] text-soc-muted">
                      Fingerprint: {rule.fingerprint_hash}
                    </p>
                  </div>

                  <div className="flex flex-wrap gap-2">
                    {isPending && (
                      <button
                        type="button"
                        onClick={() => openModal({ kind: "approve", rule })}
                        className="rounded border border-emerald-500/50 bg-emerald-500/20 px-3 py-1.5 font-semibold text-emerald-200 hover:bg-emerald-500/30"
                      >
                        Aprovar Regra
                      </button>
                    )}
                    {canRenew && (
                      <button
                        type="button"
                        onClick={() => openModal({ kind: "renew", rule })}
                        className="rounded border border-sky-500/50 bg-sky-500/20 px-3 py-1.5 font-semibold text-sky-200 hover:bg-sky-500/30"
                      >
                        Renovar TTL
                      </button>
                    )}
                    {canEditSpike && (
                      <button
                        type="button"
                        onClick={() => openModal({ kind: "spike", rule })}
                        className="rounded border border-amber-500/50 bg-amber-500/15 px-3 py-1.5 font-semibold text-amber-200 hover:bg-amber-500/25"
                      >
                        Configurar Spike
                      </button>
                    )}
                    {canRevoke && (
                      <button
                        type="button"
                        onClick={() => openModal({ kind: "revoke", rule })}
                        className="rounded border border-severity-critical/50 bg-severity-critical/15 px-3 py-1.5 font-semibold text-red-200 hover:bg-severity-critical/25"
                      >
                        Revogar
                      </button>
                    )}
                  </div>
                </div>

                <div className="mt-4 grid gap-3 border-t border-soc-border pt-3 sm:grid-cols-4">
                  <div>
                    <p className="text-soc-muted">Hits / Spikes</p>
                    <p className="mt-0.5 font-mono font-semibold text-white">
                      {rule.hit_count} supressões • {rule.spike_count} spikes
                    </p>
                  </div>
                  <div>
                    <p className="text-soc-muted">Parâmetros de Spike</p>
                    <p className="mt-0.5 font-mono text-white">
                      {rule.baseline_count_per_hour}/h • {rule.spike_multiplier}x • mín.{" "}
                      {rule.spike_min_absolute}
                    </p>
                  </div>
                  <div>
                    <p className="text-soc-muted">Proposta / Aprovação</p>
                    <p className="mt-0.5 text-white">
                      {rule.created_by_username ?? rule.created_by}
                      {rule.approved_by_username
                        ? ` → ${rule.approved_by_username}`
                        : ""}
                    </p>
                  </div>
                  <div>
                    <p className="text-soc-muted">Atualizada em</p>
                    <p className="mt-0.5 font-mono text-white">
                      {formatTimestampPtBr(rule.updated_at)}
                    </p>
                  </div>
                </div>

                <p className="mt-3 rounded border border-soc-border/70 bg-soc-bg/60 p-2.5 text-soc-text">
                  <span className="font-semibold text-soc-muted">Justificativa padrão: </span>
                  {rule.justification_template}
                </p>
              </article>
            );
          })}
        </div>
      )}

      {/* Governance Modal */}
      {activeModal !== null && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
        >
          <div className="w-full max-w-lg rounded-lg border border-soc-border bg-soc-surface p-6 text-xs">
            <h3 className="text-base font-bold text-white">
              {activeModal.kind === "approve" && "Aprovar Regra Camada 1"}
              {activeModal.kind === "renew" && "Renovar TTL da Regra"}
              {activeModal.kind === "spike" && "Ajustar Parâmetros de Spike"}
              {activeModal.kind === "revoke" && "Revogar Regra Aprendida"}
            </h3>
            <p className="mt-1 text-soc-muted">{activeModal.rule.rule_name}</p>

            {modalError && (
              <div
                role="alert"
                className="mt-3 rounded border border-severity-critical/50 bg-severity-critical/15 p-3 text-red-200"
              >
                {modalError}
              </div>
            )}

            <form
              onSubmit={(event) => void handleModalSubmit(event)}
              className="mt-4 space-y-4"
            >
              {(activeModal.kind === "approve" || activeModal.kind === "renew") && (
                <div>
                  <span className="block font-semibold text-white">
                    Selecione o TTL obrigatório
                  </span>
                  <div className="mt-2 grid grid-cols-3 gap-2">
                    {TTL_CHOICES.map((days) => (
                      <button
                        key={days}
                        type="button"
                        onClick={() => setTtlChoice(days)}
                        className={`rounded border py-2 font-mono font-semibold transition ${
                          ttlChoice === days
                            ? "border-emerald-400 bg-emerald-500/20 text-emerald-200"
                            : "border-soc-border bg-soc-bg text-soc-muted hover:text-white"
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
                      className="block font-semibold text-white"
                    >
                      Baseline / hora
                    </label>
                    <input
                      id="spike-baseline"
                      type="number"
                      min={1}
                      value={baselineInput}
                      onChange={(event) => setBaselineInput(event.target.value)}
                      className="mt-1 w-full rounded border border-soc-border bg-soc-bg px-3 py-2 text-white"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="spike-mult"
                      className="block font-semibold text-white"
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
                      className="mt-1 w-full rounded border border-soc-border bg-soc-bg px-3 py-2 text-white"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="spike-min-abs"
                      className="block font-semibold text-white"
                    >
                      Mínimo absoluto
                    </label>
                    <input
                      id="spike-min-abs"
                      type="number"
                      min={5}
                      value={minAbsoluteInput}
                      onChange={(event) => setMinAbsoluteInput(event.target.value)}
                      className="mt-1 w-full rounded border border-soc-border bg-soc-bg px-3 py-2 text-white"
                    />
                  </div>
                </div>
              )}

              <div>
                <label
                  htmlFor="rule-modal-justification"
                  className="block font-semibold text-white"
                >
                  {activeModal.kind === "revoke"
                    ? "Justificativa da revogação (mín. 10 caracteres)"
                    : "Observação para trilha de auditoria (opcional)"}
                </label>
                <textarea
                  id="rule-modal-justification"
                  rows={3}
                  value={modalJustification}
                  disabled={isSubmitting}
                  onChange={(event) => setModalJustification(event.target.value)}
                  placeholder="Registre o motivo técnico desta decisão..."
                  className="mt-1 w-full rounded border border-soc-border bg-soc-bg px-3 py-2 text-white"
                />
              </div>

              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  disabled={isSubmitting}
                  onClick={() => setActiveModal(null)}
                  className="rounded border border-soc-border bg-soc-bg px-4 py-2 font-semibold text-soc-muted hover:text-white"
                >
                  Cancelar
                </button>
                <button
                  type="submit"
                  disabled={isSubmitting}
                  className="rounded border border-sky-500/50 bg-sky-500/20 px-4 py-2 font-semibold text-sky-200 hover:bg-sky-500/30 disabled:opacity-50"
                >
                  {isSubmitting ? "Salvando..." : "Confirmar Ação"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
