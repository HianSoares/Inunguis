"use client";

import { FlaskConical, Play, RefreshCw, ShieldAlert, Workflow } from "lucide-react";
import Link from "next/link";
import { useCallback, useEffect, useState } from "react";

import {
  formatRelativeTimePtBr,
  formatTimestampPtBr,
  RiskScoreBar,
  SeverityBadge,
  SourceToolBadge,
} from "@/components/alerts/AlertBadges";
import { EmptyState } from "@/components/ui/EmptyState";
import { TableSkeleton } from "@/components/ui/TableSkeleton";
import { ApiClientError } from "@/lib/api-client";
import { fetchPlaybookRuns, fetchPlaybooks, simulatePlaybook } from "@/lib/playbooks-api";
import type {
  PlaybookListResponse,
  PlaybookRunItem,
  PlaybookRunStatus,
  PlaybookSimulationResponse,
} from "@/types/playbooks";

type ConsoleState =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; catalog: PlaybookListResponse; runs: PlaybookRunItem[]; totalRuns: number };

const RUN_STATUS_STYLES: Record<PlaybookRunStatus, string> = {
  success: "border-emerald-500/25 bg-emerald-500/10 text-emerald-400",
  simulated: "border-sky-500/25 bg-sky-500/10 text-sky-400",
  failed: "border-red-500/30 bg-red-500/10 text-red-400",
  skipped: "border-zinc-500/25 bg-zinc-500/10 text-zinc-400",
};

const RUN_STATUS_LABELS: Record<PlaybookRunStatus, string> = {
  success: "Sucesso",
  simulated: "Simulado",
  failed: "Falhou",
  skipped: "Ignorado",
};

function formatConditionValue(val: unknown): string {
  if (Array.isArray(val)) {
    return `[${val.map((item) => String(item)).join(", ")}]`;
  }
  return String(val);
}

export function PlaybooksConsoleView() {
  const [state, setState] = useState<ConsoleState>({ kind: "loading" });
  const [reloadTick, setReloadTick] = useState<number>(0);
  const [simulatingId, setSimulatingId] = useState<string | null>(null);
  const [simulationResult, setSimulationResult] = useState<PlaybookSimulationResponse | null>(null);
  const [simulationError, setSimulationError] = useState<string | null>(null);

  const triggerReload = useCallback((): void => {
    setState({ kind: "loading" });
    setReloadTick((prev) => prev + 1);
  }, []);

  useEffect(() => {
    const controller = new AbortController();

    async function loadAll(): Promise<void> {
      try {
        const [catalog, runsRes] = await Promise.all([
          fetchPlaybooks(controller.signal),
          fetchPlaybookRuns(25, 0, controller.signal),
        ]);
        if (controller.signal.aborted) {
          return;
        }
        setState({
          kind: "ready",
          catalog,
          runs: runsRes.items,
          totalRuns: runsRes.total,
        });
      } catch (err: unknown) {
        if (controller.signal.aborted) {
          return;
        }
        setState({
          kind: "error",
          message:
            err instanceof ApiClientError
              ? err.message
              : "Falha ao carregar motor de playbooks.",
        });
      }
    }

    void loadAll();
    return () => controller.abort();
  }, [reloadTick]);

  const handleSimulate = async (playbookId: string): Promise<void> => {
    setSimulatingId(playbookId);
    setSimulationError(null);
    try {
      const sim = await simulatePlaybook(playbookId, 7);
      setSimulationResult(sim);
      setReloadTick((prev) => prev + 1);
    } catch (err: unknown) {
      setSimulationError(
        err instanceof ApiClientError
          ? err.message
          : "Não foi possível executar simulação dry-run.",
      );
    } finally {
      setSimulatingId(null);
    }
  };

  if (state.kind === "loading") {
    return <TableSkeleton rows={6} cols={5} />;
  }

  if (state.kind === "error") {
    return (
      <div
        role="alert"
        className="rounded-md border border-red-500/25 bg-red-500/10 p-4 text-xs"
      >
        <p className="font-semibold text-red-300">Erro ao carregar Playbooks</p>
        <p className="mt-1 text-red-200/80">{state.message}</p>
        <button
          type="button"
          onClick={triggerReload}
          className="mt-3 inline-flex items-center gap-1.5 rounded border border-red-500/30 bg-red-500/15 px-3 py-1 font-medium text-red-200 hover:bg-red-500/25"
        >
          <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />
          <span>Tentar novamente</span>
        </button>
      </div>
    );
  }

  const { catalog, runs, totalRuns } = state;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-white/[0.08] bg-[#13161C] px-4 py-3 text-xs">
        <div className="flex flex-wrap items-center gap-2.5">
          <Workflow className="h-4 w-4 text-emerald-400" strokeWidth={1.75} />
          <span className="font-semibold text-zinc-100">Estado do Motor</span>
          <span
            className={`rounded border px-2 py-0.5 font-mono text-[11px] font-medium ${
              catalog.playbooks_enabled
                ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-400"
                : "border-zinc-500/25 bg-zinc-500/10 text-zinc-400"
            }`}
          >
            {catalog.playbooks_enabled ? "PLAYBOOKS ATIVO" : "PLAYBOOKS DESLIGADO"}
          </span>
          <span
            className={`rounded border px-2 py-0.5 font-mono text-[11px] font-medium ${
              catalog.playbooks_dry_run
                ? "border-sky-500/25 bg-sky-500/10 text-sky-400"
                : "border-amber-500/30 bg-amber-500/10 text-amber-300"
            }`}
          >
            {catalog.playbooks_dry_run ? "DRY-RUN ATIVO" : "EXECUÇÃO LIVE"}
          </span>
        </div>

        <button
          type="button"
          onClick={triggerReload}
          className="inline-flex items-center gap-1.5 rounded border border-white/[0.08] bg-[#1A1E26] px-2.5 py-1 text-xs font-medium text-zinc-300 transition hover:text-zinc-100"
        >
          <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />
          <span>Atualizar</span>
        </button>
      </div>

      {simulationError && (
        <div
          role="alert"
          className="rounded-md border border-red-500/25 bg-red-500/10 px-4 py-2.5 text-xs text-red-300"
        >
          {simulationError}
        </div>
      )}

      {simulationResult && (
        <section
          aria-label="Resultado da Simulação Dry-Run"
          className="rounded-md border border-sky-500/25 bg-[#13161C] p-4 text-xs"
        >
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <div className="flex items-center gap-2">
                <FlaskConical className="h-4 w-4 text-sky-400" strokeWidth={1.75} />
                <h3 className="font-semibold text-zinc-100">
                  Simulação Dry-Run · {simulationResult.playbook_name}
                </h3>
                <span className="rounded border border-sky-500/25 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[10px] text-sky-300">
                  últimos {simulationResult.days}d
                </span>
              </div>
              <p className="mt-1 text-zinc-400">
                <span className="font-mono font-semibold tabular-nums text-zinc-100">
                  {simulationResult.matched_count}
                </span>{" "}
                de{" "}
                <span className="font-mono tabular-nums text-zinc-300">
                  {simulationResult.scanned_alerts}
                </span>{" "}
                alertas teriam dado match. Ações planejadas:{" "}
                <span className="font-mono text-zinc-200">
                  {simulationResult.planned_actions.join(", ") || "nenhuma"}
                </span>
              </p>
            </div>
            <button
              type="button"
              onClick={() => setSimulationResult(null)}
              className="rounded border border-white/[0.08] bg-[#1A1E26] px-2 py-1 text-[11px] text-zinc-400 hover:text-zinc-200"
            >
              Fechar
            </button>
          </div>

          {simulationResult.matched_alerts.length > 0 && (
            <div className="mt-3 max-h-60 overflow-y-auto rounded border border-white/[0.08] bg-[#09090B]">
              <table className="min-w-full divide-y divide-white/[0.06] text-left text-xs">
                <thead className="bg-[#0E1014] text-[10px] uppercase tracking-wider text-zinc-500">
                  <tr>
                    <th className="px-3 py-2 font-medium">Alerta</th>
                    <th className="px-3 py-2 font-medium">Fonte</th>
                    <th className="px-3 py-2 font-medium">Severidade</th>
                    <th className="px-3 py-2 font-medium">Score</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.06]">
                  {simulationResult.matched_alerts.map((match) => (
                    <tr key={match.alert_id} className="hover:bg-[#13161C]">
                      <td className="px-3 py-2">
                        <Link
                          href={`/inbox/${encodeURIComponent(match.alert_id)}`}
                          className="font-medium text-zinc-100 hover:text-emerald-400"
                        >
                          {match.title}
                        </Link>
                        <p className="font-mono text-[10px] text-zinc-500">
                          {match.external_alert_id}
                        </p>
                      </td>
                      <td className="px-3 py-2">
                        <SourceToolBadge source={match.source_tool} />
                      </td>
                      <td className="px-3 py-2">
                        <SeverityBadge severity={match.severity} />
                      </td>
                      <td className="px-3 py-2">
                        <RiskScoreBar score={match.risk_score} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {catalog.items.length === 0 ? (
        <EmptyState
          title="Nenhum playbook carregado"
          description="Adicione definições .yml/.json em app/playbooks/definitions no backend."
        />
      ) : (
        <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
          {catalog.items.map((pb) => {
            const isSimulating = simulatingId === pb.id;
            const statusBadgeClass = !pb.enabled
              ? "border-zinc-500/25 bg-zinc-500/10 text-zinc-400"
              : catalog.playbooks_dry_run
                ? "border-sky-500/25 bg-sky-500/10 text-sky-400"
                : "border-emerald-500/25 bg-emerald-500/10 text-emerald-400";
            const statusLabel = !pb.enabled
              ? "Desligado"
              : catalog.playbooks_dry_run
                ? "Dry-Run"
                : "Ativo";

            return (
              <article
                key={pb.id}
                className="flex flex-col justify-between rounded-md border border-white/[0.08] bg-[#13161C] p-4 text-xs"
              >
                <div className="space-y-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <h2 className="truncate text-sm font-semibold text-zinc-100">{pb.name}</h2>
                      <p className="mt-0.5 font-mono text-[10px] text-zinc-500">
                        {pb.id} · {pb.trigger}
                      </p>
                    </div>
                    <span
                      className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium ${statusBadgeClass}`}
                    >
                      {statusLabel}
                    </span>
                  </div>

                  {pb.description && <p className="text-zinc-400">{pb.description}</p>}

                  <div className="rounded border border-white/[0.06] bg-[#09090B] p-2.5">
                    <p className="text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
                      Condições (AND)
                    </p>
                    <ul className="mt-1 space-y-0.5 font-mono text-[11px] text-zinc-300">
                      {pb.conditions.map((cond, idx) => (
                        <li key={`${pb.id}-c-${idx}`}>
                          {cond.field} <span className="text-emerald-400">{cond.operator}</span>{" "}
                          {formatConditionValue(cond.value)}
                        </li>
                      ))}
                    </ul>
                  </div>

                  <div>
                    <p className="text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
                      Ações Declaradas
                    </p>
                    <div className="mt-1 flex flex-wrap gap-1">
                      {pb.actions.map((act, idx) => (
                        <span
                          key={`${pb.id}-a-${idx}`}
                          className="rounded border border-white/[0.08] bg-[#09090B] px-1.5 py-0.5 font-mono text-[10px] text-zinc-300"
                        >
                          {act.type}
                        </span>
                      ))}
                    </div>
                  </div>
                </div>

                <div className="mt-3 flex items-center justify-between border-t border-white/[0.06] pt-3">
                  <span className="font-mono text-[11px] tabular-nums text-zinc-500">
                    {pb.total_runs} execuções
                  </span>
                  <button
                    type="button"
                    disabled={isSimulating}
                    onClick={() => void handleSimulate(pb.id)}
                    className="inline-flex items-center gap-1.5 rounded border border-white/[0.08] bg-[#1A1E26] px-2.5 py-1 text-xs font-medium text-zinc-200 transition hover:border-sky-500/40 hover:text-sky-300 disabled:opacity-50"
                  >
                    <Play className="h-3 w-3" strokeWidth={1.75} />
                    <span>{isSimulating ? "Simulando..." : "Simular (7d)"}</span>
                  </button>
                </div>
              </article>
            );
          })}
        </div>
      )}

      <section className="rounded-md border border-white/[0.08] bg-[#13161C] p-4">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-zinc-400" strokeWidth={1.75} />
            <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-200">
              Histórico de Execuções (playbook_runs)
            </h3>
          </div>
          <span className="font-mono text-[11px] tabular-nums text-zinc-500">
            {totalRuns} registros
          </span>
        </div>

        {runs.length === 0 ? (
          <p className="mt-3 rounded border border-white/[0.08] bg-[#09090B] p-3 text-xs text-zinc-400">
            Nenhuma execução ou simulação registrada até o momento.
          </p>
        ) : (
          <div className="mt-3 overflow-x-auto rounded border border-white/[0.08] bg-[#09090B]">
            <table className="min-w-full divide-y divide-white/[0.06] text-left text-xs">
              <thead className="bg-[#0E1014] text-[10px] uppercase tracking-wider text-zinc-500">
                <tr>
                  <th className="px-3 py-2 font-medium">Playbook</th>
                  <th className="px-3 py-2 font-medium">Modo</th>
                  <th className="px-3 py-2 font-medium">Status</th>
                  <th className="px-3 py-2 font-medium">Ator</th>
                  <th className="px-3 py-2 font-medium">Executado</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06]">
                {runs.map((run) => (
                  <tr key={run.id} className="hover:bg-[#13161C]">
                    <td className="px-3 py-2">
                      <span className="font-medium text-zinc-100">{run.playbook_name}</span>
                      <p className="font-mono text-[10px] text-zinc-500">{run.playbook_id}</p>
                    </td>
                    <td className="px-3 py-2">
                      <span
                        className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${
                          run.dry_run
                            ? "border-sky-500/25 bg-sky-500/10 text-sky-400"
                            : "border-amber-500/25 bg-amber-500/10 text-amber-300"
                        }`}
                      >
                        {run.dry_run ? "dry-run" : "live"}
                      </span>
                    </td>
                    <td className="px-3 py-2">
                      <span
                        className={`rounded border px-1.5 py-0.5 text-[10px] font-medium ${RUN_STATUS_STYLES[run.status]}`}
                      >
                        {RUN_STATUS_LABELS[run.status]}
                      </span>
                    </td>
                    <td className="px-3 py-2 font-mono text-zinc-400">{run.executed_by}</td>
                    <td
                      title={formatTimestampPtBr(run.executed_at)}
                      className="px-3 py-2 font-mono tabular-nums text-zinc-400"
                    >
                      {formatRelativeTimePtBr(run.executed_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
