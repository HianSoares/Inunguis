"use client";

import { BrainCircuit, RefreshCw } from "lucide-react";
import Link from "next/link";
import { useCallback, useEffect, useState } from "react";

import {
  CLASSIFICATION_LABELS,
  formatRelativeTimePtBr,
  formatTimestampPtBr,
  RiskScoreBar,
  SeverityBadge,
  SourceToolBadge,
} from "@/components/alerts/AlertBadges";
import { fetchSimilarAlerts } from "@/lib/alerts-api";
import { ApiClientError } from "@/lib/api-client";
import type { SimilarAlertsResponse, TriageClassification } from "@/types/alerts";

interface SocMemoryPanelProps {
  alertId: string;
  contextLabel?: string;
  refreshKey?: number;
  limit?: number;
  minSimilarity?: number;
}

type MemoryState =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; data: SimilarAlertsResponse };

const CLASSIFICATION_BADGE_CLASSES: Record<TriageClassification, string> = {
  true_positive: "border-red-500/25 bg-red-500/10 text-red-400",
  benign_expected: "border-emerald-500/25 bg-emerald-500/10 text-emerald-400",
  false_positive: "border-amber-500/25 bg-amber-500/10 text-amber-400",
  inconclusive: "border-zinc-500/25 bg-zinc-500/10 text-zinc-400",
};

function formatSimilarityPercent(score: number): string {
  const clamped = Math.min(1, Math.max(0, score));
  const formatted = new Intl.NumberFormat("pt-BR", {
    minimumFractionDigits: 1,
    maximumFractionDigits: 1,
  }).format(clamped * 100);
  return `${formatted}%`;
}

function getSimilarityBadgeClass(score: number): string {
  if (score >= 0.88) {
    return "border-emerald-500/25 bg-emerald-500/10 text-emerald-400";
  }
  if (score >= 0.7) {
    return "border-sky-500/25 bg-sky-500/10 text-sky-400";
  }
  return "border-zinc-500/25 bg-zinc-500/10 text-zinc-400";
}

export function SocMemoryPanel({
  alertId,
  contextLabel,
  refreshKey = 0,
  limit = 5,
  minSimilarity = 0.5,
}: SocMemoryPanelProps) {
  const [state, setState] = useState<MemoryState>({ kind: "loading" });
  const [reloadTick, setReloadTick] = useState<number>(0);

  const retryLoad = useCallback((): void => {
    setState({ kind: "loading" });
    setReloadTick((prev) => prev + 1);
  }, []);

  useEffect(() => {
    const controller = new AbortController();

    async function loadSimilarAlerts(): Promise<void> {
      setState({ kind: "loading" });
      try {
        const data = await fetchSimilarAlerts(
          alertId,
          { limit, min_similarity: minSimilarity },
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
            : "Não foi possível consultar a Memória do SOC para este alerta.";
        setState({ kind: "error", message });
      }
    }

    void loadSimilarAlerts();
    return () => {
      controller.abort();
    };
  }, [alertId, limit, minSimilarity, refreshKey, reloadTick]);

  return (
    <section
      aria-label="Memória do SOC"
      className="rounded-md border border-white/[0.08] bg-[#13161C] p-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <BrainCircuit className="h-4 w-4 text-emerald-400" strokeWidth={1.75} />
            <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-200">
              Casos Similares · pgvector
            </h3>
            <span className="rounded border border-white/[0.08] bg-[#09090B] px-1.5 py-0.5 font-mono text-[10px] text-zinc-400">
              {state.kind === "ready" && state.data.match_type === "heuristic"
                ? "Fallback heurístico"
                : "pgvector HNSW"}
            </span>
          </div>
          <p className="mt-1 text-xs text-zinc-400">
            {contextLabel
              ? `${contextLabel} — histórico encerrado por similaridade semântica.`
              : "Alertas encerrados mais próximos para referência rápida N1/N2."}
          </p>
        </div>

        {state.kind === "ready" && state.data.layer2_soft_reduction_eligible && (
          <span className="inline-flex items-center rounded border border-emerald-500/25 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] font-medium tabular-nums text-emerald-400">
            Camada 2: -15 suave ({state.data.matching_benign_count} precedentes ≥ 88%)
          </span>
        )}
      </div>

      {state.kind === "loading" && (
        <div
          aria-live="polite"
          className="mt-3 rounded border border-white/[0.08] bg-[#09090B] p-3 text-xs text-zinc-400"
        >
          Consultando vetores históricos na Memória do SOC...
        </div>
      )}

      {state.kind === "error" && (
        <div
          role="alert"
          className="mt-3 rounded border border-red-500/25 bg-red-500/10 p-3 text-xs"
        >
          <p className="font-semibold text-red-300">Falha ao consultar precedentes</p>
          <p className="mt-1 text-red-200/80">{state.message}</p>
          <button
            type="button"
            onClick={retryLoad}
            className="mt-2.5 inline-flex items-center gap-1.5 rounded border border-red-500/30 bg-red-500/15 px-2.5 py-1 text-[11px] font-medium text-red-200 hover:bg-red-500/25"
          >
            <RefreshCw className="h-3 w-3" strokeWidth={1.75} />
            <span>Tentar novamente</span>
          </button>
        </div>
      )}

      {state.kind === "ready" && state.data.items.length === 0 && (
        <div className="mt-3 rounded border border-white/[0.08] bg-[#09090B] p-3 text-xs text-zinc-400">
          Nenhum alerta encerrado atingiu similaridade mínima de{" "}
          <span className="font-mono tabular-nums text-zinc-200">
            {Math.round(minSimilarity * 100)}%
          </span>
          . Novos encerramentos alimentam este índice automaticamente.
        </div>
      )}

      {state.kind === "ready" && state.data.items.length > 0 && (
        <ol className="mt-3 divide-y divide-white/[0.08] overflow-hidden rounded border border-white/[0.08] bg-[#09090B]">
          {state.data.items.map((item) => {
            const targetId = item.id ?? item.alert_id;
            const targetExternalId = item.external_id ?? item.external_alert_id;
            const resolution = item.resolution ?? item.classification;
            const closingNote = item.closing_note ?? item.justification;
            const closedAt = item.closed_at ?? item.triaged_at;
            const analystLabel =
              item.closed_by ??
              item.analyst_display_name ??
              item.analyst_username ??
              "Analista SOC";
            const showUsernameTag =
              item.analyst_display_name !== null &&
              item.analyst_username !== null &&
              item.analyst_display_name !== item.analyst_username;
            const simPercent = Math.round(Math.min(1, Math.max(0, item.similarity_score)) * 100);

            return (
              <li key={targetId} className="p-3 text-xs transition hover:bg-[#13161C]">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span
                        className={`inline-flex items-center gap-1.5 rounded border px-1.5 py-0.5 font-mono text-[11px] font-semibold tabular-nums ${getSimilarityBadgeClass(item.similarity_score)}`}
                      >
                        <span>{formatSimilarityPercent(item.similarity_score)}</span>
                        <span className="h-1 w-8 overflow-hidden rounded-full bg-white/10">
                          <span
                            className="block h-full bg-current"
                            style={{ width: `${simPercent}%` }}
                          />
                        </span>
                      </span>
                      {item.match_type === "heuristic" && (
                        <span className="rounded border border-white/[0.08] bg-[#13161C] px-1.5 py-0.5 font-mono text-[10px] text-zinc-400">
                          heurística
                        </span>
                      )}
                      <span
                        className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[11px] font-medium ${CLASSIFICATION_BADGE_CLASSES[resolution]}`}
                      >
                        {CLASSIFICATION_LABELS[resolution]}
                      </span>
                      <SourceToolBadge source={item.source_tool} />
                      <SeverityBadge severity={item.severity} />
                      <RiskScoreBar score={item.risk_score} />
                    </div>

                    <Link
                      href={`/inbox/${encodeURIComponent(targetId)}`}
                      className="block truncate text-[13px] font-medium text-zinc-100 hover:text-emerald-400"
                    >
                      {item.title}
                    </Link>

                    <p className="font-mono text-[11px] text-zinc-500">
                      {targetExternalId} · {item.category}
                    </p>
                  </div>

                  <div className="shrink-0 text-right text-[11px] text-zinc-500">
                    <p>
                      <span className="text-zinc-300">{analystLabel}</span>
                      {showUsernameTag && (
                        <span className="ml-1 font-mono text-zinc-500">
                          @{item.analyst_username}
                        </span>
                      )}
                    </p>
                    <p
                      title={formatTimestampPtBr(closedAt)}
                      className="mt-0.5 font-mono tabular-nums"
                    >
                      {formatRelativeTimePtBr(closedAt)}
                    </p>
                  </div>
                </div>

                <p className="mt-2 rounded border border-white/[0.06] bg-[#13161C] px-2.5 py-1.5 text-xs text-zinc-300">
                  <span className="font-medium text-zinc-400">Nota de encerramento: </span>
                  {closingNote}
                </p>
              </li>
            );
          })}
        </ol>
      )}
    </section>
  );
}
