"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";

import {
  CLASSIFICATION_LABELS,
  formatTimestampPtBr,
  RiskScoreBadge,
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
  true_positive: "border-severity-critical/50 bg-severity-critical/15 text-red-200",
  benign_expected: "border-emerald-500/40 bg-emerald-500/15 text-emerald-200",
  false_positive: "border-amber-500/40 bg-amber-500/15 text-amber-200",
  inconclusive: "border-soc-border bg-soc-surfaceAlt text-soc-muted",
};

function formatSimilarityPercent(score: number): string {
  const clamped = Math.min(1, Math.max(0, score));
  const formatted = new Intl.NumberFormat("pt-BR", {
    minimumFractionDigits: 1,
    maximumFractionDigits: 1,
  }).format(clamped * 100);
  return `${formatted}% similar`;
}

function getSimilarityBadgeClass(score: number): string {
  if (score >= 0.88) {
    return "border-emerald-500/50 bg-emerald-500/20 text-emerald-200";
  }
  if (score >= 0.7) {
    return "border-sky-500/40 bg-sky-500/15 text-sky-200";
  }
  return "border-soc-border bg-soc-surfaceAlt text-soc-muted";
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
      className="rounded-lg border border-soc-border bg-soc-surface p-5"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-sm font-semibold text-white">
              Memória do SOC (Alertas Semelhantes)
            </h3>
            <span className="rounded border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 font-mono text-[11px] text-sky-200">
              100% On-Premise • pgvector
            </span>
          </div>
          <p className="mt-1 text-xs text-soc-muted">
            {contextLabel
              ? `${contextLabel} — precedentes encerrados por similaridade semântica para apoio à decisão N1/N2.`
              : "Precedentes historicamente triados com alta similaridade vetorial (HNSW cosseno) para apoio à decisão N1/N2."}
          </p>
        </div>

        {state.kind === "ready" && state.data.layer2_soft_reduction_eligible && (
          <span className="inline-flex items-center rounded border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 text-xs font-semibold text-emerald-200">
            Camada 2 elegível (-15 suave • {state.data.matching_benign_count} precedentes ≥ 88%)
          </span>
        )}
      </div>

      {state.kind === "loading" && (
        <div
          aria-live="polite"
          className="mt-4 rounded-md border border-soc-border bg-soc-bg/50 p-4 text-xs text-soc-muted"
        >
          Consultando vetores históricos na Memória do SOC...
        </div>
      )}

      {state.kind === "error" && (
        <div
          role="alert"
          className="mt-4 rounded-md border border-severity-critical/40 bg-severity-critical/10 p-4 text-xs"
        >
          <p className="font-semibold text-red-200">
            Falha ao consultar alertas semelhantes
          </p>
          <p className="mt-1 text-red-100/90">{state.message}</p>
          <button
            type="button"
            onClick={retryLoad}
            className="mt-3 rounded border border-red-400/50 bg-red-500/20 px-3 py-1 text-xs font-semibold text-red-100 transition hover:bg-red-500/30"
          >
            Tentar novamente
          </button>
        </div>
      )}

      {state.kind === "ready" && state.data.items.length === 0 && (
        <div className="mt-4 rounded-md border border-soc-border bg-soc-bg/50 p-4 text-xs text-soc-muted">
          Nenhum alerta encerrado anterior atingiu similaridade mínima de{" "}
          {Math.round(minSimilarity * 100)}% com este evento até o momento. Novos encerramentos
          alimentarão automaticamente a Memória do SOC.
        </div>
      )}

      {state.kind === "ready" && state.data.items.length > 0 && (
        <ol className="mt-4 space-y-3">
          {state.data.items.map((item) => {
            const analystLabel =
              item.analyst_display_name ?? item.analyst_username ?? "Analista SOC";
            const showUsernameTag =
              item.analyst_display_name !== null &&
              item.analyst_username !== null &&
              item.analyst_display_name !== item.analyst_username;

            return (
              <li
                key={item.alert_id}
                className="rounded-md border border-soc-border bg-soc-bg/60 p-4 text-xs"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-xs font-semibold ${getSimilarityBadgeClass(item.similarity_score)}`}
                      >
                        {formatSimilarityPercent(item.similarity_score)}
                      </span>
                      <span
                        className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-medium ${CLASSIFICATION_BADGE_CLASSES[item.classification]}`}
                      >
                        {CLASSIFICATION_LABELS[item.classification]}
                      </span>
                      <SourceToolBadge source={item.source_tool} />
                      <SeverityBadge severity={item.severity} />
                      <RiskScoreBadge score={item.risk_score} />
                    </div>

                    <Link
                      href={`/inbox/${encodeURIComponent(item.alert_id)}`}
                      className="block text-sm font-semibold text-white hover:text-sky-300 hover:underline"
                    >
                      {item.title}
                    </Link>

                    <p className="font-mono text-[11px] text-soc-muted">
                      {item.external_alert_id} • {item.category}
                    </p>
                  </div>

                  <div className="text-right text-[11px] text-soc-muted">
                    <p>
                      Analista:{" "}
                      <span className="font-semibold text-white">{analystLabel}</span>
                      {showUsernameTag && (
                        <span className="ml-1 font-mono text-soc-muted">
                          (@{item.analyst_username})
                        </span>
                      )}
                    </p>
                    <p className="mt-0.5 font-mono">
                      Triado em {formatTimestampPtBr(item.triaged_at)}
                    </p>
                  </div>
                </div>

                <div className="mt-3 rounded border border-soc-border/70 bg-soc-surface/70 p-2.5 text-soc-text">
                  <span className="font-semibold text-soc-muted">Justificativa histórica: </span>
                  {item.justification}
                </div>
              </li>
            );
          })}
        </ol>
      )}
    </section>
  );
}
