import type {
  AlertSeverity,
  AlertStatus,
  CriticalityTier,
  SourceTool,
  TriageAction,
  TriageClassification,
} from "@/types/alerts";

export interface RiskBandMeta {
  label: "Crítico" | "Alto" | "Médio" | "Baixo";
  badgeClass: string;
}

export function getRiskBand(score: number): RiskBandMeta {
  if (score >= 80) {
    return {
      label: "Crítico",
      badgeClass: "border-severity-critical/50 bg-severity-critical/15 text-red-300",
    };
  }
  if (score >= 60) {
    return {
      label: "Alto",
      badgeClass: "border-severity-high/50 bg-severity-high/15 text-orange-300",
    };
  }
  if (score >= 35) {
    return {
      label: "Médio",
      badgeClass: "border-severity-medium/50 bg-severity-medium/15 text-yellow-300",
    };
  }
  return {
    label: "Baixo",
    badgeClass: "border-severity-low/50 bg-severity-low/15 text-sky-300",
  };
}

export function RiskScoreBadge({ score }: { score: number }) {
  const band = getRiskBand(score);
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-semibold ${band.badgeClass}`}
    >
      <span className="font-mono text-sm font-bold">{score}</span>
      <span>•</span>
      <span>{band.label}</span>
    </span>
  );
}

const SOURCE_META: Record<SourceTool, { label: string; badgeClass: string }> = {
  qradar: {
    label: "QRadar",
    badgeClass: "border-indigo-500/40 bg-indigo-500/15 text-indigo-200",
  },
  trend_vision_one: {
    label: "Trend V1",
    badgeClass: "border-rose-500/40 bg-rose-500/15 text-rose-200",
  },
  wazuh: {
    label: "Wazuh",
    badgeClass: "border-cyan-500/40 bg-cyan-500/15 text-cyan-200",
  },
};

export function SourceToolBadge({ source }: { source: SourceTool }) {
  const meta = SOURCE_META[source];
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-medium ${meta.badgeClass}`}
    >
      {meta.label}
    </span>
  );
}

const SEVERITY_META: Record<AlertSeverity, { label: string; badgeClass: string }> = {
  critical: {
    label: "Crítica",
    badgeClass: "border-severity-critical/40 bg-severity-critical/10 text-red-300",
  },
  high: {
    label: "Alta",
    badgeClass: "border-severity-high/40 bg-severity-high/10 text-orange-300",
  },
  medium: {
    label: "Média",
    badgeClass: "border-severity-medium/40 bg-severity-medium/10 text-yellow-300",
  },
  low: {
    label: "Baixa",
    badgeClass: "border-severity-low/40 bg-severity-low/10 text-sky-300",
  },
  info: {
    label: "Info",
    badgeClass: "border-soc-border bg-soc-surfaceAlt text-soc-muted",
  },
};

export function SeverityBadge({ severity }: { severity: AlertSeverity }) {
  const meta = SEVERITY_META[severity];
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-medium ${meta.badgeClass}`}
    >
      {meta.label}
    </span>
  );
}

const STATUS_META: Record<AlertStatus, { label: string; badgeClass: string }> = {
  open: {
    label: "Aberto",
    badgeClass: "border-sky-500/40 bg-sky-500/15 text-sky-200",
  },
  in_progress: {
    label: "Em Triagem",
    badgeClass: "border-amber-500/40 bg-amber-500/15 text-amber-200",
  },
  closed: {
    label: "Encerrado",
    badgeClass: "border-emerald-500/40 bg-emerald-500/15 text-emerald-200",
  },
  reopened: {
    label: "Reaberto",
    badgeClass: "border-purple-500/40 bg-purple-500/15 text-purple-200",
  },
};

export function AlertStatusBadge({ status }: { status: AlertStatus }) {
  const meta = STATUS_META[status];
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${meta.badgeClass}`}
    >
      {meta.label}
    </span>
  );
}

const TIER_META: Record<CriticalityTier, { label: string; badgeClass: string }> = {
  tier_0: {
    label: "Tier 0 (Crítico)",
    badgeClass: "border-severity-critical/40 bg-severity-critical/15 text-red-300",
  },
  tier_1: {
    label: "Tier 1 (Alto)",
    badgeClass: "border-severity-high/40 bg-severity-high/15 text-orange-300",
  },
  tier_2: {
    label: "Tier 2 (Médio)",
    badgeClass: "border-severity-medium/40 bg-severity-medium/15 text-yellow-300",
  },
  tier_3: {
    label: "Tier 3 (Baixo)",
    badgeClass: "border-severity-low/40 bg-severity-low/15 text-sky-300",
  },
  unknown: {
    label: "Desconhecido",
    badgeClass: "border-soc-border bg-soc-surfaceAlt text-soc-muted",
  },
};

export function CriticalityTierBadge({ tier }: { tier: CriticalityTier }) {
  const meta = TIER_META[tier];
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-medium ${meta.badgeClass}`}
    >
      {meta.label}
    </span>
  );
}

export function SpikeBadge() {
  return (
    <span className="inline-flex items-center rounded border border-severity-critical/60 bg-severity-critical/20 px-2 py-0.5 text-xs font-semibold text-red-200">
      Quebra de Baseline (Spike)
    </span>
  );
}

export function TtlRemainingBadge({
  days,
  expiresAt,
}: {
  days: number | null;
  expiresAt: string | null;
}) {
  if (days === null) {
    return (
      <span className="inline-flex items-center rounded border border-soc-border bg-soc-surfaceAlt px-2 py-0.5 text-xs text-soc-muted">
        TTL indisponível
      </span>
    );
  }

  let badgeClass = "border-emerald-500/40 bg-emerald-500/15 text-emerald-200";
  let label = `TTL: ${days}d restantes`;
  if (days === 0) {
    badgeClass = "border-severity-critical/60 bg-severity-critical/20 text-red-200";
    label = "TTL expirado";
  } else if (days <= 5) {
    badgeClass = "border-severity-high/50 bg-severity-high/20 text-orange-200";
  } else if (days <= 15) {
    badgeClass = "border-severity-medium/40 bg-severity-medium/15 text-yellow-200";
  }

  return (
    <span
      title={expiresAt ? `Expira em ${formatTimestampPtBr(expiresAt)}` : undefined}
      className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-xs font-medium ${badgeClass}`}
    >
      {label}
    </span>
  );
}

export function SpikeAlertBanner({ spikeCount }: { spikeCount: number }) {
  if (spikeCount <= 0) {
    return null;
  }

  return (
    <div
      role="alert"
      className="rounded-lg border border-severity-critical/60 bg-severity-critical/15 px-4 py-3 text-xs text-red-100"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="inline-block h-2.5 w-2.5 rounded-full bg-severity-critical" />
          <p className="font-semibold text-red-200">
            Alerta de Quebra de Baseline (Spike Detection)
          </p>
        </div>
        <span className="rounded border border-severity-critical/50 bg-severity-critical/25 px-2 py-0.5 font-mono font-bold text-red-100">
          {spikeCount} {spikeCount === 1 ? "evento crítico" : "eventos críticos"}
        </span>
      </div>
      <p className="mt-1 text-red-100/90">
        {spikeCount === 1
          ? "1 alerta nesta página excedeu o limiar horário da regra aprendida, teve a supressão anulada e recebeu Risk Score ≥ 85."
          : `${spikeCount} alertas nesta página excederam o limiar horário das regras aprendidas, tiveram a supressão anulada e receberam Risk Score ≥ 85.`}
      </p>
    </div>
  );
}

export const ACTION_LABELS: Record<TriageAction, string> = {
  claim: "Assumido para triagem",
  close: "Encerrado",
  reopen: "Reaberto",
  escalate: "Escalonado",
};

export const CLASSIFICATION_LABELS: Record<TriageClassification, string> = {
  true_positive: "Verdadeiro Positivo (Incidente Real)",
  benign_expected: "Benigno / Comportamento Esperado",
  false_positive: "Falso Positivo",
  inconclusive: "Inconclusivo",
};

export function formatTimestampPtBr(isoString: string): string {
  const parsed = new Date(isoString);
  if (Number.isNaN(parsed.getTime())) {
    return isoString;
  }
  return new Intl.DateTimeFormat("pt-BR", {
    dateStyle: "short",
    timeStyle: "medium",
  }).format(parsed);
}
