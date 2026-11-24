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
