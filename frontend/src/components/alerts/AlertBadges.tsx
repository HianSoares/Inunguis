import { AlertTriangle, Clock } from "lucide-react";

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
  barClass: string;
  textClass: string;
}

export function getRiskBand(score: number): RiskBandMeta {
  if (score >= 80) {
    return {
      label: "Crítico",
      badgeClass: "text-red-400 bg-red-500/10 border-red-500/25",
      barClass: "bg-red-400",
      textClass: "text-red-400",
    };
  }
  if (score >= 60) {
    return {
      label: "Alto",
      badgeClass: "text-orange-400 bg-orange-500/10 border-orange-500/25",
      barClass: "bg-orange-400",
      textClass: "text-orange-400",
    };
  }
  if (score >= 35) {
    return {
      label: "Médio",
      badgeClass: "text-amber-400 bg-amber-500/10 border-amber-500/25",
      barClass: "bg-amber-400",
      textClass: "text-amber-400",
    };
  }
  return {
    label: "Baixo",
    badgeClass: "text-sky-400 bg-sky-500/10 border-sky-500/25",
    barClass: "bg-sky-400",
    textClass: "text-sky-400",
  };
}

export function RiskScoreBar({
  score,
  showLabel = false,
}: {
  score: number;
  showLabel?: boolean;
}) {
  const clamped = Math.max(0, Math.min(100, score));
  const band = getRiskBand(clamped);
  return (
    <div className="inline-flex items-center gap-2">
      <div
        aria-hidden="true"
        className="h-1.5 w-11 overflow-hidden rounded-full bg-white/[0.08]"
      >
        <div
          className={`h-full rounded-full ${band.barClass}`}
          style={{ width: `${clamped}%` }}
        />
      </div>
      <span className={`font-mono text-xs font-semibold tabular-nums ${band.textClass}`}>
        {clamped}
      </span>
      {showLabel && (
        <span className="text-[11px] font-medium text-zinc-400">{band.label}</span>
      )}
    </div>
  );
}

export function RiskScoreBadge({ score }: { score: number }) {
  return <RiskScoreBar score={score} showLabel />;
}

const SOURCE_META: Record<SourceTool, { label: string; dotClass: string }> = {
  qradar: {
    label: "QRadar",
    dotClass: "bg-sky-400",
  },
  trend_vision_one: {
    label: "Trend V1",
    dotClass: "bg-orange-400",
  },
  wazuh: {
    label: "Wazuh",
    dotClass: "bg-emerald-400",
  },
};

export function SourceToolBadge({ source }: { source: SourceTool }) {
  const meta = SOURCE_META[source];
  return (
    <span className="inline-flex items-center gap-1.5 rounded border border-white/[0.08] bg-white/[0.03] px-1.5 py-0.5 font-mono text-[11px] font-medium text-zinc-300">
      <span className={`h-1.5 w-1.5 rounded-full ${meta.dotClass}`} />
      <span>{meta.label}</span>
    </span>
  );
}

const SEVERITY_META: Record<AlertSeverity, { label: string; badgeClass: string }> = {
  critical: {
    label: "Critical",
    badgeClass: "text-red-400 bg-red-500/10 border-red-500/25",
  },
  high: {
    label: "High",
    badgeClass: "text-orange-400 bg-orange-500/10 border-orange-500/25",
  },
  medium: {
    label: "Medium",
    badgeClass: "text-amber-400 bg-amber-500/10 border-amber-500/25",
  },
  low: {
    label: "Low",
    badgeClass: "text-sky-400 bg-sky-500/10 border-sky-500/25",
  },
  info: {
    label: "Info",
    badgeClass: "text-zinc-400 bg-zinc-500/10 border-zinc-500/25",
  },
};

export function SeverityBadge({ severity }: { severity: AlertSeverity }) {
  const meta = SEVERITY_META[severity];
  return (
    <span
      className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[11px] font-medium ${meta.badgeClass}`}
    >
      {meta.label}
    </span>
  );
}

const STATUS_META: Record<AlertStatus, { label: string; badgeClass: string; dotClass: string }> = {
  open: {
    label: "Aberto",
    badgeClass: "border-sky-500/25 bg-sky-500/10 text-sky-400",
    dotClass: "bg-sky-400",
  },
  in_progress: {
    label: "Em Triagem",
    badgeClass: "border-amber-500/25 bg-amber-500/10 text-amber-400",
    dotClass: "bg-amber-400",
  },
  closed: {
    label: "Encerrado",
    badgeClass: "border-emerald-500/25 bg-emerald-500/10 text-emerald-400",
    dotClass: "bg-emerald-400",
  },
  reopened: {
    label: "Reaberto",
    badgeClass: "border-orange-500/25 bg-orange-500/10 text-orange-400",
    dotClass: "bg-orange-400",
  },
};

export function AlertStatusBadge({ status }: { status: AlertStatus }) {
  const meta = STATUS_META[status];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-1.5 py-0.5 text-[11px] font-medium ${meta.badgeClass}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${meta.dotClass}`} />
      <span>{meta.label}</span>
    </span>
  );
}

const TIER_META: Record<CriticalityTier, { label: string; badgeClass: string }> = {
  tier_0: {
    label: "Tier 0",
    badgeClass: "border-red-500/25 bg-red-500/10 text-red-400",
  },
  tier_1: {
    label: "Tier 1",
    badgeClass: "border-orange-500/25 bg-orange-500/10 text-orange-400",
  },
  tier_2: {
    label: "Tier 2",
    badgeClass: "border-amber-500/25 bg-amber-500/10 text-amber-400",
  },
  tier_3: {
    label: "Tier 3",
    badgeClass: "border-sky-500/25 bg-sky-500/10 text-sky-400",
  },
  unknown: {
    label: "Unknown",
    badgeClass: "border-zinc-500/25 bg-zinc-500/10 text-zinc-400",
  },
};

export function CriticalityTierBadge({ tier }: { tier: CriticalityTier }) {
  const meta = TIER_META[tier];
  return (
    <span
      className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[11px] font-medium ${meta.badgeClass}`}
    >
      {meta.label}
    </span>
  );
}

export function SpikeBadge() {
  return (
    <span className="inline-flex items-center gap-1 rounded border border-red-500/30 bg-red-500/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide text-red-400">
      <AlertTriangle className="h-3 w-3" strokeWidth={1.75} />
      <span>Spike</span>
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
      <span className="inline-flex items-center gap-1 rounded border border-white/[0.08] bg-white/[0.03] px-1.5 py-0.5 font-mono text-[11px] text-zinc-400">
        TTL N/D
      </span>
    );
  }

  let badgeClass = "border-emerald-500/25 bg-emerald-500/10 text-emerald-400";
  let label = `${days}d`;
  if (days === 0) {
    badgeClass = "border-red-500/30 bg-red-500/10 text-red-400";
    label = "Expirado";
  } else if (days <= 5) {
    badgeClass = "border-orange-500/25 bg-orange-500/10 text-orange-400";
  } else if (days <= 15) {
    badgeClass = "border-amber-500/25 bg-amber-500/10 text-amber-400";
  }

  return (
    <span
      title={expiresAt ? `Expira em ${formatTimestampPtBr(expiresAt)}` : undefined}
      className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[11px] font-medium tabular-nums ${badgeClass}`}
    >
      <Clock className="h-3 w-3" strokeWidth={1.75} />
      <span>TTL {label}</span>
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
      className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-red-500/30 bg-red-500/10 px-4 py-2.5 text-xs text-red-200"
    >
      <div className="flex items-center gap-2">
        <AlertTriangle className="h-4 w-4 shrink-0 text-red-400" strokeWidth={1.75} />
        <p>
          <span className="font-semibold text-red-300">Quebra de Baseline (Spike): </span>
          {spikeCount === 1
            ? "1 alerta excedeu o limiar horário da regra aprendida, teve a supressão anulada e recebeu Risk Score ≥ 85."
            : `${spikeCount} alertas excederam o limiar horário das regras aprendidas, tiveram a supressão anulada e receberam Risk Score ≥ 85.`}
        </p>
      </div>
      <span className="rounded border border-red-500/30 bg-red-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold tabular-nums text-red-300">
        {spikeCount} {spikeCount === 1 ? "spike" : "spikes"}
      </span>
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

export function formatRelativeTimePtBr(isoString: string): string {
  const parsed = new Date(isoString);
  if (Number.isNaN(parsed.getTime())) {
    return isoString;
  }
  const diffSeconds = Math.floor((Date.now() - parsed.getTime()) / 1000);
  if (diffSeconds < 0) {
    return "agora";
  }
  if (diffSeconds < 60) {
    return `há ${diffSeconds}s`;
  }
  const diffMinutes = Math.floor(diffSeconds / 60);
  if (diffMinutes < 60) {
    return `há ${diffMinutes}m`;
  }
  const diffHours = Math.floor(diffMinutes / 60);
  if (diffHours < 24) {
    return `há ${diffHours}h`;
  }
  const diffDays = Math.floor(diffHours / 24);
  if (diffDays < 30) {
    return `há ${diffDays}d`;
  }
  return new Intl.DateTimeFormat("pt-BR", { dateStyle: "short" }).format(parsed);
}
