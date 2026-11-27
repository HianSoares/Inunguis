import type { IncidentStatus } from "@/types/incidents";

const INCIDENT_STATUS_META: Record<
  IncidentStatus,
  { label: string; badgeClass: string; dotClass: string }
> = {
  open: {
    label: "Aberto",
    badgeClass: "border-sky-500/25 bg-sky-500/10 text-sky-400",
    dotClass: "bg-sky-400",
  },
  in_progress: {
    label: "Em Investigação",
    badgeClass: "border-amber-500/25 bg-amber-500/10 text-amber-400",
    dotClass: "bg-amber-400",
  },
  closed: {
    label: "Encerrado",
    badgeClass: "border-emerald-500/25 bg-emerald-500/10 text-emerald-400",
    dotClass: "bg-emerald-400",
  },
};

export function IncidentStatusBadge({ status }: { status: IncidentStatus }) {
  const meta = INCIDENT_STATUS_META[status];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-1.5 py-0.5 text-[11px] font-medium ${meta.badgeClass}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${meta.dotClass}`} />
      <span>{meta.label}</span>
    </span>
  );
}
