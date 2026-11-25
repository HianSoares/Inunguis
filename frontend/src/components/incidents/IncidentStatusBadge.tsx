import type { IncidentStatus } from "@/types/incidents";

const INCIDENT_STATUS_META: Record<IncidentStatus, { label: string; badgeClass: string }> = {
  open: {
    label: "Aberto",
    badgeClass: "border-sky-500/40 bg-sky-500/15 text-sky-200",
  },
  in_progress: {
    label: "Em Investigação",
    badgeClass: "border-amber-500/40 bg-amber-500/15 text-amber-200",
  },
  closed: {
    label: "Encerrado",
    badgeClass: "border-emerald-500/40 bg-emerald-500/15 text-emerald-200",
  },
};

export function IncidentStatusBadge({ status }: { status: IncidentStatus }) {
  const meta = INCIDENT_STATUS_META[status];
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${meta.badgeClass}`}
    >
      {meta.label}
    </span>
  );
}
