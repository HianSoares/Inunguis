export type KpiTone = "default" | "emerald" | "critical" | "high" | "amber" | "sky";

export interface KpiStripItem {
  id: string;
  label: string;
  value: string | number;
  hint?: string;
  tone?: KpiTone;
  active?: boolean;
  onClick?: () => void;
}

const VALUE_TONE_CLASSES: Record<KpiTone, string> = {
  default: "text-zinc-100",
  emerald: "text-emerald-400",
  critical: "text-red-400",
  high: "text-orange-400",
  amber: "text-amber-400",
  sky: "text-sky-400",
};

const DOT_TONE_CLASSES: Record<KpiTone, string> = {
  default: "bg-zinc-500",
  emerald: "bg-emerald-500",
  critical: "bg-red-500",
  high: "bg-orange-500",
  amber: "bg-amber-500",
  sky: "bg-sky-500",
};

export function KpiStrip({ items }: { items: readonly KpiStripItem[] }) {
  const colClass =
    items.length === 3
      ? "sm:grid-cols-3"
      : items.length === 2
        ? "sm:grid-cols-2"
        : "sm:grid-cols-2 lg:grid-cols-4";

  return (
    <section
      aria-label="Indicadores operacionais"
      className={`grid ${colClass} divide-y divide-white/[0.08] overflow-hidden rounded-md border border-white/[0.08] bg-[#13161C] sm:divide-x sm:divide-y-0`}
    >
      {items.map((item) => {
        const tone = item.tone ?? "default";
        const content = (
          <div className="flex items-start justify-between gap-3">
            <div className="min-w-0">
              <div className="flex items-center gap-1.5">
                <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${DOT_TONE_CLASSES[tone]}`} />
                <p className="truncate text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                  {item.label}
                </p>
              </div>
              <p
                className={`mt-1.5 font-mono text-xl font-semibold leading-none tracking-tight tabular-nums ${VALUE_TONE_CLASSES[tone]}`}
              >
                {item.value}
              </p>
            </div>
            {item.hint && (
              <span className="shrink-0 font-mono text-[11px] tabular-nums text-zinc-500">
                {item.hint}
              </span>
            )}
          </div>
        );

        if (item.onClick) {
          return (
            <button
              key={item.id}
              type="button"
              onClick={item.onClick}
              className={`w-full px-4 py-3 text-left transition-colors ${
                item.active
                  ? "bg-[#1A1E26] ring-1 ring-inset ring-emerald-500/40"
                  : "hover:bg-[#1A1E26]/70"
              }`}
            >
              {content}
            </button>
          );
        }

        return (
          <div key={item.id} className="px-4 py-3">
            {content}
          </div>
        );
      })}
    </section>
  );
}
