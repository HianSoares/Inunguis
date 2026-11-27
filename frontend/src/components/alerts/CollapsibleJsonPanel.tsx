"use client";

import { ChevronDown, ChevronRight } from "lucide-react";
import { useState } from "react";

import { JsonViewer } from "@/components/ui/JsonViewer";

interface CollapsibleJsonPanelProps {
  title: string;
  subtitle: string;
  data: Record<string, unknown>;
  defaultExpanded?: boolean;
}

export function CollapsibleJsonPanel({
  title,
  subtitle,
  data,
  defaultExpanded = false,
}: CollapsibleJsonPanelProps) {
  const [isExpanded, setIsExpanded] = useState<boolean>(defaultExpanded);

  return (
    <section className="overflow-hidden rounded-md border border-white/[0.08] bg-[#13161C]">
      <button
        type="button"
        aria-expanded={isExpanded}
        onClick={() => setIsExpanded((prev) => !prev)}
        className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left transition hover:bg-[#1A1E26]"
      >
        <div className="min-w-0">
          <h3 className="text-xs font-semibold text-zinc-100">{title}</h3>
          <p className="truncate text-[11px] text-zinc-400">{subtitle}</p>
        </div>
        <span className="inline-flex shrink-0 items-center gap-1 rounded border border-white/[0.08] bg-[#0E1014] px-2 py-1 text-[11px] font-medium text-zinc-300">
          {isExpanded ? (
            <>
              <ChevronDown className="h-3.5 w-3.5" strokeWidth={1.75} />
              <span>Recolher</span>
            </>
          ) : (
            <>
              <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.75} />
              <span>Expandir</span>
            </>
          )}
        </span>
      </button>

      {isExpanded && (
        <div className="border-t border-white/[0.08] p-3">
          <JsonViewer data={data} compactToolbar />
        </div>
      )}
    </section>
  );
}
