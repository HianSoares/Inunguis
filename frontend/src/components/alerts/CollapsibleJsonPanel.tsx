"use client";

import { useState } from "react";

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
  const [copied, setCopied] = useState<boolean>(false);

  const formattedJson = JSON.stringify(data, null, 2);

  const handleCopy = async (): Promise<void> => {
    if (typeof navigator === "undefined" || !navigator.clipboard) {
      return;
    }
    try {
      await navigator.clipboard.writeText(formattedJson);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  };

  return (
    <section className="rounded-lg border border-soc-border bg-soc-surface">
      <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
        <div>
          <h3 className="text-sm font-semibold text-white">{title}</h3>
          <p className="text-xs text-soc-muted">{subtitle}</p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void handleCopy()}
            className="rounded-md border border-soc-border bg-soc-surfaceAlt px-3 py-1.5 text-xs font-medium text-soc-text transition hover:border-sky-400 hover:text-white"
          >
            {copied ? "Copiado" : "Copiar JSON"}
          </button>
          <button
            type="button"
            aria-expanded={isExpanded}
            onClick={() => setIsExpanded((prev) => !prev)}
            className="rounded-md border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 text-xs font-medium text-sky-200 transition hover:bg-sky-500/25"
          >
            {isExpanded ? "Recolher" : "Expandir"}
          </button>
        </div>
      </div>

      {isExpanded && (
        <div className="border-t border-soc-border bg-soc-bg/80 p-4">
          <pre className="max-h-96 overflow-auto rounded-md border border-soc-border bg-soc-bg p-3 font-mono text-xs leading-relaxed text-slate-200">
            {formattedJson}
          </pre>
        </div>
      )}
    </section>
  );
}
