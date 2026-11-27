"use client";

import { Check, Copy, WrapText } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";

interface JsonViewerProps {
  data: Record<string, unknown> | unknown;
  maxHeightClass?: string;
  compactToolbar?: boolean;
}

function renderJsonLine(line: string, lineIndex: number): ReactNode {
  const keyValueMatch = /^(\s*)"([^"]+)"(: )(.*)$/.exec(line);
  if (keyValueMatch) {
    const indent = keyValueMatch[1] ?? "";
    const keyName = keyValueMatch[2] ?? "";
    const colon = keyValueMatch[3] ?? ": ";
    const rest = keyValueMatch[4] ?? "";
    return (
      <div key={lineIndex}>
        <span>{indent}</span>
        <span className="text-zinc-400">&quot;{keyName}&quot;</span>
        <span className="text-zinc-500">{colon}</span>
        {renderJsonScalar(rest)}
      </div>
    );
  }

  return (
    <div key={lineIndex}>
      {renderJsonScalar(line)}
    </div>
  );
}

function renderJsonScalar(token: string): ReactNode {
  const trimmed = token.trim();
  const hasComma = trimmed.endsWith(",");
  const core = hasComma ? trimmed.slice(0, -1) : trimmed;
  const leadingSpaces = token.slice(0, token.indexOf(trimmed));

  if (core.startsWith('"') && core.endsWith('"')) {
    return (
      <>
        <span>{leadingSpaces}</span>
        <span className="text-emerald-300">{core}</span>
        {hasComma && <span className="text-zinc-500">,</span>}
      </>
    );
  }
  if (/^-?\d+(\.\d+)?([eE][+-]?\d+)?$/.test(core)) {
    return (
      <>
        <span>{leadingSpaces}</span>
        <span className="text-amber-300">{core}</span>
        {hasComma && <span className="text-zinc-500">,</span>}
      </>
    );
  }
  if (core === "true" || core === "false" || core === "null") {
    return (
      <>
        <span>{leadingSpaces}</span>
        <span className="text-sky-300">{core}</span>
        {hasComma && <span className="text-zinc-500">,</span>}
      </>
    );
  }

  return <span className="text-zinc-500">{token}</span>;
}

export function JsonViewer({
  data,
  maxHeightClass = "max-h-96",
  compactToolbar = false,
}: JsonViewerProps) {
  const [copied, setCopied] = useState<boolean>(false);
  const [wrapLines, setWrapLines] = useState<boolean>(false);

  const formattedJson = useMemo(() => JSON.stringify(data, null, 2) ?? "{}", [data]);
  const lines = useMemo(() => formattedJson.split("\n"), [formattedJson]);

  const handleCopy = async (): Promise<void> => {
    if (typeof navigator === "undefined" || !navigator.clipboard) {
      return;
    }
    try {
      await navigator.clipboard.writeText(formattedJson);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="overflow-hidden rounded-md border border-white/[0.08] bg-[#09090B]">
      <div
        className={`flex items-center justify-between border-b border-white/[0.08] bg-[#0E1014] px-3 ${
          compactToolbar ? "py-1.5" : "py-2"
        }`}
      >
        <span className="font-mono text-[11px] tabular-nums text-zinc-500">
          {lines.length} linhas
        </span>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setWrapLines((prev) => !prev)}
            className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-medium transition ${
              wrapLines
                ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                : "border-white/[0.08] bg-[#13161C] text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <WrapText className="h-3 w-3" strokeWidth={1.75} />
            <span>Quebrar</span>
          </button>
          <button
            type="button"
            onClick={() => void handleCopy()}
            className="inline-flex items-center gap-1 rounded border border-white/[0.08] bg-[#13161C] px-2 py-0.5 text-[11px] font-medium text-zinc-300 transition hover:bg-[#1A1E26] hover:text-zinc-100"
          >
            {copied ? (
              <>
                <Check className="h-3 w-3 text-emerald-400" strokeWidth={1.75} />
                <span className="text-emerald-300">Copiado</span>
              </>
            ) : (
              <>
                <Copy className="h-3 w-3" strokeWidth={1.75} />
                <span>Copiar</span>
              </>
            )}
          </button>
        </div>
      </div>

      <pre
        className={`${maxHeightClass} overflow-auto p-3 font-mono text-xs leading-relaxed tabular-nums ${
          wrapLines ? "whitespace-pre-wrap break-words" : "whitespace-pre"
        }`}
      >
        {lines.map((line, index) => renderJsonLine(line, index))}
      </pre>
    </div>
  );
}
