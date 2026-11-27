"use client";

import { Info, RefreshCw, ShieldCheck, X } from "lucide-react";
import { useState } from "react";

import { BrandMark } from "@/components/ui/BrandMark";
import { ApiClientError, triggerIngestionSync } from "@/lib/api-client";
import type { SourceTool } from "@/types/alerts";

interface ConnectorUiState {
  key: SourceTool;
  label: string;
  status: "healthy" | "error" | "skipped";
}

const INITIAL_CONNECTORS: readonly ConnectorUiState[] = [
  { key: "qradar", label: "QRadar", status: "healthy" },
  { key: "trend_vision_one", label: "Trend V1", status: "healthy" },
  { key: "wazuh", label: "Wazuh", status: "healthy" },
];

export function SidebarFooterControls() {
  const [connectors, setConnectors] = useState<readonly ConnectorUiState[]>(INITIAL_CONNECTORS);
  const [isSyncing, setIsSyncing] = useState<boolean>(false);
  const [syncMessage, setSyncMessage] = useState<{
    kind: "ok" | "error";
    text: string;
  } | null>(null);
  const [isAboutOpen, setIsAboutOpen] = useState<boolean>(false);

  const handleManualSync = async (): Promise<void> => {
    setIsSyncing(true);
    setSyncMessage(null);
    try {
      const result = await triggerIngestionSync();
      if (result.skipped_due_to_lock) {
        setSyncMessage({
          kind: "ok",
          text: "Sync já em execução",
        });
        return;
      }

      const statusMap = new Map<SourceTool, "healthy" | "error" | "skipped">(
        result.sources.map((src) => [
          src.source_tool,
          src.status === "ok"
            ? "healthy"
            : src.status === "skipped"
              ? "skipped"
              : "error",
        ]),
      );
      setConnectors((prev) =>
        prev.map((conn) => ({
          ...conn,
          status: statusMap.get(conn.key) ?? conn.status,
        })),
      );

      const parts = [`+${result.total_created} novos`];
      if (result.total_auto_closed > 0) {
        parts.push(`${result.total_auto_closed} fechados`);
      } else {
        parts.push(`${result.total_deduplicated} dedup`);
      }

      setSyncMessage({
        kind: "ok",
        text: parts.join(" · "),
      });
      if (typeof window !== "undefined") {
        window.dispatchEvent(new CustomEvent("inunguis:sync-completed"));
      }
    } catch (err: unknown) {
      const text =
        err instanceof ApiClientError
          ? err.statusCode === 401 || err.statusCode === 403
            ? "Auth/RBAC requerida para sync"
            : err.message
          : "Falha ao sincronizar";
      setSyncMessage({ kind: "error", text });
    } finally {
      setIsSyncing(false);
    }
  };

  return (
    <>
      <div className="mt-auto border-t border-white/[0.08] p-3">
        <div className="mb-2 flex items-center justify-between">
          <span className="text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
            Conectores
          </span>
          <button
            type="button"
            disabled={isSyncing}
            onClick={() => void handleManualSync()}
            title="Sincronizar conectores manualmente"
            className="inline-flex items-center gap-1 rounded border border-white/[0.08] bg-[#13161C] px-2 py-0.5 text-[11px] font-medium text-zinc-300 transition hover:bg-[#1A1E26] hover:text-zinc-100 disabled:opacity-50"
          >
            <RefreshCw
              className={`h-3 w-3 ${isSyncing ? "animate-spin text-emerald-400" : "text-zinc-400"}`}
              strokeWidth={1.75}
            />
            <span>{isSyncing ? "Sync..." : "Sync"}</span>
          </button>
        </div>

        <ul className="space-y-1 text-[11px]">
          {connectors.map((connector) => (
            <li
              key={connector.key}
              className="flex items-center justify-between rounded px-1.5 py-0.5 text-zinc-400"
            >
              <span className="flex items-center gap-1.5">
                <span
                  className={`h-1.5 w-1.5 rounded-full ${connector.status === "healthy"
                      ? "bg-[#10B981]"
                      : connector.status === "skipped"
                        ? "bg-zinc-600"
                        : "bg-red-400"
                    }`}
                />
                <span>{connector.label}</span>
              </span>
              <span className="font-mono text-[10px] text-zinc-500">
                {connector.status === "healthy"
                  ? "ok"
                  : connector.status === "skipped"
                    ? "off"
                    : "err"}
              </span>
            </li>
          ))}
        </ul>

        {syncMessage && (
          <p
            role="status"
            className={`mt-2 truncate rounded border px-2 py-1 font-mono text-[10px] tabular-nums ${syncMessage.kind === "ok"
                ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-300"
                : "border-red-500/25 bg-red-500/10 text-red-300"
              }`}
            title={syncMessage.text}
          >
            {syncMessage.text}
          </p>
        )}

        <div className="mt-2.5 flex items-center justify-between border-t border-white/[0.06] pt-2 text-[11px] text-zinc-500">
          <span className="font-mono">v0.1.0</span>
          <button
            type="button"
            onClick={() => setIsAboutOpen(true)}
            className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-zinc-400 transition hover:bg-[#1A1E26] hover:text-zinc-200"
          >
            <Info className="h-3 w-3" strokeWidth={1.75} />
            <span>Sobre</span>
          </button>
        </div>
      </div>

      {isAboutOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Sobre o Inunguis SOAR"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
          onClick={(event) => {
            if (event.target === event.currentTarget) {
              setIsAboutOpen(false);
            }
          }}
        >
          <div className="w-full max-w-md rounded-md border border-white/[0.08] bg-[#13161C]">
            <div className="flex items-center justify-between border-b border-white/[0.08] bg-[#0E1014] px-5 py-3">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-4 w-4 text-emerald-400" strokeWidth={1.75} />
                <h3 className="text-sm font-semibold text-zinc-100">Inunguis SOAR</h3>
              </div>
              <button
                type="button"
                onClick={() => setIsAboutOpen(false)}
                aria-label="Fechar modal"
                className="rounded border border-white/[0.08] bg-[#13161C] p-1 text-zinc-400 hover:bg-[#1A1E26] hover:text-zinc-100"
              >
                <X className="h-4 w-4" strokeWidth={1.75} />
              </button>
            </div>

            <div className="space-y-4 p-5 text-xs">
              <div className="flex items-center gap-4 rounded-md border border-white/[0.08] bg-[#000000] p-4">
                <BrandMark variant="emblem" size={68} />
                <div className="min-w-0">
                  <p className="text-sm font-semibold tracking-tight text-zinc-100">
                    INUNGUIS <span className="font-mono text-xs text-emerald-400">SOAR</span>
                  </p>
                  <p className="mt-1 text-zinc-400">
                    Triagem unificada cross-tool, reconciliação automática de estado e memória semântica local.
                  </p>
                </div>
              </div>

              <dl className="grid grid-cols-2 gap-2 rounded-md border border-white/[0.08] bg-[#09090B] p-3">
                <div>
                  <dt className="text-[10px] uppercase tracking-wider text-zinc-500">Versão</dt>
                  <dd className="font-mono text-zinc-200">0.1.0</dd>
                </div>
                <div>
                  <dt className="text-[10px] uppercase tracking-wider text-zinc-500">Execução</dt>
                  <dd className="font-mono text-emerald-400">100% On-Premise</dd>
                </div>
                <div>
                  <dt className="text-[10px] uppercase tracking-wider text-zinc-500">Telemetria</dt>
                  <dd className="text-zinc-200">OCSF · pgvector</dd>
                </div>
                <div>
                  <dt className="text-[10px] uppercase tracking-wider text-zinc-500">Fontes</dt>
                  <dd className="text-zinc-200">QRadar, Trend V1, Wazuh</dd>
                </div>
              </dl>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
