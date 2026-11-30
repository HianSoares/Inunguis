"use client";

import { Ban, Laptop, ShieldAlert } from "lucide-react";
import { useState } from "react";

import { ContainmentConfirmModal } from "@/components/alerts/ContainmentConfirmModal";
import { ApiClientError } from "@/lib/api-client";
import { containBlockIp, containIsolateEndpoint } from "@/lib/playbooks-api";
import type { AlertDetail } from "@/types/alerts";
import type { ContainmentActionResponse, ContainmentActionType } from "@/types/playbooks";

interface AlertContainmentPanelProps {
  alert: AlertDetail;
  containmentEnabled: boolean;
  onContained?: () => void;
}

function isLikelyPublicIpv4(raw: string): boolean {
  const parts = raw.trim().split(".");
  if (parts.length !== 4) {
    return false;
  }
  const nums = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : -1));
  if (nums.some((n) => n < 0 || n > 255)) {
    return false;
  }
  const a = nums[0] ?? -1;
  const b = nums[1] ?? -1;
  if (a === 10 || a === 127 || a === 0) {
    return false;
  }
  if (a === 192 && b === 168) {
    return false;
  }
  if (a === 172 && b >= 16 && b <= 31) {
    return false;
  }
  if (a === 169 && b === 254) {
    return false;
  }
  return true;
}

function isPublicIpCandidate(raw: string): boolean {
  const cleaned = raw.trim();
  if (!cleaned) {
    return false;
  }
  if (cleaned.includes(".")) {
    return isLikelyPublicIpv4(cleaned);
  }
  if (cleaned.includes(":")) {
    const lower = cleaned.toLowerCase();
    return lower !== "::1" && !lower.startsWith("fe80:") && !lower.startsWith("fc") && !lower.startsWith("fd");
  }
  return false;
}

export function AlertContainmentPanel({
  alert,
  containmentEnabled,
  onContained,
}: AlertContainmentPanelProps) {
  const publicIps = Array.from(
    new Set(
      alert.entities
        .filter((e) => e.entity_type === "ip" && isPublicIpCandidate(e.entity_value))
        .map((e) => e.entity_value.trim()),
    ),
  );
  const endpoints = Array.from(
    new Set(
      alert.entities
        .filter((e) => e.entity_type === "hostname" && e.entity_value.trim().length > 0)
        .map((e) => e.entity_value.trim()),
    ),
  );

  const [selectedIp, setSelectedIp] = useState<string>(publicIps[0] ?? "");
  const [selectedEndpoint, setSelectedEndpoint] = useState<string>(endpoints[0] ?? "");
  const [modalAction, setModalAction] = useState<ContainmentActionType | null>(null);
  const [modalTarget, setModalTarget] = useState<string>("");
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [modalError, setModalError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{
    kind: "success" | "warning" | "error";
    text: string;
  } | null>(null);

  if (publicIps.length === 0 && endpoints.length === 0) {
    return null;
  }

  const effectiveIp = publicIps.includes(selectedIp) ? selectedIp : (publicIps[0] ?? "");
  const effectiveEndpoint = endpoints.includes(selectedEndpoint)
    ? selectedEndpoint
    : (endpoints[0] ?? "");

  const handleConfirm = async (payload: { target: string; reason: string }): Promise<void> => {
    if (modalAction === null) {
      return;
    }
    setIsSubmitting(true);
    setModalError(null);
    setFeedback(null);
    try {
      let response: ContainmentActionResponse;
      if (modalAction === "block_ip") {
        response = await containBlockIp(alert.id, {
          ip: payload.target,
          reason: payload.reason,
          confirm: true,
        });
      } else {
        response = await containIsolateEndpoint(alert.id, {
          endpoint: payload.target,
          reason: payload.reason,
          confirm: true,
        });
      }
      setModalAction(null);
      setFeedback({
        kind:
          response.status === "success"
            ? "success"
            : response.status === "failed"
              ? "error"
              : "warning",
        text: response.detail,
      });
      onContained?.();
    } catch (err: unknown) {
      setModalError(
        err instanceof ApiClientError
          ? err.message
          : "Falha ao executar ação de contenção.",
      );
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <>
      <section
        aria-label="Contenção Rápida"
        className="rounded-md border border-white/[0.08] bg-[#13161C] p-3.5 text-xs"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-amber-400" strokeWidth={1.75} />
            <h3 className="text-[11px] font-semibold uppercase tracking-wider text-zinc-200">
              Contenção Rápida (Resposta SOAR)
            </h3>
          </div>
          {!containmentEnabled && (
            <span className="font-mono text-[10px] text-zinc-500">
              Desabilitado via CONTAINMENT_ENABLED
            </span>
          )}
        </div>

        <div className="mt-2.5 flex flex-wrap items-center gap-2">
          {publicIps.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              {publicIps.length > 1 && (
                <select
                  aria-label="Selecionar IP público"
                  value={effectiveIp}
                  disabled={!containmentEnabled}
                  onChange={(event) => setSelectedIp(event.target.value)}
                  className="rounded border border-white/[0.08] bg-[#09090B] px-2 py-1 font-mono text-[11px] text-zinc-200 disabled:opacity-50"
                >
                  {publicIps.map((ip) => (
                    <option key={ip} value={ip}>
                      {ip}
                    </option>
                  ))}
                </select>
              )}
              <button
                type="button"
                disabled={!containmentEnabled}
                onClick={() => {
                  setModalError(null);
                  setModalAction("block_ip");
                  setModalTarget(effectiveIp);
                }}
                className="inline-flex items-center gap-1.5 rounded border border-red-500/30 bg-red-500/10 px-2.5 py-1 text-xs font-medium text-red-300 transition hover:bg-red-500/20 disabled:cursor-not-allowed disabled:border-white/[0.08] disabled:bg-[#09090B] disabled:text-zinc-500"
              >
                <Ban className="h-3.5 w-3.5" strokeWidth={1.75} />
                <span>Bloquear IP no QRadar ({effectiveIp})</span>
              </button>
            </div>
          )}

          {endpoints.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              {endpoints.length > 1 && (
                <select
                  aria-label="Selecionar endpoint"
                  value={effectiveEndpoint}
                  disabled={!containmentEnabled}
                  onChange={(event) => setSelectedEndpoint(event.target.value)}
                  className="rounded border border-white/[0.08] bg-[#09090B] px-2 py-1 font-mono text-[11px] text-zinc-200 disabled:opacity-50"
                >
                  {endpoints.map((ep) => (
                    <option key={ep} value={ep}>
                      {ep}
                    </option>
                  ))}
                </select>
              )}
              <button
                type="button"
                disabled={!containmentEnabled}
                onClick={() => {
                  setModalError(null);
                  setModalAction("isolate_endpoint");
                  setModalTarget(effectiveEndpoint);
                }}
                className="inline-flex items-center gap-1.5 rounded border border-amber-500/30 bg-amber-500/10 px-2.5 py-1 text-xs font-medium text-amber-300 transition hover:bg-amber-500/20 disabled:cursor-not-allowed disabled:border-white/[0.08] disabled:bg-[#09090B] disabled:text-zinc-500"
              >
                <Laptop className="h-3.5 w-3.5" strokeWidth={1.75} />
                <span>Isolar Endpoint no Trend V1 ({effectiveEndpoint})</span>
              </button>
            </div>
          )}
        </div>

        {feedback && (
          <div
            role="status"
            className={`mt-2.5 rounded border px-3 py-2 text-xs ${
              feedback.kind === "success"
                ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-300"
                : feedback.kind === "warning"
                  ? "border-amber-500/30 bg-amber-500/10 text-amber-300"
                  : "border-red-500/25 bg-red-500/10 text-red-300"
            }`}
          >
            {feedback.text}
          </div>
        )}
      </section>

      <ContainmentConfirmModal
        isOpen={modalAction !== null}
        action={modalAction}
        target={modalTarget}
        isSubmitting={isSubmitting}
        errorMessage={modalError}
        onClose={() => setModalAction(null)}
        onConfirm={handleConfirm}
      />
    </>
  );
}
