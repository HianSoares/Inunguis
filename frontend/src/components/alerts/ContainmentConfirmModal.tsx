"use client";

import { Ban, Laptop, ShieldAlert, X } from "lucide-react";
import { useEffect, useState } from "react";

import type { ContainmentActionType } from "@/types/playbooks";

interface ContainmentConfirmModalProps {
  isOpen: boolean;
  action: ContainmentActionType | null;
  target: string;
  isSubmitting: boolean;
  errorMessage: string | null;
  onClose: () => void;
  onConfirm: (payload: { target: string; reason: string }) => Promise<void>;
}

const MIN_REASON_LENGTH = 5;

export function ContainmentConfirmModal({
  isOpen,
  action,
  target,
  isSubmitting,
  errorMessage,
  onClose,
  onConfirm,
}: ContainmentConfirmModalProps) {
  const [typedTarget, setTypedTarget] = useState<string>("");
  const [reason, setReason] = useState<string>("");
  const [validationError, setValidationError] = useState<string | null>(null);

  useEffect(() => {
    if (isOpen) {
      setTypedTarget("");
      setReason("");
      setValidationError(null);
    }
  }, [isOpen, action, target]);

  if (!isOpen || action === null) {
    return null;
  }

  const isBlockIp = action === "block_ip";
  const targetMatches = typedTarget.trim() === target.trim() && target.trim().length > 0;
  const reasonValid = reason.trim().length >= MIN_REASON_LENGTH;
  const canSubmit = targetMatches && reasonValid && !isSubmitting;

  const handleSubmit = async (event: React.FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault();
    if (!targetMatches) {
      setValidationError(`Digite exatamente '${target}' para confirmar o alvo.`);
      return;
    }
    if (!reasonValid) {
      setValidationError(`Informe uma justificativa com ao menos ${MIN_REASON_LENGTH} caracteres.`);
      return;
    }
    setValidationError(null);
    await onConfirm({ target: target.trim(), reason: reason.trim() });
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="containment-modal-title"
    >
      <div className="w-full max-w-lg rounded-md border border-white/[0.1] bg-[#0E1014] shadow-2xl">
        <div className="flex items-start justify-between gap-3 border-b border-white/[0.08] px-5 py-4">
          <div className="flex items-start gap-2.5">
            {isBlockIp ? (
              <Ban className="mt-0.5 h-4 w-4 shrink-0 text-red-400" strokeWidth={1.75} />
            ) : (
              <Laptop className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" strokeWidth={1.75} />
            )}
            <div>
              <h3 id="containment-modal-title" className="text-sm font-semibold text-zinc-100">
                {isBlockIp
                  ? "Confirmar Bloqueio de IP no QRadar"
                  : "Confirmar Isolamento de Endpoint no Trend V1"}
              </h3>
              <p className="mt-0.5 font-mono text-xs text-zinc-400">Alvo: {target}</p>
            </div>
          </div>
          <button
            type="button"
            disabled={isSubmitting}
            onClick={onClose}
            className="rounded border border-white/[0.08] bg-[#13161C] p-1 text-zinc-400 hover:text-zinc-100 disabled:opacity-50"
            aria-label="Fechar confirmação"
          >
            <X className="h-4 w-4" strokeWidth={1.75} />
          </button>
        </div>

        <form onSubmit={(event) => void handleSubmit(event)} className="space-y-4 px-5 py-4 text-xs">
          <div className="flex items-start gap-2 rounded border border-amber-500/30 bg-amber-500/10 p-3 text-amber-200">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" strokeWidth={1.75} />
            <p>
              Ação de resposta registrada na trilha auditável SHA-256 (triage_history +
              audit_logs). Confirme o identificador exato do alvo e a justificativa técnica.
            </p>
          </div>

          <div>
            <label htmlFor="containment-confirm-target" className="block font-medium text-zinc-200">
              1. Digite <span className="font-mono text-emerald-400">{target}</span> para confirmar
            </label>
            <input
              id="containment-confirm-target"
              type="text"
              value={typedTarget}
              disabled={isSubmitting}
              onChange={(event) => setTypedTarget(event.target.value)}
              placeholder={target}
              className="mt-1.5 w-full rounded border border-white/[0.08] bg-[#09090B] px-3 py-2 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="containment-reason" className="block font-medium text-zinc-200">
              2. Justificativa operacional (mín. 5 caracteres)
            </label>
            <textarea
              id="containment-reason"
              rows={3}
              value={reason}
              disabled={isSubmitting}
              onChange={(event) => setReason(event.target.value)}
              placeholder="Ex.: Tráfego C2 confirmado ou movimento lateral ativo na estação..."
              className="mt-1.5 w-full rounded border border-white/[0.08] bg-[#09090B] px-3 py-2 text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          {(validationError || errorMessage) && (
            <div
              role="alert"
              className="rounded border border-red-500/25 bg-red-500/10 px-3 py-2 text-red-300"
            >
              {validationError ?? errorMessage}
            </div>
          )}

          <div className="flex items-center justify-end gap-2 border-t border-white/[0.08] pt-3">
            <button
              type="button"
              disabled={isSubmitting}
              onClick={onClose}
              className="rounded border border-white/[0.08] bg-[#13161C] px-3 py-1.5 font-medium text-zinc-300 hover:bg-[#1A1E26] disabled:opacity-50"
            >
              Cancelar
            </button>
            <button
              type="submit"
              disabled={!canSubmit}
              className="rounded border border-red-500/40 bg-red-500/20 px-3.5 py-1.5 font-semibold text-red-200 transition hover:bg-red-500/30 disabled:cursor-not-allowed disabled:opacity-40"
            >
              {isSubmitting
                ? "Executando..."
                : isBlockIp
                  ? "Confirmar Bloqueio"
                  : "Confirmar Isolamento"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
