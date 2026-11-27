"use client";

import { RotateCcw, X } from "lucide-react";
import { useState } from "react";

interface ReopenAlertModalProps {
  isOpen: boolean;
  alertTitle: string;
  ruleName: string | null;
  isSubmitting: boolean;
  errorMessage: string | null;
  onCloseModal: () => void;
  onConfirmReopen: (justification: string) => Promise<void>;
}

const MIN_JUSTIFICATION_LENGTH = 15;

export function ReopenAlertModal({
  isOpen,
  alertTitle,
  ruleName,
  isSubmitting,
  errorMessage,
  onCloseModal,
  onConfirmReopen,
}: ReopenAlertModalProps) {
  const [justification, setJustification] = useState<string>("");
  const [validationError, setValidationError] = useState<string | null>(null);

  if (!isOpen) {
    return null;
  }

  const trimmedLength = justification.trim().length;
  const isLengthValid = trimmedLength >= MIN_JUSTIFICATION_LENGTH;

  const handleSubmit = async (event: React.FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault();
    const trimmed = justification.trim();
    if (trimmed.length < MIN_JUSTIFICATION_LENGTH) {
      setValidationError(
        `A justificativa deve conter pelo menos ${MIN_JUSTIFICATION_LENGTH} caracteres úteis.`,
      );
      return;
    }
    setValidationError(null);
    await onConfirmReopen(trimmed);
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="reopen-alert-modal-title"
      className="fixed inset-0 z-[60] flex items-center justify-center bg-black/75 p-4"
    >
      <div className="w-full max-w-lg rounded-md border border-white/[0.08] bg-[#13161C]">
        <div className="flex items-start justify-between gap-3 border-b border-white/[0.08] bg-[#0E1014] px-5 py-3.5">
          <div className="min-w-0">
            <h3
              id="reopen-alert-modal-title"
              className="flex items-center gap-2 text-sm font-semibold text-zinc-100"
            >
              <RotateCcw className="h-4 w-4 text-orange-400" strokeWidth={1.75} />
              <span>Reabrir Alerta na Triagem</span>
            </h3>
            <p className="mt-0.5 line-clamp-2 text-xs text-zinc-400">{alertTitle}</p>
            {ruleName && (
              <p className="mt-1 font-mono text-[11px] text-amber-400">
                Regra: {ruleName}
              </p>
            )}
          </div>
          <button
            type="button"
            disabled={isSubmitting}
            onClick={onCloseModal}
            aria-label="Fechar modal"
            className="rounded border border-white/[0.08] bg-[#13161C] p-1 text-zinc-400 transition hover:bg-[#1A1E26] hover:text-zinc-100 disabled:opacity-50"
          >
            <X className="h-4 w-4" strokeWidth={1.75} />
          </button>
        </div>

        <form onSubmit={(event) => void handleSubmit(event)} className="space-y-4 p-5">
          <p className="text-xs text-zinc-400">
            O alerta sairá de Comportamento Esperado, perderá o desconto da Camada 1
            (-30 pts) e retornará com prioridade completa à Inbox de Triagem.
          </p>

          <div>
            <div className="flex items-center justify-between">
              <label
                htmlFor="reopen-modal-justification"
                className="block text-[11px] font-medium uppercase tracking-wider text-zinc-400"
              >
                Justificativa Técnica
              </label>
              <span
                className={`font-mono text-[11px] tabular-nums ${
                  isLengthValid ? "text-emerald-400" : "text-amber-400"
                }`}
              >
                {trimmedLength}/{MIN_JUSTIFICATION_LENGTH}
              </span>
            </div>
            <textarea
              id="reopen-modal-justification"
              rows={4}
              value={justification}
              disabled={isSubmitting}
              onChange={(event) => {
                setJustification(event.target.value);
                if (validationError) {
                  setValidationError(null);
                }
              }}
              placeholder="Descreva o comportamento atípico observado ou motivo da reabertura..."
              className="mt-1.5 w-full rounded border border-white/[0.08] bg-[#09090B] px-3 py-2 text-xs text-zinc-100 placeholder:text-zinc-500 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          {(validationError || errorMessage) && (
            <div
              role="alert"
              className="rounded border border-red-500/25 bg-red-500/10 px-3 py-2 text-xs text-red-300"
            >
              {validationError ?? errorMessage}
            </div>
          )}

          <div className="flex items-center justify-end gap-2 border-t border-white/[0.08] pt-4">
            <button
              type="button"
              disabled={isSubmitting}
              onClick={onCloseModal}
              className="rounded border border-white/[0.08] bg-[#1A1E26] px-3.5 py-1.5 text-xs font-medium text-zinc-300 transition hover:text-zinc-100 disabled:opacity-50"
            >
              Cancelar
            </button>
            <button
              type="submit"
              disabled={isSubmitting || !isLengthValid}
              className="rounded border border-orange-500/30 bg-orange-500/15 px-3.5 py-1.5 text-xs font-semibold text-orange-300 transition hover:bg-orange-500/25 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isSubmitting ? "Reabrindo..." : "Confirmar Reabertura"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
