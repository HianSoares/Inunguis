"use client";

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
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
    >
      <div className="w-full max-w-lg rounded-lg border border-purple-500/40 bg-soc-surface shadow-2xl">
        <div className="border-b border-soc-border px-5 py-4">
          <h3 id="reopen-alert-modal-title" className="text-base font-semibold text-white">
            Reabrir Alerta na Inbox de Triagem
          </h3>
          <p className="mt-1 line-clamp-2 text-xs text-soc-muted">{alertTitle}</p>
          {ruleName && (
            <p className="mt-1 font-mono text-[11px] text-amber-300">
              Regra vinculada: {ruleName}
            </p>
          )}
        </div>

        <form onSubmit={(event) => void handleSubmit(event)} className="space-y-4 p-5">
          <p className="text-xs text-soc-muted">
            O alerta sairá da fila de Comportamento Esperado, terá o desconto da Camada 1
            (-30 pts) removido e retornará com prioridade completa à fila de triagem.
          </p>

          <div>
            <div className="flex items-center justify-between">
              <label
                htmlFor="reopen-modal-justification"
                className="block text-xs font-semibold uppercase tracking-wide text-soc-muted"
              >
                Justificativa Técnica (mín. {MIN_JUSTIFICATION_LENGTH} caracteres)
              </label>
              <span
                className={`font-mono text-xs ${
                  isLengthValid ? "text-emerald-300" : "text-amber-300"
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
              className="mt-1.5 w-full rounded-md border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white placeholder:text-soc-muted/60 focus:border-purple-400 focus:outline-none"
            />
          </div>

          {(validationError || errorMessage) && (
            <div
              role="alert"
              className="rounded-md border border-severity-critical/50 bg-severity-critical/10 px-3 py-2 text-xs text-red-200"
            >
              {validationError ?? errorMessage}
            </div>
          )}

          <div className="flex items-center justify-end gap-2 border-t border-soc-border pt-4">
            <button
              type="button"
              disabled={isSubmitting}
              onClick={onCloseModal}
              className="rounded-md border border-soc-border bg-soc-surfaceAlt px-4 py-2 text-xs font-semibold text-soc-text transition hover:text-white disabled:opacity-50"
            >
              Cancelar
            </button>
            <button
              type="submit"
              disabled={isSubmitting || !isLengthValid}
              className="rounded-md border border-purple-500/50 bg-purple-500/20 px-4 py-2 text-xs font-semibold text-purple-200 transition hover:bg-purple-500/30 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isSubmitting ? "Reabrindo alerta..." : "Reabrir na Triagem"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
