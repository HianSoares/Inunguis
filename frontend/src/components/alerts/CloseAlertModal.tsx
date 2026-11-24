"use client";

import { useState } from "react";

import { CLASSIFICATION_LABELS } from "@/components/alerts/AlertBadges";
import type { TriageClassification } from "@/types/alerts";

interface CloseAlertModalProps {
  isOpen: boolean;
  alertTitle: string;
  isSubmitting: boolean;
  errorMessage: string | null;
  onCloseModal: () => void;
  onConfirmClose: (payload: {
    classification: TriageClassification;
    justification: string;
  }) => Promise<void>;
}

const CLASSIFICATION_OPTIONS: readonly TriageClassification[] = [
  "true_positive",
  "benign_expected",
  "false_positive",
  "inconclusive",
];

const MIN_JUSTIFICATION_LENGTH = 15;

export function CloseAlertModal({
  isOpen,
  alertTitle,
  isSubmitting,
  errorMessage,
  onCloseModal,
  onConfirmClose,
}: CloseAlertModalProps) {
  const [classification, setClassification] = useState<TriageClassification>("benign_expected");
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
    await onConfirmClose({
      classification,
      justification: trimmed,
    });
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="close-alert-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
    >
      <div className="w-full max-w-lg rounded-lg border border-soc-border bg-soc-surface shadow-2xl">
        <div className="border-b border-soc-border px-5 py-4">
          <h3 id="close-alert-modal-title" className="text-base font-semibold text-white">
            Encerrar Alerta na Triagem
          </h3>
          <p className="mt-1 line-clamp-2 text-xs text-soc-muted">{alertTitle}</p>
        </div>

        <form onSubmit={(event) => void handleSubmit(event)} className="space-y-4 p-5">
          <div>
            <label
              htmlFor="triage-classification"
              className="block text-xs font-semibold uppercase tracking-wide text-soc-muted"
            >
              Classificação Obrigatória
            </label>
            <select
              id="triage-classification"
              value={classification}
              disabled={isSubmitting}
              onChange={(event) =>
                setClassification(event.target.value as TriageClassification)
              }
              className="mt-1.5 w-full rounded-md border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white focus:border-sky-400 focus:outline-none"
            >
              {CLASSIFICATION_OPTIONS.map((option) => (
                <option key={option} value={option}>
                  {CLASSIFICATION_LABELS[option]}
                </option>
              ))}
            </select>
          </div>

          <div>
            <div className="flex items-center justify-between">
              <label
                htmlFor="triage-justification"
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
              id="triage-justification"
              rows={4}
              value={justification}
              disabled={isSubmitting}
              onChange={(event) => {
                setJustification(event.target.value);
                if (validationError) {
                  setValidationError(null);
                }
              }}
              placeholder="Descreva as evidências analisadas, ativos afetados e motivo do encerramento..."
              className="mt-1.5 w-full rounded-md border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white placeholder:text-soc-muted/60 focus:border-sky-400 focus:outline-none"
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
              className="rounded-md border border-emerald-500/50 bg-emerald-500/20 px-4 py-2 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-500/30 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isSubmitting ? "Registrando encerramento..." : "Confirmar Encerramento"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
