"use client";

import { ArrowUpRight, X } from "lucide-react";
import { useEffect, useState } from "react";

import { CLASSIFICATION_LABELS } from "@/components/alerts/AlertBadges";
import type { SourceTool, TriageClassification } from "@/types/alerts";

interface CloseAlertModalProps {
  isOpen: boolean;
  alertTitle: string;
  sourceTool?: SourceTool;
  writebackEnabled?: boolean;
  isSubmitting: boolean;
  errorMessage: string | null;
  onCloseModal: () => void;
  onConfirmClose: (payload: {
    classification: TriageClassification;
    justification: string;
    sync_to_source: boolean;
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
  sourceTool,
  writebackEnabled = false,
  isSubmitting,
  errorMessage,
  onCloseModal,
  onConfirmClose,
}: CloseAlertModalProps) {
  const [classification, setClassification] = useState<TriageClassification>("benign_expected");
  const [justification, setJustification] = useState<string>("");
  const [syncToSource, setSyncToSource] = useState<boolean>(false);
  const [validationError, setValidationError] = useState<string | null>(null);

  useEffect(() => {
    if (!isOpen) {
      setSyncToSource(false);
      setValidationError(null);
    }
  }, [isOpen]);

  if (!isOpen) {
    return null;
  }

  const trimmedLength = justification.trim().length;
  const isLengthValid = trimmedLength >= MIN_JUSTIFICATION_LENGTH;
  const isSourceSupported = sourceTool !== "wazuh";
  const canToggleWriteback = writebackEnabled && isSourceSupported;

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
      sync_to_source: canToggleWriteback ? syncToSource : false,
    });
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="close-alert-modal-title"
      className="fixed inset-0 z-[60] flex items-center justify-center bg-black/75 p-4"
    >
      <div className="w-full max-w-lg rounded-md border border-white/[0.08] bg-[#13161C]">
        <div className="flex items-start justify-between gap-3 border-b border-white/[0.08] bg-[#0E1014] px-5 py-3.5">
          <div className="min-w-0">
            <h3 id="close-alert-modal-title" className="text-sm font-semibold text-zinc-100">
              Encerrar na Triagem
            </h3>
            <p className="mt-0.5 line-clamp-2 text-xs text-zinc-400">{alertTitle}</p>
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
          <div>
            <label
              htmlFor="triage-classification"
              className="block text-[11px] font-medium uppercase tracking-wider text-zinc-400"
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
              className="mt-1.5 w-full rounded border border-white/[0.08] bg-[#09090B] px-3 py-2 text-xs text-zinc-100 focus:border-emerald-500 focus:outline-none"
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
                className="block text-[11px] font-medium uppercase tracking-wider text-zinc-400"
              >
                Justificativa Técnica
              </label>
              <span
                className={`font-mono text-[11px] tabular-nums ${isLengthValid ? "text-emerald-400" : "text-amber-400"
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
              className="mt-1.5 w-full rounded border border-white/[0.08] bg-[#09090B] px-3 py-2 text-xs text-zinc-100 placeholder:text-zinc-500 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          {sourceTool !== undefined && (
            <div className="rounded border border-white/[0.08] bg-[#09090B] px-3 py-2.5">
              <label
                htmlFor="sync-to-source-toggle"
                className={`flex items-start gap-2.5 ${canToggleWriteback ? "cursor-pointer" : "cursor-not-allowed opacity-60"
                  }`}
              >
                <input
                  id="sync-to-source-toggle"
                  type="checkbox"
                  checked={canToggleWriteback ? syncToSource : false}
                  disabled={isSubmitting || !canToggleWriteback}
                  onChange={(event) => setSyncToSource(event.target.checked)}
                  className="mt-0.5 h-3.5 w-3.5 rounded border-white/20 bg-[#13161C] text-emerald-500 focus:ring-emerald-500"
                />
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-1.5 text-xs font-medium text-zinc-200">
                    <span>Fechar também na ferramenta de origem (QRadar / Trend V1)</span>
                    <ArrowUpRight className="h-3.5 w-3.5 text-zinc-500" strokeWidth={1.75} />
                  </div>
                  {!writebackEnabled ? (
                    <p className="mt-0.5 font-mono text-[10px] text-zinc-500">
                      Desabilitado via WRITEBACK_ENABLED
                    </p>
                  ) : !isSourceSupported ? (
                    <p className="mt-0.5 font-mono text-[10px] text-zinc-500">
                      Conector Wazuh não suporta fechamento remoto
                    </p>
                  ) : (
                    <p className="mt-0.5 text-[11px] text-zinc-400">
                      Falhas na origem não revertem o encerramento local.
                    </p>
                  )}
                </div>
              </label>
            </div>
          )}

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
              className="rounded bg-[#10B981] px-3.5 py-1.5 text-xs font-semibold text-zinc-950 transition hover:bg-[#059669] disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isSubmitting ? "Registrando..." : "Confirmar Encerramento"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
