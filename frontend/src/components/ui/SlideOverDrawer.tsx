"use client";

import { ExternalLink, X } from "lucide-react";
import Link from "next/link";
import { useEffect, type ReactNode } from "react";

interface SlideOverDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  headerBadges?: ReactNode;
  headerActions?: ReactNode;
  fullPageHref?: string;
  fullPageLabel?: string;
  children: ReactNode;
}

export function SlideOverDrawer({
  isOpen,
  onClose,
  title,
  subtitle,
  headerBadges,
  headerActions,
  fullPageHref,
  fullPageLabel = "Página completa",
  children,
}: SlideOverDrawerProps) {
  useEffect(() => {
    if (!isOpen) {
      return;
    }
    const handleKeyDown = (event: KeyboardEvent): void => {
      if (event.key === "Escape") {
        onClose();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => {
      window.removeEventListener("keydown", handleKeyDown);
    };
  }, [isOpen, onClose]);

  if (!isOpen) {
    return null;
  }

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={title}
      className="fixed inset-0 z-50 flex justify-end bg-black/65"
      onClick={(event) => {
        if (event.target === event.currentTarget) {
          onClose();
        }
      }}
    >
      <aside className="flex h-full w-full max-w-3xl flex-col border-l border-white/[0.08] bg-[#13161C]">
        <header className="shrink-0 border-b border-white/[0.08] bg-[#0E1014] px-5 py-3.5">
          <div className="flex items-start justify-between gap-3">
            <div className="min-w-0 flex-1 space-y-1.5">
              {headerBadges && <div className="flex flex-wrap items-center gap-1.5">{headerBadges}</div>}
              <h2 className="truncate text-sm font-semibold text-zinc-100">{title}</h2>
              {subtitle && (
                <p className="truncate font-mono text-[11px] text-zinc-400">{subtitle}</p>
              )}
            </div>

            <div className="flex shrink-0 items-center gap-1.5">
              {headerActions}
              {fullPageHref && (
                <Link
                  href={fullPageHref}
                  className="inline-flex items-center gap-1 rounded border border-white/[0.08] bg-[#13161C] px-2.5 py-1 text-xs font-medium text-zinc-300 transition hover:bg-[#1A1E26] hover:text-zinc-100"
                >
                  <span>{fullPageLabel}</span>
                  <ExternalLink className="h-3.5 w-3.5" strokeWidth={1.75} />
                </Link>
              )}
              <button
                type="button"
                onClick={onClose}
                aria-label="Fechar painel"
                className="inline-flex h-7 w-7 items-center justify-center rounded border border-white/[0.08] bg-[#13161C] text-zinc-400 transition hover:bg-[#1A1E26] hover:text-zinc-100"
              >
                <X className="h-4 w-4" strokeWidth={1.75} />
              </button>
            </div>
          </div>
        </header>

        <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{children}</div>
      </aside>
    </div>
  );
}
