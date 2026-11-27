import type { ReactNode } from "react";

import { BrandMark } from "@/components/ui/BrandMark";

interface EmptyStateProps {
  title: string;
  description: string;
  action?: ReactNode;
  showEmblem?: boolean;
}

export function EmptyState({
  title,
  description,
  action,
  showEmblem = true,
}: EmptyStateProps) {
  return (
    <div className="flex flex-col items-center justify-center rounded-md border border-white/[0.08] bg-[#13161C] px-6 py-12 text-center">
      {showEmblem && (
        <div className="mb-3 rounded-full border border-white/[0.06] bg-[#09090B] p-3">
          <BrandMark variant="emblem" size={64} className="opacity-85" />
        </div>
      )}
      <h3 className="text-sm font-semibold text-zinc-100">{title}</h3>
      <p className="mt-1 max-w-md text-xs text-zinc-400">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}
