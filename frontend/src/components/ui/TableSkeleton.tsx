interface TableSkeletonProps {
  rows?: number;
  cols?: number;
}

export function TableSkeleton({ rows = 6, cols = 6 }: TableSkeletonProps) {
  return (
    <div
      aria-live="polite"
      className="overflow-hidden rounded-md border border-white/[0.08] bg-[#13161C]"
    >
      <div className="border-b border-white/[0.08] bg-[#0E1014] px-4 py-2.5">
        <div className="soc-skeleton h-3 w-48 rounded" />
      </div>
      <div className="divide-y divide-white/[0.06]">
        {Array.from({ length: rows }).map((_, rowIdx) => (
          <div
            key={rowIdx}
            className="grid items-center gap-4 px-4 py-3"
            style={{ gridTemplateColumns: `repeat(${cols}, minmax(0, 1fr))` }}
          >
            {Array.from({ length: cols }).map((__, colIdx) => (
              <div
                key={colIdx}
                className={`soc-skeleton h-3.5 rounded ${
                  colIdx === 1 ? "w-5/6" : "w-3/4"
                }`}
              />
            ))}
          </div>
        ))}
      </div>
    </div>
  );
}
