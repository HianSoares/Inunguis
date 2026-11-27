import Image from "next/image";

import inunguisEmblem from "../../../public/brand/inunguis-emblem.png";
import inunguisMark from "../../../public/brand/inunguis-mark.png";

interface BrandMarkProps {
  variant?: "mark" | "emblem";
  size?: number;
  className?: string;
  priority?: boolean;
}

export function BrandMark({
  variant = "mark",
  size = 28,
  className = "",
  priority = false,
}: BrandMarkProps) {
  const src = variant === "emblem" ? inunguisEmblem : inunguisMark;

  return (
    <Image
      src={src}
      alt="Inunguis SOAR"
      width={size}
      height={size}
      priority={priority}
      className={`shrink-0 select-none object-contain ${className}`}
    />
  );
}
