import type { Metadata } from "next";
import type { ReactNode } from "react";

import "@/app/globals.css";

export const metadata: Metadata = {
  title: "Inunguis SOAR — Triagem Unificada & Correlação Cross-Tool",
  description:
    "Plataforma on-premise de triagem SOC, correlação QRadar/Trend Vision One/Wazuh e aprendizado contínuo.",
};

interface RootLayoutProps {
  children: ReactNode;
}

export default function RootLayout({ children }: RootLayoutProps) {
  return (
    <html lang="pt-BR">
      <body className="min-h-screen bg-soc-bg text-soc-text antialiased">{children}</body>
    </html>
  );
}
