import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./src/**/*.{js,ts,jsx,tsx,mdx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ["var(--font-inter)", "ui-sans-serif", "system-ui", "sans-serif"],
        mono: [
          "var(--font-jetbrains-mono)",
          "ui-monospace",
          "SFMono-Regular",
          "Menlo",
          "monospace",
        ],
      },
      colors: {
        soc: {
          bg: "#09090B",
          panel: "#0E1014",
          surface: "#13161C",
          surfaceAlt: "#1A1E26",
          border: "rgba(255, 255, 255, 0.08)",
          text: "#E4E4E7",
          muted: "#A1A1AA",
          subtle: "#71717A",
        },
        brand: {
          DEFAULT: "#10B981",
          hover: "#059669",
        },
        severity: {
          critical: "#EF4444",
          high: "#F97316",
          medium: "#F59E0B",
          low: "#38BDF8",
        },
      },
    },
  },
  plugins: [],
};

export default config;
