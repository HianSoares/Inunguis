import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./src/**/*.{js,ts,jsx,tsx,mdx}"],
  theme: {
    extend: {
      colors: {
        soc: {
          bg: "#090d16",
          surface: "#111827",
          surfaceAlt: "#1a2234",
          border: "#263148",
          text: "#e5e7eb",
          muted: "#94a3b8",
        },
        severity: {
          critical: "#ef4444",
          high: "#f97316",
          medium: "#eab308",
          low: "#38bdf8",
        },
      },
    },
  },
  plugins: [],
};

export default config;
