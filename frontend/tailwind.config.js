/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ["Inter", "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "monospace"],
      },
      colors: {
        ink: { 950: "#070b12", 900: "#0b111b", 850: "#0f1724", 800: "#141d2c", 700: "#1d2a3d", 600: "#2a3a52" },
        sev: { critical: "#ef4444", high: "#f97316", medium: "#eab308", low: "#38bdf8", info: "#94a3b8" },
        accent: { DEFAULT: "#22d3ee", dim: "#0e7490" },
      },
    },
  },
  plugins: [],
};
