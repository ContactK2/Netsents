import type { Config } from "tailwindcss";

const config: Config = {
  content: [
    "./pages/**/*.{js,ts,jsx,tsx,mdx}",
    "./components/**/*.{js,ts,jsx,tsx,mdx}",
    "./app/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      colors: {
        ops: {
          amber:           "#4db8ff",
          gold:            "#90d4ff",
          dim:             "#4a7a9a",
          darker:          "#1e3d52",
          threat:          "#ff4444",
          "threat-dim":    "#3d0000",
          safe:            "#00e676",
          "safe-dim":      "#004d26",
          bg:              "#080c14",
          panel:           "#0d1420",
          row:             "#111828",
          border:          "#1a2840",
          "border-bright": "#2a3d5a",
        },
      },
      fontFamily: {
        mono: ["var(--font-mono)", "Courier New", "monospace"],
      },
      animation: {
        blink:        "blink 1s step-end infinite",
        "slide-in":   "slideIn 0.15s ease-out",
        "fade-up":    "fadeUp 0.3s ease-out",
        "glow-pulse": "glowPulse 2.5s ease-in-out infinite",
      },
      keyframes: {
        blink: {
          "0%, 50%":   { opacity: "1" },
          "51%, 100%": { opacity: "0" },
        },
        slideIn: {
          from: { transform: "translateX(-6px)", opacity: "0" },
          to:   { transform: "translateX(0)",    opacity: "1" },
        },
        fadeUp: {
          from: { transform: "translateY(8px)", opacity: "0" },
          to:   { transform: "translateY(0)",   opacity: "1" },
        },
        glowPulse: {
          "0%, 100%": { textShadow: "0 0 6px rgba(77,184,255,0.3)" },
          "50%":       { textShadow: "0 0 20px rgba(77,184,255,0.75)" },
        },
      },
      boxShadow: {
        "amber-sm":  "0 0 8px rgba(77,184,255,0.18)",
        "amber-md":  "0 0 20px rgba(77,184,255,0.28)",
        "threat-sm": "0 0 8px rgba(255,68,68,0.22)",
        "threat-md": "0 0 20px rgba(255,68,68,0.4)",
      },
    },
  },
  plugins: [],
};

export default config;
