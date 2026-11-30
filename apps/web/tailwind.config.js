/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        // "Night and sky blue". 950 is the page, 900 a panel, 800 a raised block inside a panel.
        ink: {
          950: "#0a0d14", 900: "#131824", 800: "#1a2130", 700: "#222b3d", 600: "#2d374b", 500: "#46526a",
        },
        // Text steps. 400 is the dimmest step used for text; it stays above 4.5:1 on every surface.
        slate: { 100: "#f5f7fa", 200: "#e9edf3", 300: "#c3cbd8", 400: "#9aa4b5" },
        // Interactive blue. Warm colours are reserved for severity and warnings.
        accent: { 200: "#c4e4ff", 300: "#8fd0fd", 400: "#5ab9fc", 500: "#38a5f0", 600: "#1f86cf" },
        sev: { critical: "#ff7078", high: "#ff9f43", medium: "#f2cc4e", low: "#aeb9cc" },
        ok: "#5fd39a",
      },
      borderRadius: { card: "12px" },
      fontFamily: {
        sans: ['"Geist Variable"', "system-ui", "sans-serif"],
        mono: ['"Geist Mono Variable"', "ui-monospace", "SFMono-Regular", "Consolas", "monospace"],
      },
    },
  },
  plugins: [],
};
