/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        // Charcoal surfaces. 950 is the page (rgb 20,20,20); cards sit one step lighter for depth.
        ink: {
          950: "#141414", 900: "#1a1a1a", 800: "#212121", 700: "#292929", 600: "#323232", 500: "#414141",
        },
        // Gray text hierarchy instead of stark white: titles #E0E0E0, body #B0B0B0, then quieter steps.
        // (Overrides Tailwind's blue-tinted slate so every existing text-slate-* class follows the scale.)
        slate: {
          100: "#E6E6E6", 200: "#E0E0E0", 300: "#B0B0B0", 400: "#989898", 500: "#7A7A7A", 600: "#5E5E5E",
        },
        // Primary accent: rich amber-orange.
        accent: {
          200: "#FFD9A0", 300: "#FFC46B", 400: "#FFAE42", 500: "#F59A23", 600: "#E8791A", 700: "#C25E10",
        },
        sev: { critical: "#F2545B", high: "#FFB84D", medium: "#F08A24", low: "#A9772F" },
      },
      backgroundImage: {
        "accent-gradient": "linear-gradient(135deg, #FFB547 0%, #F5821F 100%)",
        "accent-gradient-hover": "linear-gradient(135deg, #FFC468 0%, #FA9440 100%)",
        "accent-wash": "linear-gradient(135deg, rgba(255,181,71,0.14) 0%, rgba(245,130,31,0.08) 100%)",
      },
      boxShadow: {
        card: "0 1px 0 0 rgba(255,255,255,0.035) inset, 0 12px 28px -14px rgba(0,0,0,0.65)",
        button: "0 1px 0 0 rgba(255,255,255,0.05) inset, 0 6px 14px -8px rgba(0,0,0,0.7)",
        glow: "0 8px 22px -10px rgba(245,130,31,0.55)",
      },
      borderRadius: { card: "14px" },
      fontFamily: {
        sans: ["Inter", "ui-sans-serif", "system-ui", "Segoe UI", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "Consolas", "monospace"],
      },
    },
  },
  plugins: [],
};
