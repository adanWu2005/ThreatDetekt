import { useId } from "react";

/** Amber-orange asterisk mark. Pure SVG, no external assets (the CSP only allows same-origin images). */
export function Asterisk({ size = 24, className }: { size?: number; className?: string }) {
  const gradient = `asterisk-${useId().replace(/[^a-zA-Z0-9]/g, "")}`;
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" role="img" aria-label="ThreatDetekt" className={className}>
      <defs>
        <linearGradient id={gradient} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#FFB547" />
          <stop offset="1" stopColor="#F5821F" />
        </linearGradient>
      </defs>
      <g stroke={`url(#${gradient})`} strokeWidth="3.4" strokeLinecap="round">
        <path d="M16 4v24M5.6 10l20.8 12M5.6 22l20.8-12" />
      </g>
    </svg>
  );
}

export function Brand({ size = "md" }: { size?: "md" | "lg" }) {
  const large = size === "lg";
  return (
    <span className="inline-flex items-center gap-2.5">
      <Asterisk size={large ? 44 : 24} />
      <span className={`font-semibold tracking-tight text-slate-200 ${large ? "text-3xl" : "text-base"}`}>ThreatDetekt</span>
    </span>
  );
}
