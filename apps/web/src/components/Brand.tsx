/** The ThreatDetekt asterisk mark. Pure SVG, no external assets (the CSP only allows same-origin images). */
export function Asterisk({ size = 24, className }: { size?: number; className?: string }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" role="img" aria-label="ThreatDetekt" className={className}>
      <g stroke="#5ab9fc" strokeWidth="3.4" strokeLinecap="round">
        <path d="M16 4v24M5.6 10l20.8 12M5.6 22l20.8-12" />
      </g>
    </svg>
  );
}

export function Brand({ size = "md" }: { size?: "md" | "lg" }) {
  const large = size === "lg";
  return (
    <span className="inline-flex items-center gap-2.5">
      <Asterisk size={large ? 36 : 22} />
      <span className={`font-medium tracking-tight text-slate-100 ${large ? "text-2xl" : "text-base"}`}>ThreatDetekt</span>
    </span>
  );
}
