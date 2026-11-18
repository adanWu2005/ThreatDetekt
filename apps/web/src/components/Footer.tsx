import { Brand } from "./Brand";

interface FooterLink {
  label: string;
  href: string;
  external?: boolean;
}

// Every link is a source this platform genuinely uses; no placeholder pages.
const COLUMNS: { title: string; links: FooterLink[] }[] = [
  {
    title: "Workspace",
    links: [{ label: "Dashboard", href: "#/" }],
  },
  {
    title: "Threat intelligence",
    links: [
      { label: "MITRE ATT&CK", href: "https://attack.mitre.org/", external: true },
      { label: "CISA KEV catalog", href: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", external: true },
      { label: "abuse.ch", href: "https://abuse.ch/", external: true },
      { label: "DShield", href: "https://isc.sans.edu/", external: true },
    ],
  },
  {
    title: "Enrichment",
    links: [
      { label: "AbuseIPDB", href: "https://www.abuseipdb.com/", external: true },
      { label: "VirusTotal", href: "https://www.virustotal.com/", external: true },
      { label: "GreyNoise", href: "https://www.greynoise.io/", external: true },
      { label: "NIST NVD", href: "https://nvd.nist.gov/", external: true },
    ],
  },
];

export function Footer() {
  return (
    <footer className="mt-20 border-t border-white/[0.06] bg-ink-900/40">
      <div className="mx-auto max-w-[1400px] px-8 py-16">
        <div className="flex justify-center">
          <Brand size="lg" />
        </div>
        <p className="mx-auto mt-4 max-w-md text-center text-sm text-slate-400">
          Real telemetry in, human-approved containment out.
        </p>
        <nav aria-label="Footer" className="mx-auto mt-12 grid max-w-3xl grid-cols-1 gap-10 text-center sm:grid-cols-3">
          {COLUMNS.map((col) => (
            <div key={col.title}>
              <h2 className="text-[11px] font-medium uppercase tracking-[0.16em] text-slate-500">{col.title}</h2>
              <ul className="mt-4 space-y-2.5">
                {col.links.map((l) => (
                  <li key={l.label}>
                    <a
                      href={l.href}
                      {...(l.external ? { target: "_blank", rel: "noopener noreferrer" } : {})}
                      className="text-sm text-slate-300 transition hover:text-accent-300"
                    >
                      {l.label}
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </nav>
        <p className="mt-14 text-center text-xs text-slate-500">© {new Date().getFullYear()} ThreatDetekt</p>
      </div>
    </footer>
  );
}
