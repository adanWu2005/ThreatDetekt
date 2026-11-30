interface FooterLink {
  label: string;
  href: string;
}

// Every link is a source this platform genuinely uses; no placeholder pages.
const SOURCES: FooterLink[] = [
  { label: "MITRE ATT&CK", href: "https://attack.mitre.org/" },
  { label: "CISA KEV catalog", href: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog" },
  { label: "abuse.ch", href: "https://abuse.ch/" },
  { label: "DShield", href: "https://isc.sans.edu/" },
  { label: "AbuseIPDB", href: "https://www.abuseipdb.com/" },
  { label: "VirusTotal", href: "https://www.virustotal.com/" },
  { label: "GreyNoise", href: "https://www.greynoise.io/" },
  { label: "NIST NVD", href: "https://nvd.nist.gov/" },
];

export function Footer() {
  return (
    <footer className="mt-12 border-t border-white/[0.09] px-4 py-5 sm:px-6 lg:px-8">
      <nav aria-label="Threat intelligence sources" className="flex flex-wrap items-center gap-x-5">
        <span className="label w-full py-1 xl:w-auto">Data sources</span>
        {SOURCES.map((l) => (
          <a key={l.label} href={l.href} target="_blank" rel="noopener noreferrer" className="link-action !text-slate-300">
            {l.label}
          </a>
        ))}
      </nav>
      <p className="mt-2 text-xs text-slate-400">© {new Date().getFullYear()} ThreatDetekt</p>
    </footer>
  );
}
