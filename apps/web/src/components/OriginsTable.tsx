import { timeAgo } from "../lib/format";
import { Mono } from "../lib/safe";
import type { DashboardStats } from "../lib/types";

export function OriginsTable({ origins }: { origins: DashboardStats["attacker_origins"] | undefined }) {
  return (
    <section className="card overflow-hidden">
      <header className="card-header">
        <h2 className="card-title">Attacker origins</h2>
        <p className="card-sub">Addresses behind incidents. Country comes from AbuseIPDB / Feodo when known.</p>
      </header>
      {origins === undefined || origins.length === 0 ? (
        <p className="px-6 py-6 text-sm text-slate-400">No attacker addresses yet.</p>
      ) : (
        <table className="w-full text-left text-xs">
          <thead className="border-b border-white/[0.06] text-[11px] uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-6 py-3 font-medium">Address</th>
              <th className="py-3 font-medium">Country</th>
              <th className="py-3 text-right font-medium">Events</th>
              <th className="px-6 py-3 text-right font-medium">Last seen</th>
            </tr>
          </thead>
          <tbody>
            {origins.map((o) => (
              <tr key={o.ip} className="border-b border-white/[0.04] last:border-b-0 even:bg-white/[0.02] hover:bg-accent-500/[0.06]">
                <td className="px-6 py-3.5"><Mono>{o.ip}</Mono></td>
                <td className="py-3.5">{o.country ?? <span className="text-slate-500">unknown</span>}</td>
                <td className="py-3.5 text-right tabular-nums text-accent-300">{o.events}</td>
                <td className="px-6 py-3.5 text-right text-slate-400">{timeAgo(o.last_seen)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
