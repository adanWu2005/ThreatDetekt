import { describe, expect, it } from "vitest";
import { parseSseChunk } from "./api";
import { headlineFor } from "./trace";
import { formatDuration, formatPercent } from "./format";

describe("SSE parsing (frame format produced by app/agent/loop.py sse_format)", () => {
  it("parses complete frames and keeps the partial tail", () => {
    const buf =
      'event: started\ndata: {"incident_id":"x","model":"m","max_tool_calls":5}\n\n' +
      'event: tool_call\ndata: {"tool":"enrich_ip_intelligence","input":{"ip":"1.2.3.4"},"call":1}\n\n' +
      'event: done\ndata: {"tool_ca';
    const { events, rest } = parseSseChunk(buf);
    expect(events.map((e) => e.event)).toEqual(["started", "tool_call"]);
    expect(rest).toBe('event: done\ndata: {"tool_ca');
  });

  it("skips malformed frames instead of throwing", () => {
    const { events } = parseSseChunk("event: error\ndata: not-json\n\nevent: done\ndata: {}\n\n");
    expect(events.map((e) => e.event)).toEqual(["done"]);
  });
});

describe("trace headlines", () => {
  it("summarises an enrichment trace from its stored output", () => {
    const h = headlineFor({
      tool_name: "enrich_ip_intelligence",
      tool_output: {
        sources: {
          abuseipdb: { abuseConfidenceScore: 100, totalReports: 412 },
          greynoise: { classification: "malicious" },
          shodan_internetdb: { ports: [22, 80] },
        },
      },
    });
    expect(h).toBe("AbuseIPDB: 100% confidence - 412 reports | GreyNoise: malicious | Shodan: ports 22, 80");
  });

  it("surfaces tool errors", () => {
    expect(headlineFor({ tool_name: "x", tool_output: { error: "rate limited" } })).toBe("ERROR: rate limited");
  });
});

describe("formatting", () => {
  it("never invents numbers for missing data", () => {
    expect(formatDuration(null)).toBe("—");
    expect(formatPercent(null)).toBe("—");
    expect(formatPercent(0.25)).toBe("25%");
  });
});
