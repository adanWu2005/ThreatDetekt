# ThreatDetekt

An AI incident-response copilot for a security operations center. It ingests live security telemetry, groups it
into incidents, lets an LLM agent investigate each incident against real threat-intelligence sources, and then
**proposes** containment actions that a human must approve.

**Live demo: https://threatdetekt.app** — click **Generate a demo login** on the sign-in page for a temporary,
read-only account (no sign-up, deleted after 24 hours).

Everything it shows is real: the threat feeds, the attacker IPs, the malware indicators and the investigation
results come from live external services and from real traffic hitting a honeypot. There is no seeded or
fabricated data anywhere in the app, the database or the tests.

## What it does

1. **Collects telemetry.** A collector service polls live feeds (SANS ISC DShield, abuse.ch ThreatFox and
   URLhaus, Feodo Tracker, CISA KEV) and reads real Docker events and Nginx/auth logs from an exposed honeypot.
   Events are forwarded to the API with an HMAC-signed webhook.
2. **Correlates incidents.** The API runs detection rules on the decoded request (SQL injection, cross-site
   scripting, path traversal and more) and groups matching events into incidents.
3. **Investigates with an agent.** A Claude tool-calling loop enriches the indicators using AbuseIPDB,
   VirusTotal, GreyNoise, Shodan InternetDB, NVD and CISA KEV, and retrieves matching MITRE ATT&CK techniques
   from a `pgvector` knowledge base. Every tool call is recorded with its input, raw output and latency.
4. **Proposes containment, never executes it alone.** The agent can only create `PENDING_APPROVAL` actions
   (Cloudflare WAF block, Docker network isolation). A human with the right role approves or rejects, and every
   action is written to an append-only audit log with an ID for rollback.
5. **Shows it in a war-room UI.** Incident queue, kill-chain graph, live agent trace, raw log viewer, and a
   containment console. The UI is React; the API enforces permissions on every request.

## Architecture

```
 live feeds + honeypot + Docker events
              │
   telemetry-ingestor  ──(HMAC-signed POST)──▶  FastAPI  ◀──▶  Supabase Postgres (+ pgvector, Auth, RLS)
                                                  │  ▲                      
                              Claude agent loop ──┘  └── Redis (12h OSINT cache, rate limits)
                                                  │
                         approved actions only ───┴──▶ Cloudflare WAF / Docker (via allowlist socket proxy)

 browser ──▶ Caddy (TLS) ──▶ nginx (React app + /api proxy) ──▶ FastAPI
```

| Part | Where | Stack |
|---|---|---|
| API and agent | [apps/api](apps/api) | Python 3.11, FastAPI, Pydantic v2, asyncpg, redis-py, Anthropic SDK |
| Telemetry collector | [apps/telemetry-ingestor](apps/telemetry-ingestor) | Python, httpx, Docker SDK (read-only) |
| Web app | [apps/web](apps/web) | React, TypeScript, Vite, Tailwind, React Flow, DOMPurify |
| Database | [supabase/migrations](supabase/migrations) | PostgreSQL, pgvector, Row Level Security |
| Deployment | [docker-compose.yml](docker-compose.yml), [docker-compose.prod.yml](docker-compose.prod.yml), [DEPLOY.md](DEPLOY.md) | Docker Compose, Caddy (automatic HTTPS) |

## Security design

Security is the point of this project, so the controls are enforced in code, not left to the model:

- **Prompt-injection isolation.** Attacker-controlled log fields (User-Agent, URI, usernames, headers) reach the
  model only inside `<untrusted_telemetry_data>` tags, and the system prompt declares that content to be data.
- **Protected infrastructure.** Code refuses to propose or run a block on private, loopback or link-local
  addresses, `8.8.8.8`, `1.1.1.1`, or the operator's own IP, both when an action is proposed and again when it
  is executed.
- **Human in the loop and RBAC.** Supabase JWT checked on every request. `SOC_ADMIN`, `INCIDENT_RESPONDER` and
  read-only `SECURITY_AUDITOR` roles; the agent itself can never execute a block.
- **SSRF and injection.** Every tool argument is validated before any network call (public-IP check, SHA-256 and
  CVE formats, domain/URL checks). No shell is ever invoked with external input. SQL is parameterized only,
  including the vector queries.
- **XSS.** Logs, indicators and model output are rendered as escaped text; markdown goes through DOMPurify. A lint
  rule bans `dangerouslySetInnerHTML`.
- **Cost controls.** OSINT lookups are cached in Redis for 12 hours, the agent loop is capped at 5 iterations
  and 2048 tokens per call, and VirusTotal calls go through a token bucket.
- **Secrets and webhooks.** Keys live only in the backend environment and are validated at startup. A build
  check fails if any backend secret appears in the web bundle. The ingest webhook needs a valid HMAC-SHA256
  signature (constant-time compare) and is blocked at the public edge in production.
- **Containment safety.** The Docker socket is only reachable through two small allowlist proxies. The API can
  inspect containers and connect or disconnect networks, and nothing else; the collector is read-only.
- **Public demo.** Visitors get a generated read-only account guarded by a per-IP hourly limit, a cap on active
  demo accounts, automatic expiry and an optional Cloudflare Turnstile check.

## Testing

The test suite uses **no mocks for external services**. Integration tests call the real APIs (DShield,
ThreatFox, NVD, VirusTotal, GreyNoise, Supabase, Anthropic, Docker) with real public indicators such as a
current Tor exit node and `CVE-2021-44228`. A test that needs a missing API key is skipped with an explicit
reason and is never faked.

```bash
cd apps/api && pytest -q && mypy --strict app && ruff check .
cd apps/web && npx tsc --noEmit && npm run lint && npm test && npm run build && npm run check:secrets
docker compose config
```

## Run it yourself

1. Copy [.env.example](.env.example) to `.env` and fill in your own keys. The API refuses to start if a required
   key is missing and never substitutes fake data.
2. Apply the migrations and seed the MITRE knowledge base (from `apps/api`):
   `python scripts/apply_migrations.py` then `python scripts/seed_mitre_kb.py`.
3. Start the stack: `docker compose --profile phase3 --profile phase4 up -d --build`, then open
   http://127.0.0.1:8081.
4. Create a user in Supabase and give it a role with `python scripts/add_soc_member.py <email> SOC_ADMIN`.

Production deployment (HTTPS, hardened containers, locked-down Docker access) is covered in
[DEPLOY.md](DEPLOY.md). The original requirements are in [PRD.md](PRD.md).

## Known limitations

- Everyone who signs in shares one workspace; there is no per-tenant separation.
- There is no password-reset screen. Accounts are created by an administrator.
- Old log rows are not pruned automatically, so the database grows over time.
- The optional Cloudflare WAF, Resend and Slack integrations only work when you supply your own keys.
