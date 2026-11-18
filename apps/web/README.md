# SOC War Room (apps/web)

React + TypeScript + Tailwind + React Flow. Talks only to the API (bearer-token auth) and to Supabase Auth (sign-in).

## First login

1. Supabase dashboard -> Authentication -> Users -> Add user (tick **Auto Confirm User**). Set the password there.
2. Give that user a SOC role (the password never touches this repo):
   `cd apps/api && python scripts/add_soc_member.py you@example.com SOC_ADMIN`
   (roles: `SOC_ADMIN`, `INCIDENT_RESPONDER`, `SECURITY_AUDITOR`; the auditor is read-only).

## Run

- Dev: start the API (`apps/api`, port 8000) and `npm run dev` here (port 5173; `/api` is proxied to the API).
- Docker: `docker compose --profile phase3 --profile phase4 up -d --build` then open http://127.0.0.1:8081
  (nginx serves the bundle and proxies `/api`; the telemetry ingestor feeds it real data).

Only `SUPABASE_URL` and `SUPABASE_ANON_KEY` (both public by design) are read from the repo-root `.env` at build time.

## Checks

`npx tsc --noEmit` · `npm run lint` · `npm test` · `npm run build` · `npm run check:secrets` (fails if any backend secret
from `.env` appears in the built bundle).

## Security notes

- Attacker-controlled text (URIs, headers, usernames, IoCs, LLM output) is rendered only as React text children in
  escaped `<pre><code>`; LLM markdown goes through marked -> DOMPurify (`FORBID_TAGS` script/iframe/object/embed) and is
  rebuilt as React elements. `dangerouslySetInnerHTML` / `innerHTML` are banned by ESLint.
- The UI hides controls by role for convenience; the API enforces roles on every request.
