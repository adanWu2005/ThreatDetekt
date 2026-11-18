-- 004_ingest_and_containment.sql
-- Phase 3: idempotent telemetry ingestion, richer correlation keys, and an append-only,
-- hash-chained audit trail for every containment action (CLAUDE.md rule 9).

SET search_path = public, extensions;

-- ---------------------------------------------------------------- security_logs
ALTER TABLE security_logs
  ADD COLUMN IF NOT EXISTS actor_user  TEXT,    -- username seen in auth logs (correlation key)
  ADD COLUMN IF NOT EXISTS fingerprint TEXT,    -- sha256 of the event's identity; dedupes re-polled feeds
  ADD COLUMN IF NOT EXISTS detection   JSONB;   -- deterministic rule hits / LLM triage verdict

CREATE UNIQUE INDEX IF NOT EXISTS security_logs_fingerprint_key
  ON security_logs (fingerprint) WHERE fingerprint IS NOT NULL;
CREATE INDEX IF NOT EXISTS security_logs_actor_user_idx
  ON security_logs (actor_user, observed_at DESC) WHERE actor_user IS NOT NULL;
CREATE INDEX IF NOT EXISTS security_logs_source_type_idx
  ON security_logs (source_type, observed_at DESC);

-- ------------------------------------------------------------- response_actions
ALTER TABLE response_actions
  ADD COLUMN IF NOT EXISTS execution_result JSONB,          -- what the executor did (networks, rule id, ...)
  ADD COLUMN IF NOT EXISTS failure_reason   TEXT,
  ADD COLUMN IF NOT EXISTS rejected_by      UUID REFERENCES auth.users(id),
  ADD COLUMN IF NOT EXISTS rejected_at      TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS rolled_back_by   UUID REFERENCES auth.users(id),
  ADD COLUMN IF NOT EXISTS rolled_back_at   TIMESTAMPTZ;

-- ----------------------------------------------------------- response_action_audit
-- Deliberately no foreign keys: audit rows must outlive the incident / action they describe.
CREATE TABLE IF NOT EXISTS response_action_audit (
  id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  action_id      UUID NOT NULL,
  incident_id    UUID NOT NULL,
  actor_user_id  UUID,            -- NULL for system events (e.g. the agent proposing an action)
  actor_email    TEXT,
  event          TEXT NOT NULL,   -- PROPOSED, APPROVED, EXECUTED, EXECUTION_FAILED, REJECTED, ROLLED_BACK, ...
  detail         JSONB NOT NULL DEFAULT '{}'::jsonb,
  prev_hash      TEXT,            -- row_hash of the previous audit row for this action
  row_hash       TEXT NOT NULL,   -- sha256(prev_hash || canonical JSON of this row)
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS response_action_audit_action_idx
  ON response_action_audit (action_id, created_at);
CREATE INDEX IF NOT EXISTS response_action_audit_incident_idx
  ON response_action_audit (incident_id, created_at);

CREATE OR REPLACE FUNCTION public.response_action_audit_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'response_action_audit is append-only';
END;
$$;

DROP TRIGGER IF EXISTS response_action_audit_no_update ON response_action_audit;
CREATE TRIGGER response_action_audit_no_update
  BEFORE UPDATE OR DELETE ON response_action_audit
  FOR EACH ROW EXECUTE FUNCTION public.response_action_audit_immutable();

ALTER TABLE response_action_audit ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS response_action_audit_read ON response_action_audit;
CREATE POLICY response_action_audit_read ON response_action_audit FOR SELECT TO authenticated
  USING (public.current_soc_role() IS NOT NULL);
