-- 001_soc_copilot_schema.sql
-- Core schema for the AI Incident Response Copilot (PRD section 4).
-- Target: Supabase PostgreSQL with pgvector.

CREATE SCHEMA IF NOT EXISTS extensions;
CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA extensions;
-- Make the vector type resolvable whether pgvector lives in "extensions" (Supabase default) or "public".
SET search_path = public, extensions;

CREATE TYPE soc_role AS ENUM ('SOC_ADMIN', 'INCIDENT_RESPONDER', 'SECURITY_AUDITOR');
CREATE TYPE incident_severity AS ENUM ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL');
CREATE TYPE incident_status AS ENUM ('OPEN', 'INVESTIGATING', 'CONTAINED', 'FALSE_POSITIVE', 'CLOSED');
CREATE TYPE action_status AS ENUM ('PENDING_APPROVAL', 'APPROVED_EXECUTED', 'FAILED', 'REJECTED', 'ROLLED_BACK');

-- 1. SOC Team Members (RBAC)
CREATE TABLE soc_members (
  user_id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  role soc_role NOT NULL DEFAULT 'SECURITY_AUDITOR',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 2. Incidents
CREATE TABLE incidents (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  title TEXT NOT NULL,
  severity incident_severity NOT NULL DEFAULT 'MEDIUM',
  status incident_status NOT NULL DEFAULT 'OPEN',
  primary_ioc TEXT NOT NULL,
  ioc_type TEXT NOT NULL, -- 'ip', 'sha256', 'domain', 'cve'
  target_asset TEXT NOT NULL,
  mitre_tactics JSONB NOT NULL DEFAULT '[]'::jsonb,
  mitre_techniques JSONB NOT NULL DEFAULT '[]'::jsonb,
  ai_executive_summary TEXT,
  ai_root_cause_analysis TEXT,
  confidence_score DOUBLE PRECISION,
  is_false_positive BOOLEAN NOT NULL DEFAULT false,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX incidents_status_severity_idx ON incidents (status, severity, created_at DESC);
CREATE INDEX incidents_primary_ioc_idx ON incidents (primary_ioc, created_at DESC);

CREATE FUNCTION set_updated_at() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END;
$$;

CREATE TRIGGER incidents_set_updated_at
  BEFORE UPDATE ON incidents
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 3. Raw Security Logs & Telemetry Events
CREATE TABLE security_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  incident_id UUID REFERENCES incidents(id) ON DELETE SET NULL,
  source_type TEXT NOT NULL, -- 'nginx_honeypot', 'dshield_live', 'threatfox_live', 'auth_log', 'docker_event'
  source_ip INET,
  target_host TEXT,
  http_method TEXT,
  request_uri TEXT,
  file_hash_sha256 TEXT,
  cve_id TEXT,
  raw_payload JSONB NOT NULL,
  observed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX security_logs_source_ip_idx ON security_logs (source_ip, observed_at DESC);
CREATE INDEX security_logs_target_host_idx ON security_logs (target_host, observed_at DESC);
CREATE INDEX security_logs_incident_idx ON security_logs (incident_id);
CREATE INDEX security_logs_observed_at_idx ON security_logs (observed_at DESC);

-- 4. AI Tool Execution Traces & OSINT Evidence
CREATE TABLE incident_tool_traces (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  tool_name TEXT NOT NULL, -- 'enrich_ip_intelligence', 'inspect_file_hash_or_url', etc.
  tool_input JSONB NOT NULL,
  tool_output JSONB NOT NULL,
  latency_ms INT NOT NULL,
  cached BOOLEAN NOT NULL DEFAULT false,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX incident_tool_traces_incident_idx ON incident_tool_traces (incident_id, created_at);

-- 5. Human-in-the-Loop Response Actions & Audit Trail
CREATE TABLE response_actions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  action_type TEXT NOT NULL, -- 'BLOCK_IP_CLOUDFLARE_WAF', 'ISOLATE_DOCKER_CONTAINER', 'DISPATCH_SOC_ESCALATION'
  action_parameters JSONB NOT NULL,
  rationale TEXT NOT NULL,
  status action_status NOT NULL DEFAULT 'PENDING_APPROVAL',
  external_reference_id TEXT, -- e.g. Cloudflare Rule ID for rollback
  approved_by UUID REFERENCES auth.users(id),
  executed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX response_actions_incident_idx ON response_actions (incident_id, created_at);
CREATE INDEX response_actions_status_idx ON response_actions (status);

-- 6. MITRE ATT&CK & CISA KEV Vector Knowledge Base
CREATE TABLE mitre_knowledge_base (
  id TEXT PRIMARY KEY, -- e.g. 'T1190' or 'CVE-2024-3094'
  category TEXT NOT NULL CHECK (category IN ('MITRE_TECHNIQUE', 'CISA_KEV')),
  name TEXT NOT NULL,
  tactic TEXT,
  description TEXT NOT NULL,
  mitigation TEXT NOT NULL,
  detection TEXT, -- ATT&CK detection guidance (addition to PRD schema)
  url TEXT,
  embedding VECTOR(1536) NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX mitre_knowledge_base_category_idx ON mitre_knowledge_base (category);
CREATE INDEX mitre_knowledge_base_embedding_idx
  ON mitre_knowledge_base USING hnsw (embedding vector_cosine_ops);
