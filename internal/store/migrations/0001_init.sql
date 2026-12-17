-- STIT control plane schema.
--
-- Every table that holds customer data has tenant_id, is keyed by it, and is
-- protected by row level security bound to the per-transaction setting
-- stit.tenant. FORCE ROW LEVEL SECURITY makes the policy apply to the table
-- owner as well; the application additionally drops to the unprivileged
-- stit_app role inside every transaction.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'stit_app') THEN
    CREATE ROLE stit_app NOLOGIN NOSUPERUSER NOBYPASSRLS;
  END IF;
END $$;

CREATE TABLE tenants (
  id         text PRIMARY KEY,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE documents (
  tenant_id  text   NOT NULL REFERENCES tenants (id),
  kind       text   NOT NULL,
  id         text   NOT NULL,
  version    bigint NOT NULL,
  body       jsonb  NOT NULL,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, kind, id)
);

CREATE TABLE policy_revisions (
  tenant_id   text   NOT NULL REFERENCES tenants (id),
  environment text   NOT NULL,
  number      bigint NOT NULL CHECK (number > 0),
  hash        text   NOT NULL,
  source      text   NOT NULL,
  author      text   NOT NULL,
  summary     text   NOT NULL DEFAULT '',
  issues      jsonb  NOT NULL DEFAULT '[]',
  created_at  timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, environment, number),
  UNIQUE (tenant_id, environment, hash)
);

-- An approval is valid only for the exact hash that was reviewed: the
-- composite foreign key ties it to that revision of that tenant.
CREATE TABLE approvals (
  tenant_id   text NOT NULL,
  environment text NOT NULL,
  hash        text NOT NULL,
  approver    text NOT NULL,
  role        text NOT NULL,
  comment     text NOT NULL DEFAULT '',
  at          timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, environment, hash, approver),
  FOREIGN KEY (tenant_id, environment, hash) REFERENCES policy_revisions (tenant_id, environment, hash)
);

CREATE TABLE revocation_epochs (
  tenant_id   text   NOT NULL REFERENCES tenants (id),
  environment text   NOT NULL,
  epoch       bigint NOT NULL,
  PRIMARY KEY (tenant_id, environment)
);

CREATE TABLE revocations (
  tenant_id   text   NOT NULL,
  environment text   NOT NULL,
  kind        text   NOT NULL CHECK (kind IN ('grant', 'session', 'key', 'subject')),
  value       text   NOT NULL,
  cutoff      bigint NOT NULL DEFAULT 0,
  epoch       bigint NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, environment, kind, value),
  FOREIGN KEY (tenant_id, environment) REFERENCES revocation_epochs (tenant_id, environment)
);

CREATE TABLE audit_heads (
  tenant_id text   PRIMARY KEY REFERENCES tenants (id),
  seq       bigint NOT NULL,
  hash      text   NOT NULL
);

CREATE TABLE audit_events (
  tenant_id  text   NOT NULL REFERENCES tenants (id),
  seq        bigint NOT NULL,
  id         text   NOT NULL,
  time       timestamptz NOT NULL,
  source     text   NOT NULL,
  source_seq bigint NOT NULL DEFAULT 0,
  actor      text   NOT NULL DEFAULT '',
  action     text   NOT NULL,
  resource   text   NOT NULL DEFAULT '',
  outcome    text   NOT NULL,
  reason     text   NOT NULL DEFAULT '',
  trace_id   text   NOT NULL DEFAULT '',
  detail     jsonb,
  prev_hash  text   NOT NULL,
  hash       text   NOT NULL,
  PRIMARY KEY (tenant_id, seq),
  UNIQUE (tenant_id, id)
);
CREATE INDEX audit_events_action ON audit_events (tenant_id, action, seq);

CREATE TABLE outbox (
  id         bigserial PRIMARY KEY,
  tenant_id  text  NOT NULL REFERENCES tenants (id),
  topic      text  NOT NULL,
  payload    jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  done_at    timestamptz
);
CREATE INDEX outbox_pending ON outbox (id) WHERE done_at IS NULL;

CREATE TABLE idempotency_keys (
  tenant_id  text NOT NULL REFERENCES tenants (id),
  subject    text NOT NULL,
  method     text NOT NULL,
  key        text NOT NULL,
  body_hash  text NOT NULL,
  done       boolean NOT NULL DEFAULT false,
  status     integer NOT NULL DEFAULT 0,
  response   bytea,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, subject, method, key)
);

-- Budget windows and single-use records are keyed by strings that already
-- contain the tenant; they hold counters, never customer data.
CREATE TABLE budget_windows (
  key          text   NOT NULL,
  window_ns    bigint NOT NULL,
  window_start bigint NOT NULL,
  used         bigint NOT NULL CHECK (used >= 0),
  PRIMARY KEY (key, window_ns, window_start)
);

CREATE TABLE replay_uses (
  key        text PRIMARY KEY,
  uses       integer NOT NULL,
  max_uses   integer NOT NULL,
  expires_at timestamptz NOT NULL
);
CREATE INDEX replay_uses_expiry ON replay_uses (expires_at);

-- Immutability -------------------------------------------------------------

CREATE FUNCTION stit_reject_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = 'ST002';
END $$;

CREATE TRIGGER policy_revisions_immutable BEFORE UPDATE OR DELETE ON policy_revisions
  FOR EACH ROW EXECUTE FUNCTION stit_reject_change();
CREATE TRIGGER audit_events_immutable BEFORE UPDATE OR DELETE ON audit_events
  FOR EACH ROW EXECUTE FUNCTION stit_reject_change();
CREATE TRIGGER approvals_immutable BEFORE UPDATE OR DELETE ON approvals
  FOR EACH ROW EXECUTE FUNCTION stit_reject_change();
CREATE TRIGGER revocations_no_delete BEFORE DELETE ON revocations
  FOR EACH ROW EXECUTE FUNCTION stit_reject_change();

-- The two person rule is enforced by the database too: the author of a
-- revision can never be recorded as one of its approvers.
CREATE FUNCTION stit_no_self_approval() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM policy_revisions r
             WHERE r.tenant_id = NEW.tenant_id AND r.environment = NEW.environment
               AND r.hash = NEW.hash AND r.author = NEW.approver) THEN
    RAISE EXCEPTION 'the author of a revision cannot approve it' USING ERRCODE = 'ST001';
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER approvals_no_self_approval BEFORE INSERT ON approvals
  FOR EACH ROW EXECUTE FUNCTION stit_no_self_approval();

-- Tenant isolation ---------------------------------------------------------

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['documents', 'policy_revisions', 'approvals', 'revocation_epochs',
                           'revocations', 'audit_heads', 'audit_events', 'outbox', 'idempotency_keys']
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    -- The outbox is the one table its owner may read across tenants, and only
    -- through the two definer functions below.
    IF t <> 'outbox' THEN
      EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    END IF;
    EXECUTE format($p$CREATE POLICY tenant_isolation ON %I
                      USING (tenant_id = current_setting('stit.tenant', true))
                      WITH CHECK (tenant_id = current_setting('stit.tenant', true))$p$, t);
  END LOOP;
END $$;

ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenants
  USING (id = current_setting('stit.tenant', true))
  WITH CHECK (id = current_setting('stit.tenant', true));

-- The outbox shipper reads across tenants through a narrow definer function
-- instead of a role that bypasses row security.
CREATE FUNCTION stit_outbox_pending(max_rows integer)
RETURNS TABLE (id bigint, tenant_id text, topic text, payload jsonb)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT o.id, o.tenant_id, o.topic, o.payload FROM outbox o WHERE o.done_at IS NULL ORDER BY o.id LIMIT max_rows
$$;
CREATE FUNCTION stit_outbox_done(ids bigint[]) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  UPDATE outbox SET done_at = now() WHERE id = ANY (ids) AND done_at IS NULL
$$;
REVOKE ALL ON FUNCTION stit_outbox_pending(integer), stit_outbox_done(bigint[]) FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE, DELETE ON documents, revocation_epochs, idempotency_keys, audit_heads,
      budget_windows, replay_uses TO stit_app;
GRANT SELECT, INSERT ON tenants, policy_revisions, approvals, audit_events, outbox TO stit_app;
GRANT SELECT, INSERT, UPDATE ON revocations TO stit_app;
GRANT USAGE, SELECT ON SEQUENCE outbox_id_seq TO stit_app;
GRANT EXECUTE ON FUNCTION stit_outbox_pending(integer), stit_outbox_done(bigint[]) TO stit_app;
