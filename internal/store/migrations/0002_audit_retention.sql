-- Audit retention: the oldest part of a tenant's chain may be deleted, but
-- only up to a boundary that is recorded first, only events older than 30
-- days whatever the configuration says, and never edited. Verification then
-- starts at the boundary, which must match an anchored checkpoint.

CREATE TABLE audit_retention (
  tenant_id   text        NOT NULL REFERENCES tenants (id),
  through_seq bigint      NOT NULL,
  hash        text        NOT NULL,
  at          timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, through_seq)
);
ALTER TABLE audit_retention ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_retention FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON audit_retention
  USING (tenant_id = current_setting('stit.tenant', true))
  WITH CHECK (tenant_id = current_setting('stit.tenant', true));
CREATE TRIGGER audit_retention_immutable BEFORE UPDATE OR DELETE ON audit_retention
  FOR EACH ROW EXECUTE FUNCTION stit_reject_change();

CREATE FUNCTION stit_audit_delete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    RAISE EXCEPTION 'audit_events is append-only' USING ERRCODE = 'ST002';
  END IF;
  IF OLD.time >= now() - interval '30 days' THEN
    RAISE EXCEPTION 'audit events younger than 30 days are kept' USING ERRCODE = 'ST003';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM audit_retention r WHERE r.tenant_id = OLD.tenant_id AND r.through_seq >= OLD.seq) THEN
    RAISE EXCEPTION 'audit events are deleted only behind a recorded boundary' USING ERRCODE = 'ST003';
  END IF;
  RETURN OLD;
END $$;

DROP TRIGGER audit_events_immutable ON audit_events;
CREATE TRIGGER audit_events_immutable BEFORE UPDATE OR DELETE ON audit_events
  FOR EACH ROW EXECUTE FUNCTION stit_audit_delete();

GRANT SELECT, INSERT ON audit_retention TO stit_app;
GRANT DELETE ON audit_events TO stit_app;
