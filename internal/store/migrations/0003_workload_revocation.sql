-- A workload can be cut off like a person: certificates issued to it at or
-- before the cut-off are void.
ALTER TABLE revocations DROP CONSTRAINT revocations_kind_check;
ALTER TABLE revocations ADD CONSTRAINT revocations_kind_check CHECK (kind IN ('grant', 'session', 'key', 'subject', 'workload'));
