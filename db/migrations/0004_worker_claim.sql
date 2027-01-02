-- Add per-processing-attempt claim token so stale workers cannot complete a reclaimed job.
-- Idempotent for fresh or existing databases.

ALTER TABLE jobs ADD COLUMN IF NOT EXISTS worker_claim_id TEXT;
