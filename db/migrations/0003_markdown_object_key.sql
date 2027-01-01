-- DocSift Phase 2 schema additions
-- Idempotent so it can follow 0001_init.sql and 0002_phase2.sql on fresh or existing databases.

ALTER TABLE jobs ADD COLUMN IF NOT EXISTS markdown_object_key TEXT;
