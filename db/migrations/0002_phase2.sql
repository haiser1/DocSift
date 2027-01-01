-- DocSift Phase 2 schema additions
-- Idempotent so it can follow 0001_init.sql on fresh or existing databases.

CREATE TABLE IF NOT EXISTS user_integrations (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id                 UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    toolkit                 TEXT NOT NULL CHECK (toolkit IN ('slackbot', 'slack', 'discord', 'jira', 'gmail')),
    connected_account_id    TEXT UNIQUE,
    pending_state_hash      TEXT,
    destination_target      TEXT,
    alert_policy            TEXT NOT NULL DEFAULT 'block_only' CHECK (alert_policy IN ('block_only', 'high_and_block')),
    status                  TEXT NOT NULL CHECK (status IN ('pending', 'active', 'expired', 'disconnected')),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (user_id, toolkit)
);

ALTER TABLE jobs ADD COLUMN IF NOT EXISTS xray_object_key TEXT;
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS demo_token_hash TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_jobs_demo_token_hash
    ON jobs(demo_token_hash)
    WHERE demo_token_hash IS NOT NULL;
