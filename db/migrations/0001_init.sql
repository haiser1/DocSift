-- DocSift initial schema
-- Idempotent so it can be applied by docker-entrypoint-initdb.d or `make migrate`.

CREATE TABLE IF NOT EXISTS users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    google_sub      TEXT UNIQUE NOT NULL,
    email           TEXT UNIQUE NOT NULL,
    name            TEXT NOT NULL,
    avatar_url      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_login_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS refresh_tokens (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash      TEXT UNIQUE NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    revoked_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS api_keys (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    key_prefix      TEXT NOT NULL,
    key_hash        TEXT UNIQUE NOT NULL,
    scopes          TEXT[] NOT NULL DEFAULT ARRAY['sanitize:write', 'jobs:read'],
    rate_limit_rpm  INT NOT NULL DEFAULT 30,
    last_used_at    TIMESTAMPTZ,
    expires_at      TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS jobs (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID REFERENCES users(id) ON DELETE SET NULL, -- NULL for public demo
    api_key_id          UUID REFERENCES api_keys(id) ON DELETE SET NULL,
    client_ip_hash      TEXT,
    filename_sanitized  TEXT NOT NULL,
    mime_type           TEXT NOT NULL,
    file_size_bytes     BIGINT NOT NULL,
    page_count          INT,
    profile             TEXT NOT NULL CHECK (profile IN ('strict', 'balanced', 'audit')),
    status              TEXT NOT NULL CHECK (status IN ('queued', 'processing', 'completed', 'failed')),
    verdict             TEXT CHECK (verdict IN ('ALLOW', 'SANITIZED', 'BLOCK')),
    risk_score          DOUBLE PRECISION,
    layers_triggered    TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    storage_backend     TEXT NOT NULL CHECK (storage_backend IN ('r2', 'local')),
    raw_object_key      TEXT,
    clean_object_key    TEXT,
    report_object_key   TEXT,
    metrics_json        JSONB,
    error_code          TEXT,
    ttl_hours           INT NOT NULL DEFAULT 24,
    expires_at          TIMESTAMPTZ NOT NULL,
    deleted_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at        TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS job_findings (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id          UUID NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    page            INT,
    finding_type    TEXT NOT NULL,
    layer           TEXT NOT NULL,
    severity        TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    region_hint     TEXT,
    excerpt         TEXT,
    action_taken    TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_jobs_expires ON jobs(expires_at) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_jobs_user ON jobs(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_job ON job_findings(job_id);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user ON refresh_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_api_keys_user ON api_keys(user_id);
