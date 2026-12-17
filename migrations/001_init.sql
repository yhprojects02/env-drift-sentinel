CREATE SCHEMA IF NOT EXISTS env_drift_sentinel;

CREATE TABLE IF NOT EXISTS env_drift_sentinel.drift_audits (
    id SERIAL PRIMARY KEY,
    preset_id VARCHAR(64) NOT NULL,
    project_label VARCHAR(160) NOT NULL,
    verdict VARCHAR(32) NOT NULL,
    total_keys INTEGER NOT NULL DEFAULT 0,
    secret_leaks INTEGER NOT NULL DEFAULT 0,
    missing_keys INTEGER NOT NULL DEFAULT 0,
    drift_warnings INTEGER NOT NULL DEFAULT 0,
    undocumented_keys INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_env_drift_audits_created_at
    ON env_drift_sentinel.drift_audits (created_at DESC);
