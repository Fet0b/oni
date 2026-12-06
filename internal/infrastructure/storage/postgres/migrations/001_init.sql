CREATE TABLE IF NOT EXISTS policies (
    version    TEXT PRIMARY KEY,
    mode       TEXT NOT NULL CHECK (mode IN ('block', 'alert_only')),
    payload    JSONB NOT NULL,
    is_active  BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Índice único parcial garante atomicamente que apenas uma política esteja ativa por vez.
CREATE UNIQUE INDEX IF NOT EXISTS idx_policies_single_active
    ON policies (is_active)
    WHERE is_active = TRUE;

CREATE TABLE IF NOT EXISTS alerts (
    id             TEXT PRIMARY KEY,
    occurred_at    TIMESTAMPTZ NOT NULL,
    received_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    username       TEXT NOT NULL,
    hostname       TEXT NOT NULL,
    url            TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    rule_ids       JSONB NOT NULL,
    action         TEXT NOT NULL CHECK (action IN ('block', 'alert_only')),
    masked_snippet TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_occurred_at ON alerts (occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_hostname    ON alerts (hostname);
CREATE INDEX IF NOT EXISTS idx_alerts_username    ON alerts (username);
CREATE INDEX IF NOT EXISTS idx_alerts_action      ON alerts (action);
