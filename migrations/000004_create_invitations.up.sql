CREATE TABLE IF NOT EXISTS invitations (
    id UUID PRIMARY KEY,
    pool_id UUID NOT NULL REFERENCES pools(id) ON DELETE CASCADE,
    created_by_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL UNIQUE,
    requires_approval BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    used_by_user_id UUID REFERENCES users(id),
    used_by_device_id UUID REFERENCES devices(id),
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC')
);

CREATE INDEX IF NOT EXISTS idx_invitations_pool_created
    ON invitations(pool_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_invitations_active_expires
    ON invitations(expires_at)
    WHERE used_at IS NULL AND revoked_at IS NULL;
