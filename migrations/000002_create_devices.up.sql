CREATE TABLE IF NOT EXISTS devices (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    os TEXT NOT NULL CHECK (char_length(os) BETWEEN 1 AND 32),
    arch TEXT NOT NULL CHECK (char_length(arch) BETWEEN 1 AND 32),
    public_key TEXT NOT NULL CHECK (char_length(public_key) BETWEEN 16 AND 256),
    registered_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),
    revoked_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC')
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_devices_active_public_key
    ON devices(public_key)
    WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_devices_user_active
    ON devices(user_id, revoked_at);
