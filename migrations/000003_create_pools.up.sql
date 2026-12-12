CREATE TABLE IF NOT EXISTS pools (
    id UUID PRIMARY KEY,
    owner_user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    description TEXT NOT NULL DEFAULT '' CHECK (char_length(description) <= 500),
    require_approval BOOLEAN NOT NULL DEFAULT FALSE,
    max_devices INTEGER NOT NULL DEFAULT 64 CHECK (max_devices BETWEEN 1 AND 1000),
    created_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),
    deleted_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_pools_owner_active
    ON pools(owner_user_id)
    WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS pool_members (
    id UUID PRIMARY KEY,
    pool_id UUID NOT NULL REFERENCES pools(id) ON DELETE CASCADE,
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('controller', 'worker')),
    status TEXT NOT NULL CHECK (status IN ('pending', 'active', 'revoked')),
    approved_by_user_id UUID REFERENCES users(id),
    joined_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),
    revoked_at TIMESTAMPTZ,
    CONSTRAINT uq_pool_members_pool_device UNIQUE (pool_id, device_id)
);

CREATE INDEX IF NOT EXISTS idx_pool_members_pool_status
    ON pool_members(pool_id, status);

CREATE INDEX IF NOT EXISTS idx_pool_members_user_status
    ON pool_members(user_id, status);

CREATE INDEX IF NOT EXISTS idx_pool_members_device_status
    ON pool_members(device_id, status);
