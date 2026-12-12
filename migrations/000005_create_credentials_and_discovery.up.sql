CREATE TABLE IF NOT EXISTS device_credentials (
    id UUID PRIMARY KEY,
    pool_id UUID NOT NULL REFERENCES pools(id) ON DELETE CASCADE,
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('controller', 'worker')),
    key_id TEXT NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_device_credentials_pool_device
    ON device_credentials(pool_id, device_id);

CREATE INDEX IF NOT EXISTS idx_device_credentials_expires
    ON device_credentials(expires_at);

CREATE TABLE IF NOT EXISTS peer_discovery (
    id UUID PRIMARY KEY,
    pool_id UUID NOT NULL REFERENCES pools(id) ON DELETE CASCADE,
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    peer_id TEXT NOT NULL CHECK (char_length(peer_id) BETWEEN 8 AND 128),
    multiaddrs TEXT[] NOT NULL CHECK (cardinality(multiaddrs) BETWEEN 1 AND 16),
    relay_addrs TEXT[] NOT NULL DEFAULT '{}',
    can_compute BOOLEAN NOT NULL DEFAULT TRUE,
    is_controller BOOLEAN NOT NULL DEFAULT FALSE,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),
    CONSTRAINT uq_peer_discovery_pool_device UNIQUE (pool_id, device_id)
);

CREATE INDEX IF NOT EXISTS idx_peer_discovery_pool_expires
    ON peer_discovery(pool_id, expires_at);
