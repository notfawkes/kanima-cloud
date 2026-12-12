# Database Schema

All timestamps are stored in UTC (`TIMESTAMPTZ`). All primary keys are UUIDs. No raw join codes, private keys, task files, task outputs, execution logs, or CPU/RAM telemetry are stored.

## Tables

### 1. `users`
Minimal user identity table mirroring authenticated Supabase Auth UUIDs (`sub` claim) without storing unnecessary personal data.
- `id` (`UUID`, `PRIMARY KEY`)
- `created_at` (`TIMESTAMPTZ NOT NULL`)
- `updated_at` (`TIMESTAMPTZ NOT NULL`)

### 2. `devices`
Registered compute nodes belonging to a user.
- `id` (`UUID`, `PRIMARY KEY`)
- `user_id` (`UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE`)
- `name` (`TEXT NOT NULL`, length 1–100)
- `os` (`TEXT NOT NULL`, length 1–32)
- `arch` (`TEXT NOT NULL`, length 1–32)
- `public_key` (`TEXT NOT NULL`, length 16–256)
- `registered_at` (`TIMESTAMPTZ NOT NULL`)
- `last_seen_at` (`TIMESTAMPTZ NOT NULL`)
- `revoked_at` (`TIMESTAMPTZ NULL`)
- `updated_at` (`TIMESTAMPTZ NOT NULL`)
- **Indexes**:
  - `idx_devices_active_public_key`: `UNIQUE` partial index on `(public_key) WHERE revoked_at IS NULL`
  - `idx_devices_user_active`: `(user_id, revoked_at)`

### 3. `pools`
Private compute pools owned by a user.
- `id` (`UUID`, `PRIMARY KEY`)
- `owner_user_id` (`UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT`)
- `name` (`TEXT NOT NULL`, length 1–100)
- `description` (`TEXT NOT NULL DEFAULT ''`, length <= 500)
- `require_approval` (`BOOLEAN NOT NULL DEFAULT FALSE`)
- `max_devices` (`INTEGER NOT NULL DEFAULT 64`, 1–1000)
- `created_at` (`TIMESTAMPTZ NOT NULL`)
- `updated_at` (`TIMESTAMPTZ NOT NULL`)
- `deleted_at` (`TIMESTAMPTZ NULL`) — soft deletion semantics; deleting a pool cascades revocation to `pool_members`, `invitations`, `device_credentials`, and deletes `peer_discovery`.
- **Indexes**:
  - `idx_pools_owner_active`: partial index on `(owner_user_id) WHERE deleted_at IS NULL`

### 4. `pool_members`
Device-specific membership authorization linking a device to a pool.
- `id` (`UUID`, `PRIMARY KEY`)
- `pool_id` (`UUID NOT NULL REFERENCES pools(id) ON DELETE CASCADE`)
- `device_id` (`UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE`)
- `user_id` (`UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE`)
- `role` (`TEXT NOT NULL`, `'controller'` or `'worker'`)
- `status` (`TEXT NOT NULL`, `'pending'`, `'active'`, or `'revoked'`)
- `approved_by_user_id` (`UUID NULL REFERENCES users(id)`)
- `joined_at` (`TIMESTAMPTZ NOT NULL`)
- `updated_at` (`TIMESTAMPTZ NOT NULL`)
- `revoked_at` (`TIMESTAMPTZ NULL`)
- **Constraints & Indexes**:
  - `uq_pool_members_pool_device`: `UNIQUE (pool_id, device_id)`
  - `idx_pool_members_pool_status`: `(pool_id, status)`
  - `idx_pool_members_user_status`: `(user_id, status)`
  - `idx_pool_members_device_status`: `(device_id, status)`

### 5. `invitations`
Short-lived, single-use pool invitations stored strictly as SHA-256 hashes.
- `id` (`UUID`, `PRIMARY KEY`)
- `pool_id` (`UUID NOT NULL REFERENCES pools(id) ON DELETE CASCADE`)
- `created_by_user_id` (`UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE`)
- `code_hash` (`TEXT NOT NULL UNIQUE`) — lowercase hex SHA-256 digest of the normalized join code
- `requires_approval` (`BOOLEAN NOT NULL DEFAULT FALSE`)
- `expires_at` (`TIMESTAMPTZ NOT NULL`)
- `used_at` (`TIMESTAMPTZ NULL`)
- `used_by_user_id` (`UUID NULL REFERENCES users(id)`)
- `used_by_device_id` (`UUID NULL REFERENCES devices(id)`)
- `revoked_at` (`TIMESTAMPTZ NULL`)
- `created_at` (`TIMESTAMPTZ NOT NULL`)
- **Indexes**:
  - `idx_invitations_pool_created`: `(pool_id, created_at DESC)`
  - `idx_invitations_active_expires`: partial index on `(expires_at) WHERE used_at IS NULL AND revoked_at IS NULL`

### 6. `device_credentials`
Audit metadata for issued short-lived Ed25519 pool membership credentials.
- `id` (`UUID`, `PRIMARY KEY`) — matches `credential_id` inside the signed token
- `pool_id` (`UUID NOT NULL REFERENCES pools(id) ON DELETE CASCADE`)
- `device_id` (`UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE`)
- `user_id` (`UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE`)
- `role` (`TEXT NOT NULL`, `'controller'` or `'worker'`)
- `key_id` (`TEXT NOT NULL`)
- `issued_at` (`TIMESTAMPTZ NOT NULL`)
- `expires_at` (`TIMESTAMPTZ NOT NULL`)
- `revoked_at` (`TIMESTAMPTZ NULL`)
- **Indexes**:
  - `idx_device_credentials_pool_device`: `(pool_id, device_id)`
  - `idx_device_credentials_expires`: `(expires_at)`

### 7. `peer_discovery`
Temporary, expiring libp2p signalling metadata for active pool members.
- `id` (`UUID`, `PRIMARY KEY`)
- `pool_id` (`UUID NOT NULL REFERENCES pools(id) ON DELETE CASCADE`)
- `device_id` (`UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE`)
- `user_id` (`UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE`)
- `peer_id` (`TEXT NOT NULL`, length 8–128)
- `multiaddrs` (`TEXT[] NOT NULL`, 1–16 items)
- `relay_addrs` (`TEXT[] NOT NULL DEFAULT '{}'`)
- `can_compute` (`BOOLEAN NOT NULL DEFAULT TRUE`)
- `is_controller` (`BOOLEAN NOT NULL DEFAULT FALSE`)
- `last_seen_at` (`TIMESTAMPTZ NOT NULL`)
- `expires_at` (`TIMESTAMPTZ NOT NULL`)
- `created_at` (`TIMESTAMPTZ NOT NULL`)
- `updated_at` (`TIMESTAMPTZ NOT NULL`)
- **Constraints & Indexes**:
  - `uq_peer_discovery_pool_device`: `UNIQUE (pool_id, device_id)`
  - `idx_peer_discovery_pool_expires`: `(pool_id, expires_at)`

### 8. `schema_migrations`
Tracks applied SQL migrations (`version TEXT PRIMARY KEY`, `applied_at TIMESTAMPTZ NOT NULL`).
