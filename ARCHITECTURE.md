# Kanima Cloud Architecture

## System Role & Boundaries

Kanima Cloud acts strictly as the **control plane** for the Kanima distributed compute platform:

- **Cloud Responsibilities**:
  - Verify Supabase Auth user identities via JWKS.
  - Store minimal device identity metadata (public identity key, OS, architecture, revocation status).
  - Manage private compute pools, ownership, and device-specific membership approvals.
  - Generate and atomically consume short-lived, single-use, hashed pool invitations.
  - Issue short-lived Ed25519-signed pool membership credentials so peers can verify pool authorization offline.
  - Provide expiring peer discovery and libp2p signalling metadata (peer IDs, multiaddrs, optional relay hints).
- **Out of Scope (Handled by Kanima Client Peers)**:
  - Command execution, container runtime, task scheduling, artifact storage/transfer, execution logs, hardware telemetry, and peer-to-peer data transport (`libp2p`).

## Layered Package Architecture

```
cmd/api (wiring, graceful shutdown, background discovery reaper)
  └── internal/api (ServeMux router, CORS, rate limits, body limits, security headers)
        ├── internal/auth (Supabase JWKS cache + JWT verifier + HTTP auth middleware)
        └── internal/api/handlers (HTTP request decoding & error mapping)
              ├── internal/devices (device registration, ownership, revocation cascade)
              ├── internal/pools (pool CRUD, membership approval, device authorization)
              ├── internal/invitations (CSPRNG join codes, SHA-256 hashes, single-use tx)
              ├── internal/credentials (Ed25519 credential signer & offline validator)
              └── internal/discovery (temporary peer availability, heartbeat, TTL reaper)
                    └── internal/database (pgxpool, health check, transactions, SQL migrations)
```

## Device-Specific Authorization Flow

1. A user authenticates with Supabase Auth and sends `Authorization: Bearer <jwt>` to Kanima Cloud.
2. `auth.Middleware` validates the JWT signature against cached JWKS keys, checks `iss`, `aud`, `exp`, and extracts `sub` (UUID) into context.
3. Registering a device creates a record in `devices` owned by `user_id`. A device is **not** automatically granted access to any pool.
4. To join a pool, either:
   - The pool owner creates the pool with `controller_device_id` or enrolls one of their own devices via `POST /api/v1/pools/{poolID}/members`, OR
   - Another user (or device) redeems a single-use join code via `POST /api/v1/invitations/redeem`. If `requires_approval` is enabled, membership begins in `pending` until the owner calls `POST /api/v1/pools/{poolID}/members/{deviceID}/approve`.
5. Active member devices request an Ed25519-signed credential (`POST /api/v1/pools/{poolID}/credentials`) and publish temporary libp2p multiaddrs (`PUT /api/v1/pools/{poolID}/discovery`).
6. Peers verify each other's credentials offline using the Ed25519 public keys published at `GET /api/v1/credentials/public-keys`.
7. Revoking a device (`POST /api/v1/devices/{deviceID}/revoke`) atomically revokes all its `pool_members` rows, marks its `device_credentials` revoked, and deletes its `peer_discovery` entries.
