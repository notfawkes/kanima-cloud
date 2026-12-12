# Security Architecture & Operations

## Authentication & Authorization Controls

- **Supabase JWT Verification**:
  - Verifies signatures exclusively with `RS256`, `ES256`, or `EdDSA` against `SUPABASE_JWKS_URL` (blocking `none` and `HS256` confusion attacks).
  - Enforces `iss` (`SUPABASE_JWT_ISSUER`), `aud` (`SUPABASE_JWT_AUDIENCE`, default `authenticated`), `exp`, and UUID `sub`.
  - Caches JWKS keys in memory with `sync.RWMutex` and enforces a 30-second refresh cooldown on unknown `kid`s to prevent JWKS endpoint exhaustion.
  - Never uses or exposes any Supabase `service_role` key.
  - Never trusts `user_id` fields in request payloads—all identity comes strictly from the verified JWT `sub`.
- **Device-Specific Pool Authorization**:
  - Registering a device does **not** grant pool access. Every credential issuance and discovery operation enforces `AuthorizeDeviceMember` (user owns device, device is not revoked, pool is active, and `(pool_id, device_id)` has `status = 'active'`).

## Data & Secret Protection

- **Secret Redaction**: `internal/logger/logger.go` strips sensitive keys (`token`, `access_token`, `refresh_token`, `authorization`, `password`, `private_key`, `signing_key`, `join_code`, `database_url`, `cookie`) and scrubs `Bearer ...` and PostgreSQL URI passwords from log messages.
- **Join-Code Brute-Force Protection**:
  - Join codes contain 80+ bits of `crypto/rand` entropy (`KNM-XXXX-XXXX-XXXX-XXXX`).
  - Only the SHA-256 hex digest is persisted in `invitations.code_hash`; raw codes are never stored or logged.
  - `POST /api/v1/invitations/redeem` enforces a dedicated per-IP and per-user fixed-window rate limiter (`INVITE_RATE_LIMIT_REQUESTS` / `INVITE_RATE_LIMIT_WINDOW_SECONDS`).
- **HTTP Hardening**:
  - Request body cap via `http.MaxBytesReader` (`MAX_REQUEST_BODY_BYTES`, default 64 KiB).
  - Strict JSON decoding (`DisallowUnknownFields` + single object check).
  - Explicit CORS allowlist (`CORS_ALLOWED_ORIGINS`; wildcard `*` rejected in `production`).
  - Defensive response headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`).
  - All SQL uses parameterized `pgx/v5` queries.

## Ed25519 Signing Key Generation & Rotation

### Key Generation
Generate a new Ed25519 keypair using the included tool:

```sh
go run ./cmd/keygen
```

This prints:
- `KEY_ID`: 16-hex-char SHA-256 fingerprint of the 32-byte public key.
- `KANIMA_SIGNING_PRIVATE_KEY`: Base64-encoded 64-byte Ed25519 private key (store in your secret manager; never commit).
- `KANIMA_SIGNING_PUBLIC_KEY`: Base64-encoded 32-byte Ed25519 public key.

### Zero-Downtime Key Rotation
Because issued credentials are short-lived (`DEVICE_TOKEN_TTL_HOURS`, default 24h) and embed `key_id`, rotate keys in three safe steps:

1. **Generate** a new keypair with `go run ./cmd/keygen`.
2. **Publish both keys**: Set `KANIMA_SIGNING_PRIVATE_KEY` to the **new** private key and add the **old** `KANIMA_SIGNING_PUBLIC_KEY` to `KANIMA_SIGNING_ADDITIONAL_PUBLIC_KEYS` (comma-separated). Restart/roll out the server.
   - New credentials are signed with the new `key_id`.
   - `GET /api/v1/credentials/public-keys` serves both the new primary key and the retiring public key so peers validate both cleanly.
3. **Retire old key**: After `DEVICE_TOKEN_TTL_HOURS` has elapsed and all old credentials have expired, remove the old public key from `KANIMA_SIGNING_ADDITIONAL_PUBLIC_KEYS`.
