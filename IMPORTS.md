# Package & File Imports Reference

This document explains what each source file/package imports, why it imports those packages, which internal modules it depends on, and its architectural layer (**Public API**, **Business Logic**, or **Infrastructure**).

---

## `cmd/api/main.go`
- **Layer**: Infrastructure (Application Entrypoint & Wiring)
- **Standard Library**: `context`, `errors`, `fmt`, `log/slog`, `net/http`, `os`, `os/signal`, `syscall`, `time` — HTTP server lifecycle, OS signal handling, graceful shutdown timeouts, and structured startup/shutdown logging.
- **Internal Modules**:
  - `internal/config`: Load and validate environment configuration at startup.
  - `internal/logger`: Initialize secret-redacting `slog.Logger`.
  - `internal/database`: Initialize `pgxpool` PostgreSQL pool.
  - `internal/auth`: Wire `JWKSClient` and `Verifier`.
  - `internal/devices`, `internal/pools`, `internal/invitations`, `internal/credentials`, `internal/discovery`: Wire repositories, services, background discovery cleanup loop, and Ed25519 credential signer.
  - `internal/api`, `internal/api/handlers`: Wire rate limiters, handlers, and root HTTP router.

## `cmd/migrate/main.go`
- **Layer**: Infrastructure (Migration CLI)
- **Standard Library**: `context`, `fmt`, `os`, `time` — Read `DATABASE_URL`, apply bounded timeout, and report migration status.
- **Internal Modules**: `internal/database` — Connect pool and run `MigrateUp`.

## `cmd/keygen/main.go`
- **Layer**: Infrastructure (Key Generation Utility)
- **Standard Library**: `crypto/ed25519`, `crypto/rand`, `crypto/sha256`, `encoding/base64`, `encoding/hex`, `fmt`, `os` — Generate CSPRNG Ed25519 keypairs and compute `key_id` fingerprints for `KANIMA_SIGNING_PRIVATE_KEY`.
- **Internal Modules**: None.

---

## `internal/config/config.go`
- **Layer**: Infrastructure
- **Standard Library**: `crypto/ed25519`, `encoding/base64`, `errors`, `fmt`, `log/slog`, `net/url`, `os`, `strconv`, `strings`, `time` — Parse and validate URLs, integers, durations, Ed25519 keys, CORS allowlists, and log levels from environment variables.
- **Internal Modules**: None.

## `internal/logger/logger.go`
- **Layer**: Infrastructure
- **Standard Library**: `context`, `io`, `log/slog`, `os`, `regexp`, `strings` — Configure JSON `slog.Handler` with attribute redaction for secrets/tokens/DSNs and context-scoped logger/request-ID helpers.
- **Internal Modules**: None.

## `internal/database/postgres.go` & `internal/database/migrate.go`
- **Layer**: Infrastructure
- **External Packages**:
  - `github.com/jackc/pgx/v5`: Transaction interface (`pgx.Tx`) and error inspection.
  - `github.com/jackc/pgx/v5/pgxpool`: Pooled PostgreSQL connections.
- **Standard Library**: `context`, `errors`, `fmt`, `io/fs`, `sort`, `strings`, `time` — Connection pool timeouts, transaction lifecycle, and ordered SQL migration execution.
- **Internal Modules**: `migrations` — Embedded SQL files (`migrations.Files`).

## `migrations/embed.go`
- **Layer**: Infrastructure
- **Standard Library**: `embed` — Embed `*.sql` migration scripts into compiled binaries.
- **Internal Modules**: None.

---

## `internal/auth/jwks.go`, `internal/auth/verifier.go`, `internal/auth/authorization.go`
- **Layer**: Infrastructure / Security Middleware
- **External Packages**:
  - `github.com/golang-jwt/jwt/v5`: Parse and verify JWT signatures, `iss`, `aud`, `exp`, `iat`, and restrict allowed signing algorithms (`RS256`, `ES256`, `EdDSA`).
  - `github.com/google/uuid`: Parse and validate the JWT `sub` claim as a UUID.
- **Standard Library**: `context`, `crypto`, `crypto/ecdsa`, `crypto/ed25519`, `crypto/elliptic`, `crypto/rsa`, `encoding/base64`, `encoding/json`, `errors`, `fmt`, `math/big`, `net/http`, `strings`, `sync`, `time` — Fetch and parse RSA/EC/OKP JWKS payloads with `sync.RWMutex` caching, refresh cooldowns, and HTTP bearer middleware.
- **Internal Modules**: `internal/api/respond` — Emit uniform `401 Unauthorized` JSON error responses from `Middleware`.

---

## `internal/devices/models.go`, `repository.go`, `service.go`
- **Layer**: Business Logic & Persistence
- **External Packages**:
  - `github.com/google/uuid`: Device and user UUID types.
  - `github.com/jackc/pgx/v5`, `github.com/jackc/pgx/v5/pgconn`: Parameterized SQL execution and unique constraint violation (`23505`) detection.
- **Standard Library**: `context`, `errors`, `fmt`, `strings`, `time` — Input validation, UTC timestamps, and domain sentinel errors.
- **Internal Modules**: `internal/database` — Pooled queries and transactional device revocation cascade.

## `internal/pools/models.go`, `repository.go`, `service.go`
- **Layer**: Business Logic & Persistence
- **External Packages**:
  - `github.com/google/uuid`: Pool, device, and user UUID types.
  - `github.com/jackc/pgx/v5`: Row scanning and transactional locks (`FOR UPDATE`) for capacity and deletion cascades.
- **Standard Library**: `context`, `errors`, `fmt`, `strings`, `time` — Validation, pagination normalization, and UTC timestamps.
- **Internal Modules**:
  - `internal/database`: PostgreSQL pool and transactions.
  - `internal/devices`: Device ownership and revocation validation (`devices.Device`, `devices.ErrDeviceRevoked`).

## `internal/invitations/repository.go`, `service.go`
- **Layer**: Business Logic & Persistence
- **External Packages**:
  - `github.com/google/uuid`: Invitation, pool, device, and user UUID types.
  - `github.com/jackc/pgx/v5`: Transactional single-use redemption (`SELECT ... FOR UPDATE`).
- **Standard Library**: `context`, `crypto/rand`, `crypto/sha256`, `encoding/hex`, `errors`, `fmt`, `strings`, `time` — CSPRNG join-code generation and SHA-256 hashing so raw join codes are never stored.
- **Internal Modules**:
  - `internal/database`: PostgreSQL pool and transactions.
  - `internal/devices`: Device ownership/status checks during redemption.
  - `internal/pools`: Pool ownership checks and `pools.PoolMember` return model.

## `internal/credentials/signer.go`, `validator.go`
- **Layer**: Business Logic & Cryptography
- **External Packages**:
  - `github.com/google/uuid`: Credential, pool, device, and user UUID claims.
- **Standard Library**: `context`, `crypto/ed25519`, `crypto/sha256`, `encoding/base64`, `encoding/hex`, `encoding/json`, `errors`, `fmt`, `strings`, `time` — Sign and offline-verify Ed25519 membership credentials and compute `key_id` fingerprints.
- **Internal Modules**:
  - `internal/database`: Persist issued credential metadata (`device_credentials`).
  - `internal/devices`, `internal/pools`: Verify active device-specific pool membership prior to credential issuance.

## `internal/discovery/repository.go`, `service.go`
- **Layer**: Business Logic & Persistence
- **External Packages**:
  - `github.com/google/uuid`: Pool, device, and user UUID identifiers.
  - `github.com/jackc/pgx/v5`: Transactional discovery upserts and heartbeats updating `devices.last_seen_at`.
- **Standard Library**: `context`, `errors`, `fmt`, `log/slog`, `strings`, `time` — Multiaddr validation, TTL bounds, and background expired-record cleanup loop.
- **Internal Modules**:
  - `internal/database`: PostgreSQL pool and transactions.
  - `internal/devices`, `internal/pools`: Verify active device-specific pool membership for all discovery/signalling operations.

---

## `internal/api/respond/respond.go`
- **Layer**: Public API (HTTP Helpers)
- **Standard Library**: `encoding/json`, `errors`, `io`, `net/http` — JSON serialization and strict decoding (`DisallowUnknownFields`, single JSON object check, `*http.MaxBytesError` propagation).
- **Internal Modules**: `internal/logger` — Attach `request_id` to structured error responses.

## `internal/api/middleware.go` & `internal/api/router.go`
- **Layer**: Public API (HTTP Routing & Middleware)
- **Standard Library**: `context`, `crypto/rand`, `encoding/hex`, `log/slog`, `net`, `net/http`, `strings`, `sync`, `time` — Go `net/http` ServeMux routing, request ID generation, panic recovery, security headers, access logging, CORS allowlist, body size limit, and fixed-window rate limiters.
- **Internal Modules**:
  - `internal/config`, `internal/logger`, `internal/auth`, `internal/api/respond`, `internal/api/handlers`.

## `internal/api/handlers/*.go` (`health.go`, `devices.go`, `pools.go`, `invitations.go`, `credentials.go`, `discovery.go`)
- **Layer**: Public API (HTTP Controllers)
- **External Packages**: `github.com/google/uuid` — Parse UUID path/query parameters.
- **Standard Library**: `context`, `errors`, `net/http`, `strconv`, `time` — HTTP request parsing, pagination query parameters, and mapping domain errors to HTTP status codes.
- **Internal Modules**: `internal/api/respond`, `internal/auth`, `internal/logger`, and domain services (`internal/devices`, `internal/pools`, `internal/invitations`, `internal/credentials`, `internal/discovery`).
