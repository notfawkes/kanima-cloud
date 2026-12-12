# Development Guide

## Project Layout

- `cmd/api`: HTTP server entrypoint (`main.go`).
- `cmd/migrate`: Embedded SQL migration runner CLI.
- `cmd/keygen`: Ed25519 signing keypair generator.
- `internal/config`: Environment variable loader & startup validator.
- `internal/logger`: Structured JSON `slog` logger with secret redaction.
- `internal/database`: `pgxpool` connection pool, transactions, and migration runner.
- `internal/auth`: Supabase JWKS client, JWT verifier, and bearer middleware.
- `internal/devices`: Device registration, metadata updates, and revocation cascade.
- `internal/pools`: Pool CRUD, membership approvals, and device-specific authorization.
- `internal/invitations`: Hashed single-use invitations and atomic redemption.
- `internal/credentials`: Ed25519 membership credential signing and offline validator.
- `internal/discovery`: Expiring peer discovery records, heartbeats, and cleanup loop.
- `internal/api`: Router, middleware, response helpers, and HTTP handlers.
- `migrations`: Version-controlled `.up.sql` / `.down.sql` PostgreSQL migrations.
- `api/openapi.yaml`: OpenAPI 3.1 contract.
- `tests`: End-to-end HTTP + PostgreSQL integration suite.

## Coding Standards

1. Run `gofmt -w .` and `go vet ./...` before committing.
2. Keep HTTP handlers thin: parse/validate HTTP parameters, call domain services, and map domain errors cleanly via `internal/api/respond`.
3. Use `context.Context` for all database and HTTP calls.
4. Keep multi-table state changes (device revocation, pool deletion, invitation redemption) inside `db.WithTx`.
5. Never log raw join codes, JWTs, passwords, database DSNs, or signing keys.
6. Write real tests (`httptest` for HTTP behavior, `TEST_DATABASE_URL` for PostgreSQL repositories and end-to-end workflows).

## Commit Guidelines

- One logical, tested change per commit.
- Commit messages must contain **5 or 6 words** in simple English describing the actual change.
- Never commit `.env` or hardcoded credentials.
- Never modify git author/committer dates or rewrite history.
