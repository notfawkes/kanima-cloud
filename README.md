# Kanima Cloud

Kanima Cloud is the control plane backend for the **Kanima** cross-platform distributed compute network. It handles authentication, device identity metadata, private compute pools, single-use invitations, short-lived Ed25519 membership credentials, and minimal libp2p peer discovery/signalling.

Kanima Cloud intentionally does **not** execute workloads, run containers, schedule tasks, store task files/results, or collect hardware telemetry—actual execution and peer-to-peer data transfer occur directly between peers via `libp2p`.

## Prerequisites

- **Go**: 1.27+ (or latest stable compatible with `go.mod`)
- **PostgreSQL**: PostgreSQL 14+ or Supabase PostgreSQL
- **Supabase Project**: Used for user authentication and JWKS public key discovery
- **Docker & Docker Compose** (optional, for containerized local dev and deployment)

## Environment Setup

1. Copy `.env.example` to `.env` (never commit `.env`):
   ```sh
   cp .env.example .env
   ```
2. Generate an Ed25519 signing keypair for pool membership credentials:
   ```sh
   go run ./cmd/keygen
   ```
   Copy `KANIMA_SIGNING_PRIVATE_KEY` into `.env`.
3. Configure Supabase and database variables in `.env`:
   - `SUPABASE_URL`: Your Supabase project URL (`https://<project>.supabase.co`)
   - `SUPABASE_JWT_ISSUER`: Usually `https://<project>.supabase.co/auth/v1`
   - `SUPABASE_JWKS_URL`: Usually `https://<project>.supabase.co/auth/v1/.well-known/jwks.json`
   - `SUPABASE_JWT_AUDIENCE`: Default `authenticated`
   - `DATABASE_URL`: PostgreSQL connection URI (`postgresql://...`)
   - `CORS_ALLOWED_ORIGINS`: Comma-separated list of allowed origins (wildcard `*` is rejected in `production`)

## Supabase Setup

1. Create a Supabase project and enable Email/OAuth providers in **Authentication > Providers**.
2. Locate your **JWT Issuer** and **JWKS URL** under Supabase Auth settings (`/auth/v1/.well-known/jwks.json`).
3. Obtain the PostgreSQL connection string from **Project Settings > Database** (use direct or pooler connection string as `DATABASE_URL`).
4. Never configure or expose a Supabase `service_role` key in Kanima Cloud.

## Local Setup & Migration Commands

Apply version-controlled SQL migrations before starting the API:

```sh
set -a && source .env && set +a
go run ./cmd/migrate
```

Or using `make`:

```sh
make migrate
```

## Run Commands

Start the HTTP API server:

```sh
set -a && source .env && set +a
go run ./cmd/api
```

Or using Docker Compose (starts PostgreSQL 16, applies migrations, and runs the API):

```sh
docker compose up --build
```

Verify health and readiness:

```sh
curl -s http://localhost:8080/health
curl -s http://localhost:8080/ready
```

## Test Commands

Run unit tests:

```sh
go test -race -count=1 ./...
```

Run unit tests plus real PostgreSQL integration tests:

```sh
TEST_DATABASE_URL="postgresql://postgres:password@localhost:5432/kanima_test?sslmode=disable" \
  go test -race -count=1 -v ./...
```

Run formatting and static checks:

```sh
gofmt -w .
go vet ./...
```

## Deployment Instructions

1. Build the container image:
   ```sh
   docker build -t kanima-cloud:latest .
   ```
2. Provision production PostgreSQL (e.g., Supabase PostgreSQL) and run migrations once per release:
   ```sh
   docker run --rm -e DATABASE_URL="$DATABASE_URL" --entrypoint /usr/local/bin/kanima-migrate kanima-cloud:latest
   ```
3. Run the API container behind a TLS-terminating reverse proxy/load balancer with all required environment variables (`APP_ENV=production`, `CORS_ALLOWED_ORIGINS` set to explicit origins, `KANIMA_SIGNING_PRIVATE_KEY` injected from a secret manager).
4. Configure health probes:
   - Liveness: `GET /health`
   - Readiness: `GET /ready`

## Documentation Index

- [ARCHITECTURE.md](file:///Users/bala/kanima-cloud/ARCHITECTURE.md)
- [DATABASE_SCHEMA.md](file:///Users/bala/kanima-cloud/DATABASE_SCHEMA.md)
- [API_CONTRACT.md](file:///Users/bala/kanima-cloud/API_CONTRACT.md)
- [SECURITY.md](file:///Users/bala/kanima-cloud/SECURITY.md)
- [DEVELOPMENT.md](file:///Users/bala/kanima-cloud/DEVELOPMENT.md)
- [DEVELOPMENT_PLAN.md](file:///Users/bala/kanima-cloud/DEVELOPMENT_PLAN.md)
- [IMPORTS.md](file:///Users/bala/kanima-cloud/IMPORTS.md)
- [api/openapi.yaml](file:///Users/bala/kanima-cloud/api/openapi.yaml)
