# 30-Day Development Plan (Kanima Cloud)

Beginning **December 12, 2026**, targeting approximately five meaningful, tested commits per active development day (~150 commits across 30 days) for full production rollout, hardening, and client integration.

## Week 1: Foundation, Core Control Plane, and Auth (Days 1–7)

- **Day 1 (Dec 12, 2026)** — Repository setup, config validation, secret-redacting logger, PostgreSQL pool, embedded SQL migrations, Supabase JWKS/JWT auth, devices, pools, invitations, Ed25519 credentials, peer discovery, OpenAPI 3.1 spec, Docker/CI, and core integration suite.
- **Day 2 (Dec 13, 2026)** — Add dedicated unit tests for pagination edge cases, config boundary values, invitation TTL overrides, and discovery multiaddr sanitization.
- **Day 3 (Dec 14, 2026)** — Add HTTP handler unit tests for discovery heartbeat/deregistration, pool member approval errors, and strict unknown-field JSON rejections.
- **Day 4 (Dec 15, 2026)** — Add concurrency stress tests for single-use invitation redemption (`SELECT ... FOR UPDATE`) and concurrent device registration uniqueness.
- **Day 5 (Dec 16, 2026)** — Add JWKS key rotation tests (cache hit, unknown `kid` cooldown bypass/refresh, fallback when JWKS server returns transient 500).
- **Day 6 (Dec 17, 2026)** — Add structured request latency/status metrics hooks and database pool exhaustion readiness tests.
- **Day 7 (Dec 18, 2026)** — Weekly verification: run full `-race` PostgreSQL suite, validate `api/openapi.yaml` against all implemented routes, and update docs.

## Week 2: Hardening, Rate Limiting, and Auditability (Days 8–14)

- **Day 8 (Dec 19, 2026)** — Add Redis-optional or PostgreSQL-backed rate limiter abstraction evaluation and clean IP proxy header (`X-Forwarded-For` trusted proxy) support.
- **Day 9 (Dec 20, 2026)** — Add credential revocation lookup/listing endpoints for pool owners and device owners.
- **Day 10 (Dec 21, 2026)** — Add invitation cleanup job for expired unredeemed records older than retention window.
- **Day 11 (Dec 22, 2026)** — Add Supabase integration smoke test script for staging verification with real Supabase Auth tokens.
- **Day 12 (Dec 23, 2026)** — Add request timeout middleware (`context.WithTimeout`) and graceful shutdown drain verification tests.
- **Day 13 (Dec 24, 2026)** — Add OpenAPI contract validation test verifying every registered route in `router.go` matches `api/openapi.yaml`.
- **Day 14 (Dec 25, 2026)** — Weekly security audit: secret redaction fuzzing, SQL injection boundary tests, and dependency vulnerability scan (`govulncheck`).

## Week 3: Kanima Client Integration & Signalling Polish (Days 15–21)

- **Day 15 (Dec 26, 2026)** — Validate Kanima CLI client contract compatibility for device registration and key formats (`ed25519`, libp2p multibase).
- **Day 16 (Dec 27, 2026)** — Add peer discovery filtering (e.g., `can_compute=true`, excluding self `device_id`) and integration tests.
- **Day 17 (Dec 28, 2026)** — Add Ed25519 key rotation CLI verification tests matching Kanima client offline verifier behavior.
- **Day 18 (Dec 29, 2026)** — Add relay signalling configuration tests and multi-peer discovery TTL jitter verification.
- **Day 19 (Dec 30, 2026)** — Add database connection retry/backoff on startup for container orchestrators.
- **Day 20 (Dec 31, 2026)** — Benchmark PostgreSQL query plans (`EXPLAIN ANALYZE`) for pool listing, member lookup, and discovery queries.
- **Day 21 (Jan 01, 2027)** — Weekly review: update `ARCHITECTURE.md`, `DATABASE_SCHEMA.md`, and `IMPORTS.md` for all additions.

## Week 4: Observability, Load Testing, and Production Release (Days 22–30)

- **Day 22 (Jan 02, 2027)** — Add Prometheus/OpenMetrics `/metrics` handler (optional internal port) for HTTP latencies and DB pool stats.
- **Day 23 (Jan 03, 2027)** — Add k6 / Go load test scenarios for discovery heartbeats and credential issuance under concurrent pools.
- **Day 24 (Jan 04, 2027)** — Add migration rollback (`down.sql`) verification test in CI to guarantee reversible schema changes.
- **Day 25 (Jan 05, 2027)** — Add production container security hardening (read-only rootfs, non-root UID, minimal healthcheck binary/script).
- **Day 26 (Jan 06, 2027)** — Add deployment manifests (Fly.io / Cloud Run / Kubernetes sample configs) in `configs/`.
- **Day 27 (Jan 07, 2027)** — Run full staging rehearsal with Supabase Auth + Supabase PostgreSQL + Kanima CLI end-to-end join/discover workflow.
- **Day 28 (Jan 08, 2027)** — Perform chaos testing (DB restart, JWKS temporary outage, expired credentials during peer handshakes).
- **Day 29 (Jan 09, 2027)** — Final security review, secret rotation drill, and `api/openapi.yaml` version freeze for `v1.0.0`.
- **Day 30 (Jan 10, 2027)** — Release readiness sign-off, final full test suite run, and v1.0.0 production deployment checklist verification.
