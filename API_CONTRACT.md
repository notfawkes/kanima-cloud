# API Contract

The authoritative machine-readable contract is [api/openapi.yaml](file:///Users/bala/kanima-cloud/api/openapi.yaml) (OpenAPI 3.1). All versioned endpoints live under `/api/v1`.

## Conventions

- **Authentication**: `Authorization: Bearer <supabase_jwt>` is required on all `/api/v1/*` endpoints except `GET /api/v1/credentials/public-keys`. `/health` and `/ready` are unauthenticated.
- **Content Type**: `application/json; charset=utf-8`. Unknown JSON fields and trailing JSON payloads are rejected with `400 Bad Request`.
- **Pagination**: List endpoints accept `?limit=50&offset=0` (`limit` clamped to `1..100`).
- **Error Envelope**:
  ```json
  {
    "error": {
      "code": "validation_error",
      "message": "human-readable message",
      "request_id": "24-char hex request id"
    }
  }
  ```

## Endpoint Summary

### Health & Public Keys
- `GET /health` — Process liveness (`200`).
- `GET /ready` — PostgreSQL readiness check (`200` or `503`).
- `GET /api/v1/credentials/public-keys` — Ed25519 verification public keys (`200`).

### Devices
- `POST /api/v1/devices` — Register device (`201`, `409` on duplicate active `public_key`).
- `GET /api/v1/devices` — List current user's devices (`?include_revoked=true|false`).
- `GET /api/v1/devices/{deviceID}` — Get device details (owner only).
- `PATCH /api/v1/devices/{deviceID}` — Update `name`, `os`, `arch` on non-revoked device.
- `POST /api/v1/devices/{deviceID}/revoke` — Revoke device and cascade removal (`DELETE /api/v1/devices/{deviceID}` alias).

### Pools & Membership
- `POST /api/v1/pools` — Create pool owned by caller (optional `controller_device_id`).
- `GET /api/v1/pools` — List pools owned by caller or having an active caller device.
- `GET /api/v1/pools/{poolID}` — Get pool metadata (owner or active member).
- `PATCH /api/v1/pools/{poolID}` — Update pool metadata (owner only).
- `DELETE /api/v1/pools/{poolID}` — Delete pool and cascade revocation (owner only).
- `GET /api/v1/pools/{poolID}/members` — List members (`?status=pending|active|revoked`).
- `POST /api/v1/pools/{poolID}/members` — Owner directly enrolls one of their own devices.
- `POST /api/v1/pools/{poolID}/members/{deviceID}/approve` — Owner approves a `pending` member.
- `DELETE /api/v1/pools/{poolID}/members/{deviceID}` — Remove member (owner or device owner).

### Invitations
- `POST /api/v1/pools/{poolID}/invitations` — Create single-use invitation; returns `join_code` once (`201`).
- `GET /api/v1/pools/{poolID}/invitations` — List invitation metadata (never returns raw code or hash).
- `DELETE /api/v1/pools/{poolID}/invitations/{invitationID}` — Revoke unused invitation.
- `POST /api/v1/invitations/redeem` — Redeem `join_code` for caller's `device_id` (strictly rate-limited; `410` if expired/revoked, `409` if already used).

### Membership Credentials
- `POST /api/v1/pools/{poolID}/credentials` — Issue short-lived Ed25519-signed credential (`<base64url_claims>.<base64url_sig>`) for an active member device (`201`).

### Peer Discovery & Signalling
- `PUT /api/v1/pools/{poolID}/discovery` — Register/refresh temporary libp2p peer availability (`200`).
- `GET /api/v1/pools/{poolID}/discovery?device_id={uuid}` — Discover active non-expired peers (`200`).
- `POST /api/v1/pools/{poolID}/discovery/heartbeat` — Update `last_seen_at` and extend TTL (`200`).
- `DELETE /api/v1/pools/{poolID}/discovery/{deviceID}` — Deregister peer availability (`200`).
