package tests

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/notfawkes/kanima-cloud/internal/api"
	"github.com/notfawkes/kanima-cloud/internal/api/handlers"
	"github.com/notfawkes/kanima-cloud/internal/auth"
	"github.com/notfawkes/kanima-cloud/internal/config"
	"github.com/notfawkes/kanima-cloud/internal/credentials"
	"github.com/notfawkes/kanima-cloud/internal/database"
	"github.com/notfawkes/kanima-cloud/internal/devices"
	"github.com/notfawkes/kanima-cloud/internal/discovery"
	"github.com/notfawkes/kanima-cloud/internal/invitations"
	"github.com/notfawkes/kanima-cloud/internal/logger"
	"github.com/notfawkes/kanima-cloud/internal/pools"
)

type testEnv struct {
	router     http.Handler
	db         *database.DB
	credPubKey ed25519.PublicKey
	jwtPrivKey ed25519.PrivateKey
	issuer     string
	audience   string
	cleanup    func()
}

func setupIntegrationEnv(t *testing.T) *testEnv {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping end-to-end integration test")
	}

	ctx, cancel := context.WithCancel(context.Background())

	db, err := database.NewPool(ctx, dsn)
	if err != nil {
		cancel()
		t.Fatalf("connect db: %v", err)
	}
	if err := db.MigrateUp(ctx); err != nil {
		db.Close()
		cancel()
		t.Fatalf("migrate: %v", err)
	}

	jwtPub, jwtPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen jwt key: %v", err)
	}

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{
				{
					"kty": "OKP",
					"kid": "test-supabase-kid",
					"use": "sig",
					"alg": "EdDSA",
					"crv": "Ed25519",
					"x":   base64.RawURLEncoding.EncodeToString(jwtPub),
				},
			},
		})
	}))

	credPub, credPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen cred key: %v", err)
	}

	issuer := "https://test.supabase.co/auth/v1"
	audience := "authenticated"
	cfg := &config.Config{
		AppEnv:                  "test",
		CORSAllowedOrigins:      []string{"http://localhost:3000"},
		RateLimitRequests:       500,
		RateLimitWindow:         time.Minute,
		InviteRateLimitRequests: 20,
		InviteRateLimitWindow:   time.Minute,
		MaxRequestBodyBytes:     65536,
		JoinCodeTTL:             5 * time.Minute,
		DeviceTokenTTL:          2 * time.Hour,
		DiscoveryDefaultTTL:     2 * time.Minute,
	}

	log := logger.NewWithWriter(&bytes.Buffer{}, 0)
	verifier := auth.NewVerifier(auth.NewJWKSClient(jwksSrv.URL, jwksSrv.Client()), issuer, audience)

	deviceSvc := devices.NewService(devices.NewPostgresRepository(db))
	poolSvc := pools.NewService(pools.NewPostgresRepository(db), deviceSvc)
	invSvc := invitations.NewService(invitations.NewPostgresRepository(db), poolSvc, deviceSvc, cfg.JoinCodeTTL)
	signer, err := credentials.NewSigner(credPriv, nil, cfg.DeviceTokenTTL, poolSvc, credentials.NewPostgresStore(db))
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	discSvc := discovery.NewService(discovery.NewPostgresRepository(db), poolSvc, cfg.DiscoveryDefaultTTL, discovery.RelayConfig{
		Enabled:    true,
		PublicAddr: "/dns4/relay.kanima.test/tcp/4001",
	})

	router := api.NewRouter(api.RouterDeps{
		Config:            cfg,
		Logger:            log,
		Verifier:          verifier,
		Health:            handlers.NewHealthHandler(db),
		Devices:           handlers.NewDeviceHandler(deviceSvc),
		Pools:             handlers.NewPoolHandler(poolSvc),
		Invitations:       handlers.NewInvitationHandler(invSvc),
		Credentials:       handlers.NewCredentialHandler(signer),
		Discovery:         handlers.NewDiscoveryHandler(discSvc),
		RateLimiter:       api.NewRateLimiter(ctx, cfg.RateLimitRequests, cfg.RateLimitWindow),
		InviteRateLimiter: api.NewRateLimiter(ctx, cfg.InviteRateLimitRequests, cfg.InviteRateLimitWindow),
	})

	return &testEnv{
		router:     router,
		db:         db,
		credPubKey: credPub,
		jwtPrivKey: jwtPriv,
		issuer:     issuer,
		audience:   audience,
		cleanup: func() {
			cancel()
			jwksSrv.Close()
			db.Close()
		},
	}
}

func (e *testEnv) mintJWT(t *testing.T, userID uuid.UUID, expOffset time.Duration) string {
	t.Helper()
	now := time.Now().UTC()
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.RegisteredClaims{
		Issuer:    e.issuer,
		Subject:   userID.String(),
		Audience:  jwt.ClaimStrings{e.audience},
		IssuedAt:  jwt.NewNumericDate(now.Add(-time.Minute)),
		ExpiresAt: jwt.NewNumericDate(now.Add(expOffset)),
	})
	tok.Header["kid"] = "test-supabase-kid"
	signed, err := tok.SignedString(e.jwtPrivKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	return signed
}

func doJSON(t *testing.T, router http.Handler, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.RemoteAddr = "192.0.2.50:12345"
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func TestEndToEndControlPlaneWorkflowIntegration(t *testing.T) {
	env := setupIntegrationEnv(t)
	defer env.cleanup()

	ctx := context.Background()
	ownerID := uuid.New()
	workerUserID := uuid.New()
	defer func() {
		_, _ = env.db.Pool.Exec(ctx, "DELETE FROM pools WHERE owner_user_id IN ($1, $2)", ownerID, workerUserID)
		_, _ = env.db.Pool.Exec(ctx, "DELETE FROM users WHERE id IN ($1, $2)", ownerID, workerUserID)
	}()

	ownerJWT := env.mintJWT(t, ownerID, time.Hour)
	workerJWT := env.mintJWT(t, workerUserID, time.Hour)
	expiredJWT := env.mintJWT(t, ownerID, -5*time.Minute)

	// 1. Health & Ready endpoints.
	if rec := doJSON(t, env.router, http.MethodGet, "/health", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("GET /health expected 200, got %d", rec.Code)
	}
	if rec := doJSON(t, env.router, http.MethodGet, "/ready", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("GET /ready expected 200, got %d", rec.Code)
	}

	// 2. Invalid and expired JWT rejected.
	if rec := doJSON(t, env.router, http.MethodGet, "/api/v1/devices", "invalid.jwt.token", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid JWT expected 401, got %d", rec.Code)
	}
	if rec := doJSON(t, env.router, http.MethodGet, "/api/v1/devices", expiredJWT, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired JWT expected 401, got %d", rec.Code)
	}

	// 3. Register controller device + duplicate check.
	ctrlReq := devices.RegisterInput{
		Name:      "ctrl-mac",
		OS:        "darwin",
		Arch:      "arm64",
		PublicKey: "ed25519:" + uuid.NewString(),
	}
	rec := doJSON(t, env.router, http.MethodPost, "/api/v1/devices", ownerJWT, ctrlReq)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register controller device expected 201, got %d (%s)", rec.Code, rec.Body.String())
	}
	var ctrlDev devices.Device
	_ = json.Unmarshal(rec.Body.Bytes(), &ctrlDev)

	if rec := doJSON(t, env.router, http.MethodPost, "/api/v1/devices", ownerJWT, ctrlReq); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate device expected 409, got %d", rec.Code)
	}

	// Register worker device + an unjoined worker device for same user.
	rec = doJSON(t, env.router, http.MethodPost, "/api/v1/devices", workerJWT, devices.RegisterInput{
		Name:      "worker-linux",
		OS:        "linux",
		Arch:      "amd64",
		PublicKey: "ed25519:" + uuid.NewString(),
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("register worker device expected 201, got %d", rec.Code)
	}
	var workerDev devices.Device
	_ = json.Unmarshal(rec.Body.Bytes(), &workerDev)

	rec = doJSON(t, env.router, http.MethodPost, "/api/v1/devices", workerJWT, devices.RegisterInput{
		Name:      "worker-spare",
		OS:        "linux",
		Arch:      "arm64",
		PublicKey: "ed25519:" + uuid.NewString(),
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("register spare worker device expected 201, got %d", rec.Code)
	}
	var spareDev devices.Device
	_ = json.Unmarshal(rec.Body.Bytes(), &spareDev)

	// 4. Create pool with controller device and owner approval enabled.
	rec = doJSON(t, env.router, http.MethodPost, "/api/v1/pools", ownerJWT, pools.CreateInput{
		Name:               "e2e-compute-pool",
		Description:        "End-to-end verified pool",
		RequireApproval:    true,
		ControllerDeviceID: &ctrlDev.ID,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create pool expected 201, got %d (%s)", rec.Code, rec.Body.String())
	}
	var pool pools.Pool
	_ = json.Unmarshal(rec.Body.Bytes(), &pool)

	// Unauthorized pool access by non-member fails with 403.
	if rec := doJSON(t, env.router, http.MethodGet, "/api/v1/pools/"+pool.ID.String(), workerJWT, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("unauthorized pool access expected 403, got %d", rec.Code)
	}

	// 5. Create invitation, test invalid join code, redeem -> pending, test reuse -> 409.
	rec = doJSON(t, env.router, http.MethodPost, "/api/v1/pools/"+pool.ID.String()+"/invitations", ownerJWT, map[string]any{})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create invitation expected 201, got %d (%s)", rec.Code, rec.Body.String())
	}
	var createdInv invitations.CreatedInvitation
	_ = json.Unmarshal(rec.Body.Bytes(), &createdInv)

	if rec := doJSON(t, env.router, http.MethodPost, "/api/v1/invitations/redeem", workerJWT, invitations.RedeemInput{
		JoinCode: "KNM-ZZZZ-YYYY-XXXX-2222",
		DeviceID: workerDev.ID,
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid join code expected 400, got %d", rec.Code)
	}

	rec = doJSON(t, env.router, http.MethodPost, "/api/v1/invitations/redeem", workerJWT, invitations.RedeemInput{
		JoinCode: createdInv.JoinCode,
		DeviceID: workerDev.ID,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("redeem invitation expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	var pendingMember pools.PoolMember
	_ = json.Unmarshal(rec.Body.Bytes(), &pendingMember)
	if pendingMember.Status != pools.StatusPending {
		t.Fatalf("expected pending status before owner approval, got %s", pendingMember.Status)
	}

	// Reuse fails.
	if rec := doJSON(t, env.router, http.MethodPost, "/api/v1/invitations/redeem", workerJWT, invitations.RedeemInput{
		JoinCode: createdInv.JoinCode,
		DeviceID: spareDev.ID,
	}); rec.Code != http.StatusConflict {
		t.Fatalf("reused invitation expected 409, got %d", rec.Code)
	}

	// Pending device cannot obtain credential yet!
	if rec := doJSON(t, env.router, http.MethodPost, "/api/v1/pools/"+pool.ID.String()+"/credentials", workerJWT, credentials.IssueRequest{
		DeviceID: workerDev.ID,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("pending device credential request expected 403, got %d", rec.Code)
	}

	// Owner approves workerDev.
	if rec := doJSON(t, env.router, http.MethodPost, "/api/v1/pools/"+pool.ID.String()+"/members/"+workerDev.ID.String()+"/approve", ownerJWT, nil); rec.Code != http.StatusOK {
		t.Fatalf("approve member expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 6. Issue and offline-verify Ed25519 membership credential; spareDev belonging to same user still denied!
	if rec := doJSON(t, env.router, http.MethodPost, "/api/v1/pools/"+pool.ID.String()+"/credentials", workerJWT, credentials.IssueRequest{
		DeviceID: spareDev.ID,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("unjoined device of same user expected 403 for credential, got %d", rec.Code)
	}

	rec = doJSON(t, env.router, http.MethodPost, "/api/v1/pools/"+pool.ID.String()+"/credentials", workerJWT, credentials.IssueRequest{
		DeviceID: workerDev.ID,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("issue credential expected 201, got %d (%s)", rec.Code, rec.Body.String())
	}
	var issued credentials.IssuedCredential
	_ = json.Unmarshal(rec.Body.Bytes(), &issued)

	validator, err := credentials.NewValidator(env.credPubKey)
	if err != nil {
		t.Fatalf("NewValidator: %v", err)
	}
	verifiedClaims, err := validator.Verify(issued.Token, time.Now().UTC())
	if err != nil || verifiedClaims.DeviceID != workerDev.ID || verifiedClaims.PoolID != pool.ID {
		t.Fatalf("offline credential verification failed: %+v, err=%v", verifiedClaims, err)
	}

	// 7. Discovery registration, lookup, heartbeat, and revocation cascade.
	if rec := doJSON(t, env.router, http.MethodPut, "/api/v1/pools/"+pool.ID.String()+"/discovery", ownerJWT, discovery.RegisterInput{
		DeviceID:   ctrlDev.ID,
		PeerID:     "12D3KooWE2EControllerPeer123",
		Multiaddrs: []string{"/ip4/10.0.1.1/tcp/4001"},
	}); rec.Code != http.StatusOK {
		t.Fatalf("register controller discovery expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	if rec := doJSON(t, env.router, http.MethodPut, "/api/v1/pools/"+pool.ID.String()+"/discovery", workerJWT, discovery.RegisterInput{
		DeviceID:   workerDev.ID,
		PeerID:     "12D3KooWE2EWorkerPeer123456",
		Multiaddrs: []string{"/ip4/10.0.1.2/tcp/4001"},
	}); rec.Code != http.StatusOK {
		t.Fatalf("register worker discovery expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, env.router, http.MethodGet, "/api/v1/pools/"+pool.ID.String()+"/discovery?device_id="+ctrlDev.ID.String(), ownerJWT, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("discover peers expected 200, got %d", rec.Code)
	}
	var discRes discovery.DiscoverResult
	_ = json.Unmarshal(rec.Body.Bytes(), &discRes)
	if len(discRes.Peers) != 2 {
		t.Fatalf("expected 2 discovered peers, got %d", len(discRes.Peers))
	}

	// Revoke worker device -> immediately disappears from discovery & membership!
	if rec := doJSON(t, env.router, http.MethodPost, "/api/v1/devices/"+workerDev.ID.String()+"/revoke", workerJWT, nil); rec.Code != http.StatusOK {
		t.Fatalf("revoke worker device expected 200, got %d", rec.Code)
	}
	rec = doJSON(t, env.router, http.MethodGet, "/api/v1/pools/"+pool.ID.String()+"/discovery?device_id="+ctrlDev.ID.String(), ownerJWT, nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &discRes)
	if len(discRes.Peers) != 1 || discRes.Peers[0].DeviceID != ctrlDev.ID {
		t.Fatalf("expected only controller peer after worker revocation, got %+v", discRes.Peers)
	}

	// 8. Database failure handling: closing DB makes /ready return 503 and API return 500 without leaking DSN.
	env.db.Close()
	rec = doJSON(t, env.router, http.MethodGet, "/ready", "", nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on /ready when DB closed, got %d", rec.Code)
	}
	rec = doJSON(t, env.router, http.MethodGet, "/api/v1/devices", ownerJWT, nil)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when DB closed, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "postgres") {
		t.Fatalf("error response leaked internal DB info: %s", rec.Body.String())
	}
}
