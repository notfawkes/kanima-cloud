package handlers_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/notfawkes/kanima-cloud/internal/api"
	"github.com/notfawkes/kanima-cloud/internal/api/handlers"
	"github.com/notfawkes/kanima-cloud/internal/config"
	"github.com/notfawkes/kanima-cloud/internal/credentials"
	"github.com/notfawkes/kanima-cloud/internal/devices"
	"github.com/notfawkes/kanima-cloud/internal/invitations"
	"github.com/notfawkes/kanima-cloud/internal/pools"
)

type stubInvRepo struct{}

func (stubInvRepo) Create(_ context.Context, inv invitations.Invitation, _ string) (invitations.Invitation, error) {
	return inv, nil
}
func (stubInvRepo) ListByPool(_ context.Context, _ uuid.UUID, _, _ int) ([]invitations.Invitation, int, error) {
	return nil, 0, nil
}
func (stubInvRepo) Revoke(_ context.Context, _, _ uuid.UUID, _ time.Time) (invitations.Invitation, error) {
	return invitations.Invitation{}, invitations.ErrInvitationNotFound
}
func (stubInvRepo) Redeem(_ context.Context, _ string, _, _ uuid.UUID, _ time.Time) (pools.PoolMember, error) {
	return pools.PoolMember{}, invitations.ErrInvalidJoinCode
}

func TestInviteRedeemRateLimitAndPublicKeysEndpoint(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	userID := uuid.New()
	verifier := stubVerifier{users: map[string]uuid.UUID{"tok": userID}}

	devRepo := &stubDeviceRepo{items: make(map[uuid.UUID]devices.Device)}
	devSvc := devices.NewService(devRepo)
	dev, err := devSvc.Register(ctx, userID, devices.RegisterInput{
		Name:      "cli-1",
		OS:        "linux",
		Arch:      "amd64",
		PublicKey: "ed25519:1234567890abcdef",
	})
	if err != nil {
		t.Fatalf("register device: %v", err)
	}

	poolSvc := pools.NewService(newStubPoolRepo(), devSvc)
	invSvc := invitations.NewService(stubInvRepo{}, poolSvc, devSvc, 300*time.Second)

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := credentials.NewSigner(priv, nil, time.Hour, poolSvc, nil)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}

	router := api.NewRouter(api.RouterDeps{
		Config:            &config.Config{MaxRequestBodyBytes: 65536},
		Verifier:          verifier,
		Invitations:       handlers.NewInvitationHandler(invSvc),
		Credentials:       handlers.NewCredentialHandler(signer),
		InviteRateLimiter: api.NewRateLimiter(ctx, 2, time.Minute),
	})

	// 1. First two invalid redeem attempts get 400; 3rd gets 429 rate-limited.
	body := `{"join_code":"KNM-AAAA-BBBB-CCCC-DDDD","device_id":"` + dev.ID.String() + `"}`
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/invitations/redeem", bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer tok")
		req.RemoteAddr = "198.51.100.10:12345"
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("attempt %d: expected 400, got %d", i+1, rec.Code)
		}
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/invitations/redeem", bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer tok")
	req.RemoteAddr = "198.51.100.10:12345"
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after exceeding invite rate limit, got %d", rec.Code)
	}

	// 2. Public keys endpoint returns the active Ed25519 key ID.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/credentials/public-keys", nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on public-keys, got %d", rec.Code)
	}
	var pkResp struct {
		Keys []credentials.PublicKeyInfo `json:"keys"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pkResp); err != nil {
		t.Fatalf("decode public keys: %v", err)
	}
	if len(pkResp.Keys) != 1 || pkResp.Keys[0].KeyID != credentials.ComputeKeyID(pub) {
		t.Fatalf("unexpected public keys payload: %+v", pkResp)
	}
}
