package handlers_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/notfawkes/kanima-cloud/internal/api"
	"github.com/notfawkes/kanima-cloud/internal/api/handlers"
	"github.com/notfawkes/kanima-cloud/internal/auth"
	"github.com/notfawkes/kanima-cloud/internal/config"
	"github.com/notfawkes/kanima-cloud/internal/devices"
)

type stubVerifier struct {
	users map[string]uuid.UUID
}

func (s stubVerifier) Verify(_ context.Context, tok string) (auth.Identity, error) {
	uid, ok := s.users[tok]
	if !ok {
		return auth.Identity{}, context.Canceled
	}
	return auth.Identity{UserID: uid}, nil
}

type stubDeviceRepo struct {
	items map[uuid.UUID]devices.Device
}

func (s *stubDeviceRepo) Create(_ context.Context, d devices.Device) (devices.Device, error) {
	for _, existing := range s.items {
		if existing.PublicKey == d.PublicKey && !existing.Revoked {
			return devices.Device{}, devices.ErrDuplicatePublicKey
		}
	}
	s.items[d.ID] = d
	return d, nil
}

func (s *stubDeviceRepo) GetByID(_ context.Context, id uuid.UUID) (devices.Device, error) {
	d, ok := s.items[id]
	if !ok {
		return devices.Device{}, devices.ErrDeviceNotFound
	}
	return d, nil
}

func (s *stubDeviceRepo) ListByUser(_ context.Context, uid uuid.UUID, params devices.ListParams) ([]devices.Device, int, error) {
	var out []devices.Device
	for _, d := range s.items {
		if d.UserID == uid && (params.IncludeRevoked || !d.Revoked) {
			out = append(out, d)
		}
	}
	return out, len(out), nil
}

func (s *stubDeviceRepo) Update(_ context.Context, id uuid.UUID, name, osName, arch string) (devices.Device, error) {
	d := s.items[id]
	d.Name, d.OS, d.Arch = name, osName, arch
	s.items[id] = d
	return d, nil
}

func (s *stubDeviceRepo) Revoke(_ context.Context, id uuid.UUID, now time.Time) (devices.Device, error) {
	d := s.items[id]
	d.Revoked = true
	d.RevokedAt = &now
	s.items[id] = d
	return d, nil
}

func TestDeviceHTTPHandlers(t *testing.T) {
	userA := uuid.New()
	userB := uuid.New()
	verifier := stubVerifier{users: map[string]uuid.UUID{
		"token-a": userA,
		"token-b": userB,
	}}
	repo := &stubDeviceRepo{items: make(map[uuid.UUID]devices.Device)}
	router := api.NewRouter(api.RouterDeps{
		Config:   &config.Config{MaxRequestBodyBytes: 65536},
		Verifier: verifier,
		Devices:  handlers.NewDeviceHandler(devices.NewService(repo)),
	})

	// 1. Unauthorized registration fails with 401.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/devices", bytes.NewBufferString(`{"name":"n1","os":"linux","arch":"amd64","public_key":"ed25519:1234567890abcdef"}`))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthorized device registration, got %d", rec.Code)
	}

	// 2. Authorized registration returns 201.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/devices", bytes.NewBufferString(`{"name":"n1","os":"linux","arch":"amd64","public_key":"ed25519:1234567890abcdef"}`))
	req.Header.Set("Authorization", "Bearer token-a")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for valid device registration, got %d (%s)", rec.Code, rec.Body.String())
	}
	var created devices.Device
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode device: %v", err)
	}

	// 3. Duplicate registration returns 409.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/devices", bytes.NewBufferString(`{"name":"n1-dup","os":"linux","arch":"amd64","public_key":"ed25519:1234567890abcdef"}`))
	req.Header.Set("Authorization", "Bearer token-a")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for duplicate device registration, got %d", rec.Code)
	}

	// 4. Another user cannot access or revoke userA's device.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/devices/"+created.ID.String(), nil)
	req.Header.Set("Authorization", "Bearer token-b")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-user device get, got %d", rec.Code)
	}

	// 5. Owner can revoke device.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/devices/"+created.ID.String()+"/revoke", nil)
	req.Header.Set("Authorization", "Bearer token-a")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for device revoke, got %d", rec.Code)
	}
}
