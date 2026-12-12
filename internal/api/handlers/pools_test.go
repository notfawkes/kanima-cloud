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
	"github.com/notfawkes/kanima-cloud/internal/config"
	"github.com/notfawkes/kanima-cloud/internal/devices"
	"github.com/notfawkes/kanima-cloud/internal/pools"
)

type stubPoolRepo struct {
	pools   map[uuid.UUID]pools.Pool
	members map[string]pools.PoolMember
}

func newStubPoolRepo() *stubPoolRepo {
	return &stubPoolRepo{
		pools:   make(map[uuid.UUID]pools.Pool),
		members: make(map[string]pools.PoolMember),
	}
}

func memberKey(poolID, deviceID uuid.UUID) string {
	return poolID.String() + ":" + deviceID.String()
}

func (r *stubPoolRepo) Create(_ context.Context, pool pools.Pool, controllerDeviceID *uuid.UUID) (pools.Pool, error) {
	r.pools[pool.ID] = pool
	if controllerDeviceID != nil {
		r.members[memberKey(pool.ID, *controllerDeviceID)] = pools.PoolMember{
			ID:       uuid.New(),
			PoolID:   pool.ID,
			DeviceID: *controllerDeviceID,
			UserID:   pool.OwnerUserID,
			Role:     pools.RoleController,
			Status:   pools.StatusActive,
			JoinedAt: pool.CreatedAt,
		}
	}
	return pool, nil
}

func (r *stubPoolRepo) GetByID(_ context.Context, poolID uuid.UUID) (pools.Pool, error) {
	p, ok := r.pools[poolID]
	if !ok || p.DeletedAt != nil {
		return pools.Pool{}, pools.ErrPoolNotFound
	}
	return p, nil
}

func (r *stubPoolRepo) ListByUser(_ context.Context, userID uuid.UUID, _ pools.ListParams) ([]pools.Pool, int, error) {
	var out []pools.Pool
	for _, p := range r.pools {
		if p.DeletedAt == nil && p.OwnerUserID == userID {
			out = append(out, p)
		}
	}
	return out, len(out), nil
}

func (r *stubPoolRepo) Update(_ context.Context, poolID uuid.UUID, name, description string, requireApproval bool, maxDevices int) (pools.Pool, error) {
	p := r.pools[poolID]
	p.Name, p.Description, p.RequireApproval, p.MaxDevices = name, description, requireApproval, maxDevices
	r.pools[poolID] = p
	return p, nil
}

func (r *stubPoolRepo) Delete(_ context.Context, poolID uuid.UUID, now time.Time) error {
	p := r.pools[poolID]
	p.DeletedAt = &now
	r.pools[poolID] = p
	return nil
}

func (r *stubPoolRepo) GetMember(_ context.Context, poolID, deviceID uuid.UUID) (pools.PoolMember, error) {
	m, ok := r.members[memberKey(poolID, deviceID)]
	if !ok {
		return pools.PoolMember{}, pools.ErrMemberNotFound
	}
	return m, nil
}

func (r *stubPoolRepo) ListMembers(_ context.Context, poolID uuid.UUID, statusFilter string, _, _ int) ([]pools.PoolMember, int, error) {
	var out []pools.PoolMember
	for _, m := range r.members {
		if m.PoolID == poolID && (statusFilter == "" || m.Status == statusFilter) {
			out = append(out, m)
		}
	}
	return out, len(out), nil
}

func (r *stubPoolRepo) AddOwnedDeviceMember(_ context.Context, poolID, ownerUserID, deviceID uuid.UUID, role string, now time.Time) (pools.PoolMember, error) {
	m := pools.PoolMember{
		ID:       uuid.New(),
		PoolID:   poolID,
		DeviceID: deviceID,
		UserID:   ownerUserID,
		Role:     role,
		Status:   pools.StatusActive,
		JoinedAt: now,
	}
	r.members[memberKey(poolID, deviceID)] = m
	return m, nil
}

func (r *stubPoolRepo) ApproveMember(_ context.Context, poolID, deviceID, approverUserID uuid.UUID, now time.Time) (pools.PoolMember, error) {
	k := memberKey(poolID, deviceID)
	m, ok := r.members[k]
	if !ok {
		return pools.PoolMember{}, pools.ErrMemberNotFound
	}
	m.Status = pools.StatusActive
	m.ApprovedByUserID = &approverUserID
	m.UpdatedAt = now
	r.members[k] = m
	return m, nil
}

func (r *stubPoolRepo) RemoveMember(_ context.Context, poolID, deviceID uuid.UUID, now time.Time) (pools.PoolMember, error) {
	k := memberKey(poolID, deviceID)
	m, ok := r.members[k]
	if !ok {
		return pools.PoolMember{}, pools.ErrMemberNotFound
	}
	m.Status = pools.StatusRevoked
	m.RevokedAt = &now
	r.members[k] = m
	return m, nil
}

func TestPoolHTTPHandlers(t *testing.T) {
	owner := uuid.New()
	outsider := uuid.New()
	verifier := stubVerifier{users: map[string]uuid.UUID{
		"owner-tok":    owner,
		"outsider-tok": outsider,
	}}

	devRepo := &stubDeviceRepo{items: make(map[uuid.UUID]devices.Device)}
	devSvc := devices.NewService(devRepo)
	poolSvc := pools.NewService(newStubPoolRepo(), devSvc)

	router := api.NewRouter(api.RouterDeps{
		Config:   &config.Config{MaxRequestBodyBytes: 65536},
		Verifier: verifier,
		Pools:    handlers.NewPoolHandler(poolSvc),
	})

	// Create pool as owner.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/pools", bytes.NewBufferString(`{"name":"ml-pool","description":"gpu workers"}`))
	req.Header.Set("Authorization", "Bearer owner-tok")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for pool creation, got %d (%s)", rec.Code, rec.Body.String())
	}
	var created pools.Pool
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode pool: %v", err)
	}

	// Outsider cannot get or delete pool.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/pools/"+created.ID.String(), nil)
	req.Header.Set("Authorization", "Bearer outsider-tok")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized pool access, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodDelete, "/api/v1/pools/"+created.ID.String(), nil)
	req.Header.Set("Authorization", "Bearer outsider-tok")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized pool delete, got %d", rec.Code)
	}

	// Owner deletes pool cleanly.
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/pools/"+created.ID.String(), nil)
	req.Header.Set("Authorization", "Bearer owner-tok")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for owner pool delete, got %d", rec.Code)
	}
}
