package devices_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/notfawkes/kanima-cloud/internal/database"
	"github.com/notfawkes/kanima-cloud/internal/devices"
)

type memRepo struct {
	items map[uuid.UUID]devices.Device
}

func newMemRepo() *memRepo {
	return &memRepo{items: make(map[uuid.UUID]devices.Device)}
}

func (m *memRepo) Create(_ context.Context, dev devices.Device) (devices.Device, error) {
	for _, existing := range m.items {
		if existing.PublicKey == dev.PublicKey && !existing.Revoked {
			return devices.Device{}, devices.ErrDuplicatePublicKey
		}
	}
	m.items[dev.ID] = dev
	return dev, nil
}

func (m *memRepo) GetByID(_ context.Context, id uuid.UUID) (devices.Device, error) {
	d, ok := m.items[id]
	if !ok {
		return devices.Device{}, devices.ErrDeviceNotFound
	}
	return d, nil
}

func (m *memRepo) ListByUser(_ context.Context, userID uuid.UUID, params devices.ListParams) ([]devices.Device, int, error) {
	var all []devices.Device
	for _, d := range m.items {
		if d.UserID == userID && (params.IncludeRevoked || !d.Revoked) {
			all = append(all, d)
		}
	}
	return all, len(all), nil
}

func (m *memRepo) Update(_ context.Context, deviceID uuid.UUID, name, osName, arch string) (devices.Device, error) {
	d, ok := m.items[deviceID]
	if !ok || d.Revoked {
		return devices.Device{}, devices.ErrDeviceRevoked
	}
	d.Name = name
	d.OS = osName
	d.Arch = arch
	m.items[deviceID] = d
	return d, nil
}

func (m *memRepo) Revoke(_ context.Context, deviceID uuid.UUID, now time.Time) (devices.Device, error) {
	d, ok := m.items[deviceID]
	if !ok || d.Revoked {
		return devices.Device{}, devices.ErrDeviceRevoked
	}
	d.Revoked = true
	d.RevokedAt = &now
	m.items[deviceID] = d
	return d, nil
}

func TestDeviceServiceLifecycleAndOwnership(t *testing.T) {
	svc := devices.NewService(newMemRepo())
	ctx := context.Background()
	owner := uuid.New()
	other := uuid.New()

	// Rejects private key material.
	if _, err := svc.Register(ctx, owner, devices.RegisterInput{
		Name:      "workstation",
		OS:        "linux",
		Arch:      "amd64",
		PublicKey: "-----BEGIN PRIVATE KEY-----abc",
	}); !errors.Is(err, devices.ErrValidation) {
		t.Fatalf("expected validation error for private key material, got %v", err)
	}

	dev, err := svc.Register(ctx, owner, devices.RegisterInput{
		Name:      "macbook-pro",
		OS:        "darwin",
		Arch:      "arm64",
		PublicKey: "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	})
	if err != nil {
		t.Fatalf("register device failed: %v", err)
	}

	// Duplicate public key rejected.
	if _, err := svc.Register(ctx, owner, devices.RegisterInput{
		Name:      "clone",
		OS:        "darwin",
		Arch:      "arm64",
		PublicKey: dev.PublicKey,
	}); !errors.Is(err, devices.ErrDuplicatePublicKey) {
		t.Fatalf("expected duplicate public key error, got %v", err)
	}

	// Non-owner cannot inspect or revoke device.
	if _, err := svc.Get(ctx, other, dev.ID); !errors.Is(err, devices.ErrForbidden) {
		t.Fatalf("expected forbidden for non-owner Get, got %v", err)
	}
	if _, err := svc.Revoke(ctx, other, dev.ID); !errors.Is(err, devices.ErrForbidden) {
		t.Fatalf("expected forbidden for non-owner Revoke, got %v", err)
	}

	// Owner updates metadata.
	newName := "macbook-studio"
	updated, err := svc.Update(ctx, owner, dev.ID, devices.UpdateInput{Name: &newName})
	if err != nil || updated.Name != newName {
		t.Fatalf("expected updated name %q, got %v (err=%v)", newName, updated.Name, err)
	}

	// Owner revokes device; subsequent revoke or update fails.
	revoked, err := svc.Revoke(ctx, owner, dev.ID)
	if err != nil || !revoked.Revoked || revoked.RevokedAt == nil {
		t.Fatalf("expected revoked device, got %+v (err=%v)", revoked, err)
	}
	if _, err := svc.Update(ctx, owner, dev.ID, devices.UpdateInput{Name: &newName}); !errors.Is(err, devices.ErrDeviceRevoked) {
		t.Fatalf("expected ErrDeviceRevoked after revocation, got %v", err)
	}
}

func TestDevicePostgresRepositoryIntegration(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping PostgreSQL integration test")
	}

	ctx := context.Background()
	db, err := database.NewPool(ctx, dsn)
	if err != nil {
		t.Fatalf("connect db: %v", err)
	}
	defer db.Close()

	if err := db.MigrateUp(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	svc := devices.NewService(devices.NewPostgresRepository(db))
	userID := uuid.New()
	pubKey := "ed25519:" + uuid.NewString()

	created, err := svc.Register(ctx, userID, devices.RegisterInput{
		Name:      "linux-node-1",
		OS:        "linux",
		Arch:      "amd64",
		PublicKey: pubKey,
	})
	if err != nil {
		t.Fatalf("register device: %v", err)
	}
	defer func() {
		_, _ = db.Pool.Exec(ctx, "DELETE FROM users WHERE id = $1", userID)
	}()

	if _, err := svc.Register(ctx, userID, devices.RegisterInput{
		Name:      "dup-node",
		OS:        "linux",
		Arch:      "amd64",
		PublicKey: pubKey,
	}); !errors.Is(err, devices.ErrDuplicatePublicKey) {
		t.Fatalf("expected duplicate error in postgres, got %v", err)
	}

	listRes, err := svc.List(ctx, userID, devices.ListParams{Limit: 10})
	if err != nil || listRes.Total != 1 || len(listRes.Devices) != 1 {
		t.Fatalf("unexpected list result: %+v, err=%v", listRes, err)
	}

	revoked, err := svc.Revoke(ctx, userID, created.ID)
	if err != nil || !revoked.Revoked {
		t.Fatalf("revoke failed: %v", err)
	}

	activeList, err := svc.List(ctx, userID, devices.ListParams{IncludeRevoked: false})
	if err != nil || activeList.Total != 0 {
		t.Fatalf("expected 0 active devices after revoke, got %+v (err=%v)", activeList, err)
	}
}
