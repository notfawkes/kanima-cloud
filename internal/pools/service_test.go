package pools_test

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/notfawkes/kanima-cloud/internal/database"
	"github.com/notfawkes/kanima-cloud/internal/devices"
	"github.com/notfawkes/kanima-cloud/internal/pools"
)

func TestPoolPostgresLifecycleAndAuthorizationIntegration(t *testing.T) {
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

	devSvc := devices.NewService(devices.NewPostgresRepository(db))
	poolSvc := pools.NewService(pools.NewPostgresRepository(db), devSvc)

	owner := uuid.New()
	outsider := uuid.New()
	defer func() {
		_, _ = db.Pool.Exec(ctx, "DELETE FROM pools WHERE owner_user_id IN ($1, $2)", owner, outsider)
		_, _ = db.Pool.Exec(ctx, "DELETE FROM users WHERE id IN ($1, $2)", owner, outsider)
	}()

	controllerDev, err := devSvc.Register(ctx, owner, devices.RegisterInput{
		Name:      "controller-mac",
		OS:        "darwin",
		Arch:      "arm64",
		PublicKey: "ed25519:" + uuid.NewString(),
	})
	if err != nil {
		t.Fatalf("register controller device: %v", err)
	}

	unjoinedOwnerDev, err := devSvc.Register(ctx, owner, devices.RegisterInput{
		Name:      "second-laptop",
		OS:        "linux",
		Arch:      "amd64",
		PublicKey: "ed25519:" + uuid.NewString(),
	})
	if err != nil {
		t.Fatalf("register second device: %v", err)
	}

	pool, err := poolSvc.Create(ctx, owner, pools.CreateInput{
		Name:               "render-cluster",
		Description:        "Private compute pool",
		ControllerDeviceID: &controllerDev.ID,
	})
	if err != nil {
		t.Fatalf("create pool: %v", err)
	}

	// Outsider cannot view, update, or delete pool.
	if _, err := poolSvc.Get(ctx, outsider, pool.ID); !errors.Is(err, pools.ErrForbidden) {
		t.Fatalf("expected forbidden for outsider Get, got %v", err)
	}
	newName := "hijacked"
	if _, err := poolSvc.Update(ctx, outsider, pool.ID, pools.UpdateInput{Name: &newName}); !errors.Is(err, pools.ErrForbidden) {
		t.Fatalf("expected forbidden for outsider Update, got %v", err)
	}
	if err := poolSvc.Delete(ctx, outsider, pool.ID); !errors.Is(err, pools.ErrForbidden) {
		t.Fatalf("expected forbidden for outsider Delete, got %v", err)
	}

	// Device-specific authorization: controllerDev is authorized, unjoinedOwnerDev is NOT!
	if _, _, _, err := poolSvc.AuthorizeDeviceMember(ctx, owner, pool.ID, controllerDev.ID); err != nil {
		t.Fatalf("expected controller device to be authorized: %v", err)
	}
	if _, _, _, err := poolSvc.AuthorizeDeviceMember(ctx, owner, pool.ID, unjoinedOwnerDev.ID); !errors.Is(err, pools.ErrMembershipInactive) {
		t.Fatalf("expected unjoined device to be denied pool access, got %v", err)
	}

	// Revoking controllerDev cascades to pool membership denial.
	if _, err := devSvc.Revoke(ctx, owner, controllerDev.ID); err != nil {
		t.Fatalf("revoke controller device: %v", err)
	}
	if _, _, _, err := poolSvc.AuthorizeDeviceMember(ctx, owner, pool.ID, controllerDev.ID); !errors.Is(err, pools.ErrDeviceRevoked) {
		t.Fatalf("expected revoked device to fail authorization, got %v", err)
	}

	// Owner can enroll second device explicitly, then delete pool.
	member, err := poolSvc.AddOwnedMember(ctx, owner, pool.ID, pools.AddMemberInput{
		DeviceID: unjoinedOwnerDev.ID,
		Role:     pools.RoleWorker,
	})
	if err != nil || member.Status != pools.StatusActive {
		t.Fatalf("expected active added member, got %+v (err=%v)", member, err)
	}

	if err := poolSvc.Delete(ctx, owner, pool.ID); err != nil {
		t.Fatalf("delete pool: %v", err)
	}
	if _, err := poolSvc.Get(ctx, owner, pool.ID); !errors.Is(err, pools.ErrPoolNotFound) {
		t.Fatalf("expected ErrPoolNotFound after pool delete, got %v", err)
	}
}
