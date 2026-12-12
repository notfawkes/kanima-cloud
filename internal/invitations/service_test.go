package invitations_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/notfawkes/kanima-cloud/internal/database"
	"github.com/notfawkes/kanima-cloud/internal/devices"
	"github.com/notfawkes/kanima-cloud/internal/invitations"
	"github.com/notfawkes/kanima-cloud/internal/pools"
)

func TestInvitationsPostgresLifecycleIntegration(t *testing.T) {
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
	invSvc := invitations.NewService(invitations.NewPostgresRepository(db), poolSvc, devSvc, 300*time.Second)

	owner := uuid.New()
	workerUser := uuid.New()
	defer func() {
		_, _ = db.Pool.Exec(ctx, "DELETE FROM pools WHERE owner_user_id IN ($1, $2)", owner, workerUser)
		_, _ = db.Pool.Exec(ctx, "DELETE FROM users WHERE id IN ($1, $2)", owner, workerUser)
	}()

	workerDev, err := devSvc.Register(ctx, workerUser, devices.RegisterInput{
		Name:      "worker-1",
		OS:        "linux",
		Arch:      "amd64",
		PublicKey: "ed25519:" + uuid.NewString(),
	})
	if err != nil {
		t.Fatalf("register worker device: %v", err)
	}
	workerDev2, err := devSvc.Register(ctx, workerUser, devices.RegisterInput{
		Name:      "worker-2",
		OS:        "linux",
		Arch:      "arm64",
		PublicKey: "ed25519:" + uuid.NewString(),
	})
	if err != nil {
		t.Fatalf("register worker device 2: %v", err)
	}

	pool, err := poolSvc.Create(ctx, owner, pools.CreateInput{
		Name:            "approval-pool",
		RequireApproval: true,
	})
	if err != nil {
		t.Fatalf("create pool: %v", err)
	}

	// 1. Create invitation; verify raw code is NOT stored in database.
	created, err := invSvc.Create(ctx, owner, pool.ID, invitations.CreateInput{})
	if err != nil {
		t.Fatalf("create invitation: %v", err)
	}
	var storedHash string
	if err := db.Pool.QueryRow(ctx, "SELECT code_hash FROM invitations WHERE id = $1", created.Invitation.ID).Scan(&storedHash); err != nil {
		t.Fatalf("query code_hash: %v", err)
	}
	if storedHash == created.JoinCode || len(storedHash) != 64 {
		t.Fatalf("expected 64-char sha256 hash in DB, got %q", storedHash)
	}

	// 2. Invalid join code fails.
	if _, err := invSvc.Redeem(ctx, workerUser, invitations.RedeemInput{
		JoinCode: "KNM-XXXX-YYYY-ZZZZ-2222",
		DeviceID: workerDev.ID,
	}); !errors.Is(err, invitations.ErrInvalidJoinCode) {
		t.Fatalf("expected ErrInvalidJoinCode, got %v", err)
	}

	// 3. Valid redemption joins with 'pending' status (require_approval=true).
	member, err := invSvc.Redeem(ctx, workerUser, invitations.RedeemInput{
		JoinCode: created.JoinCode,
		DeviceID: workerDev.ID,
	})
	if err != nil {
		t.Fatalf("redeem invitation: %v", err)
	}
	if member.Status != pools.StatusPending {
		t.Fatalf("expected pending status, got %s", member.Status)
	}

	// 4. Single-use enforcement: reusing the same code fails.
	if _, err := invSvc.Redeem(ctx, workerUser, invitations.RedeemInput{
		JoinCode: created.JoinCode,
		DeviceID: workerDev2.ID,
	}); !errors.Is(err, invitations.ErrInvitationAlreadyUsed) {
		t.Fatalf("expected ErrInvitationAlreadyUsed, got %v", err)
	}

	// 5. Owner approves pending member -> becomes active.
	approved, err := poolSvc.ApproveMember(ctx, owner, pool.ID, workerDev.ID)
	if err != nil || approved.Status != pools.StatusActive {
		t.Fatalf("expected active status after approval, got %+v (err=%v)", approved, err)
	}

	// 6. Expired invitation fails.
	expInv, err := invSvc.Create(ctx, owner, pool.ID, invitations.CreateInput{})
	if err != nil {
		t.Fatalf("create second invitation: %v", err)
	}
	if _, err := db.Pool.Exec(ctx, "UPDATE invitations SET expires_at = NOW() - INTERVAL '5 minutes' WHERE id = $1", expInv.Invitation.ID); err != nil {
		t.Fatalf("expire invitation in db: %v", err)
	}
	if _, err := invSvc.Redeem(ctx, workerUser, invitations.RedeemInput{
		JoinCode: expInv.JoinCode,
		DeviceID: workerDev2.ID,
	}); !errors.Is(err, invitations.ErrInvitationExpired) {
		t.Fatalf("expected ErrInvitationExpired, got %v", err)
	}
}
