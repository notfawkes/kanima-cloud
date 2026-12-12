package discovery_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/notfawkes/kanima-cloud/internal/database"
	"github.com/notfawkes/kanima-cloud/internal/devices"
	"github.com/notfawkes/kanima-cloud/internal/discovery"
	"github.com/notfawkes/kanima-cloud/internal/pools"
)

func TestDiscoveryPostgresLifecycleAndExpirationIntegration(t *testing.T) {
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
	discSvc := discovery.NewService(discovery.NewPostgresRepository(db), poolSvc, 120*time.Second, discovery.RelayConfig{
		Enabled:    true,
		PublicAddr: "/dns4/relay.kanima.local/tcp/4001",
	})

	owner := uuid.New()
	defer func() {
		_, _ = db.Pool.Exec(ctx, "DELETE FROM pools WHERE owner_user_id = $1", owner)
		_, _ = db.Pool.Exec(ctx, "DELETE FROM users WHERE id = $1", owner)
	}()

	ctrlDev, err := devSvc.Register(ctx, owner, devices.RegisterInput{
		Name:      "controller",
		OS:        "darwin",
		Arch:      "arm64",
		PublicKey: "ed25519:" + uuid.NewString(),
	})
	if err != nil {
		t.Fatalf("register controller: %v", err)
	}
	workerDev, err := devSvc.Register(ctx, owner, devices.RegisterInput{
		Name:      "worker",
		OS:        "linux",
		Arch:      "amd64",
		PublicKey: "ed25519:" + uuid.NewString(),
	})
	if err != nil {
		t.Fatalf("register worker: %v", err)
	}
	outsiderDev, err := devSvc.Register(ctx, owner, devices.RegisterInput{
		Name:      "unjoined",
		OS:        "linux",
		Arch:      "amd64",
		PublicKey: "ed25519:" + uuid.NewString(),
	})
	if err != nil {
		t.Fatalf("register unjoined: %v", err)
	}

	pool, err := poolSvc.Create(ctx, owner, pools.CreateInput{
		Name:               "discovery-pool",
		ControllerDeviceID: &ctrlDev.ID,
	})
	if err != nil {
		t.Fatalf("create pool: %v", err)
	}
	if _, err := poolSvc.AddOwnedMember(ctx, owner, pool.ID, pools.AddMemberInput{
		DeviceID: workerDev.ID,
		Role:     pools.RoleWorker,
	}); err != nil {
		t.Fatalf("add worker member: %v", err)
	}

	// Register both peers.
	ttl := 60
	if _, err := discSvc.Register(ctx, owner, pool.ID, discovery.RegisterInput{
		DeviceID:   ctrlDev.ID,
		PeerID:     "12D3KooWControllerPeer123456",
		Multiaddrs: []string{"/ip4/10.0.0.10/tcp/4001"},
		TTLSeconds: &ttl,
	}); err != nil {
		t.Fatalf("register controller peer: %v", err)
	}
	workerRec, err := discSvc.Register(ctx, owner, pool.ID, discovery.RegisterInput{
		DeviceID:   workerDev.ID,
		PeerID:     "12D3KooWWorkerPeer12345678",
		Multiaddrs: []string{"/ip4/10.0.0.11/tcp/4001"},
		TTLSeconds: &ttl,
	})
	if err != nil {
		t.Fatalf("register worker peer: %v", err)
	}

	// Unjoined device owned by the SAME user is denied discovery.
	if _, err := discSvc.Discover(ctx, owner, pool.ID, outsiderDev.ID); !errors.Is(err, pools.ErrMembershipInactive) {
		t.Fatalf("expected unjoined device to be denied discovery, got %v", err)
	}

	// Authorized controller discovers 2 peers and relay hint.
	res, err := discSvc.Discover(ctx, owner, pool.ID, ctrlDev.ID)
	if err != nil {
		t.Fatalf("discover failed: %v", err)
	}
	if len(res.Peers) != 2 || !res.RelayEnabled || res.RelayPublicAddr == "" {
		t.Fatalf("unexpected discover result: %+v", res)
	}

	// Heartbeat extends expiration.
	hb, err := discSvc.Heartbeat(ctx, owner, pool.ID, discovery.HeartbeatInput{
		DeviceID:   workerDev.ID,
		TTLSeconds: &ttl,
	})
	if err != nil || hb.LastSeenAt.Before(workerRec.LastSeenAt) {
		t.Fatalf("heartbeat failed: %+v (err=%v)", hb, err)
	}

	// Expire worker discovery record in DB -> hidden from Discover and purged by CleanupExpired.
	if _, err := db.Pool.Exec(ctx, "UPDATE peer_discovery SET expires_at = NOW() - INTERVAL '1 minute' WHERE device_id = $1", workerDev.ID); err != nil {
		t.Fatalf("expire peer in db: %v", err)
	}
	resAfterExpire, err := discSvc.Discover(ctx, owner, pool.ID, ctrlDev.ID)
	if err != nil {
		t.Fatalf("discover after expire failed: %v", err)
	}
	if len(resAfterExpire.Peers) != 1 || resAfterExpire.Peers[0].DeviceID != ctrlDev.ID {
		t.Fatalf("expected only controller peer after worker expiration, got %+v", resAfterExpire.Peers)
	}

	deleted, err := discSvc.CleanupExpired(ctx)
	if err != nil || deleted < 1 {
		t.Fatalf("expected CleanupExpired to purge >= 1 row, got %d (err=%v)", deleted, err)
	}
}
