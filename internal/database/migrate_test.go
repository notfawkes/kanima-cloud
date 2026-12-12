package database

import (
	"context"
	"testing"
)

func TestMigrateUpIdempotentIntegration(t *testing.T) {
	dsn := testDatabaseURL(t)
	ctx := context.Background()

	db, err := NewPool(ctx, dsn)
	if err != nil {
		t.Fatalf("NewPool failed: %v", err)
	}
	defer db.Close()

	if err := db.MigrateUp(ctx); err != nil {
		t.Fatalf("first MigrateUp failed: %v", err)
	}
	if err := db.MigrateUp(ctx); err != nil {
		t.Fatalf("second (idempotent) MigrateUp failed: %v", err)
	}

	for _, table := range []string{
		"users",
		"devices",
		"pools",
		"pool_members",
		"invitations",
		"device_credentials",
		"peer_discovery",
		"schema_migrations",
	} {
		var regclass *string
		if err := db.Pool.QueryRow(ctx, "SELECT to_regclass($1)", "public."+table).Scan(&regclass); err != nil {
			t.Fatalf("check table %s: %v", table, err)
		}
		if regclass == nil {
			t.Fatalf("expected table %s to exist after migrations", table)
		}
	}
}
