package database

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
)

func testDatabaseURL(t *testing.T) string {
	t.Helper()
	if u := os.Getenv("TEST_DATABASE_URL"); u != "" {
		return u
	}
	t.Skip("TEST_DATABASE_URL not set; skipping PostgreSQL integration test")
	return ""
}

func TestPostgresPoolAndTxIntegration(t *testing.T) {
	dsn := testDatabaseURL(t)
	ctx := context.Background()

	db, err := NewPool(ctx, dsn)
	if err != nil {
		t.Fatalf("NewPool failed: %v", err)
	}
	defer db.Close()

	if err := db.HealthCheck(ctx); err != nil {
		t.Fatalf("HealthCheck failed: %v", err)
	}

	sentinel := errors.New("force rollback")
	err = db.WithTx(ctx, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, "SELECT 42").Scan(&n); err != nil {
			return err
		}
		if n != 42 {
			t.Fatalf("expected 42, got %d", n)
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error, got %v", err)
	}
}

func TestHealthCheckNilDB(t *testing.T) {
	var db *DB
	if err := db.HealthCheck(context.Background()); err == nil {
		t.Fatal("expected error on nil DB")
	}
}
