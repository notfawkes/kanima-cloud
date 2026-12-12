package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func validTestEnv(t *testing.T) map[string]string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return map[string]string{
		"APP_ENV":                    "development",
		"APP_PORT":                   "8080",
		"LOG_LEVEL":                  "debug",
		"SUPABASE_URL":               "https://example.supabase.co",
		"SUPABASE_JWT_ISSUER":        "https://example.supabase.co/auth/v1",
		"SUPABASE_JWKS_URL":          "https://example.supabase.co/auth/v1/.well-known/jwks.json",
		"DATABASE_URL":               "postgresql://postgres:secret@localhost:5432/postgres?sslmode=disable",
		"JOIN_CODE_TTL_SECONDS":      "300",
		"DEVICE_TOKEN_TTL_HOURS":     "24",
		"KANIMA_SIGNING_PRIVATE_KEY": base64.StdEncoding.EncodeToString(priv),
		"KANIMA_RELAY_ENABLED":       "false",
		"CORS_ALLOWED_ORIGINS":       "http://localhost:3000",
		"RATE_LIMIT_REQUESTS":        "100",
		"RATE_LIMIT_WINDOW_SECONDS":  "60",
	}
}

func mapLookup(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func TestLoadValidConfig(t *testing.T) {
	env := validTestEnv(t)
	cfg, err := LoadFromLookup(mapLookup(env))
	if err != nil {
		t.Fatalf("expected valid config, got error: %v", err)
	}
	if cfg.AppPort != 8080 {
		t.Fatalf("expected port 8080, got %d", cfg.AppPort)
	}
	if cfg.JoinCodeTTL != 300*time.Second {
		t.Fatalf("expected 300s join code TTL, got %v", cfg.JoinCodeTTL)
	}
	if cfg.DeviceTokenTTL != 24*time.Hour {
		t.Fatalf("expected 24h device token TTL, got %v", cfg.DeviceTokenTTL)
	}
	if len(cfg.SigningPrivateKey) != ed25519.PrivateKeySize {
		t.Fatalf("expected valid ed25519 private key")
	}
}

func TestLoadSeedPrivateKey(t *testing.T) {
	env := validTestEnv(t)
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatalf("read seed: %v", err)
	}
	env["KANIMA_SIGNING_PRIVATE_KEY"] = base64.StdEncoding.EncodeToString(seed)

	cfg, err := LoadFromLookup(mapLookup(env))
	if err != nil {
		t.Fatalf("expected seed key to load, got: %v", err)
	}
	if len(cfg.SigningPrivateKey) != ed25519.PrivateKeySize {
		t.Fatalf("unexpected private key length %d", len(cfg.SigningPrivateKey))
	}
}

func TestLoadMissingRequiredVars(t *testing.T) {
	_, err := LoadFromLookup(mapLookup(map[string]string{}))
	if err == nil {
		t.Fatal("expected error for missing required config")
	}
	for _, key := range []string{"SUPABASE_URL", "SUPABASE_JWT_ISSUER", "SUPABASE_JWKS_URL", "DATABASE_URL", "KANIMA_SIGNING_PRIVATE_KEY"} {
		if !strings.Contains(err.Error(), key) {
			t.Errorf("expected error to mention %s, got: %v", key, err)
		}
	}
}

func TestLoadRejectsWildcardCORSInProduction(t *testing.T) {
	env := validTestEnv(t)
	env["APP_ENV"] = "production"
	env["CORS_ALLOWED_ORIGINS"] = "*"
	_, err := LoadFromLookup(mapLookup(env))
	if err == nil || !strings.Contains(err.Error(), "CORS_ALLOWED_ORIGINS") {
		t.Fatalf("expected wildcard CORS error in production, got: %v", err)
	}
}

func TestLoadRelayRequiresAddrWhenEnabled(t *testing.T) {
	env := validTestEnv(t)
	env["KANIMA_RELAY_ENABLED"] = "true"
	env["KANIMA_RELAY_PUBLIC_ADDR"] = ""
	_, err := LoadFromLookup(mapLookup(env))
	if err == nil || !strings.Contains(err.Error(), "KANIMA_RELAY_PUBLIC_ADDR") {
		t.Fatalf("expected relay addr error, got: %v", err)
	}
}
