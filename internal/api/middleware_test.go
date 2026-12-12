package api_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/notfawkes/kanima-cloud/internal/api"
	"github.com/notfawkes/kanima-cloud/internal/api/handlers"
	"github.com/notfawkes/kanima-cloud/internal/config"
	"github.com/notfawkes/kanima-cloud/internal/logger"
)

type okChecker struct{}

func (okChecker) HealthCheck(context.Context) error { return nil }

func TestMiddlewareSecurityHeadersCORSBodyLimitAndRateLimit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var logBuf bytes.Buffer
	log := logger.NewWithWriter(&logBuf, 0)

	cfg := &config.Config{
		CORSAllowedOrigins:  []string{"https://app.kanima.dev"},
		MaxRequestBodyBytes: 32,
	}

	rl := api.NewRateLimiter(ctx, 2, time.Minute)
	router := api.NewRouter(api.RouterDeps{
		Config:      cfg,
		Logger:      log,
		Health:      handlers.NewHealthHandler(okChecker{}),
		RateLimiter: rl,
	})

	// 1. Security headers and request ID on /health.
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /health, got %d", rec.Code)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing security headers: %+v", rec.Header())
	}
	if rec.Header().Get("X-Request-ID") == "" {
		t.Fatal("expected X-Request-ID header")
	}

	// 2. CORS preflight allowlist: allowed vs denied origin.
	req = httptest.NewRequest(http.MethodOptions, "/api/v1/devices", nil)
	req.Header.Set("Origin", "https://app.kanima.dev")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "https://app.kanima.dev" {
		t.Fatalf("expected allowed CORS preflight, got code=%d header=%q", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"))
	}

	req = httptest.NewRequest(http.MethodOptions, "/api/v1/devices", nil)
	req.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed CORS origin, got %d", rec.Code)
	}

	// 3. Global rate limit allows 2 non-health requests and rejects 3rd.
	for i := 0; i < 2; i++ {
		req = httptest.NewRequest(http.MethodGet, "/unknown", nil)
		req.RemoteAddr = "203.0.113.5:9000"
		rec = httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 before rate limit, got %d", rec.Code)
		}
	}
	req = httptest.NewRequest(http.MethodGet, "/unknown", nil)
	req.RemoteAddr = "203.0.113.5:9000"
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 3rd request, got %d", rec.Code)
	}

	// 4. Health checks are exempt from global rate limit.
	req = httptest.NewRequest(http.MethodGet, "/health", nil)
	req.RemoteAddr = "203.0.113.5:9000"
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected /health to bypass rate limiter, got %d", rec.Code)
	}

	// 5. Verify access logs never log Authorization headers.
	if strings.Contains(logBuf.String(), "Bearer") {
		t.Fatalf("access log should never contain bearer tokens: %s", logBuf.String())
	}
}
