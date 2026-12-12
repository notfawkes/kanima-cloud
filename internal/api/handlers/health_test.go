package handlers_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/notfawkes/kanima-cloud/internal/api/handlers"
)

type stubReadinessChecker struct {
	err error
}

func (s stubReadinessChecker) HealthCheck(ctx context.Context) error {
	return s.err
}

func TestHealthEndpoint(t *testing.T) {
	h := handlers.NewHealthHandler(stubReadinessChecker{})
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()

	h.Health(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body["status"] != "ok" {
		t.Fatalf("expected status ok, got %v", body["status"])
	}
}

func TestReadyEndpointHealthyAndUnhealthy(t *testing.T) {
	t.Run("ready", func(t *testing.T) {
		h := handlers.NewHealthHandler(stubReadinessChecker{err: nil})
		req := httptest.NewRequest(http.MethodGet, "/ready", nil)
		rec := httptest.NewRecorder()
		h.Ready(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
	})

	t.Run("database down", func(t *testing.T) {
		h := handlers.NewHealthHandler(stubReadinessChecker{err: errors.New("connection refused")})
		req := httptest.NewRequest(http.MethodGet, "/ready", nil)
		rec := httptest.NewRecorder()
		h.Ready(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503, got %d", rec.Code)
		}
	})
}
