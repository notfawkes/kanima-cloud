package handlers

import (
	"context"
	"net/http"
	"time"

	"github.com/notfawkes/kanima-cloud/internal/api/respond"
	"github.com/notfawkes/kanima-cloud/internal/logger"
)

// ReadinessChecker checks whether required backing infrastructure is reachable.
type ReadinessChecker interface {
	HealthCheck(ctx context.Context) error
}

// HealthHandler serves liveness and readiness endpoints.
type HealthHandler struct {
	db ReadinessChecker
}

// NewHealthHandler constructs a HealthHandler using db for readiness checks.
func NewHealthHandler(db ReadinessChecker) *HealthHandler {
	return &HealthHandler{db: db}
}

// Health responds with 200 OK when the HTTP process is alive.
func (h *HealthHandler) Health(w http.ResponseWriter, r *http.Request) {
	respond.JSON(w, http.StatusOK, map[string]any{
		"status":    "ok",
		"service":   "kanima-cloud",
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
}

// Ready verifies database connectivity and returns 503 if dependencies are unavailable.
func (h *HealthHandler) Ready(w http.ResponseWriter, r *http.Request) {
	if h.db == nil {
		respond.Error(w, r, http.StatusServiceUnavailable, "not_ready", "database connection is not configured")
		return
	}
	if err := h.db.HealthCheck(r.Context()); err != nil {
		logger.FromContext(r.Context()).Error("readiness check failed", "error", err.Error())
		respond.JSON(w, http.StatusServiceUnavailable, map[string]any{
			"status":    "unavailable",
			"database":  "unreachable",
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})
		return
	}

	respond.JSON(w, http.StatusOK, map[string]any{
		"status":    "ready",
		"database":  "ok",
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
}
