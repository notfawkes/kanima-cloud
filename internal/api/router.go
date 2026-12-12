package api

import (
	"log/slog"
	"net/http"

	"github.com/notfawkes/kanima-cloud/internal/api/handlers"
	"github.com/notfawkes/kanima-cloud/internal/config"
)

// RouterDeps aggregates dependencies required to wire HTTP routes and middleware.
type RouterDeps struct {
	Config      *config.Config
	Logger      *slog.Logger
	Health      *handlers.HealthHandler
	RateLimiter *RateLimiter
}

// NewRouter constructs the root HTTP handler with security, logging, CORS, and route registration.
func NewRouter(deps RouterDeps) http.Handler {
	mux := http.NewServeMux()

	if deps.Health != nil {
		mux.HandleFunc("GET /health", deps.Health.Health)
		mux.HandleFunc("GET /ready", deps.Health.Ready)
	}

	var handler http.Handler = mux
	if deps.Config != nil {
		handler = MaxBodySizeMiddleware(deps.Config.MaxRequestBodyBytes)(handler)
		handler = CORSMiddleware(deps.Config.CORSAllowedOrigins)(handler)
	}
	if deps.RateLimiter != nil {
		handler = deps.RateLimiter.Middleware(handler)
	}
	handler = SecurityHeadersMiddleware(handler)
	if deps.Logger != nil {
		handler = RequestLoggingMiddleware(deps.Logger)(handler)
		handler = RecoveryMiddleware(deps.Logger)(handler)
	}
	handler = RequestIDMiddleware(handler)

	return handler
}
