package api

import (
	"log/slog"
	"net/http"

	"github.com/notfawkes/kanima-cloud/internal/api/handlers"
	"github.com/notfawkes/kanima-cloud/internal/auth"
	"github.com/notfawkes/kanima-cloud/internal/config"
)

// RouterDeps aggregates dependencies required to wire HTTP routes and middleware.
type RouterDeps struct {
	Config      *config.Config
	Logger      *slog.Logger
	Verifier    auth.TokenVerifier
	Health      *handlers.HealthHandler
	Devices     *handlers.DeviceHandler
	Pools       *handlers.PoolHandler
	RateLimiter *RateLimiter
}

// NewRouter constructs the root HTTP handler with security, logging, CORS, and route registration.
func NewRouter(deps RouterDeps) http.Handler {
	mux := http.NewServeMux()

	if deps.Health != nil {
		mux.HandleFunc("GET /health", deps.Health.Health)
		mux.HandleFunc("GET /ready", deps.Health.Ready)
	}

	if deps.Verifier != nil {
		authMW := auth.Middleware(deps.Verifier)
		if deps.Devices != nil {
			mux.Handle("POST /api/v1/devices", authMW(http.HandlerFunc(deps.Devices.Register)))
			mux.Handle("GET /api/v1/devices", authMW(http.HandlerFunc(deps.Devices.List)))
			mux.Handle("GET /api/v1/devices/{deviceID}", authMW(http.HandlerFunc(deps.Devices.Get)))
			mux.Handle("PATCH /api/v1/devices/{deviceID}", authMW(http.HandlerFunc(deps.Devices.Update)))
			mux.Handle("POST /api/v1/devices/{deviceID}/revoke", authMW(http.HandlerFunc(deps.Devices.Revoke)))
			mux.Handle("DELETE /api/v1/devices/{deviceID}", authMW(http.HandlerFunc(deps.Devices.Revoke)))
		}
		if deps.Pools != nil {
			mux.Handle("POST /api/v1/pools", authMW(http.HandlerFunc(deps.Pools.Create)))
			mux.Handle("GET /api/v1/pools", authMW(http.HandlerFunc(deps.Pools.List)))
			mux.Handle("GET /api/v1/pools/{poolID}", authMW(http.HandlerFunc(deps.Pools.Get)))
			mux.Handle("PATCH /api/v1/pools/{poolID}", authMW(http.HandlerFunc(deps.Pools.Update)))
			mux.Handle("DELETE /api/v1/pools/{poolID}", authMW(http.HandlerFunc(deps.Pools.Delete)))
			mux.Handle("GET /api/v1/pools/{poolID}/members", authMW(http.HandlerFunc(deps.Pools.ListMembers)))
			mux.Handle("POST /api/v1/pools/{poolID}/members", authMW(http.HandlerFunc(deps.Pools.AddOwnedMember)))
			mux.Handle("POST /api/v1/pools/{poolID}/members/{deviceID}/approve", authMW(http.HandlerFunc(deps.Pools.ApproveMember)))
			mux.Handle("DELETE /api/v1/pools/{poolID}/members/{deviceID}", authMW(http.HandlerFunc(deps.Pools.RemoveMember)))
		}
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
