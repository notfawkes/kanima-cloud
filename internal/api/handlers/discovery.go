package handlers

import (
	"errors"
	"net/http"

	"github.com/google/uuid"
	"github.com/notfawkes/kanima-cloud/internal/api/respond"
	"github.com/notfawkes/kanima-cloud/internal/auth"
	"github.com/notfawkes/kanima-cloud/internal/discovery"
	"github.com/notfawkes/kanima-cloud/internal/logger"
	"github.com/notfawkes/kanima-cloud/internal/pools"
)

// DiscoveryHandler exposes minimal peer discovery and signalling endpoints.
type DiscoveryHandler struct {
	svc *discovery.Service
}

// NewDiscoveryHandler constructs a DiscoveryHandler backed by svc.
func NewDiscoveryHandler(svc *discovery.Service) *DiscoveryHandler {
	return &DiscoveryHandler{svc: svc}
}

// Register announces or refreshes temporary peer availability in a pool.
func (h *DiscoveryHandler) Register(w http.ResponseWriter, r *http.Request) {
	id, ok := auth.IdentityFromContext(r.Context())
	if !ok {
		respond.Error(w, r, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}

	poolID, err := uuid.Parse(r.PathValue("poolID"))
	if err != nil {
		respond.Error(w, r, http.StatusBadRequest, "invalid_pool_id", "pool id must be a valid UUID")
		return
	}

	var input discovery.RegisterInput
	if err := respond.DecodeJSON(r, &input); err != nil {
		handleDecodeError(w, r, err)
		return
	}

	rec, err := h.svc.Register(r.Context(), id.UserID, poolID, input)
	if err != nil {
		handleDiscoveryError(w, r, err)
		return
	}

	respond.JSON(w, http.StatusOK, rec)
}

// Discover lists active, non-expired peers in a pool for an authorized member device.
func (h *DiscoveryHandler) Discover(w http.ResponseWriter, r *http.Request) {
	id, ok := auth.IdentityFromContext(r.Context())
	if !ok {
		respond.Error(w, r, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}

	poolID, err := uuid.Parse(r.PathValue("poolID"))
	if err != nil {
		respond.Error(w, r, http.StatusBadRequest, "invalid_pool_id", "pool id must be a valid UUID")
		return
	}

	deviceID, err := uuid.Parse(r.URL.Query().Get("device_id"))
	if err != nil {
		respond.Error(w, r, http.StatusBadRequest, "invalid_device_id", "device_id query parameter must be a valid UUID")
		return
	}

	res, err := h.svc.Discover(r.Context(), id.UserID, poolID, deviceID)
	if err != nil {
		handleDiscoveryError(w, r, err)
		return
	}

	respond.JSON(w, http.StatusOK, res)
}

// Heartbeat updates last-seen metadata and extends the discovery expiration time.
func (h *DiscoveryHandler) Heartbeat(w http.ResponseWriter, r *http.Request) {
	id, ok := auth.IdentityFromContext(r.Context())
	if !ok {
		respond.Error(w, r, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}

	poolID, err := uuid.Parse(r.PathValue("poolID"))
	if err != nil {
		respond.Error(w, r, http.StatusBadRequest, "invalid_pool_id", "pool id must be a valid UUID")
		return
	}

	var input discovery.HeartbeatInput
	if err := respond.DecodeJSON(r, &input); err != nil {
		handleDecodeError(w, r, err)
		return
	}

	rec, err := h.svc.Heartbeat(r.Context(), id.UserID, poolID, input)
	if err != nil {
		handleDiscoveryError(w, r, err)
		return
	}

	respond.JSON(w, http.StatusOK, rec)
}

// Deregister removes a peer's temporary discovery record from the pool.
func (h *DiscoveryHandler) Deregister(w http.ResponseWriter, r *http.Request) {
	id, ok := auth.IdentityFromContext(r.Context())
	if !ok {
		respond.Error(w, r, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}

	poolID, err := uuid.Parse(r.PathValue("poolID"))
	if err != nil {
		respond.Error(w, r, http.StatusBadRequest, "invalid_pool_id", "pool id must be a valid UUID")
		return
	}
	deviceID, err := uuid.Parse(r.PathValue("deviceID"))
	if err != nil {
		respond.Error(w, r, http.StatusBadRequest, "invalid_device_id", "device id must be a valid UUID")
		return
	}

	if err := h.svc.Deregister(r.Context(), id.UserID, poolID, deviceID); err != nil {
		handleDiscoveryError(w, r, err)
		return
	}

	respond.JSON(w, http.StatusOK, map[string]any{
		"removed":   true,
		"pool_id":   poolID,
		"device_id": deviceID,
	})
}

func handleDiscoveryError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, discovery.ErrValidation):
		respond.Error(w, r, http.StatusBadRequest, "validation_error", err.Error())
	case errors.Is(err, discovery.ErrPeerNotRegistered):
		respond.Error(w, r, http.StatusNotFound, "peer_not_registered", "peer discovery record not found or expired")
	case errors.Is(err, pools.ErrValidation),
		errors.Is(err, pools.ErrPoolNotFound),
		errors.Is(err, pools.ErrDeviceNotOwned),
		errors.Is(err, pools.ErrDeviceRevoked),
		errors.Is(err, pools.ErrMembershipInactive),
		errors.Is(err, pools.ErrForbidden):
		handlePoolError(w, r, err)
	default:
		logger.FromContext(r.Context()).Error("discovery operation failed", "error", err.Error())
		respond.Error(w, r, http.StatusInternalServerError, "internal_error", "an internal error occurred")
	}
}
