package handlers

import (
	"errors"
	"net/http"

	"github.com/google/uuid"
	"github.com/notfawkes/kanima-cloud/internal/api/respond"
	"github.com/notfawkes/kanima-cloud/internal/auth"
	"github.com/notfawkes/kanima-cloud/internal/logger"
	"github.com/notfawkes/kanima-cloud/internal/pools"
)

// PoolHandler exposes HTTP endpoints for managing pools and memberships.
type PoolHandler struct {
	svc *pools.Service
}

// NewPoolHandler constructs a PoolHandler backed by svc.
func NewPoolHandler(svc *pools.Service) *PoolHandler {
	return &PoolHandler{svc: svc}
}

// Create creates a new private compute pool owned by the authenticated user.
func (h *PoolHandler) Create(w http.ResponseWriter, r *http.Request) {
	id, ok := auth.IdentityFromContext(r.Context())
	if !ok {
		respond.Error(w, r, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}

	var input pools.CreateInput
	if err := respond.DecodeJSON(r, &input); err != nil {
		handleDecodeError(w, r, err)
		return
	}

	pool, err := h.svc.Create(r.Context(), id.UserID, input)
	if err != nil {
		handlePoolError(w, r, err)
		return
	}

	respond.JSON(w, http.StatusCreated, pool)
}

// List returns paginated pools owned by or accessible to the authenticated user.
func (h *PoolHandler) List(w http.ResponseWriter, r *http.Request) {
	id, ok := auth.IdentityFromContext(r.Context())
	if !ok {
		respond.Error(w, r, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}

	limit, offset := parsePagination(r)
	res, err := h.svc.List(r.Context(), id.UserID, pools.ListParams{
		Limit:  limit,
		Offset: offset,
	})
	if err != nil {
		handlePoolError(w, r, err)
		return
	}

	respond.JSON(w, http.StatusOK, res)
}

// Get returns details for a pool if the caller is the owner or an active member.
func (h *PoolHandler) Get(w http.ResponseWriter, r *http.Request) {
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

	pool, err := h.svc.Get(r.Context(), id.UserID, poolID)
	if err != nil {
		handlePoolError(w, r, err)
		return
	}

	respond.JSON(w, http.StatusOK, pool)
}

// Update modifies pool metadata; restricted to the pool owner.
func (h *PoolHandler) Update(w http.ResponseWriter, r *http.Request) {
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

	var input pools.UpdateInput
	if err := respond.DecodeJSON(r, &input); err != nil {
		handleDecodeError(w, r, err)
		return
	}

	pool, err := h.svc.Update(r.Context(), id.UserID, poolID, input)
	if err != nil {
		handlePoolError(w, r, err)
		return
	}

	respond.JSON(w, http.StatusOK, pool)
}

// Delete soft-deletes a pool and revokes all associated memberships and discovery records.
func (h *PoolHandler) Delete(w http.ResponseWriter, r *http.Request) {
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

	if err := h.svc.Delete(r.Context(), id.UserID, poolID); err != nil {
		handlePoolError(w, r, err)
		return
	}

	respond.JSON(w, http.StatusOK, map[string]any{
		"deleted": true,
		"pool_id": poolID,
	})
}

// ListMembers lists pool members visible to the authenticated user.
func (h *PoolHandler) ListMembers(w http.ResponseWriter, r *http.Request) {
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

	limit, offset := parsePagination(r)
	statusFilter := r.URL.Query().Get("status")

	res, err := h.svc.ListMembers(r.Context(), id.UserID, poolID, statusFilter, limit, offset)
	if err != nil {
		handlePoolError(w, r, err)
		return
	}

	respond.JSON(w, http.StatusOK, res)
}

// AddOwnedMember allows the pool owner to explicitly enroll one of their own active devices.
func (h *PoolHandler) AddOwnedMember(w http.ResponseWriter, r *http.Request) {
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

	var input pools.AddMemberInput
	if err := respond.DecodeJSON(r, &input); err != nil {
		handleDecodeError(w, r, err)
		return
	}

	member, err := h.svc.AddOwnedMember(r.Context(), id.UserID, poolID, input)
	if err != nil {
		handlePoolError(w, r, err)
		return
	}

	respond.JSON(w, http.StatusCreated, member)
}

// ApproveMember allows the pool owner to approve a pending device membership.
func (h *PoolHandler) ApproveMember(w http.ResponseWriter, r *http.Request) {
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

	member, err := h.svc.ApproveMember(r.Context(), id.UserID, poolID, deviceID)
	if err != nil {
		handlePoolError(w, r, err)
		return
	}

	respond.JSON(w, http.StatusOK, member)
}

// RemoveMember revokes a device's membership in the pool.
func (h *PoolHandler) RemoveMember(w http.ResponseWriter, r *http.Request) {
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

	member, err := h.svc.RemoveMember(r.Context(), id.UserID, poolID, deviceID)
	if err != nil {
		handlePoolError(w, r, err)
		return
	}

	respond.JSON(w, http.StatusOK, member)
}

func handlePoolError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, pools.ErrValidation):
		respond.Error(w, r, http.StatusBadRequest, "validation_error", err.Error())
	case errors.Is(err, pools.ErrPoolNotFound):
		respond.Error(w, r, http.StatusNotFound, "pool_not_found", "pool not found")
	case errors.Is(err, pools.ErrMemberNotFound):
		respond.Error(w, r, http.StatusNotFound, "member_not_found", "pool member not found")
	case errors.Is(err, pools.ErrForbidden):
		respond.Error(w, r, http.StatusForbidden, "forbidden", "you are not authorized to access or modify this pool")
	case errors.Is(err, pools.ErrDeviceNotOwned):
		respond.Error(w, r, http.StatusForbidden, "device_not_owned", "device does not belong to authenticated user")
	case errors.Is(err, pools.ErrDeviceRevoked):
		respond.Error(w, r, http.StatusConflict, "device_revoked", "device has been revoked")
	case errors.Is(err, pools.ErrPoolCapacityFull):
		respond.Error(w, r, http.StatusConflict, "pool_capacity_reached", "pool has reached maximum device capacity")
	case errors.Is(err, pools.ErrMembershipInactive):
		respond.Error(w, r, http.StatusForbidden, "membership_inactive", "device does not have active membership in this pool")
	default:
		logger.FromContext(r.Context()).Error("pool operation failed", "error", err.Error())
		respond.Error(w, r, http.StatusInternalServerError, "internal_error", "an internal error occurred")
	}
}
