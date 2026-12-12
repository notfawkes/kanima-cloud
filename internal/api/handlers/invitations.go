package handlers

import (
	"errors"
	"net/http"

	"github.com/google/uuid"
	"github.com/notfawkes/kanima-cloud/internal/api/respond"
	"github.com/notfawkes/kanima-cloud/internal/auth"
	"github.com/notfawkes/kanima-cloud/internal/devices"
	"github.com/notfawkes/kanima-cloud/internal/invitations"
	"github.com/notfawkes/kanima-cloud/internal/logger"
	"github.com/notfawkes/kanima-cloud/internal/pools"
)

// InvitationHandler exposes HTTP endpoints for creating, listing, revoking, and redeeming invitations.
type InvitationHandler struct {
	svc *invitations.Service
}

// NewInvitationHandler constructs an InvitationHandler backed by svc.
func NewInvitationHandler(svc *invitations.Service) *InvitationHandler {
	return &InvitationHandler{svc: svc}
}

// Create generates a short-lived, single-use join code for a pool owned by the caller.
func (h *InvitationHandler) Create(w http.ResponseWriter, r *http.Request) {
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

	var input invitations.CreateInput
	if r.ContentLength != 0 {
		if err := respond.DecodeJSON(r, &input); err != nil {
			handleDecodeError(w, r, err)
			return
		}
	}

	created, err := h.svc.Create(r.Context(), id.UserID, poolID, input)
	if err != nil {
		handleInvitationError(w, r, err)
		return
	}

	respond.JSON(w, http.StatusCreated, created)
}

// List returns invitation metadata for a pool owned by the caller without exposing join codes.
func (h *InvitationHandler) List(w http.ResponseWriter, r *http.Request) {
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
	res, err := h.svc.List(r.Context(), id.UserID, poolID, limit, offset)
	if err != nil {
		handleInvitationError(w, r, err)
		return
	}

	respond.JSON(w, http.StatusOK, res)
}

// Revoke cancels an unused invitation for a pool owned by the caller.
func (h *InvitationHandler) Revoke(w http.ResponseWriter, r *http.Request) {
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
	invitationID, err := uuid.Parse(r.PathValue("invitationID"))
	if err != nil {
		respond.Error(w, r, http.StatusBadRequest, "invalid_invitation_id", "invitation id must be a valid UUID")
		return
	}

	inv, err := h.svc.Revoke(r.Context(), id.UserID, poolID, invitationID)
	if err != nil {
		handleInvitationError(w, r, err)
		return
	}

	respond.JSON(w, http.StatusOK, inv)
}

// Redeem validates and consumes a join code to enroll an authenticated user's device into a pool.
func (h *InvitationHandler) Redeem(w http.ResponseWriter, r *http.Request) {
	id, ok := auth.IdentityFromContext(r.Context())
	if !ok {
		respond.Error(w, r, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}

	var input invitations.RedeemInput
	if err := respond.DecodeJSON(r, &input); err != nil {
		handleDecodeError(w, r, err)
		return
	}

	member, err := h.svc.Redeem(r.Context(), id.UserID, input)
	if err != nil {
		handleInvitationError(w, r, err)
		return
	}

	respond.JSON(w, http.StatusOK, member)
}

func handleInvitationError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, invitations.ErrValidation):
		respond.Error(w, r, http.StatusBadRequest, "validation_error", err.Error())
	case errors.Is(err, invitations.ErrInvalidJoinCode):
		respond.Error(w, r, http.StatusBadRequest, "invalid_join_code", "join code is invalid")
	case errors.Is(err, invitations.ErrInvitationExpired):
		respond.Error(w, r, http.StatusGone, "invitation_expired", "invitation has expired")
	case errors.Is(err, invitations.ErrInvitationRevoked):
		respond.Error(w, r, http.StatusGone, "invitation_revoked", "invitation has been revoked")
	case errors.Is(err, invitations.ErrInvitationAlreadyUsed):
		respond.Error(w, r, http.StatusConflict, "invitation_used", "invitation has already been used")
	case errors.Is(err, invitations.ErrAlreadyPoolMember):
		respond.Error(w, r, http.StatusConflict, "already_member", "device is already a member of this pool")
	case errors.Is(err, invitations.ErrInvitationNotFound):
		respond.Error(w, r, http.StatusNotFound, "invitation_not_found", "invitation not found or already consumed")
	case errors.Is(err, devices.ErrDeviceNotFound), errors.Is(err, devices.ErrForbidden):
		respond.Error(w, r, http.StatusForbidden, "device_not_owned", "device does not belong to authenticated user")
	case errors.Is(err, devices.ErrDeviceRevoked):
		respond.Error(w, r, http.StatusConflict, "device_revoked", "revoked devices cannot join pools")
	case errors.Is(err, pools.ErrPoolNotFound), errors.Is(err, pools.ErrForbidden), errors.Is(err, pools.ErrPoolCapacityFull):
		handlePoolError(w, r, err)
	default:
		logger.FromContext(r.Context()).Error("invitation operation failed", "error", err.Error())
		respond.Error(w, r, http.StatusInternalServerError, "internal_error", "an internal error occurred")
	}
}
