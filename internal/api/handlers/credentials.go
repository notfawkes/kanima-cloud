package handlers

import (
	"errors"
	"net/http"

	"github.com/google/uuid"
	"github.com/notfawkes/kanima-cloud/internal/api/respond"
	"github.com/notfawkes/kanima-cloud/internal/auth"
	"github.com/notfawkes/kanima-cloud/internal/credentials"
	"github.com/notfawkes/kanima-cloud/internal/logger"
	"github.com/notfawkes/kanima-cloud/internal/pools"
)

// CredentialHandler issues Ed25519-signed membership credentials and publishes verification public keys.
type CredentialHandler struct {
	signer *credentials.Signer
}

// NewCredentialHandler constructs a CredentialHandler backed by signer.
func NewCredentialHandler(signer *credentials.Signer) *CredentialHandler {
	return &CredentialHandler{signer: signer}
}

// Issue verifies active device-specific pool membership and issues a short-lived signed credential.
func (h *CredentialHandler) Issue(w http.ResponseWriter, r *http.Request) {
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

	var req credentials.IssueRequest
	if err := respond.DecodeJSON(r, &req); err != nil {
		handleDecodeError(w, r, err)
		return
	}
	if req.DeviceID == uuid.Nil {
		respond.Error(w, r, http.StatusBadRequest, "validation_error", "device_id is required")
		return
	}

	issued, err := h.signer.Issue(r.Context(), id.UserID, poolID, req.DeviceID)
	if err != nil {
		switch {
		case errors.Is(err, pools.ErrValidation),
			errors.Is(err, pools.ErrPoolNotFound),
			errors.Is(err, pools.ErrDeviceNotOwned),
			errors.Is(err, pools.ErrDeviceRevoked),
			errors.Is(err, pools.ErrMembershipInactive),
			errors.Is(err, pools.ErrForbidden):
			handlePoolError(w, r, err)
		default:
			logger.FromContext(r.Context()).Error("issue membership credential failed", "error", err.Error())
			respond.Error(w, r, http.StatusInternalServerError, "internal_error", "an internal error occurred")
		}
		return
	}

	respond.JSON(w, http.StatusCreated, issued)
}

// PublicKeys returns the server's Ed25519 public verification keys for offline peer validation.
func (h *CredentialHandler) PublicKeys(w http.ResponseWriter, r *http.Request) {
	respond.JSON(w, http.StatusOK, map[string]any{
		"keys": h.signer.PublicKeys(),
	})
}
