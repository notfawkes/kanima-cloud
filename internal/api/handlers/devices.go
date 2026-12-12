package handlers

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/google/uuid"
	"github.com/notfawkes/kanima-cloud/internal/api/respond"
	"github.com/notfawkes/kanima-cloud/internal/auth"
	"github.com/notfawkes/kanima-cloud/internal/devices"
	"github.com/notfawkes/kanima-cloud/internal/logger"
)

// DeviceHandler handles HTTP endpoints for device registration and management.
type DeviceHandler struct {
	svc *devices.Service
}

// NewDeviceHandler constructs a DeviceHandler backed by svc.
func NewDeviceHandler(svc *devices.Service) *DeviceHandler {
	return &DeviceHandler{svc: svc}
}

// Register registers a new compute device for the authenticated user.
func (h *DeviceHandler) Register(w http.ResponseWriter, r *http.Request) {
	id, ok := auth.IdentityFromContext(r.Context())
	if !ok {
		respond.Error(w, r, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}

	var input devices.RegisterInput
	if err := respond.DecodeJSON(r, &input); err != nil {
		handleDecodeError(w, r, err)
		return
	}

	dev, err := h.svc.Register(r.Context(), id.UserID, input)
	if err != nil {
		handleDeviceError(w, r, err)
		return
	}

	respond.JSON(w, http.StatusCreated, dev)
}

// List returns paginated devices owned by the authenticated user.
func (h *DeviceHandler) List(w http.ResponseWriter, r *http.Request) {
	id, ok := auth.IdentityFromContext(r.Context())
	if !ok {
		respond.Error(w, r, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}

	limit, offset := parsePagination(r)
	includeRevoked, _ := strconv.ParseBool(r.URL.Query().Get("include_revoked"))

	res, err := h.svc.List(r.Context(), id.UserID, devices.ListParams{
		Limit:          limit,
		Offset:         offset,
		IncludeRevoked: includeRevoked,
	})
	if err != nil {
		handleDeviceError(w, r, err)
		return
	}

	respond.JSON(w, http.StatusOK, res)
}

// Get returns details for a single device owned by the authenticated user.
func (h *DeviceHandler) Get(w http.ResponseWriter, r *http.Request) {
	id, ok := auth.IdentityFromContext(r.Context())
	if !ok {
		respond.Error(w, r, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}

	deviceID, err := uuid.Parse(r.PathValue("deviceID"))
	if err != nil {
		respond.Error(w, r, http.StatusBadRequest, "invalid_device_id", "device id must be a valid UUID")
		return
	}

	dev, err := h.svc.Get(r.Context(), id.UserID, deviceID)
	if err != nil {
		handleDeviceError(w, r, err)
		return
	}

	respond.JSON(w, http.StatusOK, dev)
}

// Update modifies mutable metadata on an owned, non-revoked device.
func (h *DeviceHandler) Update(w http.ResponseWriter, r *http.Request) {
	id, ok := auth.IdentityFromContext(r.Context())
	if !ok {
		respond.Error(w, r, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}

	deviceID, err := uuid.Parse(r.PathValue("deviceID"))
	if err != nil {
		respond.Error(w, r, http.StatusBadRequest, "invalid_device_id", "device id must be a valid UUID")
		return
	}

	var input devices.UpdateInput
	if err := respond.DecodeJSON(r, &input); err != nil {
		handleDecodeError(w, r, err)
		return
	}

	dev, err := h.svc.Update(r.Context(), id.UserID, deviceID, input)
	if err != nil {
		handleDeviceError(w, r, err)
		return
	}

	respond.JSON(w, http.StatusOK, dev)
}

// Revoke revokes an owned device and cascades revocation to pool memberships and discovery.
func (h *DeviceHandler) Revoke(w http.ResponseWriter, r *http.Request) {
	id, ok := auth.IdentityFromContext(r.Context())
	if !ok {
		respond.Error(w, r, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}

	deviceID, err := uuid.Parse(r.PathValue("deviceID"))
	if err != nil {
		respond.Error(w, r, http.StatusBadRequest, "invalid_device_id", "device id must be a valid UUID")
		return
	}

	dev, err := h.svc.Revoke(r.Context(), id.UserID, deviceID)
	if err != nil {
		handleDeviceError(w, r, err)
		return
	}

	respond.JSON(w, http.StatusOK, dev)
}

func handleDeviceError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, devices.ErrValidation):
		respond.Error(w, r, http.StatusBadRequest, "validation_error", err.Error())
	case errors.Is(err, devices.ErrDeviceNotFound):
		respond.Error(w, r, http.StatusNotFound, "device_not_found", "device not found")
	case errors.Is(err, devices.ErrForbidden):
		respond.Error(w, r, http.StatusForbidden, "forbidden", "you do not have access to this device")
	case errors.Is(err, devices.ErrDuplicatePublicKey):
		respond.Error(w, r, http.StatusConflict, "duplicate_device", "a device with this public key is already registered")
	case errors.Is(err, devices.ErrDeviceRevoked):
		respond.Error(w, r, http.StatusConflict, "device_revoked", "device has already been revoked")
	default:
		logger.FromContext(r.Context()).Error("device operation failed", "error", err.Error())
		respond.Error(w, r, http.StatusInternalServerError, "internal_error", "an internal error occurred")
	}
}

func handleDecodeError(w http.ResponseWriter, r *http.Request, err error) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		respond.Error(w, r, http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds size limit")
		return
	}
	respond.Error(w, r, http.StatusBadRequest, "invalid_request", err.Error())
}

func parsePagination(r *http.Request) (int, int) {
	limit := 50
	offset := 0
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			limit = v
		}
	}
	if raw := r.URL.Query().Get("offset"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 0 {
			offset = v
		}
	}
	return limit, offset
}
