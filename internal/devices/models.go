package devices

import (
	"errors"
	"time"

	"github.com/google/uuid"
)

var (
	ErrDeviceNotFound     = errors.New("device not found")
	ErrForbidden          = errors.New("device does not belong to authenticated user")
	ErrDuplicatePublicKey = errors.New("device public key is already registered")
	ErrDeviceRevoked      = errors.New("device has been revoked")
	ErrValidation         = errors.New("validation failed")
)

// Device represents a registered compute node owned by a user.
type Device struct {
	ID           uuid.UUID  `json:"id"`
	UserID       uuid.UUID  `json:"user_id"`
	Name         string     `json:"name"`
	OS           string     `json:"os"`
	Arch         string     `json:"arch"`
	PublicKey    string     `json:"public_key"`
	RegisteredAt time.Time  `json:"registered_at"`
	LastSeenAt   time.Time  `json:"last_seen_at"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	Revoked      bool       `json:"revoked"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

// RegisterInput contains caller-supplied metadata for registering a device.
type RegisterInput struct {
	Name      string `json:"name"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	PublicKey string `json:"public_key"`
}

// UpdateInput contains mutable device metadata fields.
type UpdateInput struct {
	Name *string `json:"name,omitempty"`
	OS   *string `json:"os,omitempty"`
	Arch *string `json:"arch,omitempty"`
}

// ListParams controls pagination and filtering for device listings.
type ListParams struct {
	Limit          int
	Offset         int
	IncludeRevoked bool
}

// ListResult contains a page of devices and total count.
type ListResult struct {
	Devices []Device `json:"devices"`
	Total   int      `json:"total"`
	Limit   int      `json:"limit"`
	Offset  int      `json:"offset"`
}
