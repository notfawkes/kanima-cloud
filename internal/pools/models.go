package pools

import (
	"errors"
	"time"

	"github.com/google/uuid"
)

var (
	ErrPoolNotFound       = errors.New("pool not found")
	ErrMemberNotFound     = errors.New("pool member not found")
	ErrForbidden          = errors.New("forbidden pool operation")
	ErrDeviceNotOwned     = errors.New("device does not belong to authenticated user")
	ErrDeviceRevoked      = errors.New("device has been revoked")
	ErrPoolCapacityFull   = errors.New("pool has reached maximum device capacity")
	ErrMembershipInactive = errors.New("device does not have active membership in pool")
	ErrValidation         = errors.New("validation failed")
)

const (
	RoleController = "controller"
	RoleWorker     = "worker"

	StatusPending = "pending"
	StatusActive  = "active"
	StatusRevoked = "revoked"
)

// Pool represents a private distributed compute pool.
type Pool struct {
	ID              uuid.UUID  `json:"id"`
	OwnerUserID     uuid.UUID  `json:"owner_user_id"`
	Name            string     `json:"name"`
	Description     string     `json:"description"`
	RequireApproval bool       `json:"require_approval"`
	MaxDevices      int        `json:"max_devices"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
	DeletedAt       *time.Time `json:"deleted_at,omitempty"`
}

// PoolMember represents a device's membership in a specific pool.
type PoolMember struct {
	ID               uuid.UUID  `json:"id"`
	PoolID           uuid.UUID  `json:"pool_id"`
	DeviceID         uuid.UUID  `json:"device_id"`
	UserID           uuid.UUID  `json:"user_id"`
	DeviceName       string     `json:"device_name,omitempty"`
	OS               string     `json:"os,omitempty"`
	Arch             string     `json:"arch,omitempty"`
	PublicKey        string     `json:"public_key,omitempty"`
	Role             string     `json:"role"`
	Status           string     `json:"status"`
	ApprovedByUserID *uuid.UUID `json:"approved_by_user_id,omitempty"`
	JoinedAt         time.Time  `json:"joined_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
}

// CreateInput holds parameters for creating a new compute pool.
type CreateInput struct {
	Name               string     `json:"name"`
	Description        string     `json:"description,omitempty"`
	RequireApproval    bool       `json:"require_approval"`
	MaxDevices         *int       `json:"max_devices,omitempty"`
	ControllerDeviceID *uuid.UUID `json:"controller_device_id,omitempty"`
}

// UpdateInput holds mutable pool settings.
type UpdateInput struct {
	Name            *string `json:"name,omitempty"`
	Description     *string `json:"description,omitempty"`
	RequireApproval *bool   `json:"require_approval,omitempty"`
	MaxDevices      *int    `json:"max_devices,omitempty"`
}

// AddMemberInput allows a pool owner to explicitly enroll one of their own devices.
type AddMemberInput struct {
	DeviceID uuid.UUID `json:"device_id"`
	Role     string    `json:"role,omitempty"`
}

// ListParams controls pagination for listing pools.
type ListParams struct {
	Limit  int
	Offset int
}

// ListResult wraps paginated pools.
type ListResult struct {
	Pools  []Pool `json:"pools"`
	Total  int    `json:"total"`
	Limit  int    `json:"limit"`
	Offset int    `json:"offset"`
}

// MembersResult wraps paginated pool members.
type MembersResult struct {
	Members []PoolMember `json:"members"`
	Total   int          `json:"total"`
	Limit   int          `json:"limit"`
	Offset  int          `json:"offset"`
}
