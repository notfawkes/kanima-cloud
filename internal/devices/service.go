package devices

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	defaultLimit = 50
	maxLimit     = 100
)

var allowedOS = map[string]struct{}{
	"linux":   {},
	"darwin":  {},
	"windows": {},
	"freebsd": {},
}

var allowedArch = map[string]struct{}{
	"amd64": {},
	"arm64": {},
	"arm":   {},
	"386":   {},
}

// Service implements business rules and ownership checks for devices.
type Service struct {
	repo Repository
}

// NewService creates a device Service backed by repo.
func NewService(repo Repository) *Service {
	return &Service{repo: repo}
}

// Register validates metadata and registers a new device for userID.
func (s *Service) Register(ctx context.Context, userID uuid.UUID, input RegisterInput) (Device, error) {
	if userID == uuid.Nil {
		return Device{}, fmt.Errorf("%w: authenticated user is required", ErrValidation)
	}

	name := strings.TrimSpace(input.Name)
	if len(name) < 1 || len(name) > 100 {
		return Device{}, fmt.Errorf("%w: name must be between 1 and 100 characters", ErrValidation)
	}

	osName := strings.ToLower(strings.TrimSpace(input.OS))
	if _, ok := allowedOS[osName]; !ok {
		return Device{}, fmt.Errorf("%w: unsupported os %q", ErrValidation, input.OS)
	}

	arch := strings.ToLower(strings.TrimSpace(input.Arch))
	if _, ok := allowedArch[arch]; !ok {
		return Device{}, fmt.Errorf("%w: unsupported arch %q", ErrValidation, input.Arch)
	}

	pubKey := strings.TrimSpace(input.PublicKey)
	if !isValidPublicKeyString(pubKey) {
		return Device{}, fmt.Errorf("%w: invalid public_key format", ErrValidation)
	}

	now := time.Now().UTC()
	dev := Device{
		ID:           uuid.New(),
		UserID:       userID,
		Name:         name,
		OS:           osName,
		Arch:         arch,
		PublicKey:    pubKey,
		RegisteredAt: now,
		LastSeenAt:   now,
		UpdatedAt:    now,
	}

	return s.repo.Create(ctx, dev)
}

// List returns paginated devices owned by userID.
func (s *Service) List(ctx context.Context, userID uuid.UUID, params ListParams) (ListResult, error) {
	if userID == uuid.Nil {
		return ListResult{}, fmt.Errorf("%w: authenticated user is required", ErrValidation)
	}
	limit := params.Limit
	if limit <= 0 {
		limit = defaultLimit
	}
	if limit > maxLimit {
		limit = maxLimit
	}
	offset := params.Offset
	if offset < 0 {
		offset = 0
	}

	items, total, err := s.repo.ListByUser(ctx, userID, ListParams{
		Limit:          limit,
		Offset:         offset,
		IncludeRevoked: params.IncludeRevoked,
	})
	if err != nil {
		return ListResult{}, err
	}

	return ListResult{
		Devices: items,
		Total:   total,
		Limit:   limit,
		Offset:  offset,
	}, nil
}

// Get validates ownership and returns device details.
func (s *Service) Get(ctx context.Context, userID, deviceID uuid.UUID) (Device, error) {
	return s.ValidateOwnership(ctx, userID, deviceID, true)
}

// Update validates ownership and updates mutable metadata on a non-revoked device.
func (s *Service) Update(ctx context.Context, userID, deviceID uuid.UUID, input UpdateInput) (Device, error) {
	dev, err := s.ValidateOwnership(ctx, userID, deviceID, false)
	if err != nil {
		return Device{}, err
	}

	name := dev.Name
	osName := dev.OS
	arch := dev.Arch
	changed := false

	if input.Name != nil {
		n := strings.TrimSpace(*input.Name)
		if len(n) < 1 || len(n) > 100 {
			return Device{}, fmt.Errorf("%w: name must be between 1 and 100 characters", ErrValidation)
		}
		name = n
		changed = true
	}
	if input.OS != nil {
		o := strings.ToLower(strings.TrimSpace(*input.OS))
		if _, ok := allowedOS[o]; !ok {
			return Device{}, fmt.Errorf("%w: unsupported os %q", ErrValidation, *input.OS)
		}
		osName = o
		changed = true
	}
	if input.Arch != nil {
		a := strings.ToLower(strings.TrimSpace(*input.Arch))
		if _, ok := allowedArch[a]; !ok {
			return Device{}, fmt.Errorf("%w: unsupported arch %q", ErrValidation, *input.Arch)
		}
		arch = a
		changed = true
	}

	if !changed {
		return dev, nil
	}

	return s.repo.Update(ctx, deviceID, name, osName, arch)
}

// Revoke validates ownership and revokes the device along with its active pool memberships and discovery entries.
func (s *Service) Revoke(ctx context.Context, userID, deviceID uuid.UUID) (Device, error) {
	if _, err := s.ValidateOwnership(ctx, userID, deviceID, false); err != nil {
		return Device{}, err
	}
	return s.repo.Revoke(ctx, deviceID, time.Now().UTC())
}

// ValidateOwnership ensures deviceID exists, belongs to userID, and optionally is not revoked.
func (s *Service) ValidateOwnership(ctx context.Context, userID, deviceID uuid.UUID, allowRevoked bool) (Device, error) {
	if userID == uuid.Nil || deviceID == uuid.Nil {
		return Device{}, fmt.Errorf("%w: invalid user or device id", ErrValidation)
	}
	dev, err := s.repo.GetByID(ctx, deviceID)
	if err != nil {
		return Device{}, err
	}
	if dev.UserID != userID {
		return Device{}, ErrForbidden
	}
	if !allowRevoked && dev.Revoked {
		return Device{}, ErrDeviceRevoked
	}
	return dev, nil
}
