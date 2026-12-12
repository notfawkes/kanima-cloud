package pools

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/notfawkes/kanima-cloud/internal/devices"
)

const (
	defaultLimit      = 50
	maxLimit          = 100
	defaultMaxDevices = 64
	maxAllowedDevices = 1000
)

// DeviceOwnershipValidator checks whether a device exists, belongs to a user, and is active.
type DeviceOwnershipValidator interface {
	ValidateOwnership(ctx context.Context, userID, deviceID uuid.UUID, allowRevoked bool) (devices.Device, error)
}

// Service enforces authorization and business rules for compute pools and memberships.
type Service struct {
	repo      Repository
	deviceSvc DeviceOwnershipValidator
}

// NewService constructs a pool Service.
func NewService(repo Repository, deviceSvc DeviceOwnershipValidator) *Service {
	return &Service{repo: repo, deviceSvc: deviceSvc}
}

// Create validates input and creates a new pool owned by userID.
func (s *Service) Create(ctx context.Context, userID uuid.UUID, input CreateInput) (Pool, error) {
	if userID == uuid.Nil {
		return Pool{}, fmt.Errorf("%w: authenticated user is required", ErrValidation)
	}
	name := strings.TrimSpace(input.Name)
	if len(name) < 1 || len(name) > 100 {
		return Pool{}, fmt.Errorf("%w: name must be between 1 and 100 characters", ErrValidation)
	}
	desc := strings.TrimSpace(input.Description)
	if len(desc) > 500 {
		return Pool{}, fmt.Errorf("%w: description must be at most 500 characters", ErrValidation)
	}

	maxDevices := defaultMaxDevices
	if input.MaxDevices != nil {
		if *input.MaxDevices < 1 || *input.MaxDevices > maxAllowedDevices {
			return Pool{}, fmt.Errorf("%w: max_devices must be between 1 and %d", ErrValidation, maxAllowedDevices)
		}
		maxDevices = *input.MaxDevices
	}

	if input.ControllerDeviceID != nil && s.deviceSvc != nil {
		if _, err := s.deviceSvc.ValidateOwnership(ctx, userID, *input.ControllerDeviceID, false); err != nil {
			if errors.Is(err, devices.ErrDeviceRevoked) {
				return Pool{}, ErrDeviceRevoked
			}
			return Pool{}, ErrDeviceNotOwned
		}
	}

	now := time.Now().UTC()
	p := Pool{
		ID:              uuid.New(),
		OwnerUserID:     userID,
		Name:            name,
		Description:     desc,
		RequireApproval: input.RequireApproval,
		MaxDevices:      maxDevices,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	return s.repo.Create(ctx, p, input.ControllerDeviceID)
}

// List returns paginated pools visible to userID.
func (s *Service) List(ctx context.Context, userID uuid.UUID, params ListParams) (ListResult, error) {
	if userID == uuid.Nil {
		return ListResult{}, fmt.Errorf("%w: authenticated user is required", ErrValidation)
	}
	limit, offset := normalizePagination(params.Limit, params.Offset)
	items, total, err := s.repo.ListByUser(ctx, userID, ListParams{Limit: limit, Offset: offset})
	if err != nil {
		return ListResult{}, err
	}
	return ListResult{Pools: items, Total: total, Limit: limit, Offset: offset}, nil
}

// Get returns pool details if userID is the pool owner or has an active non-revoked device in the pool.
func (s *Service) Get(ctx context.Context, userID, poolID uuid.UUID) (Pool, error) {
	p, _, err := s.authorizeView(ctx, userID, poolID)
	return p, err
}

// Update modifies pool settings; restricted to the pool owner.
func (s *Service) Update(ctx context.Context, userID, poolID uuid.UUID, input UpdateInput) (Pool, error) {
	p, err := s.RequireOwner(ctx, userID, poolID)
	if err != nil {
		return Pool{}, err
	}

	name := p.Name
	desc := p.Description
	reqApproval := p.RequireApproval
	maxDevices := p.MaxDevices
	changed := false

	if input.Name != nil {
		n := strings.TrimSpace(*input.Name)
		if len(n) < 1 || len(n) > 100 {
			return Pool{}, fmt.Errorf("%w: name must be between 1 and 100 characters", ErrValidation)
		}
		name = n
		changed = true
	}
	if input.Description != nil {
		d := strings.TrimSpace(*input.Description)
		if len(d) > 500 {
			return Pool{}, fmt.Errorf("%w: description must be at most 500 characters", ErrValidation)
		}
		desc = d
		changed = true
	}
	if input.RequireApproval != nil {
		reqApproval = *input.RequireApproval
		changed = true
	}
	if input.MaxDevices != nil {
		if *input.MaxDevices < 1 || *input.MaxDevices > maxAllowedDevices {
			return Pool{}, fmt.Errorf("%w: max_devices must be between 1 and %d", ErrValidation, maxAllowedDevices)
		}
		maxDevices = *input.MaxDevices
		changed = true
	}

	if !changed {
		return p, nil
	}
	return s.repo.Update(ctx, poolID, name, desc, reqApproval, maxDevices)
}

// Delete soft-deletes a pool; restricted to the pool owner.
func (s *Service) Delete(ctx context.Context, userID, poolID uuid.UUID) error {
	if _, err := s.RequireOwner(ctx, userID, poolID); err != nil {
		return err
	}
	return s.repo.Delete(ctx, poolID, time.Now().UTC())
}

// ListMembers lists pool members; non-owner active members may only view active members.
func (s *Service) ListMembers(ctx context.Context, userID, poolID uuid.UUID, statusFilter string, limit, offset int) (MembersResult, error) {
	_, isOwner, err := s.authorizeView(ctx, userID, poolID)
	if err != nil {
		return MembersResult{}, err
	}

	statusFilter = strings.ToLower(strings.TrimSpace(statusFilter))
	if statusFilter != "" && statusFilter != StatusActive && statusFilter != StatusPending && statusFilter != StatusRevoked {
		return MembersResult{}, fmt.Errorf("%w: invalid status filter", ErrValidation)
	}
	if !isOwner {
		if statusFilter != "" && statusFilter != StatusActive {
			return MembersResult{}, ErrForbidden
		}
		statusFilter = StatusActive
	}

	limit, offset = normalizePagination(limit, offset)
	items, total, err := s.repo.ListMembers(ctx, poolID, statusFilter, limit, offset)
	if err != nil {
		return MembersResult{}, err
	}
	return MembersResult{Members: items, Total: total, Limit: limit, Offset: offset}, nil
}

// AddOwnedMember allows the pool owner to enroll one of their own active devices directly.
func (s *Service) AddOwnedMember(ctx context.Context, userID, poolID uuid.UUID, input AddMemberInput) (PoolMember, error) {
	if _, err := s.RequireOwner(ctx, userID, poolID); err != nil {
		return PoolMember{}, err
	}
	if input.DeviceID == uuid.Nil {
		return PoolMember{}, fmt.Errorf("%w: device_id is required", ErrValidation)
	}

	role := strings.ToLower(strings.TrimSpace(input.Role))
	if role == "" {
		role = RoleWorker
	}
	if role != RoleController && role != RoleWorker {
		return PoolMember{}, fmt.Errorf("%w: role must be controller or worker", ErrValidation)
	}

	if s.deviceSvc != nil {
		if _, err := s.deviceSvc.ValidateOwnership(ctx, userID, input.DeviceID, false); err != nil {
			if errors.Is(err, devices.ErrDeviceRevoked) {
				return PoolMember{}, ErrDeviceRevoked
			}
			return PoolMember{}, ErrDeviceNotOwned
		}
	}

	return s.repo.AddOwnedDeviceMember(ctx, poolID, userID, input.DeviceID, role, time.Now().UTC())
}

// ApproveMember allows the pool owner to approve a pending device membership.
func (s *Service) ApproveMember(ctx context.Context, userID, poolID, deviceID uuid.UUID) (PoolMember, error) {
	if _, err := s.RequireOwner(ctx, userID, poolID); err != nil {
		return PoolMember{}, err
	}
	return s.repo.ApproveMember(ctx, poolID, deviceID, userID, time.Now().UTC())
}

// RemoveMember revokes a device's membership in poolID (allowed for pool owner or device owner).
func (s *Service) RemoveMember(ctx context.Context, userID, poolID, deviceID uuid.UUID) (PoolMember, error) {
	p, err := s.repo.GetByID(ctx, poolID)
	if err != nil {
		return PoolMember{}, err
	}
	if p.OwnerUserID != userID {
		m, err := s.repo.GetMember(ctx, poolID, deviceID)
		if err != nil {
			if errors.Is(err, ErrMemberNotFound) {
				return PoolMember{}, ErrForbidden
			}
			return PoolMember{}, err
		}
		if m.UserID != userID {
			return PoolMember{}, ErrForbidden
		}
	}
	return s.repo.RemoveMember(ctx, poolID, deviceID, time.Now().UTC())
}

// RequireOwner verifies poolID exists and belongs to userID.
func (s *Service) RequireOwner(ctx context.Context, userID, poolID uuid.UUID) (Pool, error) {
	if userID == uuid.Nil || poolID == uuid.Nil {
		return Pool{}, fmt.Errorf("%w: invalid user or pool id", ErrValidation)
	}
	p, err := s.repo.GetByID(ctx, poolID)
	if err != nil {
		return Pool{}, err
	}
	if p.OwnerUserID != userID {
		return Pool{}, ErrForbidden
	}
	return p, nil
}

// AuthorizeDeviceMember verifies user ownership of deviceID, non-revoked device, existing pool, and active membership.
func (s *Service) AuthorizeDeviceMember(ctx context.Context, userID, poolID, deviceID uuid.UUID) (Pool, PoolMember, devices.Device, error) {
	if userID == uuid.Nil || poolID == uuid.Nil || deviceID == uuid.Nil {
		return Pool{}, PoolMember{}, devices.Device{}, fmt.Errorf("%w: user, pool, and device ids are required", ErrValidation)
	}

	var dev devices.Device
	if s.deviceSvc != nil {
		var err error
		dev, err = s.deviceSvc.ValidateOwnership(ctx, userID, deviceID, false)
		if err != nil {
			if errors.Is(err, devices.ErrDeviceRevoked) {
				return Pool{}, PoolMember{}, devices.Device{}, ErrDeviceRevoked
			}
			return Pool{}, PoolMember{}, devices.Device{}, ErrDeviceNotOwned
		}
	}

	p, err := s.repo.GetByID(ctx, poolID)
	if err != nil {
		return Pool{}, PoolMember{}, devices.Device{}, err
	}

	m, err := s.repo.GetMember(ctx, poolID, deviceID)
	if err != nil {
		if errors.Is(err, ErrMemberNotFound) {
			return Pool{}, PoolMember{}, devices.Device{}, ErrMembershipInactive
		}
		return Pool{}, PoolMember{}, devices.Device{}, err
	}
	if m.UserID != userID || m.Status != StatusActive {
		return Pool{}, PoolMember{}, devices.Device{}, ErrMembershipInactive
	}

	return p, m, dev, nil
}

func (s *Service) authorizeView(ctx context.Context, userID, poolID uuid.UUID) (Pool, bool, error) {
	p, err := s.repo.GetByID(ctx, poolID)
	if err != nil {
		return Pool{}, false, err
	}
	if p.OwnerUserID == userID {
		return p, true, nil
	}

	members, _, err := s.repo.ListMembers(ctx, poolID, StatusActive, maxAllowedDevices, 0)
	if err != nil {
		return Pool{}, false, err
	}
	for _, m := range members {
		if m.UserID == userID && m.Status == StatusActive {
			if s.deviceSvc != nil {
				if _, err := s.deviceSvc.ValidateOwnership(ctx, userID, m.DeviceID, false); err != nil {
					continue
				}
			}
			return p, false, nil
		}
	}
	return Pool{}, false, ErrForbidden
}

func normalizePagination(limit, offset int) (int, int) {
	if limit <= 0 {
		limit = defaultLimit
	}
	if limit > maxLimit {
		limit = maxLimit
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}
