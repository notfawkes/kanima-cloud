package invitations

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/notfawkes/kanima-cloud/internal/pools"
)

// ListResult wraps paginated invitation metadata.
type ListResult struct {
	Invitations []Invitation `json:"invitations"`
	Total       int          `json:"total"`
	Limit       int          `json:"limit"`
	Offset      int          `json:"offset"`
}

// Service implements secure pool invitation creation, listing, revocation, and single-use redemption.
type Service struct {
	repo       Repository
	poolAuth   PoolAuthorizer
	deviceAuth DeviceValidator
	defaultTTL time.Duration
	nowFn      func() time.Time
}

// NewService constructs an invitation Service with the configured default join-code TTL.
func NewService(repo Repository, poolAuth PoolAuthorizer, deviceAuth DeviceValidator, defaultTTL time.Duration) *Service {
	if defaultTTL <= 0 {
		defaultTTL = 300 * time.Second
	}
	return &Service{
		repo:       repo,
		poolAuth:   poolAuth,
		deviceAuth: deviceAuth,
		defaultTTL: defaultTTL,
		nowFn:      func() time.Time { return time.Now().UTC() },
	}
}

// Create generates a cryptographically random join code, stores only its SHA-256 hash, and returns the code once.
func (s *Service) Create(ctx context.Context, userID, poolID uuid.UUID, input CreateInput) (CreatedInvitation, error) {
	pool, err := s.poolAuth.RequireOwner(ctx, userID, poolID)
	if err != nil {
		return CreatedInvitation{}, err
	}

	ttl := s.defaultTTL
	if input.TTLSeconds != nil {
		if *input.TTLSeconds < 30 || *input.TTLSeconds > 3600 {
			return CreatedInvitation{}, fmt.Errorf("%w: ttl_seconds must be between 30 and 3600", ErrValidation)
		}
		ttl = time.Duration(*input.TTLSeconds) * time.Second
	}

	requiresApproval := pool.RequireApproval
	if input.RequiresApproval != nil {
		requiresApproval = *input.RequiresApproval
	}

	rawCode, err := GenerateJoinCode()
	if err != nil {
		return CreatedInvitation{}, err
	}
	codeHash, err := NormalizeAndHashJoinCode(rawCode)
	if err != nil {
		return CreatedInvitation{}, err
	}

	now := s.nowFn()
	inv := Invitation{
		ID:               uuid.New(),
		PoolID:           poolID,
		CreatedByUserID:  userID,
		RequiresApproval: requiresApproval,
		ExpiresAt:        now.Add(ttl),
		CreatedAt:        now,
	}

	created, err := s.repo.Create(ctx, inv, codeHash)
	if err != nil {
		return CreatedInvitation{}, err
	}

	return CreatedInvitation{
		Invitation: created,
		JoinCode:   rawCode,
	}, nil
}

// List returns invitation metadata for a pool owned by userID.
func (s *Service) List(ctx context.Context, userID, poolID uuid.UUID, limit, offset int) (ListResult, error) {
	if _, err := s.poolAuth.RequireOwner(ctx, userID, poolID); err != nil {
		return ListResult{}, err
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	items, total, err := s.repo.ListByPool(ctx, poolID, limit, offset)
	if err != nil {
		return ListResult{}, err
	}
	return ListResult{Invitations: items, Total: total, Limit: limit, Offset: offset}, nil
}

// Revoke cancels an unused invitation on behalf of the pool owner.
func (s *Service) Revoke(ctx context.Context, userID, poolID, invitationID uuid.UUID) (Invitation, error) {
	if _, err := s.poolAuth.RequireOwner(ctx, userID, poolID); err != nil {
		return Invitation{}, err
	}
	return s.repo.Revoke(ctx, poolID, invitationID, s.nowFn())
}

// Redeem validates device ownership, active device status, and single-use join code validity.
func (s *Service) Redeem(ctx context.Context, userID uuid.UUID, input RedeemInput) (pools.PoolMember, error) {
	if userID == uuid.Nil || input.DeviceID == uuid.Nil {
		return pools.PoolMember{}, fmt.Errorf("%w: device_id is required", ErrValidation)
	}

	if _, err := s.deviceAuth.ValidateOwnership(ctx, userID, input.DeviceID, false); err != nil {
		return pools.PoolMember{}, err
	}

	codeHash, err := NormalizeAndHashJoinCode(input.JoinCode)
	if err != nil {
		return pools.PoolMember{}, err
	}

	return s.repo.Redeem(ctx, codeHash, userID, input.DeviceID, s.nowFn())
}
