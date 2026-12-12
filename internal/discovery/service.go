package discovery

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/notfawkes/kanima-cloud/internal/pools"
)

const (
	minDiscoveryTTL = 30 * time.Second
	maxDiscoveryTTL = 600 * time.Second
)

// RelayConfig configures optional relay signalling hints exposed in discovery responses.
type RelayConfig struct {
	Enabled    bool
	PublicAddr string
}

// Service implements authorized peer discovery registration, lookup, heartbeat, and expiration cleanup.
type Service struct {
	repo       Repository
	authorizer MembershipAuthorizer
	defaultTTL time.Duration
	relay      RelayConfig
	nowFn      func() time.Time
}

// NewService constructs a discovery Service.
func NewService(
	repo Repository,
	authorizer MembershipAuthorizer,
	defaultTTL time.Duration,
	relay RelayConfig,
) *Service {
	if defaultTTL < minDiscoveryTTL || defaultTTL > maxDiscoveryTTL {
		defaultTTL = 120 * time.Second
	}
	return &Service{
		repo:       repo,
		authorizer: authorizer,
		defaultTTL: defaultTTL,
		relay:      relay,
		nowFn:      func() time.Time { return time.Now().UTC() },
	}
}

// Register publishes or refreshes temporary peer availability for an authorized pool member device.
func (s *Service) Register(ctx context.Context, userID, poolID uuid.UUID, input RegisterInput) (PeerRecord, error) {
	if input.DeviceID == uuid.Nil {
		return PeerRecord{}, fmt.Errorf("%w: device_id is required", ErrValidation)
	}

	_, member, _, err := s.authorizer.AuthorizeDeviceMember(ctx, userID, poolID, input.DeviceID)
	if err != nil {
		return PeerRecord{}, err
	}

	peerID := strings.TrimSpace(input.PeerID)
	if !isValidPeerID(peerID) {
		return PeerRecord{}, fmt.Errorf("%w: invalid peer_id", ErrValidation)
	}

	multiaddrs, err := sanitizeAddrs(input.Multiaddrs, true, 16)
	if err != nil {
		return PeerRecord{}, fmt.Errorf("%w: invalid multiaddrs: %v", ErrValidation, err)
	}

	relayAddrs, err := sanitizeAddrs(input.RelayAddrs, false, 8)
	if err != nil {
		return PeerRecord{}, fmt.Errorf("%w: invalid relay_addrs: %v", ErrValidation, err)
	}

	ttl, err := s.resolveTTL(input.TTLSeconds)
	if err != nil {
		return PeerRecord{}, err
	}

	canCompute := true
	if input.CanCompute != nil {
		canCompute = *input.CanCompute
	}

	now := s.nowFn()
	rec := PeerRecord{
		ID:           uuid.New(),
		PoolID:       poolID,
		DeviceID:     input.DeviceID,
		UserID:       userID,
		PeerID:       peerID,
		Multiaddrs:   multiaddrs,
		RelayAddrs:   relayAddrs,
		CanCompute:   canCompute,
		IsController: member.Role == pools.RoleController,
		LastSeenAt:   now,
		ExpiresAt:    now.Add(ttl),
	}

	return s.repo.Upsert(ctx, rec)
}

// Discover returns non-expired peer records for poolID after verifying caller device membership.
func (s *Service) Discover(ctx context.Context, userID, poolID, deviceID uuid.UUID) (DiscoverResult, error) {
	if deviceID == uuid.Nil {
		return DiscoverResult{}, fmt.Errorf("%w: device_id is required", ErrValidation)
	}
	if _, _, _, err := s.authorizer.AuthorizeDeviceMember(ctx, userID, poolID, deviceID); err != nil {
		return DiscoverResult{}, err
	}

	peers, err := s.repo.ListActiveByPool(ctx, poolID, s.nowFn())
	if err != nil {
		return DiscoverResult{}, err
	}

	res := DiscoverResult{
		PoolID:       poolID,
		Peers:        peers,
		RelayEnabled: s.relay.Enabled,
	}
	if s.relay.Enabled && s.relay.PublicAddr != "" {
		res.RelayPublicAddr = s.relay.PublicAddr
	}
	return res, nil
}

// Heartbeat updates last_seen_at and extends the peer discovery expiration timestamp.
func (s *Service) Heartbeat(ctx context.Context, userID, poolID uuid.UUID, input HeartbeatInput) (PeerRecord, error) {
	if input.DeviceID == uuid.Nil {
		return PeerRecord{}, fmt.Errorf("%w: device_id is required", ErrValidation)
	}
	if _, _, _, err := s.authorizer.AuthorizeDeviceMember(ctx, userID, poolID, input.DeviceID); err != nil {
		return PeerRecord{}, err
	}

	ttl, err := s.resolveTTL(input.TTLSeconds)
	if err != nil {
		return PeerRecord{}, err
	}

	now := s.nowFn()
	return s.repo.Heartbeat(ctx, poolID, input.DeviceID, now, now.Add(ttl))
}

// Deregister removes temporary peer discovery metadata for an authorized device.
func (s *Service) Deregister(ctx context.Context, userID, poolID, deviceID uuid.UUID) error {
	if deviceID == uuid.Nil {
		return fmt.Errorf("%w: device_id is required", ErrValidation)
	}
	if _, _, _, err := s.authorizer.AuthorizeDeviceMember(ctx, userID, poolID, deviceID); err != nil {
		return err
	}
	return s.repo.Delete(ctx, poolID, deviceID)
}

// CleanupExpired deletes expired peer discovery records.
func (s *Service) CleanupExpired(ctx context.Context) (int64, error) {
	return s.repo.DeleteExpired(ctx, s.nowFn())
}

// StartCleanupLoop periodically purges expired peer discovery records until ctx is canceled.
func (s *Service) StartCleanupLoop(ctx context.Context, interval time.Duration, log *slog.Logger) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cleanupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			deleted, err := s.CleanupExpired(cleanupCtx)
			cancel()
			if err != nil && log != nil && ctx.Err() == nil {
				log.Error("peer discovery cleanup failed", "error", err.Error())
			} else if deleted > 0 && log != nil {
				log.Debug("purged expired peer discovery records", "count", deleted)
			}
		}
	}
}

func (s *Service) resolveTTL(override *int) (time.Duration, error) {
	if override == nil {
		return s.defaultTTL, nil
	}
	ttl := time.Duration(*override) * time.Second
	if ttl < minDiscoveryTTL || ttl > maxDiscoveryTTL {
		return 0, fmt.Errorf("%w: ttl_seconds must be between %d and %d", ErrValidation, int(minDiscoveryTTL.Seconds()), int(maxDiscoveryTTL.Seconds()))
	}
	return ttl, nil
}

func isValidPeerID(peerID string) bool {
	if len(peerID) < 8 || len(peerID) > 128 {
		return false
	}
	for _, r := range peerID {
		if r <= 0x20 || r >= 0x7f {
			return false
		}
	}
	return true
}

func sanitizeAddrs(addrs []string, required bool, maxCount int) ([]string, error) {
	if required && len(addrs) == 0 {
		return nil, fmt.Errorf("at least one multiaddr is required")
	}
	if len(addrs) > maxCount {
		return nil, fmt.Errorf("at most %d addresses allowed", maxCount)
	}
	out := make([]string, 0, len(addrs))
	for _, raw := range addrs {
		trimmed := strings.TrimSpace(raw)
		if len(trimmed) < 2 || len(trimmed) > 256 || !strings.HasPrefix(trimmed, "/") {
			return nil, fmt.Errorf("each address must be a valid multiaddr starting with '/'")
		}
		for _, r := range trimmed {
			if r <= 0x20 || r >= 0x7f {
				return nil, fmt.Errorf("address contains invalid characters")
			}
		}
		out = append(out, trimmed)
	}
	return out, nil
}
