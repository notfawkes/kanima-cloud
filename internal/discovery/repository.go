package discovery

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/notfawkes/kanima-cloud/internal/database"
	"github.com/notfawkes/kanima-cloud/internal/devices"
	"github.com/notfawkes/kanima-cloud/internal/pools"
)

var (
	ErrPeerNotRegistered = errors.New("peer discovery record not found")
	ErrValidation        = errors.New("validation failed")
)

// PeerRecord represents temporary connection metadata for an authorized pool peer.
type PeerRecord struct {
	ID           uuid.UUID `json:"id"`
	PoolID       uuid.UUID `json:"pool_id"`
	DeviceID     uuid.UUID `json:"device_id"`
	UserID       uuid.UUID `json:"user_id"`
	DeviceName   string    `json:"device_name,omitempty"`
	PublicKey    string    `json:"public_key,omitempty"`
	Role         string    `json:"role,omitempty"`
	PeerID       string    `json:"peer_id"`
	Multiaddrs   []string  `json:"multiaddrs"`
	RelayAddrs   []string  `json:"relay_addrs"`
	CanCompute   bool      `json:"can_compute"`
	IsController bool      `json:"is_controller"`
	LastSeenAt   time.Time `json:"last_seen_at"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// RegisterInput contains libp2p signalling metadata for registering peer availability.
type RegisterInput struct {
	DeviceID   uuid.UUID `json:"device_id"`
	PeerID     string    `json:"peer_id"`
	Multiaddrs []string  `json:"multiaddrs"`
	RelayAddrs []string  `json:"relay_addrs,omitempty"`
	CanCompute *bool     `json:"can_compute,omitempty"`
	TTLSeconds *int      `json:"ttl_seconds,omitempty"`
}

// HeartbeatInput refreshes peer availability and last-seen timestamp.
type HeartbeatInput struct {
	DeviceID   uuid.UUID `json:"device_id"`
	TTLSeconds *int      `json:"ttl_seconds,omitempty"`
}

// DiscoverResult returns active, non-expired peers in a pool along with optional relay hints.
type DiscoverResult struct {
	PoolID          uuid.UUID    `json:"pool_id"`
	Peers           []PeerRecord `json:"peers"`
	RelayEnabled    bool         `json:"relay_enabled"`
	RelayPublicAddr string       `json:"relay_public_addr,omitempty"`
}

// MembershipAuthorizer verifies device ownership, device status, pool existence, and active membership.
type MembershipAuthorizer interface {
	AuthorizeDeviceMember(ctx context.Context, userID, poolID, deviceID uuid.UUID) (pools.Pool, pools.PoolMember, devices.Device, error)
}

// Repository defines persistence operations for temporary peer discovery records.
type Repository interface {
	Upsert(ctx context.Context, rec PeerRecord) (PeerRecord, error)
	ListActiveByPool(ctx context.Context, poolID uuid.UUID, now time.Time) ([]PeerRecord, error)
	Heartbeat(ctx context.Context, poolID, deviceID uuid.UUID, now, expiresAt time.Time) (PeerRecord, error)
	Delete(ctx context.Context, poolID, deviceID uuid.UUID) error
	DeleteExpired(ctx context.Context, now time.Time) (int64, error)
}

// PostgresRepository persists temporary peer discovery records in PostgreSQL.
type PostgresRepository struct {
	db *database.DB
}

// NewPostgresRepository constructs a PostgresRepository backed by db.
func NewPostgresRepository(db *database.DB) *PostgresRepository {
	return &PostgresRepository{db: db}
}

// Upsert stores or refreshes a peer's temporary discovery record and updates device last_seen_at.
func (r *PostgresRepository) Upsert(ctx context.Context, rec PeerRecord) (PeerRecord, error) {
	var saved PeerRecord
	err := r.db.WithTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			UPDATE devices SET last_seen_at = $2, updated_at = $2 WHERE id = $1
		`, rec.DeviceID, rec.LastSeenAt); err != nil {
			return fmt.Errorf("update device last_seen_at: %w", err)
		}

		_, err := tx.Exec(ctx, `
			INSERT INTO peer_discovery (
				id, pool_id, device_id, user_id, peer_id, multiaddrs, relay_addrs,
				can_compute, is_controller, last_seen_at, expires_at, created_at, updated_at
			)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $10, $10)
			ON CONFLICT (pool_id, device_id) DO UPDATE
			SET user_id = EXCLUDED.user_id,
			    peer_id = EXCLUDED.peer_id,
			    multiaddrs = EXCLUDED.multiaddrs,
			    relay_addrs = EXCLUDED.relay_addrs,
			    can_compute = EXCLUDED.can_compute,
			    is_controller = EXCLUDED.is_controller,
			    last_seen_at = EXCLUDED.last_seen_at,
			    expires_at = EXCLUDED.expires_at,
			    updated_at = EXCLUDED.updated_at
		`, rec.ID, rec.PoolID, rec.DeviceID, rec.UserID, rec.PeerID, rec.Multiaddrs, rec.RelayAddrs,
			rec.CanCompute, rec.IsController, rec.LastSeenAt, rec.ExpiresAt)
		if err != nil {
			return fmt.Errorf("upsert peer discovery: %w", err)
		}

		row := tx.QueryRow(ctx, `
			SELECT pd.id, pd.pool_id, pd.device_id, pd.user_id,
			       d.name, d.public_key, pm.role,
			       pd.peer_id, pd.multiaddrs, pd.relay_addrs,
			       pd.can_compute, pd.is_controller, pd.last_seen_at, pd.expires_at
			FROM peer_discovery pd
			JOIN devices d ON d.id = pd.device_id
			JOIN pool_members pm ON pm.pool_id = pd.pool_id AND pm.device_id = pd.device_id
			WHERE pd.pool_id = $1 AND pd.device_id = $2
		`, rec.PoolID, rec.DeviceID)
		saved, err = scanPeerRecord(row)
		return err
	})
	return saved, err
}

// ListActiveByPool returns all non-expired discovery records for active, non-revoked members of poolID.
func (r *PostgresRepository) ListActiveByPool(ctx context.Context, poolID uuid.UUID, now time.Time) ([]PeerRecord, error) {
	rows, err := r.db.Pool.Query(ctx, `
		SELECT pd.id, pd.pool_id, pd.device_id, pd.user_id,
		       d.name, d.public_key, pm.role,
		       pd.peer_id, pd.multiaddrs, pd.relay_addrs,
		       pd.can_compute, pd.is_controller, pd.last_seen_at, pd.expires_at
		FROM peer_discovery pd
		JOIN devices d ON d.id = pd.device_id
		JOIN pool_members pm ON pm.pool_id = pd.pool_id AND pm.device_id = pd.device_id
		WHERE pd.pool_id = $1
		  AND pd.expires_at > $2
		  AND pm.status = 'active'
		  AND d.revoked_at IS NULL
		ORDER BY pd.last_seen_at DESC, pd.device_id ASC
	`, poolID, now)
	if err != nil {
		return nil, fmt.Errorf("list active peers: %w", err)
	}
	defer rows.Close()

	peers := make([]PeerRecord, 0)
	for rows.Next() {
		rec, err := scanPeerRecord(rows)
		if err != nil {
			return nil, fmt.Errorf("scan peer record: %w", err)
		}
		peers = append(peers, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate peer records: %w", err)
	}
	return peers, nil
}

// Heartbeat updates last_seen_at and extends expires_at for an existing discovery entry.
func (r *PostgresRepository) Heartbeat(ctx context.Context, poolID, deviceID uuid.UUID, now, expiresAt time.Time) (PeerRecord, error) {
	var updated PeerRecord
	err := r.db.WithTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE peer_discovery
			SET last_seen_at = $3, expires_at = $4, updated_at = $3
			WHERE pool_id = $1 AND device_id = $2 AND expires_at > $3
		`, poolID, deviceID, now, expiresAt)
		if err != nil {
			return fmt.Errorf("update peer heartbeat: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrPeerNotRegistered
		}

		if _, err := tx.Exec(ctx, `
			UPDATE devices SET last_seen_at = $2, updated_at = $2 WHERE id = $1
		`, deviceID, now); err != nil {
			return fmt.Errorf("update device last_seen_at: %w", err)
		}

		row := tx.QueryRow(ctx, `
			SELECT pd.id, pd.pool_id, pd.device_id, pd.user_id,
			       d.name, d.public_key, pm.role,
			       pd.peer_id, pd.multiaddrs, pd.relay_addrs,
			       pd.can_compute, pd.is_controller, pd.last_seen_at, pd.expires_at
			FROM peer_discovery pd
			JOIN devices d ON d.id = pd.device_id
			JOIN pool_members pm ON pm.pool_id = pd.pool_id AND pm.device_id = pd.device_id
			WHERE pd.pool_id = $1 AND pd.device_id = $2
		`, poolID, deviceID)
		updated, err = scanPeerRecord(row)
		return err
	})
	return updated, err
}

// Delete removes a peer discovery record for (poolID, deviceID).
func (r *PostgresRepository) Delete(ctx context.Context, poolID, deviceID uuid.UUID) error {
	_, err := r.db.Pool.Exec(ctx, `
		DELETE FROM peer_discovery WHERE pool_id = $1 AND device_id = $2
	`, poolID, deviceID)
	if err != nil {
		return fmt.Errorf("delete peer discovery: %w", err)
	}
	return nil
}

// DeleteExpired purges all expired peer discovery entries.
func (r *PostgresRepository) DeleteExpired(ctx context.Context, now time.Time) (int64, error) {
	tag, err := r.db.Pool.Exec(ctx, `
		DELETE FROM peer_discovery WHERE expires_at <= $1
	`, now)
	if err != nil {
		return 0, fmt.Errorf("delete expired peer discovery: %w", err)
	}
	return tag.RowsAffected(), nil
}

func scanPeerRecord(row pgx.Row) (PeerRecord, error) {
	var rec PeerRecord
	err := row.Scan(
		&rec.ID,
		&rec.PoolID,
		&rec.DeviceID,
		&rec.UserID,
		&rec.DeviceName,
		&rec.PublicKey,
		&rec.Role,
		&rec.PeerID,
		&rec.Multiaddrs,
		&rec.RelayAddrs,
		&rec.CanCompute,
		&rec.IsController,
		&rec.LastSeenAt,
		&rec.ExpiresAt,
	)
	if err != nil {
		return PeerRecord{}, err
	}
	if rec.RelayAddrs == nil {
		rec.RelayAddrs = []string{}
	}
	rec.LastSeenAt = rec.LastSeenAt.UTC()
	rec.ExpiresAt = rec.ExpiresAt.UTC()
	return rec, nil
}
