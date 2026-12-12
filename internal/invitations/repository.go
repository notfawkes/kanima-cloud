package invitations

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/notfawkes/kanima-cloud/internal/database"
	"github.com/notfawkes/kanima-cloud/internal/devices"
	"github.com/notfawkes/kanima-cloud/internal/pools"
)

var (
	ErrInvitationNotFound    = errors.New("invitation not found")
	ErrInvalidJoinCode       = errors.New("invalid join code")
	ErrInvitationExpired     = errors.New("invitation has expired")
	ErrInvitationAlreadyUsed = errors.New("invitation has already been used")
	ErrInvitationRevoked     = errors.New("invitation has been revoked")
	ErrAlreadyPoolMember     = errors.New("device is already a member of this pool")
	ErrValidation            = errors.New("validation failed")
)

const joinCodeAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"

// Invitation represents metadata for a single-use pool join invitation (never holding raw join codes).
type Invitation struct {
	ID               uuid.UUID  `json:"id"`
	PoolID           uuid.UUID  `json:"pool_id"`
	CreatedByUserID  uuid.UUID  `json:"created_by_user_id"`
	RequiresApproval bool       `json:"requires_approval"`
	ExpiresAt        time.Time  `json:"expires_at"`
	UsedAt           *time.Time `json:"used_at,omitempty"`
	UsedByUserID     *uuid.UUID `json:"used_by_user_id,omitempty"`
	UsedByDeviceID   *uuid.UUID `json:"used_by_device_id,omitempty"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
}

// CreateInput holds parameters for generating a pool invitation.
type CreateInput struct {
	TTLSeconds       *int  `json:"ttl_seconds,omitempty"`
	RequiresApproval *bool `json:"requires_approval,omitempty"`
}

// CreatedInvitation returns the invitation metadata along with the one-time raw join code.
type CreatedInvitation struct {
	Invitation Invitation `json:"invitation"`
	JoinCode   string     `json:"join_code"`
}

// RedeemInput contains the join code and target device ID supplied by a joining user.
type RedeemInput struct {
	JoinCode string    `json:"join_code"`
	DeviceID uuid.UUID `json:"device_id"`
}

// Repository defines persistence operations for invitations.
type Repository interface {
	Create(ctx context.Context, inv Invitation, codeHash string) (Invitation, error)
	ListByPool(ctx context.Context, poolID uuid.UUID, limit, offset int) ([]Invitation, int, error)
	Revoke(ctx context.Context, poolID, invitationID uuid.UUID, now time.Time) (Invitation, error)
	Redeem(ctx context.Context, codeHash string, userID, deviceID uuid.UUID, now time.Time) (pools.PoolMember, error)
}

// PostgresRepository stores hashed invitations in PostgreSQL.
type PostgresRepository struct {
	db *database.DB
}

// NewPostgresRepository constructs a PostgresRepository backed by db.
func NewPostgresRepository(db *database.DB) *PostgresRepository {
	return &PostgresRepository{db: db}
}

// Create stores a hashed invitation record.
func (r *PostgresRepository) Create(ctx context.Context, inv Invitation, codeHash string) (Invitation, error) {
	row := r.db.Pool.QueryRow(ctx, `
		INSERT INTO invitations (id, pool_id, created_by_user_id, code_hash, requires_approval, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id, pool_id, created_by_user_id, requires_approval, expires_at, used_at, used_by_user_id, used_by_device_id, revoked_at, created_at
	`, inv.ID, inv.PoolID, inv.CreatedByUserID, codeHash, inv.RequiresApproval, inv.ExpiresAt, inv.CreatedAt)

	created, err := scanInvitation(row)
	if err != nil {
		return Invitation{}, fmt.Errorf("insert invitation: %w", err)
	}
	return created, nil
}

// ListByPool returns invitation metadata for poolID without exposing code hashes.
func (r *PostgresRepository) ListByPool(ctx context.Context, poolID uuid.UUID, limit, offset int) ([]Invitation, int, error) {
	var total int
	if err := r.db.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM invitations WHERE pool_id = $1`, poolID).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count invitations: %w", err)
	}

	rows, err := r.db.Pool.Query(ctx, `
		SELECT id, pool_id, created_by_user_id, requires_approval, expires_at, used_at, used_by_user_id, used_by_device_id, revoked_at, created_at
		FROM invitations
		WHERE pool_id = $1
		ORDER BY created_at DESC, id ASC
		LIMIT $2 OFFSET $3
	`, poolID, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("list invitations: %w", err)
	}
	defer rows.Close()

	list := make([]Invitation, 0)
	for rows.Next() {
		inv, err := scanInvitation(rows)
		if err != nil {
			return nil, 0, fmt.Errorf("scan invitation: %w", err)
		}
		list = append(list, inv)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate invitations: %w", err)
	}
	return list, total, nil
}

// Revoke marks an unused invitation as revoked.
func (r *PostgresRepository) Revoke(ctx context.Context, poolID, invitationID uuid.UUID, now time.Time) (Invitation, error) {
	row := r.db.Pool.QueryRow(ctx, `
		UPDATE invitations
		SET revoked_at = $3
		WHERE id = $1 AND pool_id = $2 AND used_at IS NULL AND revoked_at IS NULL
		RETURNING id, pool_id, created_by_user_id, requires_approval, expires_at, used_at, used_by_user_id, used_by_device_id, revoked_at, created_at
	`, invitationID, poolID, now)

	inv, err := scanInvitation(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Invitation{}, ErrInvitationNotFound
		}
		return Invitation{}, fmt.Errorf("revoke invitation: %w", err)
	}
	return inv, nil
}

// Redeem atomically validates and consumes an invitation by hash and creates or updates pool membership.
func (r *PostgresRepository) Redeem(ctx context.Context, codeHash string, userID, deviceID uuid.UUID, now time.Time) (pools.PoolMember, error) {
	var member pools.PoolMember

	err := r.db.WithTx(ctx, func(tx pgx.Tx) error {
		var invID, poolID uuid.UUID
		var requiresApproval bool
		var expiresAt time.Time
		var usedAt, revokedAt *time.Time

		err := tx.QueryRow(ctx, `
			SELECT id, pool_id, requires_approval, expires_at, used_at, revoked_at
			FROM invitations
			WHERE code_hash = $1
			FOR UPDATE
		`, codeHash).Scan(&invID, &poolID, &requiresApproval, &expiresAt, &usedAt, &revokedAt)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrInvalidJoinCode
			}
			return fmt.Errorf("lock invitation: %w", err)
		}

		if revokedAt != nil {
			return ErrInvitationRevoked
		}
		if usedAt != nil {
			return ErrInvitationAlreadyUsed
		}
		if !expiresAt.After(now) {
			return ErrInvitationExpired
		}

		var maxDevices int
		var poolDeletedAt *time.Time
		if err := tx.QueryRow(ctx, `
			SELECT max_devices, deleted_at FROM pools WHERE id = $1 FOR UPDATE
		`, poolID).Scan(&maxDevices, &poolDeletedAt); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return pools.ErrPoolNotFound
			}
			return fmt.Errorf("lock pool: %w", err)
		}
		if poolDeletedAt != nil {
			return pools.ErrPoolNotFound
		}

		var existingStatus string
		err = tx.QueryRow(ctx, `
			SELECT status FROM pool_members WHERE pool_id = $1 AND device_id = $2
		`, poolID, deviceID).Scan(&existingStatus)
		if err == nil && (existingStatus == pools.StatusActive || existingStatus == pools.StatusPending) {
			return ErrAlreadyPoolMember
		}
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("check existing membership: %w", err)
		}

		status := pools.StatusActive
		if requiresApproval {
			status = pools.StatusPending
		} else {
			var activeCount int
			if err := tx.QueryRow(ctx, `
				SELECT COUNT(*) FROM pool_members WHERE pool_id = $1 AND status = 'active'
			`, poolID).Scan(&activeCount); err != nil {
				return fmt.Errorf("count active members: %w", err)
			}
			if activeCount >= maxDevices {
				return pools.ErrPoolCapacityFull
			}
		}

		if _, err := tx.Exec(ctx, `
			UPDATE invitations
			SET used_at = $2, used_by_user_id = $3, used_by_device_id = $4
			WHERE id = $1
		`, invID, now, userID, deviceID); err != nil {
			return fmt.Errorf("mark invitation used: %w", err)
		}

		if _, err := tx.Exec(ctx, `
			INSERT INTO pool_members (id, pool_id, device_id, user_id, role, status, joined_at, updated_at, revoked_at)
			VALUES ($1, $2, $3, $4, 'worker', $5, $6, $6, NULL)
			ON CONFLICT (pool_id, device_id) DO UPDATE
			SET user_id = EXCLUDED.user_id,
			    role = 'worker',
			    status = EXCLUDED.status,
			    approved_by_user_id = NULL,
			    joined_at = EXCLUDED.joined_at,
			    updated_at = EXCLUDED.updated_at,
			    revoked_at = NULL
		`, uuid.New(), poolID, deviceID, userID, status, now); err != nil {
			return fmt.Errorf("upsert pool member: %w", err)
		}

		row := tx.QueryRow(ctx, `
			SELECT pm.id, pm.pool_id, pm.device_id, pm.user_id,
			       d.name, d.os, d.arch, d.public_key,
			       pm.role, pm.status, pm.approved_by_user_id, pm.joined_at, pm.updated_at, pm.revoked_at
			FROM pool_members pm
			JOIN devices d ON d.id = pm.device_id
			WHERE pm.pool_id = $1 AND pm.device_id = $2
		`, poolID, deviceID)
		member, err = scanPoolMember(row)
		return err
	})

	return member, err
}

// GenerateJoinCode creates a cryptographically random 80-bit join code formatted as KNM-XXXX-XXXX-XXXX-XXXX.
func GenerateJoinCode() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}
	var b strings.Builder
	b.Grow(23)
	b.WriteString("KNM")
	for i := 0; i < 16; i++ {
		if i%4 == 0 {
			b.WriteByte('-')
		}
		b.WriteByte(joinCodeAlphabet[int(raw[i])%len(joinCodeAlphabet)])
	}
	return b.String(), nil
}

// NormalizeAndHashJoinCode normalizes user input and returns its lowercase hex SHA-256 digest.
func NormalizeAndHashJoinCode(code string) (string, error) {
	cleaned := strings.ToUpper(strings.TrimSpace(code))
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	cleaned = strings.ReplaceAll(cleaned, " ", "")
	if len(cleaned) < 12 || len(cleaned) > 64 {
		return "", ErrInvalidJoinCode
	}
	sum := sha256.Sum256([]byte(cleaned))
	return hex.EncodeToString(sum[:]), nil
}

func scanInvitation(row pgx.Row) (Invitation, error) {
	var inv Invitation
	err := row.Scan(
		&inv.ID,
		&inv.PoolID,
		&inv.CreatedByUserID,
		&inv.RequiresApproval,
		&inv.ExpiresAt,
		&inv.UsedAt,
		&inv.UsedByUserID,
		&inv.UsedByDeviceID,
		&inv.RevokedAt,
		&inv.CreatedAt,
	)
	if err != nil {
		return Invitation{}, err
	}
	inv.ExpiresAt = inv.ExpiresAt.UTC()
	inv.CreatedAt = inv.CreatedAt.UTC()
	if inv.UsedAt != nil {
		t := inv.UsedAt.UTC()
		inv.UsedAt = &t
	}
	if inv.RevokedAt != nil {
		t := inv.RevokedAt.UTC()
		inv.RevokedAt = &t
	}
	return inv, nil
}

func scanPoolMember(row pgx.Row) (pools.PoolMember, error) {
	var m pools.PoolMember
	err := row.Scan(
		&m.ID,
		&m.PoolID,
		&m.DeviceID,
		&m.UserID,
		&m.DeviceName,
		&m.OS,
		&m.Arch,
		&m.PublicKey,
		&m.Role,
		&m.Status,
		&m.ApprovedByUserID,
		&m.JoinedAt,
		&m.UpdatedAt,
		&m.RevokedAt,
	)
	if err != nil {
		return pools.PoolMember{}, err
	}
	m.JoinedAt = m.JoinedAt.UTC()
	m.UpdatedAt = m.UpdatedAt.UTC()
	if m.RevokedAt != nil {
		t := m.RevokedAt.UTC()
		m.RevokedAt = &t
	}
	return m, nil
}

// PoolAuthorizer checks pool ownership.
type PoolAuthorizer interface {
	RequireOwner(ctx context.Context, userID, poolID uuid.UUID) (pools.Pool, error)
}

// DeviceValidator verifies device ownership and active status.
type DeviceValidator interface {
	ValidateOwnership(ctx context.Context, userID, deviceID uuid.UUID, allowRevoked bool) (devices.Device, error)
}
