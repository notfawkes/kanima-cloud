package pools

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/notfawkes/kanima-cloud/internal/database"
)

// Repository defines persistence operations for pools and pool memberships.
type Repository interface {
	Create(ctx context.Context, pool Pool, controllerDeviceID *uuid.UUID) (Pool, error)
	GetByID(ctx context.Context, poolID uuid.UUID) (Pool, error)
	ListByUser(ctx context.Context, userID uuid.UUID, params ListParams) ([]Pool, int, error)
	Update(ctx context.Context, poolID uuid.UUID, name, description string, requireApproval bool, maxDevices int) (Pool, error)
	Delete(ctx context.Context, poolID uuid.UUID, now time.Time) error
	GetMember(ctx context.Context, poolID, deviceID uuid.UUID) (PoolMember, error)
	ListMembers(ctx context.Context, poolID uuid.UUID, statusFilter string, limit, offset int) ([]PoolMember, int, error)
	AddOwnedDeviceMember(ctx context.Context, poolID, ownerUserID, deviceID uuid.UUID, role string, now time.Time) (PoolMember, error)
	ApproveMember(ctx context.Context, poolID, deviceID, approverUserID uuid.UUID, now time.Time) (PoolMember, error)
	RemoveMember(ctx context.Context, poolID, deviceID uuid.UUID, now time.Time) (PoolMember, error)
}

// PostgresRepository stores pools and memberships in PostgreSQL.
type PostgresRepository struct {
	db *database.DB
}

// NewPostgresRepository constructs a PostgresRepository backed by db.
func NewPostgresRepository(db *database.DB) *PostgresRepository {
	return &PostgresRepository{db: db}
}

// Create inserts a pool and optionally registers the owner's controller device atomically.
func (r *PostgresRepository) Create(ctx context.Context, pool Pool, controllerDeviceID *uuid.UUID) (Pool, error) {
	var created Pool
	err := r.db.WithTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx,
			`INSERT INTO users (id) VALUES ($1) ON CONFLICT (id) DO NOTHING`,
			pool.OwnerUserID,
		); err != nil {
			return fmt.Errorf("ensure pool owner: %w", err)
		}

		row := tx.QueryRow(ctx, `
			INSERT INTO pools (id, owner_user_id, name, description, require_approval, max_devices, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			RETURNING id, owner_user_id, name, description, require_approval, max_devices, created_at, updated_at, deleted_at
		`, pool.ID, pool.OwnerUserID, pool.Name, pool.Description, pool.RequireApproval, pool.MaxDevices, pool.CreatedAt, pool.UpdatedAt)

		var err error
		created, err = scanPool(row)
		if err != nil {
			return fmt.Errorf("insert pool: %w", err)
		}

		if controllerDeviceID != nil {
			if err := enrollOwnedDeviceTx(ctx, tx, created.ID, created.OwnerUserID, *controllerDeviceID, RoleController, created.MaxDevices, pool.CreatedAt); err != nil {
				return err
			}
		}
		return nil
	})
	return created, err
}

// GetByID fetches an active (non-deleted) pool by ID.
func (r *PostgresRepository) GetByID(ctx context.Context, poolID uuid.UUID) (Pool, error) {
	row := r.db.Pool.QueryRow(ctx, `
		SELECT id, owner_user_id, name, description, require_approval, max_devices, created_at, updated_at, deleted_at
		FROM pools
		WHERE id = $1 AND deleted_at IS NULL
	`, poolID)

	p, err := scanPool(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Pool{}, ErrPoolNotFound
		}
		return Pool{}, fmt.Errorf("get pool: %w", err)
	}
	return p, nil
}

// ListByUser returns non-deleted pools owned by userID or where userID has an active non-revoked device.
func (r *PostgresRepository) ListByUser(ctx context.Context, userID uuid.UUID, params ListParams) ([]Pool, int, error) {
	const whereClause = `
		WHERE p.deleted_at IS NULL AND (
			p.owner_user_id = $1 OR EXISTS (
				SELECT 1
				FROM pool_members pm
				JOIN devices d ON d.id = pm.device_id
				WHERE pm.pool_id = p.id
				  AND pm.user_id = $1
				  AND pm.status = 'active'
				  AND d.revoked_at IS NULL
			)
		)
	`

	var total int
	if err := r.db.Pool.QueryRow(ctx, "SELECT COUNT(*) FROM pools p "+whereClause, userID).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count pools: %w", err)
	}

	rows, err := r.db.Pool.Query(ctx, `
		SELECT p.id, p.owner_user_id, p.name, p.description, p.require_approval, p.max_devices, p.created_at, p.updated_at, p.deleted_at
		FROM pools p
	`+whereClause+`
		ORDER BY p.created_at DESC, p.id ASC
		LIMIT $2 OFFSET $3
	`, userID, params.Limit, params.Offset)
	if err != nil {
		return nil, 0, fmt.Errorf("list pools: %w", err)
	}
	defer rows.Close()

	result := make([]Pool, 0)
	for rows.Next() {
		p, err := scanPool(rows)
		if err != nil {
			return nil, 0, fmt.Errorf("scan pool: %w", err)
		}
		result = append(result, p)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate pools: %w", err)
	}
	return result, total, nil
}

// Update modifies pool metadata on an active pool.
func (r *PostgresRepository) Update(ctx context.Context, poolID uuid.UUID, name, description string, requireApproval bool, maxDevices int) (Pool, error) {
	row := r.db.Pool.QueryRow(ctx, `
		UPDATE pools
		SET name = $2, description = $3, require_approval = $4, max_devices = $5, updated_at = (NOW() AT TIME ZONE 'UTC')
		WHERE id = $1 AND deleted_at IS NULL
		RETURNING id, owner_user_id, name, description, require_approval, max_devices, created_at, updated_at, deleted_at
	`, poolID, name, description, requireApproval, maxDevices)

	p, err := scanPool(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Pool{}, ErrPoolNotFound
		}
		return Pool{}, fmt.Errorf("update pool: %w", err)
	}
	return p, nil
}

// Delete soft-deletes a pool and revokes all associated memberships, invitations, credentials, and discovery records.
func (r *PostgresRepository) Delete(ctx context.Context, poolID uuid.UUID, now time.Time) error {
	return r.db.WithTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE pools
			SET deleted_at = $2, updated_at = $2
			WHERE id = $1 AND deleted_at IS NULL
		`, poolID, now)
		if err != nil {
			return fmt.Errorf("delete pool: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrPoolNotFound
		}

		if _, err := tx.Exec(ctx, `
			UPDATE pool_members
			SET status = 'revoked', revoked_at = $2, updated_at = $2
			WHERE pool_id = $1 AND status <> 'revoked'
		`, poolID, now); err != nil {
			return fmt.Errorf("revoke pool members: %w", err)
		}

		if _, err := tx.Exec(ctx, `
			UPDATE invitations
			SET revoked_at = $2
			WHERE pool_id = $1 AND used_at IS NULL AND revoked_at IS NULL
		`, poolID, now); err != nil {
			return fmt.Errorf("revoke pool invitations: %w", err)
		}

		if _, err := tx.Exec(ctx, `
			UPDATE device_credentials
			SET revoked_at = $2
			WHERE pool_id = $1 AND revoked_at IS NULL
		`, poolID, now); err != nil {
			return fmt.Errorf("revoke pool credentials: %w", err)
		}

		if _, err := tx.Exec(ctx, `
			DELETE FROM peer_discovery WHERE pool_id = $1
		`, poolID); err != nil {
			return fmt.Errorf("delete pool discovery: %w", err)
		}

		return nil
	})
}

// GetMember returns the membership record joined with device metadata for (poolID, deviceID).
func (r *PostgresRepository) GetMember(ctx context.Context, poolID, deviceID uuid.UUID) (PoolMember, error) {
	row := r.db.Pool.QueryRow(ctx, `
		SELECT pm.id, pm.pool_id, pm.device_id, pm.user_id,
		       d.name, d.os, d.arch, d.public_key,
		       pm.role, pm.status, pm.approved_by_user_id, pm.joined_at, pm.updated_at, pm.revoked_at
		FROM pool_members pm
		JOIN devices d ON d.id = pm.device_id
		WHERE pm.pool_id = $1 AND pm.device_id = $2
	`, poolID, deviceID)

	m, err := scanMember(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PoolMember{}, ErrMemberNotFound
		}
		return PoolMember{}, fmt.Errorf("get pool member: %w", err)
	}
	return m, nil
}

// ListMembers returns paginated pool members with optional status filtering.
func (r *PostgresRepository) ListMembers(ctx context.Context, poolID uuid.UUID, statusFilter string, limit, offset int) ([]PoolMember, int, error) {
	whereClause := "WHERE pm.pool_id = $1"
	args := []any{poolID}
	if statusFilter != "" {
		whereClause += " AND pm.status = $2"
		args = append(args, statusFilter)
	} else {
		whereClause += " AND pm.status <> 'revoked'"
	}

	var total int
	if err := r.db.Pool.QueryRow(ctx, "SELECT COUNT(*) FROM pool_members pm "+whereClause, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count pool members: %w", err)
	}

	limitPlaceholder := fmt.Sprintf("$%d", len(args)+1)
	offsetPlaceholder := fmt.Sprintf("$%d", len(args)+2)
	args = append(args, limit, offset)

	rows, err := r.db.Pool.Query(ctx, `
		SELECT pm.id, pm.pool_id, pm.device_id, pm.user_id,
		       d.name, d.os, d.arch, d.public_key,
		       pm.role, pm.status, pm.approved_by_user_id, pm.joined_at, pm.updated_at, pm.revoked_at
		FROM pool_members pm
		JOIN devices d ON d.id = pm.device_id
	`+whereClause+`
		ORDER BY pm.joined_at ASC, pm.id ASC
		LIMIT `+limitPlaceholder+` OFFSET `+offsetPlaceholder, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("list pool members: %w", err)
	}
	defer rows.Close()

	members := make([]PoolMember, 0)
	for rows.Next() {
		m, err := scanMember(rows)
		if err != nil {
			return nil, 0, fmt.Errorf("scan pool member: %w", err)
		}
		members = append(members, m)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate pool members: %w", err)
	}
	return members, total, nil
}

// AddOwnedDeviceMember enrolls a device owned by the pool owner directly as active.
func (r *PostgresRepository) AddOwnedDeviceMember(ctx context.Context, poolID, ownerUserID, deviceID uuid.UUID, role string, now time.Time) (PoolMember, error) {
	var member PoolMember
	err := r.db.WithTx(ctx, func(tx pgx.Tx) error {
		var maxDevices int
		var poolOwner uuid.UUID
		if err := tx.QueryRow(ctx, `
			SELECT owner_user_id, max_devices FROM pools WHERE id = $1 AND deleted_at IS NULL FOR UPDATE
		`, poolID).Scan(&poolOwner, &maxDevices); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrPoolNotFound
			}
			return fmt.Errorf("lock pool: %w", err)
		}
		if poolOwner != ownerUserID {
			return ErrForbidden
		}
		if err := enrollOwnedDeviceTx(ctx, tx, poolID, ownerUserID, deviceID, role, maxDevices, now); err != nil {
			return err
		}
		row := tx.QueryRow(ctx, `
			SELECT pm.id, pm.pool_id, pm.device_id, pm.user_id,
			       d.name, d.os, d.arch, d.public_key,
			       pm.role, pm.status, pm.approved_by_user_id, pm.joined_at, pm.updated_at, pm.revoked_at
			FROM pool_members pm
			JOIN devices d ON d.id = pm.device_id
			WHERE pm.pool_id = $1 AND pm.device_id = $2
		`, poolID, deviceID)
		var err error
		member, err = scanMember(row)
		return err
	})
	return member, err
}

// ApproveMember transitions a pending device membership to active after verifying capacity and device status.
func (r *PostgresRepository) ApproveMember(ctx context.Context, poolID, deviceID, approverUserID uuid.UUID, now time.Time) (PoolMember, error) {
	var approved PoolMember
	err := r.db.WithTx(ctx, func(tx pgx.Tx) error {
		var maxDevices int
		if err := tx.QueryRow(ctx, `
			SELECT max_devices FROM pools WHERE id = $1 AND deleted_at IS NULL FOR UPDATE
		`, poolID).Scan(&maxDevices); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrPoolNotFound
			}
			return fmt.Errorf("lock pool: %w", err)
		}

		var revokedAt *time.Time
		if err := tx.QueryRow(ctx, `SELECT revoked_at FROM devices WHERE id = $1`, deviceID).Scan(&revokedAt); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrMemberNotFound
			}
			return fmt.Errorf("check device: %w", err)
		}
		if revokedAt != nil {
			return ErrDeviceRevoked
		}

		var activeCount int
		if err := tx.QueryRow(ctx, `
			SELECT COUNT(*) FROM pool_members WHERE pool_id = $1 AND status = 'active'
		`, poolID).Scan(&activeCount); err != nil {
			return fmt.Errorf("count active members: %w", err)
		}
		if activeCount >= maxDevices {
			return ErrPoolCapacityFull
		}

		tag, err := tx.Exec(ctx, `
			UPDATE pool_members
			SET status = 'active', approved_by_user_id = $3, updated_at = $4, revoked_at = NULL
			WHERE pool_id = $1 AND device_id = $2 AND status = 'pending'
		`, poolID, deviceID, approverUserID, now)
		if err != nil {
			return fmt.Errorf("approve member: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrMemberNotFound
		}

		row := tx.QueryRow(ctx, `
			SELECT pm.id, pm.pool_id, pm.device_id, pm.user_id,
			       d.name, d.os, d.arch, d.public_key,
			       pm.role, pm.status, pm.approved_by_user_id, pm.joined_at, pm.updated_at, pm.revoked_at
			FROM pool_members pm
			JOIN devices d ON d.id = pm.device_id
			WHERE pm.pool_id = $1 AND pm.device_id = $2
		`, poolID, deviceID)
		approved, err = scanMember(row)
		return err
	})
	return approved, err
}

// RemoveMember revokes a device's membership in a pool and cleans up credentials and discovery records.
func (r *PostgresRepository) RemoveMember(ctx context.Context, poolID, deviceID uuid.UUID, now time.Time) (PoolMember, error) {
	var removed PoolMember
	err := r.db.WithTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE pool_members
			SET status = 'revoked', revoked_at = $3, updated_at = $3
			WHERE pool_id = $1 AND device_id = $2 AND status <> 'revoked'
		`, poolID, deviceID, now)
		if err != nil {
			return fmt.Errorf("revoke member: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrMemberNotFound
		}

		if _, err := tx.Exec(ctx, `
			UPDATE device_credentials
			SET revoked_at = $3
			WHERE pool_id = $1 AND device_id = $2 AND revoked_at IS NULL
		`, poolID, deviceID, now); err != nil {
			return fmt.Errorf("revoke member credentials: %w", err)
		}

		if _, err := tx.Exec(ctx, `
			DELETE FROM peer_discovery WHERE pool_id = $1 AND device_id = $2
		`, poolID, deviceID); err != nil {
			return fmt.Errorf("delete member discovery: %w", err)
		}

		row := tx.QueryRow(ctx, `
			SELECT pm.id, pm.pool_id, pm.device_id, pm.user_id,
			       d.name, d.os, d.arch, d.public_key,
			       pm.role, pm.status, pm.approved_by_user_id, pm.joined_at, pm.updated_at, pm.revoked_at
			FROM pool_members pm
			JOIN devices d ON d.id = pm.device_id
			WHERE pm.pool_id = $1 AND pm.device_id = $2
		`, poolID, deviceID)
		removed, err = scanMember(row)
		return err
	})
	return removed, err
}

func enrollOwnedDeviceTx(ctx context.Context, tx pgx.Tx, poolID, ownerUserID, deviceID uuid.UUID, role string, maxDevices int, now time.Time) error {
	var devUserID uuid.UUID
	var revokedAt *time.Time
	if err := tx.QueryRow(ctx, `
		SELECT user_id, revoked_at FROM devices WHERE id = $1
	`, deviceID).Scan(&devUserID, &revokedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDeviceNotOwned
		}
		return fmt.Errorf("lookup device: %w", err)
	}
	if devUserID != ownerUserID {
		return ErrDeviceNotOwned
	}
	if revokedAt != nil {
		return ErrDeviceRevoked
	}

	var activeCount int
	if err := tx.QueryRow(ctx, `
		SELECT COUNT(*) FROM pool_members WHERE pool_id = $1 AND status = 'active' AND device_id <> $2
	`, poolID, deviceID).Scan(&activeCount); err != nil {
		return fmt.Errorf("count active members: %w", err)
	}
	if activeCount >= maxDevices {
		return ErrPoolCapacityFull
	}

	_, err := tx.Exec(ctx, `
		INSERT INTO pool_members (id, pool_id, device_id, user_id, role, status, approved_by_user_id, joined_at, updated_at, revoked_at)
		VALUES ($1, $2, $3, $4, $5, 'active', $4, $6, $6, NULL)
		ON CONFLICT (pool_id, device_id) DO UPDATE
		SET role = EXCLUDED.role,
		    status = 'active',
		    approved_by_user_id = EXCLUDED.approved_by_user_id,
		    updated_at = EXCLUDED.updated_at,
		    revoked_at = NULL
	`, uuid.New(), poolID, deviceID, ownerUserID, role, now)
	if err != nil {
		return fmt.Errorf("enroll device member: %w", err)
	}
	return nil
}

func scanPool(row pgx.Row) (Pool, error) {
	var p Pool
	err := row.Scan(
		&p.ID,
		&p.OwnerUserID,
		&p.Name,
		&p.Description,
		&p.RequireApproval,
		&p.MaxDevices,
		&p.CreatedAt,
		&p.UpdatedAt,
		&p.DeletedAt,
	)
	if err != nil {
		return Pool{}, err
	}
	p.CreatedAt = p.CreatedAt.UTC()
	p.UpdatedAt = p.UpdatedAt.UTC()
	if p.DeletedAt != nil {
		t := p.DeletedAt.UTC()
		p.DeletedAt = &t
	}
	return p, nil
}

func scanMember(row pgx.Row) (PoolMember, error) {
	var m PoolMember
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
		return PoolMember{}, err
	}
	m.JoinedAt = m.JoinedAt.UTC()
	m.UpdatedAt = m.UpdatedAt.UTC()
	if m.RevokedAt != nil {
		t := m.RevokedAt.UTC()
		m.RevokedAt = &t
	}
	return m, nil
}
