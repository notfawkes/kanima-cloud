package devices

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/notfawkes/kanima-cloud/internal/database"
)

// Repository defines persistence operations for devices.
type Repository interface {
	Create(ctx context.Context, dev Device) (Device, error)
	GetByID(ctx context.Context, deviceID uuid.UUID) (Device, error)
	ListByUser(ctx context.Context, userID uuid.UUID, params ListParams) ([]Device, int, error)
	Update(ctx context.Context, deviceID uuid.UUID, name, osName, arch string) (Device, error)
	Revoke(ctx context.Context, deviceID uuid.UUID, now time.Time) (Device, error)
}

// PostgresRepository stores device metadata in PostgreSQL.
type PostgresRepository struct {
	db *database.DB
}

// NewPostgresRepository constructs a PostgresRepository backed by db.
func NewPostgresRepository(db *database.DB) *PostgresRepository {
	return &PostgresRepository{db: db}
}

// Create inserts a user record if absent and registers a new device inside a transaction.
func (r *PostgresRepository) Create(ctx context.Context, dev Device) (Device, error) {
	var created Device
	err := r.db.WithTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx,
			`INSERT INTO users (id) VALUES ($1) ON CONFLICT (id) DO NOTHING`,
			dev.UserID,
		); err != nil {
			return fmt.Errorf("ensure user: %w", err)
		}

		row := tx.QueryRow(ctx, `
			INSERT INTO devices (id, user_id, name, os, arch, public_key, registered_at, last_seen_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			RETURNING id, user_id, name, os, arch, public_key, registered_at, last_seen_at, revoked_at, updated_at
		`, dev.ID, dev.UserID, dev.Name, dev.OS, dev.Arch, dev.PublicKey, dev.RegisteredAt, dev.LastSeenAt, dev.UpdatedAt)

		var err error
		created, err = scanDevice(row)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return ErrDuplicatePublicKey
			}
			return fmt.Errorf("insert device: %w", err)
		}
		return nil
	})
	return created, err
}

// GetByID fetches a single device by its UUID.
func (r *PostgresRepository) GetByID(ctx context.Context, deviceID uuid.UUID) (Device, error) {
	row := r.db.Pool.QueryRow(ctx, `
		SELECT id, user_id, name, os, arch, public_key, registered_at, last_seen_at, revoked_at, updated_at
		FROM devices
		WHERE id = $1
	`, deviceID)

	dev, err := scanDevice(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Device{}, ErrDeviceNotFound
		}
		return Device{}, fmt.Errorf("get device: %w", err)
	}
	return dev, nil
}

// ListByUser returns paginated devices belonging to userID.
func (r *PostgresRepository) ListByUser(ctx context.Context, userID uuid.UUID, params ListParams) ([]Device, int, error) {
	var whereClause string
	if params.IncludeRevoked {
		whereClause = "WHERE user_id = $1"
	} else {
		whereClause = "WHERE user_id = $1 AND revoked_at IS NULL"
	}

	var total int
	countSQL := "SELECT COUNT(*) FROM devices " + whereClause
	if err := r.db.Pool.QueryRow(ctx, countSQL, userID).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count user devices: %w", err)
	}

	listSQL := `
		SELECT id, user_id, name, os, arch, public_key, registered_at, last_seen_at, revoked_at, updated_at
		FROM devices ` + whereClause + `
		ORDER BY registered_at DESC, id ASC
		LIMIT $2 OFFSET $3
	`
	rows, err := r.db.Pool.Query(ctx, listSQL, userID, params.Limit, params.Offset)
	if err != nil {
		return nil, 0, fmt.Errorf("list user devices: %w", err)
	}
	defer rows.Close()

	devices := make([]Device, 0)
	for rows.Next() {
		dev, err := scanDevice(rows)
		if err != nil {
			return nil, 0, fmt.Errorf("scan device: %w", err)
		}
		devices = append(devices, dev)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate devices: %w", err)
	}
	return devices, total, nil
}

// Update updates mutable metadata fields on an active device.
func (r *PostgresRepository) Update(ctx context.Context, deviceID uuid.UUID, name, osName, arch string) (Device, error) {
	row := r.db.Pool.QueryRow(ctx, `
		UPDATE devices
		SET name = $2, os = $3, arch = $4, updated_at = (NOW() AT TIME ZONE 'UTC')
		WHERE id = $1 AND revoked_at IS NULL
		RETURNING id, user_id, name, os, arch, public_key, registered_at, last_seen_at, revoked_at, updated_at
	`, deviceID, name, osName, arch)

	dev, err := scanDevice(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Device{}, ErrDeviceRevoked
		}
		return Device{}, fmt.Errorf("update device: %w", err)
	}
	return dev, nil
}

// Revoke marks the device revoked and revokes its memberships, credentials, and discovery records atomically.
func (r *PostgresRepository) Revoke(ctx context.Context, deviceID uuid.UUID, now time.Time) (Device, error) {
	var revoked Device
	err := r.db.WithTx(ctx, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			UPDATE devices
			SET revoked_at = $2, updated_at = $2
			WHERE id = $1 AND revoked_at IS NULL
			RETURNING id, user_id, name, os, arch, public_key, registered_at, last_seen_at, revoked_at, updated_at
		`, deviceID, now)

		var err error
		revoked, err = scanDevice(row)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrDeviceRevoked
			}
			return fmt.Errorf("revoke device: %w", err)
		}

		if _, err := tx.Exec(ctx, `
			UPDATE pool_members
			SET status = 'revoked', revoked_at = $2, updated_at = $2
			WHERE device_id = $1 AND status <> 'revoked'
		`, deviceID, now); err != nil {
			return fmt.Errorf("revoke device memberships: %w", err)
		}

		if _, err := tx.Exec(ctx, `
			UPDATE device_credentials
			SET revoked_at = $2
			WHERE device_id = $1 AND revoked_at IS NULL
		`, deviceID, now); err != nil {
			return fmt.Errorf("revoke device credentials: %w", err)
		}

		if _, err := tx.Exec(ctx, `
			DELETE FROM peer_discovery WHERE device_id = $1
		`, deviceID); err != nil {
			return fmt.Errorf("delete device discovery entries: %w", err)
		}

		return nil
	})
	return revoked, err
}

func scanDevice(row pgx.Row) (Device, error) {
	var d Device
	err := row.Scan(
		&d.ID,
		&d.UserID,
		&d.Name,
		&d.OS,
		&d.Arch,
		&d.PublicKey,
		&d.RegisteredAt,
		&d.LastSeenAt,
		&d.RevokedAt,
		&d.UpdatedAt,
	)
	if err != nil {
		return Device{}, err
	}
	d.RegisteredAt = d.RegisteredAt.UTC()
	d.LastSeenAt = d.LastSeenAt.UTC()
	d.UpdatedAt = d.UpdatedAt.UTC()
	if d.RevokedAt != nil {
		t := d.RevokedAt.UTC()
		d.RevokedAt = &t
		d.Revoked = true
	}
	return d, nil
}

func isValidPublicKeyString(pk string) bool {
	if len(pk) < 16 || len(pk) > 256 {
		return false
	}
	upper := strings.ToUpper(pk)
	if strings.Contains(upper, "PRIVATE KEY") {
		return false
	}
	for _, r := range pk {
		if r <= 0x20 || r >= 0x7f {
			return false
		}
	}
	return true
}
