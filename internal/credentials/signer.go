package credentials

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/notfawkes/kanima-cloud/internal/database"
	"github.com/notfawkes/kanima-cloud/internal/devices"
	"github.com/notfawkes/kanima-cloud/internal/pools"
)

var (
	ErrInvalidSigningKey = errors.New("invalid Ed25519 signing key")
	ErrValidation        = errors.New("validation failed")
)

// Claims represents the payload inside a short-lived signed pool membership credential.
type Claims struct {
	CredentialID    uuid.UUID `json:"credential_id"`
	PoolID          uuid.UUID `json:"pool_id"`
	DeviceID        uuid.UUID `json:"device_id"`
	UserID          uuid.UUID `json:"user_id"`
	DevicePublicKey string    `json:"device_public_key"`
	Role            string    `json:"role"`
	KeyID           string    `json:"key_id"`
	IssuedAt        time.Time `json:"issued_at"`
	ExpiresAt       time.Time `json:"expires_at"`
}

// IssuedCredential bundles the compact Ed25519-signed token and its decoded claims.
type IssuedCredential struct {
	Token  string `json:"token"`
	Claims Claims `json:"claims"`
}

// IssueRequest identifies the device requesting a pool membership credential.
type IssueRequest struct {
	DeviceID uuid.UUID `json:"device_id"`
}

// PublicKeyInfo describes a public signing key advertised for offline credential verification.
type PublicKeyInfo struct {
	KeyID     string `json:"key_id"`
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"public_key"`
	Primary   bool   `json:"primary"`
}

// MembershipAuthorizer verifies device ownership, device status, pool existence, and active membership.
type MembershipAuthorizer interface {
	AuthorizeDeviceMember(ctx context.Context, userID, poolID, deviceID uuid.UUID) (pools.Pool, pools.PoolMember, devices.Device, error)
}

// Store records issued credential metadata (never storing private keys).
type Store interface {
	SaveMetadata(ctx context.Context, c Claims) error
}

// PostgresStore persists issued credential metadata in PostgreSQL.
type PostgresStore struct {
	db *database.DB
}

// NewPostgresStore constructs a PostgresStore backed by db.
func NewPostgresStore(db *database.DB) *PostgresStore {
	return &PostgresStore{db: db}
}

// SaveMetadata inserts a credential metadata row into device_credentials.
func (s *PostgresStore) SaveMetadata(ctx context.Context, c Claims) error {
	_, err := s.db.Pool.Exec(ctx, `
		INSERT INTO device_credentials (id, pool_id, device_id, user_id, role, key_id, issued_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`, c.CredentialID, c.PoolID, c.DeviceID, c.UserID, c.Role, c.KeyID, c.IssuedAt, c.ExpiresAt)
	if err != nil {
		return fmt.Errorf("record device credential: %w", err)
	}
	return nil
}

// Signer signs short-lived pool membership credentials using Ed25519.
type Signer struct {
	privKey    ed25519.PrivateKey
	pubKey     ed25519.PublicKey
	keyID      string
	extraKeys  []ed25519.PublicKey
	ttl        time.Duration
	authorizer MembershipAuthorizer
	store      Store
	nowFn      func() time.Time
}

// NewSigner creates a Signer from an Ed25519 private key and optional additional verification public keys.
func NewSigner(
	privKey ed25519.PrivateKey,
	extraPubKeys []ed25519.PublicKey,
	ttl time.Duration,
	authorizer MembershipAuthorizer,
	store Store,
) (*Signer, error) {
	if len(privKey) != ed25519.PrivateKeySize {
		return nil, ErrInvalidSigningKey
	}
	pub, ok := privKey.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, ErrInvalidSigningKey
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}

	return &Signer{
		privKey:    privKey,
		pubKey:     pub,
		keyID:      ComputeKeyID(pub),
		extraKeys:  extraPubKeys,
		ttl:        ttl,
		authorizer: authorizer,
		store:      store,
		nowFn:      func() time.Time { return time.Now().UTC() },
	}, nil
}

// Issue authorizes the device's active pool membership and issues a signed membership credential.
func (s *Signer) Issue(ctx context.Context, userID, poolID, deviceID uuid.UUID) (IssuedCredential, error) {
	if s.authorizer == nil {
		return IssuedCredential{}, errors.New("membership authorizer is not configured")
	}

	pool, member, dev, err := s.authorizer.AuthorizeDeviceMember(ctx, userID, poolID, deviceID)
	if err != nil {
		return IssuedCredential{}, err
	}

	now := s.nowFn()
	claims := Claims{
		CredentialID:    uuid.New(),
		PoolID:          pool.ID,
		DeviceID:        member.DeviceID,
		UserID:          userID,
		DevicePublicKey: dev.PublicKey,
		Role:            member.Role,
		KeyID:           s.keyID,
		IssuedAt:        now,
		ExpiresAt:       now.Add(s.ttl),
	}

	token, err := s.SignClaims(claims)
	if err != nil {
		return IssuedCredential{}, err
	}

	if s.store != nil {
		if err := s.store.SaveMetadata(ctx, claims); err != nil {
			return IssuedCredential{}, err
		}
	}

	return IssuedCredential{
		Token:  token,
		Claims: claims,
	}, nil
}

// SignClaims serializes and signs claims using Ed25519 in `<base64url_payload>.<base64url_signature>` format.
func (s *Signer) SignClaims(claims Claims) (string, error) {
	if claims.KeyID == "" {
		claims.KeyID = s.keyID
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal credential claims: %w", err)
	}
	encodedPayload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	sig := ed25519.Sign(s.privKey, []byte(encodedPayload))
	encodedSig := base64.RawURLEncoding.EncodeToString(sig)
	return encodedPayload + "." + encodedSig, nil
}

// PublicKeys returns the primary signing key and any configured rotation keys.
func (s *Signer) PublicKeys() []PublicKeyInfo {
	keys := []PublicKeyInfo{
		{
			KeyID:     s.keyID,
			Algorithm: "Ed25519",
			PublicKey: base64.StdEncoding.EncodeToString(s.pubKey),
			Primary:   true,
		},
	}
	for _, k := range s.extraKeys {
		kid := ComputeKeyID(k)
		if kid == s.keyID {
			continue
		}
		keys = append(keys, PublicKeyInfo{
			KeyID:     kid,
			Algorithm: "Ed25519",
			PublicKey: base64.StdEncoding.EncodeToString(k),
			Primary:   false,
		})
	}
	return keys
}

// ComputeKeyID computes the stable 16-hex-char fingerprint for an Ed25519 public key.
func ComputeKeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}
