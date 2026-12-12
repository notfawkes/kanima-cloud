package credentials

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

var (
	ErrMalformedCredential = errors.New("malformed credential token")
	ErrUnknownKeyID        = errors.New("unknown credential signing key id")
	ErrInvalidSignature    = errors.New("invalid credential signature")
	ErrExpiredCredential   = errors.New("membership credential has expired")
	ErrCredentialNotYet    = errors.New("membership credential is not yet valid")
)

// Validator verifies Ed25519-signed pool membership credentials offline.
type Validator struct {
	keys map[string]ed25519.PublicKey
}

// NewValidator constructs a Validator trusting the provided Ed25519 public keys indexed by KeyID.
func NewValidator(publicKeys ...ed25519.PublicKey) (*Validator, error) {
	keyMap := make(map[string]ed25519.PublicKey, len(publicKeys))
	for _, pub := range publicKeys {
		if len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid Ed25519 public key length: %d", len(pub))
		}
		keyMap[ComputeKeyID(pub)] = pub
	}
	if len(keyMap) == 0 {
		return nil, errors.New("at least one Ed25519 public key is required")
	}
	return &Validator{keys: keyMap}, nil
}

// Verify checks token signature, key ID, and validity timestamps against now.
func (v *Validator) Verify(token string, now time.Time) (Claims, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return Claims{}, ErrMalformedCredential
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Claims{}, ErrMalformedCredential
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return Claims{}, ErrMalformedCredential
	}

	var claims Claims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return Claims{}, ErrMalformedCredential
	}

	if claims.CredentialID == uuid.Nil || claims.PoolID == uuid.Nil || claims.DeviceID == uuid.Nil || claims.UserID == uuid.Nil {
		return Claims{}, ErrMalformedCredential
	}

	pubKey, ok := v.keys[claims.KeyID]
	if !ok {
		return Claims{}, ErrUnknownKeyID
	}

	if !ed25519.Verify(pubKey, []byte(parts[0]), sigBytes) {
		return Claims{}, ErrInvalidSignature
	}

	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !claims.ExpiresAt.After(now) {
		return Claims{}, ErrExpiredCredential
	}
	if claims.IssuedAt.After(now.Add(30 * time.Second)) {
		return Claims{}, ErrCredentialNotYet
	}

	return claims, nil
}
