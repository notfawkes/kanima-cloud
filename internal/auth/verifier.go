package auth

import (
	"context"
	"crypto"
	"errors"
	"fmt"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// KeyProvider resolves signing public keys by JWT key ID (kid).
type KeyProvider interface {
	GetKey(ctx context.Context, kid string) (crypto.PublicKey, error)
}

// TokenVerifier validates bearer JWTs and returns the authenticated identity.
type TokenVerifier interface {
	Verify(ctx context.Context, tokenString string) (Identity, error)
}

// Verifier validates Supabase JWT signatures, issuer, audience, expiry, and subject UUID.
type Verifier struct {
	keys     KeyProvider
	issuer   string
	audience string
}

// NewVerifier builds a Verifier configured for the expected Supabase issuer and audience.
func NewVerifier(keys KeyProvider, issuer, audience string) *Verifier {
	return &Verifier{
		keys:     keys,
		issuer:   issuer,
		audience: audience,
	}
}

// Verify parses and validates tokenString and extracts the authenticated user's Identity.
func (v *Verifier) Verify(ctx context.Context, tokenString string) (Identity, error) {
	if tokenString == "" {
		return Identity{}, errors.New("empty token")
	}

	claims := &jwt.RegisteredClaims{}
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{"RS256", "ES256", "EdDSA"}),
		jwt.WithIssuer(v.issuer),
		jwt.WithAudience(v.audience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
	)

	token, err := parser.ParseWithClaims(tokenString, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, errors.New("missing kid header")
		}
		return v.keys.GetKey(ctx, kid)
	})
	if err != nil || !token.Valid {
		return Identity{}, fmt.Errorf("invalid token: %w", err)
	}

	sub, err := claims.GetSubject()
	if err != nil || sub == "" {
		return Identity{}, errors.New("token missing subject claim")
	}

	userID, err := uuid.Parse(sub)
	if err != nil {
		return Identity{}, errors.New("token subject is not a valid UUID")
	}

	return Identity{UserID: userID}, nil
}
