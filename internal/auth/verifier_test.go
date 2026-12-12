package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

func rsaToJWK(kid string, pub *rsa.PublicKey) jwkKey {
	eBytes := big.NewInt(int64(pub.E)).Bytes()
	return jwkKey{
		Kty: "RSA",
		Kid: kid,
		Use: "sig",
		Alg: "RS256",
		N:   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(eBytes),
	}
}

func ecToJWK(kid string, pub *ecdsa.PublicKey) jwkKey {
	return jwkKey{
		Kty: "EC",
		Kid: kid,
		Use: "sig",
		Alg: "ES256",
		Crv: "P-256",
		X:   base64.RawURLEncoding.EncodeToString(pub.X.Bytes()),
		Y:   base64.RawURLEncoding.EncodeToString(pub.Y.Bytes()),
	}
}

func edToJWK(kid string, pub ed25519.PublicKey) jwkKey {
	return jwkKey{
		Kty: "OKP",
		Kid: kid,
		Use: "sig",
		Alg: "EdDSA",
		Crv: "Ed25519",
		X:   base64.RawURLEncoding.EncodeToString(pub),
	}
}

func signToken(t *testing.T, method jwt.SigningMethod, kid string, key any, claims jwt.RegisteredClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(method, claims)
	if kid != "" {
		tok.Header["kid"] = kid
	}
	signed, err := tok.SignedString(key)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return signed
}

func TestVerifierWithJWKSAlgorithmsAndErrors(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ec key: %v", err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed key: %v", err)
	}

	var fetchCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetchCount.Add(1)
		_ = json.NewEncoder(w).Encode(jwkSet{
			Keys: []jwkKey{
				rsaToJWK("rsa-1", &rsaKey.PublicKey),
				ecToJWK("ec-1", &ecKey.PublicKey),
				edToJWK("ed-1", edPub),
			},
		})
	}))
	defer srv.Close()

	jwks := NewJWKSClient(srv.URL, srv.Client())
	issuer := "https://project.supabase.co/auth/v1"
	audience := "authenticated"
	verifier := NewVerifier(jwks, issuer, audience)

	userID := uuid.New()
	now := time.Now().UTC()
	validClaims := jwt.RegisteredClaims{
		Issuer:    issuer,
		Subject:   userID.String(),
		Audience:  jwt.ClaimStrings{audience},
		IssuedAt:  jwt.NewNumericDate(now.Add(-1 * time.Minute)),
		ExpiresAt: jwt.NewNumericDate(now.Add(15 * time.Minute)),
	}

	t.Run("valid RS256, ES256, and EdDSA tokens use cached JWKS", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			method jwt.SigningMethod
			kid    string
			key    any
		}{
			{"RS256", jwt.SigningMethodRS256, "rsa-1", rsaKey},
			{"ES256", jwt.SigningMethodES256, "ec-1", ecKey},
			{"EdDSA", jwt.SigningMethodEdDSA, "ed-1", edPriv},
		} {
			tok := signToken(t, tc.method, tc.kid, tc.key, validClaims)
			id, err := verifier.Verify(context.Background(), tok)
			if err != nil {
				t.Fatalf("%s failed: %v", tc.name, err)
			}
			if id.UserID != userID {
				t.Fatalf("%s expected userID %s, got %s", tc.name, userID, id.UserID)
			}
		}
		if got := fetchCount.Load(); got != 1 {
			t.Fatalf("expected JWKS to be cached (1 fetch), got %d fetches", got)
		}
	})

	t.Run("expired JWT rejected", func(t *testing.T) {
		expired := validClaims
		expired.ExpiresAt = jwt.NewNumericDate(now.Add(-2 * time.Minute))
		tok := signToken(t, jwt.SigningMethodEdDSA, "ed-1", edPriv, expired)
		if _, err := verifier.Verify(context.Background(), tok); err == nil {
			t.Fatal("expected expired token to be rejected")
		}
	})

	t.Run("invalid malformed JWT rejected", func(t *testing.T) {
		if _, err := verifier.Verify(context.Background(), "not.a.valid.jwt"); err == nil {
			t.Fatal("expected malformed token to be rejected")
		}
	})

	t.Run("wrong issuer rejected", func(t *testing.T) {
		bad := validClaims
		bad.Issuer = "https://evil.example.com"
		tok := signToken(t, jwt.SigningMethodEdDSA, "ed-1", edPriv, bad)
		if _, err := verifier.Verify(context.Background(), tok); err == nil {
			t.Fatal("expected wrong issuer to be rejected")
		}
	})

	t.Run("wrong audience rejected", func(t *testing.T) {
		bad := validClaims
		bad.Audience = jwt.ClaimStrings{"service_role"}
		tok := signToken(t, jwt.SigningMethodEdDSA, "ed-1", edPriv, bad)
		if _, err := verifier.Verify(context.Background(), tok); err == nil {
			t.Fatal("expected wrong audience to be rejected")
		}
	})

	t.Run("HS256 algorithm confusion rejected", func(t *testing.T) {
		tok := signToken(t, jwt.SigningMethodHS256, "ed-1", []byte("secret"), validClaims)
		if _, err := verifier.Verify(context.Background(), tok); err == nil {
			t.Fatal("expected HS256 token to be rejected")
		}
	})
}

func TestAuthMiddleware(t *testing.T) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed key: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jwkSet{Keys: []jwkKey{edToJWK("ed-1", edPub)}})
	}))
	defer srv.Close()

	verifier := NewVerifier(NewJWKSClient(srv.URL, srv.Client()), "https://iss", "authenticated")
	userID := uuid.New()

	protected := Middleware(verifier)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := IdentityFromContext(r.Context())
		if !ok || id.UserID != userID {
			t.Fatalf("expected user identity in context")
		}
		w.WriteHeader(http.StatusOK)
	}))

	t.Run("missing header returns 401", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/devices", nil)
		rec := httptest.NewRecorder()
		protected.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", rec.Code)
		}
	})

	t.Run("valid bearer token succeeds", func(t *testing.T) {
		now := time.Now().UTC()
		tok := signToken(t, jwt.SigningMethodEdDSA, "ed-1", edPriv, jwt.RegisteredClaims{
			Issuer:    "https://iss",
			Subject:   userID.String(),
			Audience:  jwt.ClaimStrings{"authenticated"},
			IssuedAt:  jwt.NewNumericDate(now.Add(-time.Minute)),
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
		})
		req := httptest.NewRequest(http.MethodGet, "/api/v1/devices", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		protected.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
	})
}
