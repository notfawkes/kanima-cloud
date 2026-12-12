package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"sync"
	"time"
)

type jwkSet struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// JWKSClient fetches, parses, and safely caches public keys from a JWKS endpoint.
type JWKSClient struct {
	url             string
	httpClient      *http.Client
	cacheTTL        time.Duration
	refreshCooldown time.Duration

	mu          sync.RWMutex
	refreshMu   sync.Mutex
	keys        map[string]crypto.PublicKey
	lastFetched time.Time
}

// NewJWKSClient constructs a JWKSClient with safe caching and refresh cooldown defaults.
func NewJWKSClient(jwksURL string, httpClient *http.Client) *JWKSClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &JWKSClient{
		url:             jwksURL,
		httpClient:      httpClient,
		cacheTTL:        15 * time.Minute,
		refreshCooldown: 30 * time.Second,
		keys:            make(map[string]crypto.PublicKey),
	}
}

// GetKey returns the cached public key for kid, refreshing JWKS when expired or unknown (respecting cooldown).
func (c *JWKSClient) GetKey(ctx context.Context, kid string) (crypto.PublicKey, error) {
	if kid == "" {
		return nil, errors.New("missing key id (kid) in JWT header")
	}

	c.mu.RLock()
	key, found := c.keys[kid]
	stale := c.lastFetched.IsZero() || time.Since(c.lastFetched) > c.cacheTTL
	c.mu.RUnlock()

	if found && !stale {
		return key, nil
	}

	if err := c.refreshIfAllowed(ctx, !found); err != nil {
		// If we already have a cached key and refresh merely hit network error, allow grace if not missing.
		if found {
			return key, nil
		}
		return nil, err
	}

	c.mu.RLock()
	key, found = c.keys[kid]
	c.mu.RUnlock()
	if !found {
		return nil, fmt.Errorf("signing key %q not found in JWKS", kid)
	}
	return key, nil
}

func (c *JWKSClient) refreshIfAllowed(ctx context.Context, forceOnUnknown bool) error {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()

	c.mu.RLock()
	last := c.lastFetched
	stale := last.IsZero() || time.Since(last) > c.cacheTTL
	c.mu.RUnlock()

	if !stale && !forceOnUnknown {
		return nil
	}
	if !last.IsZero() && time.Since(last) < c.refreshCooldown {
		if stale {
			return nil
		}
		return errors.New("JWKS refresh cooldown active")
	}

	return c.fetchAndStore(ctx)
}

func (c *JWKSClient) fetchAndStore(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return fmt.Errorf("create JWKS request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("fetch JWKS: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("JWKS endpoint returned status %d", resp.StatusCode)
	}

	var set jwkSet
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return fmt.Errorf("decode JWKS payload: %w", err)
	}

	parsed := make(map[string]crypto.PublicKey, len(set.Keys))
	for _, k := range set.Keys {
		if k.Kid == "" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		pub, err := parseJWK(k)
		if err != nil {
			continue
		}
		parsed[k.Kid] = pub
	}

	if len(parsed) == 0 {
		return errors.New("JWKS response contained no usable signing keys")
	}

	c.mu.Lock()
	c.keys = parsed
	c.lastFetched = time.Now()
	c.mu.Unlock()
	return nil
}

func parseJWK(k jwkKey) (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, err
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return nil, err
		}
		e := 0
		for _, b := range eBytes {
			e = (e << 8) | int(b)
		}
		if e <= 0 {
			return nil, errors.New("invalid RSA exponent")
		}
		return &rsa.PublicKey{
			N: new(big.Int).SetBytes(nBytes),
			E: e,
		}, nil

	case "EC":
		var curve elliptic.Curve
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, fmt.Errorf("unsupported EC curve %q", k.Crv)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return nil, err
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil {
			return nil, err
		}
		x := new(big.Int).SetBytes(xBytes)
		y := new(big.Int).SetBytes(yBytes)
		if !curve.IsOnCurve(x, y) {
			return nil, errors.New("EC point not on curve")
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil

	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, fmt.Errorf("unsupported OKP curve %q", k.Crv)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return nil, err
		}
		if len(xBytes) != ed25519.PublicKeySize {
			return nil, errors.New("invalid Ed25519 key length")
		}
		return ed25519.PublicKey(xBytes), nil

	default:
		return nil, fmt.Errorf("unsupported key type %q", k.Kty)
	}
}
