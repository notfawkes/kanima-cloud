package config

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds validated application configuration loaded from environment variables.
type Config struct {
	AppEnv                  string
	AppPort                 int
	LogLevel                slog.Level
	SupabaseURL             string
	SupabaseJWTIssuer       string
	SupabaseJWKSURL         string
	SupabaseJWTAudience     string
	DatabaseURL             string
	JoinCodeTTL             time.Duration
	DeviceTokenTTL          time.Duration
	DiscoveryDefaultTTL     time.Duration
	SigningPrivateKey       ed25519.PrivateKey
	AdditionalPublicKeys    []ed25519.PublicKey
	RelayEnabled            bool
	RelayPublicAddr         string
	CORSAllowedOrigins      []string
	RateLimitRequests       int
	RateLimitWindow         time.Duration
	InviteRateLimitRequests int
	InviteRateLimitWindow   time.Duration
	MaxRequestBodyBytes     int64
}

// Load reads configuration from environment variables and validates all constraints.
func Load() (*Config, error) {
	return LoadFromLookup(os.LookupEnv)
}

// LoadFromLookup reads configuration using the provided lookup function, enabling deterministic testing.
func LoadFromLookup(lookup func(string) (string, bool)) (*Config, error) {
	var errs []string

	get := func(key string) string {
		val, _ := lookup(key)
		return strings.TrimSpace(val)
	}

	appEnv := strings.ToLower(get("APP_ENV"))
	if appEnv == "" {
		appEnv = "development"
	}
	switch appEnv {
	case "development", "staging", "production", "test":
	default:
		errs = append(errs, "APP_ENV must be one of development, staging, production, test")
	}

	appPort := 8080
	if raw := get("APP_PORT"); raw != "" {
		p, err := strconv.Atoi(raw)
		if err != nil || p < 1 || p > 65535 {
			errs = append(errs, "APP_PORT must be an integer between 1 and 65535")
		} else {
			appPort = p
		}
	}

	logLevel := slog.LevelInfo
	if raw := strings.ToLower(get("LOG_LEVEL")); raw != "" {
		switch raw {
		case "debug":
			logLevel = slog.LevelDebug
		case "info":
			logLevel = slog.LevelInfo
		case "warn", "warning":
			logLevel = slog.LevelWarn
		case "error":
			logLevel = slog.LevelError
		default:
			errs = append(errs, "LOG_LEVEL must be one of debug, info, warn, error")
		}
	}

	supabaseURL := get("SUPABASE_URL")
	if err := validateHTTPURL("SUPABASE_URL", supabaseURL); err != nil {
		errs = append(errs, err.Error())
	}

	jwtIssuer := get("SUPABASE_JWT_ISSUER")
	if jwtIssuer == "" {
		errs = append(errs, "SUPABASE_JWT_ISSUER is required")
	} else if u, err := url.Parse(jwtIssuer); err != nil || u.Scheme == "" || u.Host == "" {
		errs = append(errs, "SUPABASE_JWT_ISSUER must be a valid URL")
	}

	jwksURL := get("SUPABASE_JWKS_URL")
	if err := validateHTTPURL("SUPABASE_JWKS_URL", jwksURL); err != nil {
		errs = append(errs, err.Error())
	}

	jwtAudience := get("SUPABASE_JWT_AUDIENCE")
	if jwtAudience == "" {
		jwtAudience = "authenticated"
	}

	databaseURL := get("DATABASE_URL")
	if databaseURL == "" {
		errs = append(errs, "DATABASE_URL is required")
	} else if u, err := url.Parse(databaseURL); err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Host == "" {
		errs = append(errs, "DATABASE_URL must be a valid postgres:// or postgresql:// connection URL")
	}

	joinCodeTTLSeconds := 300
	if raw := get("JOIN_CODE_TTL_SECONDS"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 30 || v > 3600 {
			errs = append(errs, "JOIN_CODE_TTL_SECONDS must be between 30 and 3600")
		} else {
			joinCodeTTLSeconds = v
		}
	}

	deviceTokenTTLHours := 24
	if raw := get("DEVICE_TOKEN_TTL_HOURS"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > 168 {
			errs = append(errs, "DEVICE_TOKEN_TTL_HOURS must be between 1 and 168")
		} else {
			deviceTokenTTLHours = v
		}
	}

	discoveryTTLSeconds := 120
	if raw := get("DISCOVERY_TTL_SECONDS"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 30 || v > 600 {
			errs = append(errs, "DISCOVERY_TTL_SECONDS must be between 30 and 600")
		} else {
			discoveryTTLSeconds = v
		}
	}

	signingKey, err := parseEd25519PrivateKey(get("KANIMA_SIGNING_PRIVATE_KEY"))
	if err != nil {
		errs = append(errs, err.Error())
	}

	var additionalPubKeys []ed25519.PublicKey
	if raw := get("KANIMA_SIGNING_ADDITIONAL_PUBLIC_KEYS"); raw != "" {
		for _, item := range strings.Split(raw, ",") {
			trimmed := strings.TrimSpace(item)
			if trimmed == "" {
				continue
			}
			pk, err := parseEd25519PublicKey(trimmed)
			if err != nil {
				errs = append(errs, "KANIMA_SIGNING_ADDITIONAL_PUBLIC_KEYS contains an invalid public key")
				break
			}
			additionalPubKeys = append(additionalPubKeys, pk)
		}
	}

	relayEnabled := false
	if raw := strings.ToLower(get("KANIMA_RELAY_ENABLED")); raw != "" {
		b, err := strconv.ParseBool(raw)
		if err != nil {
			errs = append(errs, "KANIMA_RELAY_ENABLED must be true or false")
		} else {
			relayEnabled = b
		}
	}

	relayPublicAddr := get("KANIMA_RELAY_PUBLIC_ADDR")
	if relayEnabled && relayPublicAddr == "" {
		errs = append(errs, "KANIMA_RELAY_PUBLIC_ADDR is required when KANIMA_RELAY_ENABLED is true")
	}

	var corsOrigins []string
	if raw := get("CORS_ALLOWED_ORIGINS"); raw != "" {
		for _, o := range strings.Split(raw, ",") {
			trimmed := strings.TrimSpace(o)
			if trimmed == "" {
				continue
			}
			if trimmed == "*" && appEnv == "production" {
				errs = append(errs, "CORS_ALLOWED_ORIGINS cannot contain wildcard '*' in production")
				continue
			}
			corsOrigins = append(corsOrigins, trimmed)
		}
	}

	rateLimitRequests := 100
	if raw := get("RATE_LIMIT_REQUESTS"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > 100000 {
			errs = append(errs, "RATE_LIMIT_REQUESTS must be between 1 and 100000")
		} else {
			rateLimitRequests = v
		}
	}

	rateLimitWindowSeconds := 60
	if raw := get("RATE_LIMIT_WINDOW_SECONDS"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > 3600 {
			errs = append(errs, "RATE_LIMIT_WINDOW_SECONDS must be between 1 and 3600")
		} else {
			rateLimitWindowSeconds = v
		}
	}

	inviteRateLimitRequests := 5
	if raw := get("INVITE_RATE_LIMIT_REQUESTS"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > 1000 {
			errs = append(errs, "INVITE_RATE_LIMIT_REQUESTS must be between 1 and 1000")
		} else {
			inviteRateLimitRequests = v
		}
	}

	inviteRateLimitWindowSeconds := 60
	if raw := get("INVITE_RATE_LIMIT_WINDOW_SECONDS"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > 3600 {
			errs = append(errs, "INVITE_RATE_LIMIT_WINDOW_SECONDS must be between 1 and 3600")
		} else {
			inviteRateLimitWindowSeconds = v
		}
	}

	maxBodyBytes := int64(65536)
	if raw := get("MAX_REQUEST_BODY_BYTES"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 1024 || v > 1048576 {
			errs = append(errs, "MAX_REQUEST_BODY_BYTES must be between 1024 and 1048576")
		} else {
			maxBodyBytes = v
		}
	}

	if len(errs) > 0 {
		return nil, fmt.Errorf("invalid configuration:\n- %s", strings.Join(errs, "\n- "))
	}

	return &Config{
		AppEnv:                  appEnv,
		AppPort:                 appPort,
		LogLevel:                logLevel,
		SupabaseURL:             strings.TrimRight(supabaseURL, "/"),
		SupabaseJWTIssuer:       jwtIssuer,
		SupabaseJWKSURL:         jwksURL,
		SupabaseJWTAudience:     jwtAudience,
		DatabaseURL:             databaseURL,
		JoinCodeTTL:             time.Duration(joinCodeTTLSeconds) * time.Second,
		DeviceTokenTTL:          time.Duration(deviceTokenTTLHours) * time.Hour,
		DiscoveryDefaultTTL:     time.Duration(discoveryTTLSeconds) * time.Second,
		SigningPrivateKey:       signingKey,
		AdditionalPublicKeys:    additionalPubKeys,
		RelayEnabled:            relayEnabled,
		RelayPublicAddr:         relayPublicAddr,
		CORSAllowedOrigins:      corsOrigins,
		RateLimitRequests:       rateLimitRequests,
		RateLimitWindow:         time.Duration(rateLimitWindowSeconds) * time.Second,
		InviteRateLimitRequests: inviteRateLimitRequests,
		InviteRateLimitWindow:   time.Duration(inviteRateLimitWindowSeconds) * time.Second,
		MaxRequestBodyBytes:     maxBodyBytes,
	}, nil
}

func validateHTTPURL(name, raw string) error {
	if raw == "" {
		return fmt.Errorf("%s is required", name)
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%s must be a valid http or https URL", name)
	}
	return nil
}

func parseEd25519PrivateKey(raw string) (ed25519.PrivateKey, error) {
	if raw == "" {
		return nil, errors.New("KANIMA_SIGNING_PRIVATE_KEY is required")
	}
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(raw)
		if err != nil {
			return nil, errors.New("KANIMA_SIGNING_PRIVATE_KEY must be valid base64")
		}
	}
	switch len(decoded) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(decoded), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(decoded), nil
	default:
		return nil, fmt.Errorf("KANIMA_SIGNING_PRIVATE_KEY must decode to %d or %d bytes", ed25519.SeedSize, ed25519.PrivateKeySize)
	}
}

func parseEd25519PublicKey(raw string) (ed25519.PublicKey, error) {
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(raw)
		if err != nil {
			return nil, errors.New("public key must be valid base64")
		}
	}
	if len(decoded) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key must decode to %d bytes", ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(decoded), nil
}
