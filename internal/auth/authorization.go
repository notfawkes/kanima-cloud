package auth

import (
	"context"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/notfawkes/kanima-cloud/internal/api/respond"
)

// Identity represents the verified authenticated caller extracted from a Supabase JWT.
type Identity struct {
	UserID uuid.UUID
}

type contextKey int

const identityContextKey contextKey = iota

// WithIdentity attaches an authenticated Identity to ctx.
func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, identityContextKey, id)
}

// IdentityFromContext retrieves the authenticated Identity from ctx.
func IdentityFromContext(ctx context.Context) (Identity, bool) {
	if ctx == nil {
		return Identity{}, false
	}
	id, ok := ctx.Value(identityContextKey).(Identity)
	return id, ok && id.UserID != uuid.Nil
}

// Middleware enforces Supabase JWT bearer authentication on wrapped HTTP handlers.
func Middleware(verifier TokenVerifier) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw := strings.TrimSpace(r.Header.Get("Authorization"))
			if raw == "" {
				respond.Error(w, r, http.StatusUnauthorized, "unauthorized", "missing authorization header")
				return
			}

			parts := strings.SplitN(raw, " ", 2)
			if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || strings.TrimSpace(parts[1]) == "" {
				respond.Error(w, r, http.StatusUnauthorized, "unauthorized", "invalid authorization header format")
				return
			}

			id, err := verifier.Verify(r.Context(), strings.TrimSpace(parts[1]))
			if err != nil {
				respond.Error(w, r, http.StatusUnauthorized, "unauthorized", "invalid or expired token")
				return
			}

			ctx := WithIdentity(r.Context(), id)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
