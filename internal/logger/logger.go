package logger

import (
	"context"
	"io"
	"log/slog"
	"os"
	"regexp"
	"strings"
)

const redactedValue = "[REDACTED]"

type contextKey int

const (
	loggerKey contextKey = iota
	requestIDKey
)

var sensitiveKeys = map[string]struct{}{
	"password":            {},
	"passwd":              {},
	"secret":              {},
	"token":               {},
	"access_token":        {},
	"refresh_token":       {},
	"authorization":       {},
	"auth":                {},
	"cookie":              {},
	"set-cookie":          {},
	"private_key":         {},
	"signing_key":         {},
	"signing_private_key": {},
	"join_code":           {},
	"raw_code":            {},
	"code_hash":           {},
	"database_url":        {},
	"dsn":                 {},
	"service_role_key":    {},
	"api_key":             {},
	"apikey":              {},
}

var (
	bearerPattern   = regexp.MustCompile(`(?i)\bbearer\s+[a-z0-9\-._~+/]+=*`)
	postgresPattern = regexp.MustCompile(`postgres(?:ql)?://[^:\s]+:[^@\s]+@`)
)

// New builds a structured JSON slog.Logger with automatic secret redaction.
func New(level slog.Level) *slog.Logger {
	return NewWithWriter(os.Stdout, level)
}

// NewWithWriter builds a structured JSON slog.Logger writing to out.
func NewWithWriter(out io.Writer, level slog.Level) *slog.Logger {
	handler := slog.NewJSONHandler(out, &slog.HandlerOptions{
		Level: level,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			return redactAttr(a)
		},
	})
	return slog.New(handler)
}

func redactAttr(a slog.Attr) slog.Attr {
	key := strings.ToLower(strings.TrimSpace(a.Key))
	if _, sensitive := sensitiveKeys[key]; sensitive {
		return slog.String(a.Key, redactedValue)
	}
	if a.Value.Kind() == slog.KindGroup {
		attrs := a.Value.Group()
		cleaned := make([]slog.Attr, len(attrs))
		for i, sub := range attrs {
			cleaned[i] = redactAttr(sub)
		}
		return slog.GroupAttrs(a.Key, cleaned...)
	}
	if a.Value.Kind() == slog.KindString {
		s := a.Value.String()
		s = bearerPattern.ReplaceAllString(s, "Bearer "+redactedValue)
		s = postgresPattern.ReplaceAllString(s, "postgresql://"+redactedValue+"@")
		return slog.String(a.Key, s)
	}
	return a
}

// WithLogger attaches a logger to the context.
func WithLogger(ctx context.Context, l *slog.Logger) context.Context {
	return context.WithValue(ctx, loggerKey, l)
}

// FromContext returns the logger from context or slog.Default() if missing.
func FromContext(ctx context.Context) *slog.Logger {
	if ctx == nil {
		return slog.Default()
	}
	if l, ok := ctx.Value(loggerKey).(*slog.Logger); ok && l != nil {
		return l
	}
	return slog.Default()
}

// WithRequestID stores the request ID in the context.
func WithRequestID(ctx context.Context, reqID string) context.Context {
	return context.WithValue(ctx, requestIDKey, reqID)
}

// RequestIDFromContext returns the request ID from context, if present.
func RequestIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if id, ok := ctx.Value(requestIDKey).(string); ok {
		return id
	}
	return ""
}
