package logger

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestLoggerRedactsSensitiveKeysAndPatterns(t *testing.T) {
	var buf bytes.Buffer
	log := NewWithWriter(&buf, slog.LevelDebug)

	log.Info("auth check",
		slog.String("access_token", "eyJhbGciOiJSUzI1NiJ9.secret"),
		slog.String("join_code", "KNM-ABCD-EFGH"),
		slog.String("header", "Bearer super.secret.jwt"),
		slog.String("dsn_note", "connect postgresql://user:superpass@db.local:5432/postgres"),
		slog.String("user_id", "user-123"),
	)

	out := buf.String()
	for _, forbidden := range []string{"eyJhbGciOiJSUzI1NiJ9", "KNM-ABCD-EFGH", "super.secret.jwt", "superpass"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("expected %q to be redacted in log output: %s", forbidden, out)
		}
	}
	if !strings.Contains(out, "user-123") {
		t.Fatalf("expected non-sensitive user_id to remain in log output: %s", out)
	}
	if !strings.Contains(out, redactedValue) {
		t.Fatalf("expected [REDACTED] marker in log output: %s", out)
	}
}
