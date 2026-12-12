package migrations

import "embed"

// Files embeds all versioned SQL migration files.
//
//go:embed *.sql
var Files embed.FS
