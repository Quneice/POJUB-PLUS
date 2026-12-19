// Package nday owns the local Nday knowledge index and the project's generated
// POC library. The original library is read-only; only generated POC files live
// under the app data directory (data/nday/pocs), while index metadata, POC rows,
// generations and run history live in PostgreSQL (Pojun's single database).
package nday

import (
	"database/sql"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	_ "github.com/jackc/pgx/v5/stdlib"
)

//go:embed schema.sql
var schemaSQL string

// Store is the Nday index/POC store backed by the main PostgreSQL database.
// It is safe for concurrent use through database/sql; index builds are
// serialized by the caller (server) rather than by this type.
type Store struct {
	db      *sql.DB
	ownsDB  bool
	dir     string
	pocsDir string
}

// Open connects to PostgreSQL at dsn, applies the idempotent schema and
// prepares pocsDir for generated POC files. Used by package tests and
// standalone callers; the server wraps its shared pool via OpenWithDB.
func Open(dsn, pocsDir string) (*Store, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, fmt.Errorf("nday: empty postgres dsn")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("nday: open: %w", err)
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("nday: ping: %w", err)
	}
	st, err := newStore(db, true, pocsDir)
	if err != nil {
		db.Close()
		return nil, err
	}
	return st, nil
}

// OpenWithDB wraps an existing PostgreSQL pool (the server's main *sql.DB).
// The caller keeps ownership of pg; Close is a no-op for the pool.
func OpenWithDB(pg *sql.DB, pocsDir string) (*Store, error) {
	if pg == nil {
		return nil, fmt.Errorf("nday: nil database handle")
	}
	return newStore(pg, false, pocsDir)
}

func newStore(db *sql.DB, ownsDB bool, pocsDir string) (*Store, error) {
	if strings.TrimSpace(pocsDir) == "" {
		return nil, fmt.Errorf("nday: empty pocs dir")
	}
	abs, err := filepath.Abs(pocsDir)
	if err != nil {
		return nil, fmt.Errorf("nday: resolve pocs dir: %w", err)
	}
	dir := filepath.Dir(abs)
	if err := os.MkdirAll(abs, 0o755); err != nil {
		return nil, fmt.Errorf("nday: create pocs dir: %w", err)
	}
	if _, err := db.Exec(schemaSQL); err != nil {
		return nil, fmt.Errorf("nday: apply schema: %w", err)
	}
	ensureTrigramIndexes(db)
	return &Store{db: db, ownsDB: ownsDB, dir: dir, pocsDir: abs}, nil
}

// ensureTrigramIndexes tries to install pg_trgm and GIN trigram indexes that
// accelerate ILIKE substring search. Best-effort: restricted databases without
// the extension simply fall back to sequential LIKE scans.
func ensureTrigramIndexes(db *sql.DB) {
	if _, err := db.Exec(`CREATE EXTENSION IF NOT EXISTS pg_trgm`); err != nil {
		return
	}
	for _, stmt := range []string{
		`CREATE INDEX IF NOT EXISTS idx_nday_docs_title_trgm ON docs USING gin (title gin_trgm_ops)`,
		`CREATE INDEX IF NOT EXISTS idx_nday_docs_body_trgm  ON docs USING gin (body gin_trgm_ops)`,
		`CREATE INDEX IF NOT EXISTS idx_nday_docs_tags_trgm  ON docs USING gin (tags gin_trgm_ops)`,
	} {
		_, _ = db.Exec(stmt)
	}
}

// Close closes the database only when this store opened it (Open); stores
// created with OpenWithDB leave the shared pool alone.
func (s *Store) Close() error {
	if s == nil || s.db == nil || !s.ownsDB {
		return nil
	}
	return s.db.Close()
}

// PocsDir is the directory holding generated/manual POC source files.
func (s *Store) PocsDir() string {
	if s == nil {
		return ""
	}
	return s.pocsDir
}
