package nday

import (
	"database/sql"
	"os"
	"strings"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// TestMain serializes nday-package tests with db/agent/server test packages on
// the shared test PostgreSQL via the same advisory lock (7337741002). It only
// engages when POJUN_PG_DSN is set explicitly so running `go test ./nday/`
// without a test DSN never touches the live database from config.json.
func TestMain(m *testing.M) {
	dsn := strings.TrimSpace(os.Getenv("POJUN_PG_DSN"))
	if dsn != "" {
		if conn, err := sql.Open("pgx", dsn); err == nil && conn.Ping() == nil {
			defer conn.Close()
			if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741002)`); err == nil {
				defer conn.Exec(`SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
			}
		}
	}
	os.Exit(m.Run())
}
