package store

import (
	"database/sql"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
)

// Existing keys must keep an empty (unrestricted) list, and Down must remove
// the column again, on both engines.
func TestMig209APIKeyAllowedCIDRs(t *testing.T) {
	for _, driver := range []string{"sqlite3", "mysql"} {
		t.Run(driver, func(t *testing.T) {
			prev := Driver()
			SetDriver(driver)
			t.Cleanup(func() { SetDriver(prev) })
			ctx := t.Context()

			var db *sql.DB
			var migFS fs.FS = os.DirFS("../../migrations")
			dialect := goose.DialectMySQL
			if driver == "mysql" {
				db = openIsolatedMySQLTestDB126(t)
			} else {
				var err error
				if db, err = Open(ctx, driver, filepath.Join(t.TempDir(), "hpg.db"), 10*time.Second); err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				migFS, dialect = &sqliteFS{base: migFS}, goose.DialectSQLite3
			}
			p, err := goose.NewProvider(dialect, db, migFS, goose.WithAllowOutofOrder(true))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := p.UpTo(ctx, 208); err != nil {
				t.Fatal(err)
			}
			for _, q := range []string{
				`INSERT INTO users (id, email, password_hash, role) VALUES (1, 'k@example.test', 'x', 'client')`,
				`INSERT INTO api_keys (id, user_id, name, key_prefix, key_hash, scopes) VALUES (1, 1, 'old', 'abcdefgh', 'x', 'client:read')`,
			} {
				if _, err := db.ExecContext(ctx, q); err != nil {
					t.Fatal(err)
				}
			}
			// Down then Up again also proves the pair is repeatable.
			for range 2 {
				if _, err := p.UpTo(ctx, 209); err != nil {
					t.Fatal(err)
				}
				var list string
				if err := db.QueryRowContext(ctx, "SELECT allowed_cidrs FROM api_keys WHERE id = 1").Scan(&list); err != nil || list != "" {
					t.Fatalf("list after up = %q, err %v", list, err)
				}
				if _, err := p.DownTo(ctx, 208); err != nil {
					t.Fatal(err)
				}
				if _, err := db.ExecContext(ctx, "SELECT allowed_cidrs FROM api_keys"); err == nil {
					t.Fatal("column still there after down")
				}
				var name string
				if err := db.QueryRowContext(ctx, "SELECT name FROM api_keys WHERE id = 1").Scan(&name); err != nil || name != "old" {
					t.Fatalf("key after down = %q, err %v", name, err)
				}
			}
		})
	}
}
