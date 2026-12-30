package proxygateway_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	proxygateway "github.com/host-yt/caddy-proxy-manager"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

func TestMigrationClientChatDefault(t *testing.T) {
	for _, driver := range []string{"sqlite3", "mysql"} {
		t.Run(driver, func(t *testing.T) {
			prev := store.Driver()
			store.SetDriver(driver)
			t.Cleanup(func() { store.SetDriver(prev) })
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
			defer cancel()
			var db *sql.DB
			if driver == "mysql" {
				db = openIsolatedMySQL(t)
			} else {
				var err error
				db, err = store.Open(ctx, driver, filepath.Join(t.TempDir(), "chat.db"), 10*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
			}
			if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", 183); err != nil {
				t.Fatal(err)
			}
			for _, q := range []string{
				`INSERT INTO users (id, email, password_hash, role) VALUES
				 (1, 'existing@example.test', 'x', 'client'), (2, 'new@example.test', 'x', 'client')`,
				`INSERT INTO clients (user_id) VALUES (1)`,
			} {
				if _, err := db.ExecContext(ctx, q); err != nil {
					t.Fatal(err)
				}
			}
			if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", 184); err != nil {
				t.Fatal(err)
			}
			if _, err := db.ExecContext(ctx, "INSERT INTO clients (user_id) VALUES (2)"); err != nil {
				t.Fatal(err)
			}
			var enabled int
			if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM clients WHERE ai_chat_enabled=1").Scan(&enabled); err != nil || enabled != 2 {
				t.Fatalf("enabled clients = %d, want both old and new, err %v", enabled, err)
			}
		})
	}
}
